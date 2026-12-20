// `stet agent verify <target>`: find a certificate (file, URL, serial, agent id or domain), then check it.
import { applyDisclosures, isPresentation } from "./disclose";
import { existsSync, readFileSync } from "node:fs";
import type { RequesterView } from "./act";
import { AGENT_ID_RE, verifyCert, type AgentCert, type CertCheck, type VerifyOptions } from "./agentcert";
import { logHeadProblem, SERIAL_RE, testerAccredited, verifyLog, type IssuerDoc, type LogEntry, type RevocationList, verifyRevocations } from "./issuer";
import { PATHS, readRegistryFile, type RegistryIndex, type WbaKeyDoc } from "./registry";
import { DEFAULT_REGISTRY, trustRoots, type TrustRoots } from "./trust";
import { directoryHasKey, KEYID_RE } from "./wba";
import { judgeEvidence, resolveEvidence } from "./evidence";
import { today } from "./spec";

const DOMAIN_RE = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;

/** https://<domain>/.well-known/stet-agent.json: the agents an operator domain stands behind. */
export interface AgentList {
  v: 1;
  type: "stet-agent-list";
  domain: string;
  agents: { id: string; serial: string }[];
  nonce?: string;
}

export interface AgentVerifyOptions {
  registry?: string; // URL or folder of a registry; default STET_REGISTRY, else the public registry when the certificate's status_uri names any https registry (another host is only named in a warning)
  offline?: boolean; // never use the network
  issuerFile?: string;
  revokedFile?: string;
  logFile?: string;
  receiptsFile?: string;
  act?: string; // since 0.23: "all" or one act receipt id (needs receiptsFile): authorization and applicability per action
  on?: string;
  roots?: TrustRoots;
  wellKnown?: (domain: string) => string; // tests: where to find a domain's stet-agent.json
  wbaDirectory?: (domain: string) => string; // tests: where to find a domain's Web Bot Auth key directory
  evidenceDir?: string; // folder with the tester statements the certificate lists (EVIDENCE.md)
  evidenceKeysFiles?: string[]; // testers' stet-evidence-keys.json files, for offline checks
  evidenceUrl?: (operatorDomain: string, sha256: string) => string; // tests: where a statement is published
  evidenceKeysUrl?: (domain: string) => string; // tests: where a tester's keys are published
  evidenceDeadlineMs?: number; // all evidence fetches together; default 20 s
  forCerts?: string[]; // since 0.15: certificate files of requesters (on_behalf_of in the receipts)
  noFiles?: boolean; // web verifier: the target is never a local file (there is no file system)
}

/**
 * The requesters' certificates for the on-behalf receipt rules (since 0.15). Only a Stet certificate whose signature
 * and issuer are trusted counts; a self-declared one or one that hides fields is left out with a warning, so the
 * receipts that need it get requester_not_allowed or requester_unsigned (fail closed). Revocation: a certificate
 * revoked for key_compromise (or for an unknown reason) makes every request signed at or after revoked_at not count;
 * other reasons give a warning. Expiry: a request after `expires` does not count (act.ts).
 */
function requesterViews(files: string[] | undefined, roots: TrustRoots, docs: { issuer?: IssuerDoc; revoked?: RevocationList; log?: string[] }, warnings: string[]): Map<string, RequesterView> | undefined {
  if (!files?.length) return undefined;
  const out = new Map<string, RequesterView>();
  // A revocation list that is missing or does not verify is not available: a signed request then cannot be trusted
  // (requester_status_unknown, review N-3). Offline: pass --revoked <file> (and --log <file>) from the registry.
  const listCheck = docs.revoked ? verifyRevocations(docs.revoked, docs.issuer, roots.roots) : { ok: false, why: "no revocation list" };
  // Since 0.20: a list whose log_head the served log does not reach is not current either (review S-002).
  const head = listCheck.ok ? logHeadProblem(docs.revoked, docs.log) : undefined;
  const statusUnknown = !listCheck.ok ? `the revocation list is not available (${listCheck.why ?? "invalid"}): pass --revoked <file> or a registry` : head ? `the revocation list does not match the log (${head})` : undefined;
  const logEntries = docs.log ? verifyLog(docs.log, docs.issuer, roots.roots) : undefined;
  for (const f of files) {
    let c: AgentCert;
    try {
      c = unwrap(JSON.parse(readFile(f)));
    } catch (e) {
      warnings.push(`--for-cert ${f}: ${(e as Error).message}`);
      continue;
    }
    const v = verifyCert(c, { roots: roots.roots, rootsSource: roots.source, issuer: docs.issuer, revoked: docs.revoked, log: docs.log });
    const bad = v.reasons.filter((x) => x === "bad_format" || x === "bad_signature" || x === "untrusted_issuer");
    const sd = (c as unknown as { _sd?: unknown })._sd;
    if (bad.length) warnings.push(`--for-cert ${f}: not used (${bad.join(", ")})`);
    else if (c.level === "self_declared") warnings.push(`--for-cert ${f}: not used (self-declared: anyone can make one)`);
    else if (Array.isArray(sd) && sd.length) warnings.push(`--for-cert ${f}: not used (it hides fields, so its mandate cannot be checked)`);
    else {
      const view: RequesterView = { summary: c.mandate?.summary, receipt_key: c.agent.receipt_key, expires: c.expires, ...(statusUnknown ? { status_unknown: statusUnknown } : {}) };
      if (v.reasons.includes("revoked")) {
        const hit = listCheck.ok ? docs.revoked?.entries?.find((e) => e.serial === c.serial) : undefined;
        const inLog = logEntries?.ok ? logEntries.entries.find((e) => e.event === "revoke" && e.serial === c.serial) : undefined;
        const reason = hit?.reason ?? inLog?.reason;
        const at = hit?.revoked_at ?? inLog?.ts;
        if (reason === undefined || reason === "key_compromise") view.revoked = { at };
        else warnings.push(`--for-cert ${f}: revoked (${reason}${at ? ` at ${at}` : ""}); its signatures still count, the key was not reported compromised`);
      }
      out.set(c.agent.id, view);
    }
  }
  return out;
}

export interface AgentVerifyReport {
  target: string;
  valid: boolean; // every certificate found is Stet Certified and valid
  results: CertCheck[];
}

const wellKnownUrl = (domain: string) => `https://${domain}/.well-known/stet-agent.json`;

/** A presentation (certificate + chosen disclosures) from a file or URL. */
function unwrapPresentation(v: unknown): { cert: AgentCert; disclosures?: string[] } {
  if (isPresentation(v)) return { cert: v.certificate, disclosures: Array.isArray(v.disclosures) ? v.disclosures : [] };
  return { cert: unwrap(v) };
}

function unwrap(v: unknown): AgentCert {
  const x = v as { certificate?: AgentCert };
  return (x && typeof x === "object" && x.certificate ? x.certificate : v) as AgentCert;
}

async function getJson<T>(url: string): Promise<T> {
  let res: Response;
  try {
    res = await fetch(url, { headers: { accept: "application/json" }, redirect: "error", signal: AbortSignal.timeout(10_000) });
  } catch (e) {
    throw new Error(`cannot reach ${url} (${(e as Error).name === "TimeoutError" ? "timeout" : (e as Error).message})`);
  }
  if (!res.ok) throw new Error(`GET ${url}: HTTP ${res.status}`);
  return (await res.json()) as T;
}

async function registryJson<T>(registry: string, rel: string): Promise<T | undefined> {
  const text = await readRegistryFile(registry, rel);
  if (text === undefined) return undefined;
  return JSON.parse(text) as T;
}

function needRegistry(o: AgentVerifyOptions): string {
  const r = o.registry ?? process.env.STET_REGISTRY ?? (o.offline ? undefined : DEFAULT_REGISTRY);
  if (!r) throw new Error("no registry: pass --registry <url> or set STET_REGISTRY");
  if (o.offline && /^https?:\/\//.test(r)) throw new Error("--offline cannot use a registry URL");
  return r;
}

const readFile = (p: string) => {
  if (!existsSync(p)) throw new Error(`no such file: ${p}`);
  return readFileSync(p, "utf8");
};

/** Domain proof: the serials the operator domain lists. undefined (with a warning) when it cannot be read. */
async function domainSerials(domain: string, o: AgentVerifyOptions, warnings: string[]): Promise<string[] | undefined> {
  if (o.offline) return undefined;
  try {
    const list = await getJson<AgentList>((o.wellKnown ?? wellKnownUrl)(domain));
    if (list?.type !== "stet-agent-list" || !Array.isArray(list.agents)) throw new Error("not a stet-agent-list");
    return list.agents.map((a) => a.serial);
  } catch (e) {
    warnings.push(`domain not checked: ${(e as Error).message}`);
    return undefined;
  }
}

async function checkOne(cert: AgentCert, o: AgentVerifyOptions, roots: TrustRoots, known: { registry?: string; domainSerials?: string[]; disclosures?: string[] }): Promise<CertCheck> {
  const ctx: EvidenceCtx = {};
  const r = await checkOneInner(cert, o, roots, known, ctx);
  const done = withDisclosures(await withEvidence(r, cert, o, roots, ctx), cert, known.disclosures);
  // "attested" (since 0.13) only for a certificate that is valid after every check.
  if (!done.valid) {
    delete done.attested;
    delete done.inference_attested; // since 0.15: the same rule for attested inference
  }
  return done;
}

/** What the evidence step needs from the certificate check: the issuer document and the verified log. */
interface EvidenceCtx {
  issuer?: IssuerDoc;
  logEntries?: LogEntry[];
}

/**
 * Tester statements (EVIDENCE.md): read each one the certificate lists (local folder, else the operator's
 * .well-known), check it with the tester's published key. Only statements by accredited testers count for audited.
 * Runs only for a certificate whose signature and issuer are trusted, so a forged file makes no fetches (review F-6).
 */
async function withEvidence(r: CertCheck, cert: AgentCert, o: AgentVerifyOptions, roots: TrustRoots, ctx: EvidenceCtx): Promise<CertCheck> {
  if (!cert.evidence && cert.level !== "audited") return r;
  if (r.reasons.some((x) => x === "bad_format" || x === "bad_signature" || x === "untrusted_issuer")) {
    if (cert.evidence?.length) r.warnings.push("evidence not checked: the certificate itself is not trusted");
    return r;
  }
  const resolved = await resolveEvidence(cert.evidence ?? [], cert.operator.domain, { offline: o.offline, dir: o.evidenceDir, keysFiles: o.evidenceKeysFiles, statementUrl: o.evidenceUrl, keysUrl: o.evidenceKeysUrl, deadlineMs: o.evidenceDeadlineMs });
  const on = o.on ?? today();
  const accredited = cert.level === "self_declared" ? undefined : (d: string, k: string) => testerAccredited(ctx.issuer, roots.roots, d, k, on, ctx.logEntries);
  const v = judgeEvidence(cert, resolved, on, accredited);
  if (cert.evidence) r.evidence = v.results;
  r.warnings.push(...v.warnings);
  for (const f of v.failures) {
    if (!r.reasons.includes(f.reason)) r.reasons.push(f.reason);
    r.details.push(`${f.reason}: ${f.detail}`);
  }
  if (v.failures.length) {
    r.valid = false;
    r.status = "invalid";
    r.label = null;
  }
  return r;
}

/** The mandate the receipts are checked against: the disclosed view, and how many fields stay hidden. */
function mandateView(cert: AgentCert, disclosures: string[] | undefined): VerifyOptions["mandate"] {
  const sd = (cert as unknown as { _sd?: unknown })?._sd;
  if (!Array.isArray(sd) || !sd.length) return undefined;
  const a = applyDisclosures(cert, disclosures ?? []);
  return { summary: a.view.mandate?.summary, hidden: a.problems.length ? sd.length : a.hidden };
}

/** Put revealed fields into the report. The signature was checked on the certificate as issued. */
function withDisclosures(r: CertCheck, cert: AgentCert, disclosures: string[] | undefined): CertCheck {
  const sd = (cert as unknown as { _sd?: unknown })?._sd;
  if (!Array.isArray(sd) || !sd.length) {
    if (disclosures?.length) r.warnings.push("disclosures were given, but the certificate hides no fields");
    return r;
  }
  const a = applyDisclosures(cert, disclosures ?? []);
  if (a.problems.length) {
    if (!r.reasons.includes("bad_disclosure")) r.reasons.push("bad_disclosure");
    r.details.push(...a.problems.map((p) => `bad_disclosure: ${p}`));
    r.valid = false;
    r.status = "invalid";
    r.label = null;
  }
  r.mandate = a.view.mandate.summary;
  r.disclosed = { revealed: a.revealed, hidden: a.hidden };
  if (a.hidden) r.warnings.push(`${a.hidden} field${a.hidden === 1 ? " is" : "s are"} hidden by the operator; ask for a presentation if you need them`);
  return r;
}

/** A URL for comparison: lower-case origin without the default port, path without trailing slashes. */
function normUrl(u: string): string {
  try {
    const x = new URL(u);
    return `${x.origin}${x.pathname.replace(/\/+$/, "")}`.replace(/^[a-z]+:\/\/[^/]+/i, (o) => o.toLowerCase());
  } catch {
    return u;
  }
}

/** Format, signature or issuer failed: nothing in the certificate may be trusted, not even its URLs. */
const untrusted = (r: CertCheck) => r.reasons.some((x) => x === "bad_format" || x === "bad_signature" || x === "untrusted_issuer");

async function checkOneInner(cert: AgentCert, o: AgentVerifyOptions, roots: TrustRoots, known: { registry?: string; domainSerials?: string[]; disclosures?: string[] }, ctx: EvidenceCtx = {}): Promise<CertCheck> {
  const warnings: string[] = [];
  const receipts = o.receiptsFile ? readFile(o.receiptsFile).split("\n").filter(Boolean) : undefined;
  const mandate = receipts ? mandateView(cert, known.disclosures) : undefined;
  if (cert?.level === "self_declared") {
    // The requesters' certificates need the issuer document (a file, or the registry when one is named).
    let requesters: Map<string, RequesterView> | undefined;
    if (receipts && o.forCerts?.length) {
      const docs: { issuer?: IssuerDoc; revoked?: RevocationList; log?: string[] } = {};
      try {
        const reg0 = o.registry ?? process.env.STET_REGISTRY;
        const reg = reg0 && !(o.offline && /^https?:\/\//.test(reg0)) ? reg0 : undefined;
        docs.issuer = o.issuerFile ? JSON.parse(readFile(o.issuerFile)) : reg ? await registryJson<IssuerDoc>(reg, PATHS.issuer) : undefined;
        docs.revoked = o.revokedFile ? JSON.parse(readFile(o.revokedFile)) : reg ? await registryJson<RevocationList>(reg, PATHS.revoked) : undefined;
        const logText = o.logFile ? readFile(o.logFile) : reg ? await readRegistryFile(reg, PATHS.log) : undefined;
        docs.log = logText === undefined ? undefined : logText.split("\n").filter(Boolean);
      } catch (e) {
        warnings.push(`registry not fully read for --for-cert: ${(e as Error).message}`);
      }
      requesters = requesterViews(o.forCerts, roots, docs, warnings);
    }
    const r = verifyCert(cert, { roots: roots.roots, rootsSource: roots.source, receipts, on: o.on, mandate, requesters, act: o.act });
    r.warnings.push(...warnings);
    return r;
  }

  // Where the issuer document, revocation list and log come from. Trust comes from the pinned roots, not from the location.
  let registry = known.registry ?? o.registry ?? process.env.STET_REGISTRY;
  // The registry named in the certificate is used on its own only when it is the public Stet registry. A forged
  // file could name any host, and reading it happens before any trust check (web verifier review S-004).
  // Without a status_uri (or with a non-https one) no registry is read, so the result is status_unchecked (fails closed).
  let namedElsewhere = false;
  if (!registry && !o.offline && typeof cert?.status_uri === "string" && /^https:\/\/[^/]+\/.*v1\/agents\//.test(cert.status_uri)) {
    const named = cert.status_uri.split("/v1/agents/")[0]!;
    registry = DEFAULT_REGISTRY;
    if (normUrl(named) !== normUrl(DEFAULT_REGISTRY)) {
      namedElsewhere = true;
      warnings.push(`the certificate names the registry ${named}; it is not read unless you pass --registry ${named} (or set STET_REGISTRY)`);
    }
  }
  if (o.offline && registry && /^https?:\/\//.test(registry)) registry = undefined;

  let issuer: IssuerDoc | undefined;
  let revoked: RevocationList | undefined;
  let log: string[] | undefined;
  try {
    issuer = o.issuerFile ? JSON.parse(readFile(o.issuerFile)) : registry ? await registryJson<IssuerDoc>(registry, PATHS.issuer) : undefined;
    revoked = o.revokedFile ? JSON.parse(readFile(o.revokedFile)) : registry ? await registryJson<RevocationList>(registry, PATHS.revoked) : undefined;
    const logText = o.logFile ? readFile(o.logFile) : registry ? await readRegistryFile(registry, PATHS.log) : undefined;
    log = logText === undefined ? undefined : logText.split("\n").filter(Boolean);
  } catch (e) {
    warnings.push(`registry not fully read: ${(e as Error).message}`);
  }
  if (!issuer) warnings.push(registry ? `no issuer document at ${registry}` : "no registry and no --issuer file: the issuer cannot be checked");
  const requesters = receipts ? requesterViews(o.forCerts, roots, { issuer, revoked, log }, warnings) : undefined;
  const base: VerifyOptions = { roots: roots.roots, rootsSource: roots.source, issuer, revoked, log, receipts, on: o.on, mandate, requesters };
  // Fetch the operator's domain list only for a certificate whose format, signature and issuer hold. A forged
  // document must not make the verifier fetch URLs it names (web verifier review R-002; evidence does the same).
  let ds = known.domainSerials;
  if (ds === undefined && cert?.operator?.domain && DOMAIN_RE.test(cert.operator.domain)) {
    if (!issuer) warnings.push("domain not checked: no issuer document, so the certificate cannot be trusted yet");
    else if (untrusted(verifyCert(cert, base))) warnings.push("domain not checked: the certificate itself is not trusted");
    else ds = await domainSerials(cert.operator.domain, o, warnings);
  }
  const r = verifyCert(cert, { ...base, domainSerials: ds, act: o.act });
  ctx.issuer = issuer;
  if (log) {
    const l = verifyLog(log, issuer, roots.roots);
    if (l.ok) ctx.logEntries = l.entries;
  }
  // Web Bot Auth: the request-signing key named in the certificate must be in the operator's key directory.
  const wba = cert?.agent?.web_bot_auth;
  if (wba && r.status !== "self_declared") {
    if (untrusted(r)) r.warnings.push("web bot auth key not checked: the certificate itself is not trusted");
    else if (o.offline) r.warnings.push("web bot auth key not checked (offline)");
    else {
      try {
        const dir = await getJson<unknown>(o.wbaDirectory ? o.wbaDirectory(cert.operator.domain) : wba.directory);
        if (!directoryHasKey(dir, wba.keyid)) {
          r.reasons.push("wba_key_missing");
          r.details.push(`wba_key_missing: ${wba.directory} does not list the key ${wba.keyid}`);
        }
      } catch (e) {
        r.reasons.push("wba_key_missing");
        r.details.push(`wba_key_missing: ${(e as Error).message}`);
      }
      if (r.reasons.includes("wba_key_missing")) {
        r.valid = false;
        r.status = "invalid";
        r.label = null;
      }
    }
  }
  // Online, fail closed: a certificate whose revocation list or log cannot be read is not valid.
  // (Someone who can block or replace those files must not turn a revoked certificate into a valid one.)
  if (!o.offline && (!revoked || !log)) {
    const missing = [!revoked && "revocation list", !log && "issuance log"].filter(Boolean).join(" and ");
    if (!r.reasons.includes("status_unchecked")) r.reasons.push("status_unchecked");
    r.details.push(`status_unchecked: no ${missing}${registry ? ` at ${registry}` : ""}: cannot tell if the certificate was revoked`);
    r.valid = false;
    r.status = "invalid";
    r.label = null;
  }
  if (!o.offline && !namedElsewhere && registry && /^https?:\/\//.test(registry) && typeof cert?.status_uri === "string" && !normUrl(cert.status_uri).startsWith(normUrl(registry) + "/")) {
    warnings.push(`registry ${registry} is not the one named in the certificate (${cert.status_uri})`);
  }
  // A missing revocation list or log means "not checked", which verifyCert reports as a warning.
  r.warnings.push(...warnings);
  if (warnings.some((w) => w.startsWith("domain not checked:"))) r.warnings = r.warnings.filter((w) => w !== "domain not checked");
  return r;
}

/**
 * Check a certificate or presentation that is already parsed (the file branch of verifyTarget).
 * The web verifier calls this with pasted JSON, so the page and the CLI run the same checks.
 */
export async function verifyDocument(doc: unknown, o: AgentVerifyOptions = {}): Promise<AgentVerifyReport> {
  const roots = o.roots ?? trustRoots();
  const p = unwrapPresentation(doc);
  const results = [await checkOne(p.cert, o, roots, { disclosures: p.disclosures })];
  return { target: "document", valid: results.every((r) => r.valid), results };
}

/** --strict (outside review 12.2026): a step that could not run (revocation, log, domain) fails the check instead of a warning. */
export function applyStrict(report: AgentVerifyReport): AgentVerifyReport {
  for (const r of report.results) {
    const unchecked = r.warnings.filter((w) => /^(revocation|log|domain) not checked/.test(w));
    if (!unchecked.length) continue;
    r.valid = false;
    r.label = null;
    if (!r.reasons.includes("strict_unchecked")) r.reasons.push("strict_unchecked");
    r.details.push(`strict: ${unchecked.join("; ")}`);
  }
  report.valid = report.results.length > 0 && report.results.every((r) => r.valid);
  return report;
}

export async function verifyTarget(target: string, o: AgentVerifyOptions = {}): Promise<AgentVerifyReport> {
  const roots = o.roots ?? trustRoots();
  const results: CertCheck[] = [];
  const done = (): AgentVerifyReport => ({ target, valid: results.length > 0 && results.every((r) => r.valid), results });

  if (!o.noFiles && existsSync(target)) return { ...(await verifyDocument(JSON.parse(readFile(target)), o)), target };
  if (/^https?:\/\//.test(target)) {
    if (o.offline) throw new Error("--offline cannot fetch a URL");
    const p = unwrapPresentation(await getJson<unknown>(target));
    const cert = p.cert;
    results.push(await checkOne(cert, o, roots, { disclosures: p.disclosures, registry: o.registry ?? (target.includes("/v1/agents/") ? target.split("/v1/agents/")[0] : undefined) }));
    return done();
  }
  // Since 0.22: wba:<keyid>, the Web Bot Auth keyid of a signed request (RFC 7638 thumbprint).
  if (target.startsWith("wba:")) {
    const keyid = target.slice(4);
    if (!KEYID_RE.test(keyid)) throw new Error(`${target}: a Web Bot Auth keyid is 43 base64url characters`);
    const registry = needRegistry(o);
    const k = await registryJson<WbaKeyDoc>(registry, PATHS.wbaKey(keyid));
    if (!k || k.type !== "stet-wba-key" || k.keyid !== keyid || typeof k.serial !== "string" || !SERIAL_RE.test(k.serial)) throw new Error(`no current Stet certificate for the Web Bot Auth key ${keyid} in the registry ${registry}`);
    const doc = await registryJson<unknown>(registry, PATHS.agent(k.serial));
    if (!doc) throw new Error(`${k.serial} is listed for the key ${keyid} but missing in the registry ${registry}`);
    const cert = unwrap(doc);
    const r = await checkOne(cert, o, roots, { registry });
    // The registry's pointer is not trusted: the signed certificate itself must name this key (review: forged index).
    if (cert?.agent?.web_bot_auth?.keyid !== keyid) {
      if (!r.reasons.includes("wba_key_missing")) r.reasons.push("wba_key_missing");
      r.details.push(`wba_key_missing: the registry lists ${k.serial} for the key ${keyid}, but that certificate names ${cert?.agent?.web_bot_auth?.keyid ?? "no Web Bot Auth key"}`);
      r.valid = false;
      r.status = "invalid";
      r.label = null;
    }
    results.push(r);
    return done();
  }
  if (SERIAL_RE.test(target)) {
    const registry = needRegistry(o);
    const doc = await registryJson<unknown>(registry, PATHS.agent(target));
    if (!doc) throw new Error(`${target} is not in the registry ${registry}`);
    results.push(await checkOne(unwrap(doc), o, roots, { registry }));
    return done();
  }
  if (AGENT_ID_RE.test(target)) {
    const registry = needRegistry(o);
    const index = await registryJson<RegistryIndex>(registry, PATHS.index);
    const serial = index?.agents?.[target];
    if (!serial || !SERIAL_RE.test(serial)) throw new Error(`${target} is not in the registry ${registry}`);
    const doc = await registryJson<unknown>(registry, PATHS.agent(serial));
    if (!doc) throw new Error(`${serial} is listed but missing in the registry ${registry}`);
    results.push(await checkOne(unwrap(doc), o, roots, { registry }));
    return done();
  }
  if (DOMAIN_RE.test(target)) {
    if (o.offline) throw new Error("--offline cannot look up a domain");
    const domain = target.toLowerCase();
    const list = await getJson<AgentList>((o.wellKnown ?? wellKnownUrl)(domain));
    if (list?.type !== "stet-agent-list" || !Array.isArray(list.agents)) throw new Error(`${domain}: not a stet-agent-list`);
    const registry = needRegistry(o);
    const serials = list.agents.map((a) => a.serial);
    for (const serial of serials) {
      if (!SERIAL_RE.test(serial)) continue;
      const doc = await registryJson<unknown>(registry, PATHS.agent(serial));
      if (!doc) continue;
      const cert = unwrap(doc);
      const r = await checkOne(cert, o, roots, { registry, domainSerials: cert.operator?.domain === domain ? serials : [] });
      results.push(r);
    }
    if (!results.length) throw new Error(`${domain} lists no certificate found in the registry ${registry}`);
    return done();
  }
  throw new Error("target must be a file, a URL, a serial (sac_YYYY_NNNNNN), an agent id (agent:<domain>/<name>) or a domain");
}
