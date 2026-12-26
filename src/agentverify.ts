// `stet agent verify <target>`: find a certificate (file, URL, serial, agent id or domain), then check it.
import { applyDisclosures, isPresentation, unwrapCertificate } from "./disclose";
import { existsSync, readFileSync } from "node:fs";
import type { RequesterView } from "./act";
import { AGENT_ID_RE, certCheckFacts, isLookup, openWarnings, supersededSerials, verifyCert, type AgentCert, type CertCheck, type VerifyOptions } from "./agentcert";
import { isStopped, logHeadProblem, logKeyStops, revokeLineCounts, SERIAL_RE, STALE_GRACE_MS, testerAccredited, verifyLog, type IssuerDoc, type LogEntry, type RevocationList, verifyRevocations } from "./issuer";
import { readText, type Net } from "./net";
import { chosenRegistry, getText, isUrl, namedRegistry, parseJson, PATHS, readRegistryFile, type RegistryIndex, type WbaKeyDoc } from "./registry";
import { said, say } from "./show";
import { recall, recallAlone, remember, type Recall } from "./seen";
import { DEFAULT_REGISTRY, trustRoots, type TrustRoots } from "./trust";
import { directoryHasKey, KEYID_RE } from "./wba";
import { addEvidence, resolveEvidence } from "./evidence";
import { today } from "./spec";
import { acceptedBy, certsAtDomain, confirm, domainEntries, oneLook, ownEntry, readDomain, sameCert, stetHas, stetSays, type DomainEntry, type StetHas } from "./domainagent";

const DOMAIN_RE = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;

/** https://<domain>/.well-known/stet-agent.json: the agents an operator domain stands behind. */
export interface AgentList {
  v: 1;
  type: "stet-agent-list";
  domain: string;
  agents: { id: string; serial?: string; key_sha256?: string; cert?: string }[]; // without a serial since 0.29: domainagent.ts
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
  staleGraceMs?: number; // how long past next_update a list from the registry still counts; default 24 hours
  forAgent?: boolean; // MCP: an agent chose the target. A host that is not the chosen registry is read only when it is public, and a failure has one text (net.ts)
  net?: Net; // tests
  reads?: Map<string, Promise<string | undefined>>; // the registry files of this run: each is read once
  acceptDomain?: boolean; // since 0.29, --accept domain-confirmed: a self-declared file or URL asks its domain too, and `accepted` is set
  readFile?: (path: string) => string; // MCP: how a file is read (only inside the fact folder); throws for any other
}

/**
 * The requesters' certificates for the on-behalf receipt rules (since 0.15). Only a Stet certificate whose signature
 * and issuer are trusted counts; a self-declared one or one that hides fields is left out with a warning, so the
 * receipts that need it get requester_not_allowed or requester_unsigned (fail closed; requester_cert_missing when none
 * was given, since 0.28). Revocation: a certificate
 * revoked for key_compromise (or for an unknown reason) makes every request signed at or after revoked_at not count;
 * for other reasons the signatures still count, with a warning. Its mandate counts for no call after a revocation or
 * a renewal (since 0.24; give the new certificate too). Expiry: a request after `expires` does not count (act.ts).
 */
function requesterViews(o: AgentVerifyOptions, roots: TrustRoots, docs: { issuer?: IssuerDoc; revoked?: RevocationList; log?: string[] }, warnings: string[], mem: Recall, staleGraceMs: number | undefined): Map<string, RequesterView> | undefined {
  const files = o.forCerts;
  if (!files?.length) return undefined;
  const out = new Map<string, RequesterView>();
  const stops = logKeyStops(docs.log, docs.issuer, roots.roots, mem.seen?.keyLines);
  // A revocation list that is missing or does not verify is not available: a signed request then cannot be trusted
  // (requester_status_unknown, review N-3). Offline: pass --revoked <file> (and --log <file>) from the registry.
  const listCheck = docs.revoked ? verifyRevocations(docs.revoked, docs.issuer, roots.roots, stops) : { ok: false, why: "no revocation list" };
  // Since 0.20: a list whose log_head the served log does not reach is not current either (review S-002).
  const head = listCheck.ok ? logHeadProblem(docs.revoked, docs.log) : undefined;
  const statusUnknown = !listCheck.ok ? `the revocation list is not available (${listCheck.why ?? "invalid"}): pass --revoked <file> or a registry` : head ? `the revocation list does not match the log (${head})` : !docs.log ? "the issuance log is not available, so a revocation or a renewal may be missing: pass --log <file> or a registry" : mem.fork?.exact();
  const logEntries = docs.log ? verifyLog(docs.log, docs.issuer, roots.roots, mem.seen?.keyLines, docs.revoked) : undefined;
  for (const f of files) {
    let c: AgentCert;
    try {
      c = unwrap(readJsonFile(o, f));
    } catch (e) {
      warnings.push(`--for-cert ${f}: ${(e as Error).message}`);
      continue;
    }
    const v = verifyCert(c, { roots: roots.roots, rootsSource: roots.source, issuer: docs.issuer, revoked: docs.revoked, log: docs.log, seen: mem.seen, staleGraceMs });
    // Since 0.24 the same age limit and the same memory as for the certificate itself.
    const late = v.reasons.includes("status_stale") ? v.details.find((d) => d.startsWith("status_stale:")) : undefined;
    const unknown = statusUnknown ?? late;
    const bad = v.reasons.filter((x) => ["bad_format", "bad_signature", "untrusted_issuer", "not_in_log", "mandate_bad_signature"].includes(x));
    const sd = (c as unknown as { _sd?: unknown })._sd;
    const refused = bad.length ? `not used (${bad.join(", ")})` : c.level === "self_declared" ? "not used (self-declared: anyone can make one)" : Array.isArray(sd) && sd.length ? "not used (it hides fields, so its mandate cannot be checked)" : undefined;
    if (refused) {
      warnings.push(`--for-cert ${f}: ${refused}`);
      // Only when no other certificate of the agent counts: a wrong file must not take a good one away.
      const id = (c as { agent?: { id?: unknown } } | null)?.agent?.id;
      if (typeof id === "string" && !out.has(id)) out.set(id, { receipt_key: "", refused });
    } else {
      const view: RequesterView = { summary: c.mandate?.summary, receipt_key: c.agent.receipt_key, expires: c.expires, from: c.issued, ...(unknown ? { status_unknown: unknown } : {}) };
      if (v.reasons.includes("revoked")) {
        const hit = listCheck.ok ? docs.revoked?.entries?.find((e) => e.serial === c.serial) : undefined;
        const inLog = logEntries?.ok ? logEntries.entries.find((e) => e.serial === c.serial && revokeLineCounts(e, docs.issuer, c.issuer.key_id)) : undefined;
        const before = hit || inLog ? undefined : mem.seen?.revoked(c.serial, c.issuer.key_id, (id) => isStopped(id, docs.issuer, stops));
        const reason = hit?.reason ?? inLog?.reason ?? before?.reason;
        const at = hit?.revoked_at ?? inLog?.ts ?? before?.at;
        view.ended = { at, why: `revoked${reason ? ` (${reason})` : ""}` };
        if (reason === undefined || reason === "key_compromise") view.revoked = { at };
        else warnings.push(`--for-cert ${f}: revoked (${reason}${at ? ` at ${at}` : ""}); its signatures still count, the key was not reported compromised`);
      }
      // Since 0.24: a renewed certificate keeps its key, so a signature still counts, but its mandate ends there.
      const renewed = logEntries?.entries.find((e) => supersededSerials([e], docs.issuer, (s) => (s === c.serial ? c.issuer.key_id : undefined)).has(c.serial));
      if (renewed && (!view.ended || (view.ended.at !== undefined && Date.parse(renewed.ts) < Date.parse(view.ended.at)))) view.ended = { at: renewed.ts, why: `renewed as ${renewed.serial}` };
      if (!logEntries?.ok) warnings.push(`--for-cert ${f}: the log is not available, so it is not known if the certificate was renewed: pass --log <file>`);
      const other = out.get(c.agent.id);
      if (other && other.refused === undefined) view.earlier = [other, ...(other.earlier ?? [])];
      out.set(c.agent.id, view);
    }
  }
  return out;
}

export interface AgentVerifyReport {
  target: string;
  valid: boolean; // every certificate found is Stet Certified and valid
  results: CertCheck[];
  /** Since 0.29, only with acceptDomain: each certificate is valid, or good and confirmed by its own domain. */
  accepted?: boolean;
  /** Since 0.29: agents that the domain names itself, next to certificates of Stet. They are not checked here: verify each by its id. */
  domain_only?: string[]; // at most 100
  domain_only_total?: number; // how many there are, when that is more
}

const wellKnownUrl = (domain: string) => `https://${domain}/.well-known/stet-agent.json`;

/** A presentation (certificate + chosen disclosures) from a file or URL. */
function unwrapPresentation(v: unknown): { cert: AgentCert; disclosures?: string[] } {
  if (isPresentation(v)) return { cert: v.certificate, disclosures: Array.isArray(v.disclosures) ? v.disclosures : [] };
  return { cert: unwrap(v) };
}

// Since 0.24: only the known wrappers (disclose.ts unwrapCertificate), never any object with a `certificate` member.
const unwrap = unwrapCertificate;

/** A document at an address outside the registry: the target, a domain's list, a key directory. */
async function getJson<T>(url: string, o: AgentVerifyOptions): Promise<T> {
  const headers = { accept: "application/json" };
  const text = o.forAgent ? await readText(url, { publicOnly: true, max: 1 << 20, headers, net: o.net }) : await getText(url, undefined, headers);
  if (text === undefined) throw new Error(`GET ${url}: HTTP 404`);
  return parseJson<T>(text, url);
}

/** One run reads each registry file once: two parties or a list of certificates are judged by the same state. */
const oneRun = (o: AgentVerifyOptions): AgentVerifyOptions => (o.reads ? o : { ...o, reads: new Map() });
function registryText(o: AgentVerifyOptions, registry: string, rel: string): Promise<string | undefined> {
  const at = `${registry} ${rel}`;
  const text = o.reads?.get(at) ?? readRegistryFile(registry, rel);
  o.reads?.set(at, text);
  return text;
}

async function registryJson<T>(o: AgentVerifyOptions, registry: string, rel: string): Promise<T | undefined> {
  const text = await registryText(o, registry, rel);
  if (text === undefined) return undefined;
  return parseJson<T>(text, `${registry}/${rel}`);
}

function needRegistry(o: AgentVerifyOptions): string {
  const r = o.registry || process.env.STET_REGISTRY || (o.offline ? undefined : chosenRegistry());
  if (!r) throw new Error("no registry: pass --registry <url> or set STET_REGISTRY");
  if (o.offline && isUrl(r)) throw new Error("--offline cannot use a registry URL");
  return r;
}

const fromDisk = (p: string) => {
  if (!existsSync(p)) throw new Error(`no such file: ${p}`);
  return readFileSync(p, "utf8");
};
const reader = (o: AgentVerifyOptions) => o.readFile ?? fromDisk;
const readJsonFile = <T>(o: AgentVerifyOptions, p: string): T => parseJson<T>(reader(o)(p), p);

/** Domain proof: the serials the operator domain lists. undefined (with a warning) when it cannot be read. */
async function domainSerials(domain: string, o: AgentVerifyOptions, warnings: string[]): Promise<string[] | undefined> {
  if (o.offline) return undefined;
  try {
    const list = await getJson<AgentList>((o.wellKnown ?? wellKnownUrl)(domain), o);
    if (list?.type !== "stet-agent-list" || !Array.isArray(list.agents)) throw new Error("not a stet-agent-list");
    return list.agents.flatMap((a) => (typeof a?.serial === "string" ? [a.serial] : []));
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
 * Anyone can write a self-declared certificate: it makes no fetches either (since 0.24), only local statements count.
 */
async function withEvidence(r: CertCheck, cert: AgentCert, o: AgentVerifyOptions, roots: TrustRoots, ctx: EvidenceCtx): Promise<CertCheck> {
  if (!cert.evidence && cert.level !== "audited") return r;
  if (r.reasons.some((x) => x === "bad_format" || x === "bad_signature" || x === "untrusted_issuer")) {
    if (cert.evidence?.length) r.warnings.push("evidence not checked: the certificate itself is not trusted");
    return r;
  }
  const selfDeclared = cert.level === "self_declared";
  if (selfDeclared && !o.evidenceDir) {
    r.warnings.push("evidence not read: the certificate is self-declared, so its addresses are not asked (--evidence <dir> for statements you have)");
    return r;
  }
  const resolved = await resolveEvidence(cert.evidence ?? [], cert.operator.domain, { offline: o.offline || selfDeclared, dir: o.evidenceDir, keysFiles: o.evidenceKeysFiles, statementUrl: o.evidenceUrl, keysUrl: o.evidenceKeysUrl, deadlineMs: o.evidenceDeadlineMs, forAgent: o.forAgent });
  const on = o.on ?? today();
  const accredited = cert.level === "self_declared" ? undefined : (d: string, k: string) => testerAccredited(ctx.issuer, roots.roots, d, k, on, ctx.logEntries);
  addEvidence(r, cert, resolved, on, accredited);
  return r;
}

/** Since 0.24: a lookup answers with the certificate that was asked for, else it fails (the kill switch does the same). */
function expectCert(r: CertCheck, asked: string, cert: AgentCert, want: { serial?: string; agent?: string }): CertCheck {
  if ((want.serial === undefined || cert?.serial === want.serial) && (want.agent === undefined || cert?.agent?.id === want.agent)) return r;
  if (!r.reasons.includes("cert_mismatch")) r.reasons.push("cert_mismatch");
  r.details.push(`cert_mismatch: asked for ${asked}, got the certificate ${String(cert?.serial)} for ${String(cert?.agent?.id)}`);
  r.valid = false;
  r.status = "invalid";
  r.label = null;
  delete r.attested;
  delete r.inference_attested;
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
  const f = certCheckFacts(r);
  if (f && !a.problems.length) Object.assign(f, { opened: a.view, hidden_fields: a.hidden }); // for the questions of ANSWERS.md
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

/** A list from the registry must not be long out of date. One from a file, or offline, was given on purpose: a warning. */
const graceOf = (o: AgentVerifyOptions): number | undefined => (!o.offline && !o.revokedFile ? (o.staleGraceMs ?? STALE_GRACE_MS) : undefined);
/** All three files come from the registry now, none was given by hand. */
const isCurrent = (o: AgentVerifyOptions, registry: string | undefined): boolean => !!registry && !o.offline && !o.issuerFile && !o.revokedFile && !o.logFile;

/** What this machine saw at this registry before (seen.ts). Never in the browser, which has no state folder. */
function memoryOf(o: AgentVerifyOptions, roots: TrustRoots, registry: string | undefined, docs: { issuer?: IssuerDoc; revoked?: RevocationList; log?: string[] }, now: Date, warnings: string[]): Recall {
  if (o.noFiles) return {};
  const at = registry ?? (o.registry || process.env.STET_REGISTRY || DEFAULT_REGISTRY);
  const mem = !docs.issuer ? recallAlone(at, roots.roots, now) : recall(at, docs, now, () => verifyLog(docs.log ?? [], docs.issuer, roots.roots, undefined, docs.revoked).ok, isCurrent(o, registry));
  if (mem.bad) warnings.push(`rollback not checked: ${mem.bad}`);
  if (mem.older) warnings.push(`status_rollback: ${mem.older}`);
  return mem;
}

async function checkOneInner(cert: AgentCert, o: AgentVerifyOptions, roots: TrustRoots, known: { registry?: string; domainSerials?: string[]; disclosures?: string[] }, ctx: EvidenceCtx = {}): Promise<CertCheck> {
  const warnings: string[] = [];
  const receipts = o.receiptsFile ? reader(o)(o.receiptsFile).split("\n").filter(Boolean) : undefined;
  const mandate = receipts ? mandateView(cert, known.disclosures) : undefined;
  if (cert?.level === "self_declared") {
    // The requesters' certificates need the issuer document (a file, or the registry when one is named).
    let requesters: Map<string, RequesterView> | undefined;
    if (receipts && o.forCerts?.length) {
      const docs: { issuer?: IssuerDoc; revoked?: RevocationList; log?: string[] } = {};
      const reg0 = o.registry || process.env.STET_REGISTRY;
      const reg = reg0 && !(o.offline && isUrl(reg0)) ? reg0 : undefined;
      try {
        docs.issuer = o.issuerFile ? readJsonFile<IssuerDoc>(o, o.issuerFile) : reg ? await registryJson<IssuerDoc>(o, reg, PATHS.issuer) : undefined;
        docs.revoked = o.revokedFile ? readJsonFile<RevocationList>(o, o.revokedFile) : reg ? await registryJson<RevocationList>(o, reg, PATHS.revoked) : undefined;
        const logText = o.logFile ? reader(o)(o.logFile) : reg ? await registryText(o, reg, PATHS.log) : undefined;
        docs.log = logText === undefined ? undefined : logText.split("\n").filter(Boolean);
      } catch (e) {
        warnings.push(`registry not fully read for --for-cert: ${(e as Error).message}`);
      }
      requesters = requesterViews(o, roots, docs, warnings, memoryOf(o, roots, reg, docs, new Date(), warnings), graceOf(o));
    }
    const r = verifyCert(cert, { roots: roots.roots, rootsSource: roots.source, receipts, on: o.on, mandate, requesters, act: o.act });
    r.warnings.push(...warnings);
    return r;
  }

  // Where the issuer document, revocation list and log come from. Trust comes from the pinned roots, not from the location.
  let registry = known.registry || o.registry || process.env.STET_REGISTRY || undefined;
  // The registry named in the certificate is used on its own only when it is the public Stet registry. A forged
  // file could name any host, and reading it happens before any trust check (web verifier review S-004).
  // Without a status_uri (or with a non-https one) no registry is read, so the result is status_unchecked (fails closed).
  let namedElsewhere = false;
  const named = namedRegistry(cert?.status_uri);
  if (!registry && !o.offline && named) {
    registry = DEFAULT_REGISTRY;
    if (normUrl(named) !== normUrl(DEFAULT_REGISTRY)) {
      namedElsewhere = true;
      warnings.push(`the certificate names the registry ${named}; it is not read unless you pass --registry ${named} (or set STET_REGISTRY)`);
    }
  }
  if (o.offline && registry && isUrl(registry)) registry = undefined;

  let issuer: IssuerDoc | undefined;
  let revoked: RevocationList | undefined;
  let log: string[] | undefined;
  try {
    issuer = o.issuerFile ? readJsonFile<IssuerDoc>(o, o.issuerFile) : registry ? await registryJson<IssuerDoc>(o, registry, PATHS.issuer) : undefined;
    revoked = o.revokedFile ? readJsonFile<RevocationList>(o, o.revokedFile) : registry ? await registryJson<RevocationList>(o, registry, PATHS.revoked) : undefined;
    const logText = o.logFile ? reader(o)(o.logFile) : registry ? await registryText(o, registry, PATHS.log) : undefined;
    log = logText === undefined ? undefined : logText.split("\n").filter(Boolean);
  } catch (e) {
    warnings.push(`registry not fully read: ${(e as Error).message}`);
  }
  if (!issuer) warnings.push(registry ? `no issuer document at ${registry}` : "no registry and no --issuer file: the issuer cannot be checked");
  const now = new Date();
  const current = isCurrent(o, registry);
  const mem = memoryOf(o, roots, registry, { issuer, revoked, log }, now, warnings);
  const staleGraceMs = graceOf(o);
  const requesters = receipts ? requesterViews(o, roots, { issuer, revoked, log }, warnings, mem, staleGraceMs) : undefined;
  const base: VerifyOptions = { seen: mem.seen, roots: roots.roots, rootsSource: roots.source, issuer, revoked, log, receipts, on: o.on, mandate, requesters, staleGraceMs };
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
    const l = verifyLog(log, issuer, roots.roots, undefined, revoked);
    if (l.ok) ctx.logEntries = l.entries;
    if (mem.fork) {
      r.reasons.push("status_rollback");
      const x = say`status_rollback: ${mem.fork}`;
      r.details.push(x.exact());
      Object.assign(r, said("details", x), { details: r.details });
      r.valid = false;
      r.status = "invalid";
      r.label = null;
    } else if (current && !o.noFiles && issuer && revoked && l.ok && verifyRevocations(revoked, issuer, roots.roots, l.stops).ok && logHeadProblem(revoked, log) === undefined) {
      const lost = remember(registry!, { issuer, revoked, log }, l, now);
      if (lost) warnings.push(`registry memory not kept: ${lost}`);
    }
  }
  // Web Bot Auth: the request-signing key named in the certificate must be in the operator's key directory.
  const wba = cert?.agent?.web_bot_auth;
  if (wba && r.status !== "self_declared") {
    if (untrusted(r)) r.warnings.push("web bot auth key not checked: the certificate itself is not trusted");
    else if (o.offline) r.warnings.push("web bot auth key not checked (offline)");
    else {
      try {
        const dir = await getJson<unknown>(o.wbaDirectory ? o.wbaDirectory(cert.operator.domain) : wba.directory, o);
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
  if (!o.offline && !namedElsewhere && registry && isUrl(registry) && typeof cert?.status_uri === "string" && !normUrl(cert.status_uri).startsWith(normUrl(registry) + "/")) {
    warnings.push(`registry ${registry} is not the one named in the certificate (${named ?? "its status_uri is not the address of a registry entry"})`);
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
export async function verifyDocument(doc: unknown, opts: AgentVerifyOptions = {}): Promise<AgentVerifyReport> {
  const o = oneRun(opts);
  const roots = o.roots ?? trustRoots();
  const p = unwrapPresentation(doc);
  const results = [await checkOne(p.cert, o, roots, { disclosures: p.disclosures })];
  return { target: "document", valid: results.every((r) => r.valid), results };
}

/**
 * --strict (outside review 12.2026): a step that could not run (revocation, log, domain) fails the check instead of a
 * warning. Since 0.24 also a revocation list that is out of date, or an older copy of the registry than this machine saw
 * before: neither says "not revoked now". And an audited certificate whose tester evidence could not be read: a tester
 * withdraws a statement only by its keys file, so blocking that file must not help. And a receipt log that does not
 * have the last receipt which the certificate names: a log of the gateway that was started again looks like that.
 */
export function applyStrict(report: AgentVerifyReport, what: (r: CertCheck) => string[] = openWarnings): AgentVerifyReport {
  for (const r of report.results) {
    const unchecked = what(r);
    if (!unchecked.length) continue;
    r.valid = false;
    r.label = null;
    if (!r.reasons.includes("strict_unchecked")) r.reasons.push("strict_unchecked");
    r.details.push(`strict: ${unchecked.join("; ")}`);
  }
  report.valid = report.results.length > 0 && report.results.every((r) => r.valid);
  if (report.accepted !== undefined) report.accepted = acceptedBy(report.results);
  return report;
}

/** An agent that only its domain names. Throws when the domain cannot be read or does not name it (fail closed). */
async function checkAtDomain(agent: string, entries: DomainEntry[], has: StetHas, o: AgentVerifyOptions, roots: TrustRoots): Promise<CertCheck> {
  const read = new Date().toISOString();
  let first: CertCheck | undefined;
  // While a key changes, the domain can name the old and the new one: the entry whose certificate holds counts.
  for (const { doc, entry } of await certsAtDomain(entries, agent, o)) {
    const p = unwrapPresentation(doc);
    const level = (p.cert as AgentCert | null)?.level;
    if (level !== "self_declared") throw new Error(`the domain serves ${typeof level === "string" ? "a certificate of Stet that the registry does not have" : "no certificate"} for ${agent}`);
    const r = expectCert(await checkOne(p.cert, o, roots, { disclosures: p.disclosures }), agent, p.cert, { agent });
    const why = confirm(r, [entry], p.cert, read, has);
    if (!why) return r;
    if (r.status === "self_declared") {
      r.reasons.push("domain_mismatch");
      r.details.push(`domain_mismatch: ${why}`);
      r.status = "invalid";
      r.label = null;
    }
    first ??= r;
  }
  return first!;
}

/** With acceptDomain: the person asked for it, so the domain of a self-declared file is read, after the registry. */
async function askDomain(r: CertCheck, doc: unknown, o: AgentVerifyOptions): Promise<void> {
  if (!o.acceptDomain || r.status !== "self_declared") return;
  const { cert } = unwrapPresentation(doc);
  let why: string | undefined;
  try {
    if (o.offline || o.noFiles) throw new Error(o.offline ? "--offline does not ask the domain" : "a web page cannot read other websites");
    const agent = cert.agent.id;
    const has = await hasAt(needRegistry(o), cert.operator.domain, o);
    const known = stetSays(has, agent);
    if (known) throw new Error(known);
    const at = oneLook(o);
    const read = new Date().toISOString();
    const served = await certsAtDomain(await readDomain(cert.operator.domain, at), agent, at);
    const same = served.filter((x) => sameCert(unwrapPresentation(x.doc).cert, cert)).map((x) => x.entry);
    why = same.length ? confirm(r, same, cert, read, has) : `${cert.operator.domain} serves another certificate for ${agent} than this one. Check the agent by its id`;
  } catch (e) {
    why = (e as Error).message;
  }
  if (why) r.warnings.push(`domain not confirmed: ${why}`);
}

const hasAt = (registry: string, domain: string, o: AgentVerifyOptions) => stetHas(domain, (rel) => registryText(o, registry, rel));

const MAX_LISTED = 100; // certificates that one look at a domain checks
const MAX_NAMED = 25; // agents that only the domain names: each costs a request to that website
const MAX_ENTRIES = 50; // their entries: an agent can have more than one while its key changes

export async function verifyTarget(target: string, opts: AgentVerifyOptions = {}): Promise<AgentVerifyReport> {
  const report = await lookUp(target, opts);
  return opts.acceptDomain ? { ...report, accepted: acceptedBy(report.results) } : report;
}

async function lookUp(target: string, opts: AgentVerifyOptions): Promise<AgentVerifyReport> {
  const o = oneRun(opts);
  const roots = o.roots ?? trustRoots();
  const results: CertCheck[] = [];
  const done = (): AgentVerifyReport => ({ target, valid: results.length > 0 && results.every((r) => r.valid), results });

  // Forms first: a file with the name of a serial, an agent id or a key id is never read (`./name` is a file). A
  // domain can be a file name too: the CLI reads the file, the MCP tool only a name that ends in .json.
  const asFile = async () => {
    const doc = readJsonFile(o, target);
    const report = await verifyDocument(doc, o);
    await askDomain(report.results[0]!, doc, o);
    return { ...report, target };
  };
  const form = isLookup(target) || target.startsWith("wba:") || isUrl(target);
  if (!o.noFiles && !form && (o.readFile ? !DOMAIN_RE.test(target) || /\.json$/i.test(target) : existsSync(target))) return asFile();
  if (isUrl(target)) {
    if (o.offline) throw new Error("--offline cannot fetch a URL");
    // The URL gives the certificate. Its issuer document, list and log come from the chosen registry (since 0.24).
    const registry = needRegistry(o);
    const entry = /\/v1\/agents\/([^/?#]+)\.json$/.exec(target)?.[1];
    // An entry of the chosen registry is no other host: it may be private, as the operator set it.
    const own = entry && SERIAL_RE.test(entry) && normUrl(target) === normUrl(`${registry}/${PATHS.agent(entry)}`);
    const doc = own ? await registryJson<unknown>(o, registry, PATHS.agent(entry)) : await getJson<unknown>(target, o);
    const p = unwrapPresentation(doc);
    const r = await checkOne(p.cert, o, roots, { disclosures: p.disclosures, registry });
    const named = /\/v1\/agents\/([^/?#]+)\.json(?:[?#]|$)/.exec(target)?.[1];
    if (named && SERIAL_RE.test(named)) expectCert(r, target, p.cert, { serial: named });
    const host = namedRegistry(target);
    if (host && normUrl(host) !== normUrl(registry) && r.level !== "self_declared") r.warnings.push(`the status was read from ${registry}, not from the host of the URL. If you trust that registry, choose it: --registry ${host} (or set STET_REGISTRY)`);
    await askDomain(r, doc, o);
    results.push(r);
    return done();
  }
  // Since 0.22: wba:<keyid>, the Web Bot Auth keyid of a signed request (RFC 7638 thumbprint).
  if (target.startsWith("wba:")) {
    const keyid = target.slice(4);
    if (!KEYID_RE.test(keyid)) throw new Error(`${target}: a Web Bot Auth keyid is 43 base64url characters`);
    const registry = needRegistry(o);
    const k = await registryJson<WbaKeyDoc>(o, registry, PATHS.wbaKey(keyid));
    if (!k || k.type !== "stet-wba-key" || k.keyid !== keyid || typeof k.serial !== "string" || !SERIAL_RE.test(k.serial)) throw new Error(`no current Stet certificate for the Web Bot Auth key ${keyid} in the registry ${registry}`);
    const doc = await registryJson<unknown>(o, registry, PATHS.agent(k.serial));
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
    const doc = await registryJson<unknown>(o, registry, PATHS.agent(target));
    if (!doc) throw new Error(`${target} is not in the registry ${registry}`);
    const cert = unwrap(doc);
    results.push(expectCert(await checkOne(cert, o, roots, { registry }), target, cert, { serial: target }));
    return done();
  }
  if (AGENT_ID_RE.test(target)) {
    const registry = needRegistry(o);
    const index = await registryJson<RegistryIndex>(o, registry, PATHS.index);
    const serial = index?.agents?.[target];
    const absent = `${target} is not in the registry ${registry}`;
    // Since 0.29. Only when the registry was read and does not know the agent (stetHas): a revoked certificate stays the
    // answer. The web verifier cannot read other websites (noFiles), and --offline reads none.
    if (serial === undefined && index && !o.noFiles && !o.offline) {
      const domain = AGENT_ID_RE.exec(target)![1]!;
      const has = await hasAt(registry, domain, o);
      const known = has.agents.get(target);
      if (known) throw new Error(`${target}: the index of the registry ${registry} does not name it, but the registry has ${known} for it: check that serial`);
      try {
        const at = oneLook(o);
        results.push(await checkAtDomain(target, await readDomain(domain, at), has, at, roots));
      } catch (e) {
        throw new Error(`${absent}, and its domain does not confirm it: ${(e as Error).message}`);
      }
      return done();
    }
    if (!serial || !SERIAL_RE.test(serial)) throw new Error(absent);
    const doc = await registryJson<unknown>(o, registry, PATHS.agent(serial));
    if (!doc) throw new Error(`${serial} is listed but missing in the registry ${registry}`);
    const cert = unwrap(doc);
    results.push(expectCert(await checkOne(cert, o, roots, { registry }), target, cert, { serial, agent: target }));
    return done();
  }
  if (DOMAIN_RE.test(target)) {
    if (o.offline) throw new Error("--offline cannot look up a domain");
    const domain = target.toLowerCase();
    const list = await getJson<AgentList>((o.wellKnown ?? wellKnownUrl)(domain), o);
    if (list?.type !== "stet-agent-list" || !Array.isArray(list.agents)) throw new Error(`${domain}: not a stet-agent-list`);
    const registry = needRegistry(o);
    const serials = [...new Set(list.agents.map((a) => a?.serial))].filter((s): s is string => typeof s === "string" && SERIAL_RE.test(s));
    if (serials.length > MAX_LISTED) throw new Error(`${domain} lists ${serials.length} certificates, more than ${MAX_LISTED}: check one by its serial`);
    for (const serial of serials) {
      const doc = await registryJson<unknown>(o, registry, PATHS.agent(serial));
      if (!doc) continue;
      const cert = unwrap(doc);
      const r = await checkOne(cert, o, roots, { registry, domainSerials: cert.operator?.domain === domain ? serials : [] });
      results.push(expectCert(r, `${serial} (listed by ${domain})`, cert, { serial }));
    }
    // Since 0.29: agents that the domain names itself. They never join the certificates of Stet in one result.
    const named = (all: () => DomainEntry[]) => {
      try {
        const own = all().filter((e) => ownEntry(e) && e.cert !== undefined);
        return { own, ids: [...new Set(own.map((e) => e.id))] };
      } catch {
        return { own: [], ids: [] }; // not a file for this check: only the serials above count
      }
    };
    let { own, ids } = named(() => domainEntries(list, domain));
    if (results.length) return ids.length ? { ...done(), domain_only: ids.slice(0, MAX_LISTED), ...(ids.length > MAX_LISTED ? { domain_only_total: ids.length } : {}) } : done();
    if (!ids.length || o.noFiles) throw new Error(`${domain} lists no certificate found in the registry ${registry}`);
    const many = () => ids.length > MAX_NAMED || own.length > MAX_ENTRIES;
    if (many()) throw new Error(`${domain} names ${ids.length} agents, more than one look checks (${MAX_NAMED}): check one by its id`);
    // The reading above can follow a redirect. What the domain confirms must come from the domain itself.
    const at = oneLook(o);
    const strict = await readDomain(domain, at);
    ({ own, ids } = named(() => strict));
    if (!ids.length || many()) throw new Error(`${domain}: the file changed while it was read`);
    const has = await hasAt(registry, domain, o);
    // One that Stet knows is checked by its id, so that a revoked certificate stays revoked.
    for (let i = 0; i < ids.length; i += 10) results.push(...(await Promise.all(ids.slice(i, i + 10).map(async (id) => (has.agents.has(id) ? (await lookUp(id, o)).results[0]! : checkAtDomain(id, own, has, at, roots))))));
    return done();
  }
  throw new Error("target must be a file, a URL, a serial (sac_YYYY_NNNNNN), an agent id (agent:<domain>/<name>) or a domain");
}
