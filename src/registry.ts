// Static Stet registry: built offline from the issuer state, served as plain files (Cloudflare Pages or any host).
import { KEYID_RE } from "./wba";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { AGENT_ID_RE, LEVEL_LABEL, listCerts, supersededSerials, verifyCert, type AgentCert, type CertCheck } from "./agentcert";
import { logHeadProblem, loadIssuer, loadRevocations, readLogLines, SERIAL_RE, verifyLog, verifyRevocations, type IssuerDoc, type RevocationEntry, type RevocationList } from "./issuer";
import { today } from "./spec";

export type AgentStatus = "active" | "revoked" | "superseded" | "expired" | "not_yet_valid";

export interface RegistryAgentDoc {
  v: 1;
  serial: string;
  agent: string;
  status: AgentStatus; // as of `status_on`; verifiers compute their own
  status_on: string;
  revocation?: RevocationEntry;
  certificate: AgentCert;
}

export interface RegistryIndex {
  v: 1;
  built_on: string;
  agents: Record<string, string>; // agent id -> current serial
  domains: Record<string, string[]>; // operator domain -> serials
  wba?: Record<string, string>; // since 0.22: Web Bot Auth keyid -> serial of the current, active certificate
}

/** Since 0.22: `/v1/wba/k/<keyid>.json`, one lookup from a request's Web Bot Auth keyid to its certificate. */
export interface WbaKeyDoc {
  v: 1;
  type: "stet-wba-key";
  keyid: string;
  serial: string;
  agent: string;
}

export const PATHS = {
  issuer: ".well-known/stet-issuer.json",
  index: "v1/index.json",
  revoked: "v1/revoked.json",
  log: "v1/log.jsonl",
  agent: (serial: string) => `v1/agents/${serial}.json`,
  wbaKey: (keyid: string) => `v1/wba/k/${keyid}.json`,
};

const esc = (s: unknown) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

export function statusOf(cert: AgentCert, revoked: RevocationList | undefined, on: string, superseded?: Set<string>): { status: AgentStatus; revocation?: RevocationEntry } {
  const hit = revoked?.entries.find((e) => e.serial === cert.serial);
  if (hit) return { status: "revoked", revocation: hit };
  if (superseded?.has(cert.serial)) return { status: "superseded" };
  if (on > cert.expires) return { status: "expired" };
  if (on < cert.not_before) return { status: "not_yet_valid" };
  return { status: "active" };
}

export function verifyPage(cert: AgentCert, status: AgentStatus, registryUrl: string, buildChangedOn?: string): string {
  const ok = status === "active";
  const s = cert.mandate.summary;
  const limits = (s?.limits ?? []).map((l) => `<li>${esc(l.action)}: ${l.max_per_action ? `max ${esc(l.max_per_action)} ${esc(l.currency)} per action` : ""}${l.max_per_action && l.max_per_day ? ", " : ""}${l.max_per_day ? `max ${esc(l.max_per_day)} ${esc(l.currency)} per day` : ""}</li>`).join("");
  const row = (k: string, v: string) => `<tr><th>${esc(k)}</th><td>${v}</td></tr>`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(cert.agent.name ?? cert.agent.id)}: ${ok ? esc(LEVEL_LABEL[cert.level]) : `not valid (${esc(status)})`}</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:720px;margin:2rem auto;padding:0 1rem;color:#111}.st{padding:1rem;border-radius:8px;font-weight:600}.ok{background:#e7f6ec;color:#11602e}.bad{background:#fdecec;color:#8a1c1c}th{text-align:left;vertical-align:top;padding:.3rem 1rem .3rem 0;color:#555;font-weight:500}code{background:#f4f4f4;padding:.1rem .3rem;border-radius:4px;word-break:break-all}</style>
</head><body>
<p class="st ${ok ? "ok" : "bad"}">${ok ? esc(LEVEL_LABEL[cert.level]) : `Not valid: ${esc(status)}`}</p>
<h1>${esc(cert.agent.name ?? cert.agent.id)}</h1>
<table>
${row("Agent", `<code>${esc(cert.agent.id)}</code>`)}
${row("Operator", `${esc(cert.operator.legal_name)} (${esc(cert.operator.domain)})`)}
${cert.agent.purpose ? row("Purpose", esc(cert.agent.purpose)) : ""}
${row("Autonomy", esc(cert.agent.autonomy))}
${s ? row("May do", esc(s.actions.join(", "))) : ""}
${limits ? row("Limits", `<ul>${limits}</ul>`) : ""}
${s?.human_approval_over ? row("Human approval over", esc(s.human_approval_over)) : ""}
${cert.agent.build ? row("Build", `<code>${esc(cert.agent.build.material_sha256.slice(0, 16))}</code> (material hash, ${esc(cert.agent.build.proof)} by the operator). A material change to model, tools, MCP servers or mandate makes this certificate invalid.${buildChangedOn ? ` Last build change: ${esc(buildChangedOn)}.` : ""}`) : ""}
${row("Serial", `<code>${esc(cert.serial)}</code>`)}
${row("Valid", `${esc(cert.not_before)} to ${esc(cert.expires)}`)}
${row("Checked by", esc(cert.auditor.id))}
${row("Checks", esc(cert.checks.map((c) => `${c.id}: ${c.result}`).join(", ")))}
</table>
<p>This page is a summary. Check the signature yourself:</p>
<p><code>npx @stetdev/stet agent verify ${esc(cert.serial)} --registry ${esc(registryUrl)}</code></p>
<p><small>Stet certifies only the listed checks. "Stet" and "Stet Certified" are trademarks of Vantar Group LLC.</small></p>
</body></html>
`;
}

export function badge(cert: AgentCert, status: AgentStatus): string {
  const ok = status === "active";
  const right = ok ? (cert.level === "audited" ? "audited" : "verified") : status.replace(/_/g, " ");
  const color = ok ? "#11602e" : "#8a1c1c";
  const lw = 112;
  const rw = 8 + right.length * 7;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${lw + rw}" height="20" role="img" aria-label="Stet Certified Agent: ${esc(right)}"><title>Stet Certified Agent: ${esc(right)} (${esc(cert.serial)})</title><rect width="${lw}" height="20" fill="#333"/><rect x="${lw}" width="${rw}" height="20" fill="${color}"/><g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11"><text x="6" y="14">Stet Certified Agent</text><text x="${lw + 4}" y="14">${esc(right)}</text></g></svg>
`;
}

// Cloudflare joins the values of every rule that matches a path, so each header is set once per path:
// /v1/* gives the cache rule, the file extension gives the Content-Type (.json, .txt), and the rules
// below only add what differs. log.jsonl and revoked.json get no-cache (review R-005): a browser revalidates both on
// every check, so it never holds a log older than the list's log_head (bad_revocation_list for up to 5 minutes).
// "! Cache-Control" detaches the /v1/* value first (review P-005), so the header is only no-cache.
const HEADERS = `/*
  Access-Control-Allow-Origin: *
/v1/*
  Cache-Control: public, max-age=300
/v1/log.jsonl
  Content-Type: application/jsonl
  ! Cache-Control
  Cache-Control: no-cache
/v1/revoked.json
  ! Cache-Control
  Cache-Control: no-cache
/v1/wba/registry.txt
  Content-Type: text/plain; charset=utf-8
/.well-known/stet-issuer.json
  Content-Type: application/json
  Cache-Control: public, max-age=3600
/badge/*
  Content-Type: image/svg+xml
  Cache-Control: public, max-age=3600
`;

/** Build the static registry from the issuer state. Same state and same day give the same bytes. */
export function buildRegistry(state: string, out: string, opts: { on?: string; url?: string } = {}): { files: string[]; agents: number; warnings: string[] } {
  const on = opts.on ?? today();
  const url = opts.url ?? process.env.STET_REGISTRY ?? "<registry-url>";
  const issuer = loadIssuer(state);
  const revoked = loadRevocations(state);
  const logPath = join(state, "log.jsonl");
  const certs = listCerts(state);
  const files: string[] = [];
  const put = (rel: string, content: string) => {
    const p = join(out, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
    files.push(rel);
  };
  const json = (v: unknown) => JSON.stringify(v, null, 2) + "\n";
  // Since 0.22: the Web Bot Auth key files and cards list only current, active agents. A rebuild into the same
  // folder must not leave the files of a revoked or expired agent online, so these two folders start empty.
  for (const d of ["v1/wba/k", "v1/wba/cards"]) rmSync(join(out, d), { recursive: true, force: true });
  put(PATHS.issuer, json(issuer));
  if (revoked) put(PATHS.revoked, json(revoked));
  put(PATHS.log, existsSync(logPath) ? readFileSync(logPath, "utf8") : "");
  const index: RegistryIndex = { v: 1, built_on: on, agents: {}, domains: {} };
  const logEntries = verifyLog(existsSync(logPath) ? readFileSync(logPath, "utf8").split("\n").filter(Boolean) : [], undefined, []).entries;
  const keyOf = new Map(certs.map((c) => [c.serial, c.issuer.key_id]));
  const superseded = supersededSerials(logEntries, issuer, (s) => keyOf.get(s));
  // Last build change: a renew whose new certificate names another build than the one it replaces, whatever the reason.
  const bySerial = new Map(certs.map((c) => [c.serial, c]));
  const buildChange = new Map<string, string>();
  for (const e of logEntries) {
    if (e.event !== "renew" || !e.serial || !e.renews) continue;
    const a = bySerial.get(e.renews)?.agent.build?.sha256;
    const b = bySerial.get(e.serial)?.agent.build?.sha256;
    const prev = buildChange.get(e.renews);
    if (a !== b) buildChange.set(e.serial, e.ts.slice(0, 10));
    else if (prev) buildChange.set(e.serial, prev);
  }
  for (const cert of certs) {
    // Serial and agent id become paths: check them again, never trust the state folder blindly.
    const m = AGENT_ID_RE.exec(cert.agent.id);
    if (!SERIAL_RE.test(cert.serial) || !m || m[1] !== cert.operator.domain) throw new Error(`refusing to publish ${cert.serial}: bad serial or agent id`);
    const { status, revocation } = statusOf(cert, revoked, on, superseded);
    const doc: RegistryAgentDoc = { v: 1, serial: cert.serial, agent: cert.agent.id, status, status_on: on, revocation, certificate: cert };
    put(PATHS.agent(cert.serial), json(doc));
    put(`a/${cert.serial}/index.html`, verifyPage(cert, status, url, buildChange.get(cert.serial)));
    put(`badge/${cert.serial}.svg`, badge(cert, status));
    (index.domains[cert.operator.domain] ??= []).push(cert.serial);
    // The agent id points to its newest serial that is not revoked (or the newest one if all are).
    const cur = index.agents[cert.agent.id];
    const gone = (s: string) => !!revoked?.entries.some((e) => e.serial === s) || superseded.has(s);
    const curGone = cur ? gone(cur) : true;
    if (!cur || !gone(cert.serial) || curGone) index.agents[cert.agent.id] = cert.serial;
  }
  for (const cert of certs) {
    if (index.agents[cert.agent.id] !== cert.serial) continue;
    const [, domain, name] = AGENT_ID_RE.exec(cert.agent.id)!;
    put(`a/${domain}/${name}/index.html`, verifyPage(cert, statusOf(cert, revoked, on, superseded).status, url, buildChange.get(cert.serial)));
  }
  // Web Bot Auth registry (draft-meunier-webbotauth-registry-04): one Signature Agent Card per current
  // certificate that binds a request-signing key, and a plain list of card URLs. Since -03 a card is an
  // OAuth Client ID Metadata Document: client_id must equal the URL it is served from, and bot metadata
  // sits in `web_bot_auth`. Revoked or expired agents are left out. `stet_certificate` is an extension
  // member; card readers ignore unknown members.
  const cards: string[] = [];
  const warnings: string[] = [];
  // Review E-004: a key that two active agents name is left out (no card, no key file), with a warning; the rest of
  // the registry, the revocation list above all, still publishes.
  const activeWba = certs.filter((c) => index.agents[c.agent.id] === c.serial && c.agent.web_bot_auth && statusOf(c, revoked, on, superseded).status === "active");
  const owners = new Map<string, string[]>();
  for (const c of activeWba) owners.set(c.agent.web_bot_auth!.keyid, [...(owners.get(c.agent.web_bot_auth!.keyid) ?? []), c.serial]);
  const disputed = new Set([...owners].filter(([, s]) => s.length > 1).map(([k]) => k));
  for (const k of disputed) warnings.push(`Web Bot Auth key ${k} is named by ${owners.get(k)!.join(" and ")}: left out of the keyid lookup and the cards`);
  for (const cert of activeWba) {
    const wba = cert.agent.web_bot_auth!;
    if (disputed.has(wba.keyid)) continue;
    const cardUrl = `${url}/v1/wba/cards/${cert.serial}.json`;
    const card = {
      client_id: cardUrl,
      client_name: cert.agent.name ?? cert.agent.id,
      client_uri: `https://${cert.operator.domain}`,
      jwks_uri: wba.directory,
      // An agent acts for a person (fetcher), it does not crawl. `purpose` is the use of collected data.
      web_bot_auth: { trigger: "fetcher", ...(cert.agent.purpose ? { purpose: cert.agent.purpose.replace(/^declared: /, "") } : {}) },
      stet_certificate: { serial: cert.serial, level: cert.level, operator: cert.operator.legal_name, expires: cert.expires, keyid: wba.keyid, verify: `${url}/v1/agents/${cert.serial}.json` },
    };
    put(`v1/wba/cards/${cert.serial}.json`, json(card));
    cards.push(cardUrl);
    // Since 0.22: keyid -> certificate, for a site that sees only the keyid of a signed request.
    const keyid = wba.keyid;
    if (!KEYID_RE.test(keyid)) throw new Error(`refusing to publish ${cert.serial}: bad web_bot_auth keyid`);
    index.wba ??= {};
    index.wba[keyid] = cert.serial;
    const keyDoc: WbaKeyDoc = { v: 1, type: "stet-wba-key", keyid, serial: cert.serial, agent: cert.agent.id };
    put(PATHS.wbaKey(keyid), json(keyDoc));
  }
  // A key whose certificate is revoked, expired or superseded keeps its key file, pointing at that certificate, so
  // a site learns "revoked" and not "no certificate" (the index `wba` lists only the active ones).
  for (const cert of [...certs].reverse()) {
    const keyid = cert.agent.web_bot_auth?.keyid;
    if (!keyid || index.wba?.[keyid] !== undefined || disputed.has(keyid) || !KEYID_RE.test(keyid) || existsSync(join(out, PATHS.wbaKey(keyid)))) continue;
    const keyDoc: WbaKeyDoc = { v: 1, type: "stet-wba-key", keyid, serial: cert.serial, agent: cert.agent.id };
    put(PATHS.wbaKey(keyid), json(keyDoc));
  }
  put("v1/wba/registry.txt", `# Web Bot Auth signature agent cards for Stet Certified Agents (current, not revoked).\n# Built ${on}. Each card links to its Stet certificate.\n${cards.join("\n")}${cards.length ? "\n" : ""}`);
  put(PATHS.index, json(index));
  put("_headers", HEADERS);
  return { files, agents: certs.length, warnings };
}

/** Read one registry file from a folder or a URL. Returns undefined when it does not exist (404). */
export async function readRegistryFile(base: string, rel: string): Promise<string | undefined> {
  if (/^https?:\/\//.test(base)) {
    const url = `${base.replace(/\/+$/, "")}/${rel}`;
    let res: Response;
    try {
      res = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(10_000) });
    } catch (e) {
      throw new Error(`cannot reach ${url} (${(e as Error).name === "TimeoutError" ? "timeout" : (e as Error).message})`);
    }
    if (res.status === 404) return undefined;
    if (!res.ok) throw new Error(`GET ${url}: HTTP ${res.status}`);
    return res.text();
  }
  const p = join(base, rel);
  return existsSync(p) ? readFileSync(p, "utf8") : undefined;
}

export interface RegistryCheck {
  ok: boolean;
  source: string;
  problems: string[];
  warnings: string[];
  agents: { serial: string; status: string; valid: boolean; reasons: string[] }[];
}

/** Check a whole registry: trusted issuer, valid log and revocation list, every certificate signed and logged, statuses honest. */
export async function verifyRegistry(source: string, opts: { roots: string[]; rootsSource?: "pinned" | "override"; on?: string }): Promise<RegistryCheck> {
  const on = opts.on ?? today();
  const problems: string[] = [];
  const warnings: string[] = opts.rootsSource === "override" ? ["trust roots come from STET_TRUST_ROOTS (test or demo), not from the pinned Stet root"] : [];
  const parse = <T>(text: string | undefined, name: string): T | undefined => {
    if (text === undefined) return undefined;
    try {
      return JSON.parse(text) as T;
    } catch {
      problems.push(`${name} is not valid JSON`);
      return undefined;
    }
  };
  const issuer = parse<IssuerDoc>(await readRegistryFile(source, PATHS.issuer), PATHS.issuer);
  if (!issuer) problems.push(`missing ${PATHS.issuer}`);
  const revoked = parse<RevocationList>(await readRegistryFile(source, PATHS.revoked), PATHS.revoked);
  if (revoked) {
    const r = verifyRevocations(revoked, issuer, opts.roots);
    if (!r.ok) problems.push(`revocation list: ${r.why}`);
  }
  const logText = await readRegistryFile(source, PATHS.log);
  const log = (logText ?? "").split("\n").filter(Boolean);
  const l = verifyLog(log, issuer, opts.roots);
  for (const p of l.problems) problems.push(`log line ${p.seq}: ${p.problem}`);
  const head = logHeadProblem(revoked, log);
  if (head) problems.push(`revocation list: ${head}`);
  const index = parse<RegistryIndex>(await readRegistryFile(source, PATHS.index), PATHS.index);
  if (!index) problems.push(`missing ${PATHS.index}`);
  const serials = [...new Set(Object.values(index?.domains ?? {}).flat())].sort();
  const logged = new Set(l.entries.filter((e) => e.event === "issue" || e.event === "renew").map((e) => e.serial));
  for (const s of logged) if (s && !serials.includes(s)) problems.push(`${s} is in the log but not in the index`);
  const agents: RegistryCheck["agents"] = [];
  const certKey = new Map<string, string>();
  const docs = new Map<string, RegistryAgentDoc | undefined>(); // read once, used by every loop below (review R-004)
  for (const serial of serials) {
    const d = SERIAL_RE.test(serial) ? parse<RegistryAgentDoc>(await readRegistryFile(source, PATHS.agent(serial)), PATHS.agent(serial)) : undefined;
    docs.set(serial, d);
    if (d?.certificate?.issuer?.key_id) certKey.set(serial, d.certificate.issuer.key_id);
  }
  const superseded = supersededSerials(l.entries, issuer, (s) => certKey.get(s));
  for (const serial of serials) {
    if (!SERIAL_RE.test(serial)) {
      problems.push(`bad serial in index: ${serial}`);
      continue;
    }
    const doc = parse<RegistryAgentDoc>(await readRegistryFile(source, PATHS.agent(serial)), PATHS.agent(serial));
    if (!doc?.certificate) {
      problems.push(`missing ${PATHS.agent(serial)}`);
      continue;
    }
    if (doc.certificate.serial !== serial) problems.push(`${serial}: file holds ${doc.certificate.serial}`);
    const c: CertCheck = verifyCert(doc.certificate, { roots: opts.roots, issuer, revoked: revoked ?? undefined, log, on });
    const hard = c.reasons.filter((r) => !["expired", "revoked", "superseded", "not_yet_valid"].includes(r));
    for (const r of hard) problems.push(`${serial}: ${r}`);
    const want = statusOf(doc.certificate, revoked, doc.status_on ?? on, superseded).status;
    if (doc.status !== want) problems.push(`${serial}: status says ${doc.status}, should be ${want} on ${doc.status_on}`);
    agents.push({ serial, status: statusOf(doc.certificate, revoked, on, superseded).status, valid: c.valid, reasons: c.reasons });
  }
  // Since 0.22: each keyid entry names an active, current certificate with that key, and its key file agrees.
  for (const [keyid, serial] of Object.entries(index?.wba ?? {})) {
    if (!KEYID_RE.test(keyid) || !SERIAL_RE.test(serial)) {
      problems.push(`bad wba index entry: ${keyid} -> ${serial}`);
      continue;
    }
    const doc = parse<RegistryAgentDoc>(await readRegistryFile(source, PATHS.agent(serial)), PATHS.agent(serial));
    if (doc?.certificate?.agent?.web_bot_auth?.keyid !== keyid) problems.push(`wba index: ${serial} does not carry the key ${keyid}`);
    else if (statusOf(doc.certificate, revoked, on, superseded).status !== "active") problems.push(`wba index: ${serial} for key ${keyid} is not active`);
    const k = parse<WbaKeyDoc>(await readRegistryFile(source, PATHS.wbaKey(keyid)), PATHS.wbaKey(keyid));
    if (!k || k.type !== "stet-wba-key" || k.keyid !== keyid || k.serial !== serial) problems.push(`${PATHS.wbaKey(keyid)} does not match the index (${serial})`);
  }
  // Every active current certificate with a Web Bot Auth key is in the keyid index, unless two agents claim the key.
  const wbaActive = new Map<string, string[]>();
  for (const serial of serials.filter((s) => SERIAL_RE.test(s))) {
    const d = docs.get(serial);
    const k = d?.certificate?.agent?.web_bot_auth?.keyid;
    if (k && index?.agents?.[d!.certificate.agent.id] === serial && statusOf(d!.certificate, revoked, on, superseded).status === "active") wbaActive.set(k, [...(wbaActive.get(k) ?? []), serial]);
  }
  for (const [k, s] of wbaActive) {
    if (s.length > 1) {
      warnings.push(`Web Bot Auth key ${k} is named by ${s.join(" and ")}`);
      if (index?.wba?.[k] !== undefined) problems.push(`wba index: key ${k} is listed, but ${s.join(" and ")} both name it`);
    }
    else if (index?.wba?.[k] !== s[0]) problems.push(`wba index: active ${s[0]} with key ${k} is not listed`);
  }
  if (!revoked && serials.length) problems.push(`missing ${PATHS.revoked}`);
  return { ok: problems.length === 0, source, problems, warnings, agents };
}
