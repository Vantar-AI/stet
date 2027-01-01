// Static Stet registry: built offline from the issuer state, served as plain files (Cloudflare Pages or any host).
import { clean, shellFlag } from "./show";
import { newlyShown } from "./disclose";
import { historyProblems, historyText, type HistoryRule } from "./historyrules";
import { KEYID_RE } from "./wba";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { AGENT_ID_RE, agentKeys, compromisedKeys, LEVEL_LABEL, renewChain, supersededSerials, verifyCert, type AgentCert, type CertCheck } from "./agentcert";
import { CERT_ROLES, futureLines, headFileProblem, keyRevoked, logHeadOf, logKeyStops, logHeadProblem, loadIssuer, loadRevocations, readLogLines, revokeLineCounts, SERIAL_RE, trustedKey, verifyLog, verifyRevocations, type IssuerDoc, type KeyStops, type LogEntry, type LogHead, type RevocationEntry, type RevocationList } from "./issuer";
import { verifySealed } from "./keys";
import { ambiguous } from "./strict-json";
import { NotRead, readText } from "./net";
import { today } from "./spec";
import { DEFAULT_REGISTRY } from "./trust";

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

/** `stopped`: the serials whose key the root revoked (keyRevokedSerials). Every check fails for them, so they are revoked too. */
export function statusOf(cert: AgentCert, revoked: RevocationList | undefined, on: string, superseded?: Set<string>, stopped?: ReadonlyMap<string, string>): { status: AgentStatus; revocation?: RevocationEntry } {
  const hit = revoked?.entries.find((e) => e.serial === cert.serial);
  if (hit) return { status: "revoked", revocation: hit };
  if (stopped?.has(cert.serial)) return { status: "revoked" };
  if (superseded?.has(cert.serial)) return { status: "superseded" };
  if (on > cert.expires) return { status: "expired" };
  if (on < cert.not_before) return { status: "not_yet_valid" };
  return { status: "active" };
}

export function verifyPage(cert: AgentCert, status: AgentStatus, registryUrl: string, buildChangedOn?: string): string {
  const ok = status === "active";
  const s = cert.mandate.summary;
  const limits = (s?.limits ?? []).map((l) => `<li>${esc(l.action)}: ${l.max_per_action ? `max ${esc(l.max_per_action)} ${esc(l.currency)} per action` : ""}${l.max_per_action && l.max_per_day ? ", " : ""}${l.max_per_day ? `max ${esc(l.max_per_day)} ${esc(l.currency)} per day` : ""}${l.approval_over ? `, a person approves over ${esc(l.approval_over)} ${esc(l.currency)}${l.approval_sum_by ? ` (calls of one day with the same ${esc(l.approval_sum_by.join(" or "))} count together)` : ""}` : ""}${l.once_by ? `, a second one with the same ${esc(l.once_by.join(" and "))} waits for a person` : ""}</li>`).join("");
  const history = s?.history !== undefined && !historyProblems(s.history, "history").length ? (s.history as HistoryRule[]).map((r) => `<li>${esc(r.action)}: ${esc(historyText(r))}</li>`).join("") : "";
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
${s ? row("May do", Array.isArray(s.actions) ? esc(s.actions.join(", ")) : "not shown by the operator") : ""}
${limits ? row("Limits", `<ul>${limits}</ul>`) : ""}${history ? row("Rules about earlier calls", `<ul>${history}</ul>`) : ""}
${s?.human_approval_over ? row("Human approval over", esc(s.human_approval_over)) : ""}
${cert.agent.build ? row("Build", `<code>${esc(cert.agent.build.material_sha256.slice(0, 16))}</code> (material hash, ${esc(cert.agent.build.proof)} by the operator). A material change to model, tools, MCP servers or mandate makes this certificate invalid.${buildChangedOn ? ` Last build change: ${esc(buildChangedOn)}.` : ""}`) : ""}
${row("Serial", `<code>${esc(cert.serial)}</code>`)}
${row("Valid", `${esc(cert.not_before)} to ${esc(cert.expires)}`)}
${row("Checked by", esc(cert.auditor.id))}
${row("Checks", esc(cert.checks.map((c) => `${c.id}: ${c.result}`).join(", ")))}
</table>
<p>This page is a summary. Check the signature yourself:</p>
<p><code>npx @stetdev/stet agent verify ${esc(cert.serial)} ${esc(shellFlag("registry", registryUrl) ?? "--registry <url>")}</code></p>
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
// below only add what differs. index.json, log.jsonl and revoked.json get no-cache (review R-005): a browser revalidates them on
// every check, so it never holds a log older than the list's log_head (bad_revocation_list for up to 5 minutes).
// "! Cache-Control" detaches the /v1/* value first (review P-005), so the header is only no-cache.
const HEADERS = `/*
  Access-Control-Allow-Origin: *
/v1/*
  Cache-Control: public, max-age=300
/v1/index.json
  ! Cache-Control
  Cache-Control: no-cache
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

export interface Skipped {
  serial: string;
  why: string;
}

/** The certificates of the state. A file that cannot be read is named, not fatal: the others still publish. */
function readCerts(state: string, logged: LogEntry[]): { certs: AgentCert[]; skipped: Skipped[] } {
  const dir = join(state, "certs");
  const certs: AgentCert[] = [];
  const skipped: Skipped[] = [];
  for (const f of (existsSync(dir) ? readdirSync(dir) : []).filter((n) => /^sac_\d{4}_\d{6}\.json$/.test(n)).sort()) {
    const serial = f.slice(0, -5);
    try {
      const c = parseJson<AgentCert>(readFileSync(join(dir, f), "utf8"), "its file");
      // Serial and agent id become paths: check them again, never trust the state folder blindly.
      const m = AGENT_ID_RE.exec(c.agent.id);
      if (c.serial !== serial || !m || m[1] !== c.operator.domain) throw new Error("bad serial or agent id");
      certs.push(c);
    } catch (e) {
      skipped.push({ serial, why: (e as Error).message });
    }
  }
  const there = new Set([...certs, ...skipped].map((c) => c.serial));
  for (const { event, serial } of logged) {
    if ((event !== "issue" && event !== "renew") || !serial || there.has(serial)) continue;
    there.add(serial);
    skipped.push({ serial, why: "its file is missing, the log has it" });
  }
  return { certs, skipped };
}

/** The certificate an agent id points to: its newest serial that is not gone (or the newest one if all are). `certs`: by serial. */
function currentSerials(certs: AgentCert[], gone: (serial: string) => boolean): Map<string, string> {
  const out = new Map<string, string>();
  for (const c of certs) {
    const cur = out.get(c.agent.id);
    if (!cur || !gone(c.serial) || gone(cur)) out.set(c.agent.id, c.serial);
  }
  return out;
}

/**
 * Build the static registry from the issuer state. Same state and same day give the same bytes. Since 0.24 a
 * certificate that cannot be shown is left out and named in `skipped`: the rest, and the revocation list above all,
 * still publishes. Nothing is written before every page is made.
 */
export function buildRegistry(state: string, out: string, opts: { on?: string; url?: string } = {}): { files: string[]; agents: number; warnings: string[]; skipped: Skipped[] } {
  const on = opts.on ?? today();
  const url = opts.url ?? process.env.STET_REGISTRY ?? "<registry-url>";
  const issuer = loadIssuer(state);
  const revoked = loadRevocations(state);
  const logPath = join(state, "log.jsonl");
  const made = new Map<string, string>();
  const put = (rel: string, content: string) => void made.set(rel, content);
  const json = (v: unknown) => JSON.stringify(v, null, 2) + "\n";
  put(PATHS.issuer, json(issuer));
  if (revoked) put(PATHS.revoked, json(revoked));
  put(PATHS.log, existsSync(logPath) ? readFileSync(logPath, "utf8") : "");
  const index: RegistryIndex = { v: 1, built_on: on, agents: {}, domains: {} };
  const lines = existsSync(logPath) ? readFileSync(logPath, "utf8").split("\n").filter(Boolean) : [];
  const logEntries = verifyLog(lines, undefined, []).entries;
  // Since 0.31.1: such a line is not in the entries, so the index would show a certificate that it ends as a good one. No
  // crash makes one: somebody wrote it. A line that a crash cut stops no build, so that a revocation still gets out.
  const twofold = lines.findIndex((l) => {
    try {
      return ambiguous(l, JSON.parse(l)) !== undefined;
    } catch {
      return false;
    }
  });
  if (twofold >= 0) throw new Error(`line ${twofold} of ${logPath} can be read in different ways, and nobody would accept this log: put back log.jsonl from your own copy of the state. Nothing was built`);
  const { certs: all, skipped } = readCerts(state, logEntries);
  const keyOf = new Map(all.map((c) => [c.serial, c.issuer?.key_id]));
  const superseded = supersededSerials(logEntries, issuer, (s) => keyOf.get(s));
  // Last build change: a renew whose new certificate names another build than the one it replaces, whatever the reason.
  const bySerial = new Map(all.map((c) => [c.serial, c]));
  const buildChange = new Map<string, string>();
  for (const e of logEntries) {
    if (e.event !== "renew" || !e.serial || !e.renews) continue;
    const a = bySerial.get(e.renews)?.agent.build?.sha256;
    const b = bySerial.get(e.serial)?.agent.build?.sha256;
    const prev = buildChange.get(e.renews);
    if (a !== b) buildChange.set(e.serial, e.ts.slice(0, 10));
    else if (prev) buildChange.set(e.serial, prev);
  }
  const stopped = keyRevokedSerials(all, issuer, [issuer.root], logKeyStops(lines, issuer, [issuer.root]));
  const gone = (s: string) => !!revoked?.entries.some((e) => e.serial === s) || superseded.has(s) || stopped.has(s);
  const current = currentSerials(all, gone);
  // The page is the part that reads every field: a certificate it cannot show is left out everywhere.
  const pages = new Map<string, string>();
  const certs = all.filter((cert) => {
    try {
      const keyid = cert.agent.web_bot_auth?.keyid;
      if (keyid !== undefined && !KEYID_RE.test(keyid)) throw new Error("bad web_bot_auth keyid");
      pages.set(cert.serial, verifyPage(cert, statusOf(cert, revoked, on, superseded, stopped).status, url, buildChange.get(cert.serial)));
      return true;
    } catch (e) {
      skipped.push({ serial: cert.serial, why: `it cannot be shown (${(e as Error).message})` });
      return false;
    }
  });
  for (const cert of certs) {
    const { status, revocation } = statusOf(cert, revoked, on, superseded, stopped);
    const doc: RegistryAgentDoc = { v: 1, serial: cert.serial, agent: cert.agent.id, status, status_on: on, revocation, certificate: cert };
    put(PATHS.agent(cert.serial), json(doc));
    put(`a/${cert.serial}/index.html`, pages.get(cert.serial)!);
    put(`badge/${cert.serial}.svg`, badge(cert, status));
    (index.domains[cert.operator.domain] ??= []).push(cert.serial);
    if (current.get(cert.agent.id) === cert.serial) index.agents[cert.agent.id] = cert.serial;
  }
  // Since 0.29 an agent that is not in the index is looked up at its own domain. So one whose certificate is left out
  // keeps its line: the look then ends with an error, never with what the agent says about itself.
  for (const cert of all) if (!Object.hasOwn(index.agents, cert.agent.id) && AGENT_ID_RE.test(cert.agent.id)) index.agents[cert.agent.id] = current.get(cert.agent.id) ?? cert.serial;
  for (const cert of certs) {
    if (index.agents[cert.agent.id] !== cert.serial) continue;
    const [, domain, name] = AGENT_ID_RE.exec(cert.agent.id)!;
    put(`a/${domain}/${name}/index.html`, pages.get(cert.serial)!);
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
  const activeWba = certs.filter((c) => index.agents[c.agent.id] === c.serial && c.agent.web_bot_auth && statusOf(c, revoked, on, superseded, stopped).status === "active");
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
    index.wba ??= {};
    index.wba[keyid] = cert.serial;
    const keyDoc: WbaKeyDoc = { v: 1, type: "stet-wba-key", keyid, serial: cert.serial, agent: cert.agent.id };
    put(PATHS.wbaKey(keyid), json(keyDoc));
  }
  // A key whose certificate is revoked, expired or superseded keeps its key file, pointing at that certificate, so
  // a site learns "revoked" and not "no certificate" (the index `wba` lists only the active ones).
  for (const cert of [...certs].reverse()) {
    const keyid = cert.agent.web_bot_auth?.keyid;
    if (!keyid || index.wba?.[keyid] !== undefined || disputed.has(keyid) || made.has(PATHS.wbaKey(keyid))) continue;
    const keyDoc: WbaKeyDoc = { v: 1, type: "stet-wba-key", keyid, serial: cert.serial, agent: cert.agent.id };
    put(PATHS.wbaKey(keyid), json(keyDoc));
  }
  put("v1/wba/registry.txt", `# Web Bot Auth signature agent cards for Stet Certified Agents (current, not revoked).\n# Built ${on}. Each card links to its Stet certificate.\n${cards.join("\n")}${cards.length ? "\n" : ""}`);
  put(PATHS.index, json(index));
  put("_headers", HEADERS);
  // Since 0.22: the Web Bot Auth key files and cards list only current, active agents. A rebuild into the same
  // folder must not leave the files of a revoked or expired agent online, so these two folders start empty. Nor does
  // a certificate that is left out keep the page of an earlier build.
  for (const d of ["v1/wba/k", "v1/wba/cards"]) rmSync(join(out, d), { recursive: true, force: true });
  for (const { serial } of skipped) for (const p of [PATHS.agent(serial), `a/${serial}`, `badge/${serial}.svg`]) rmSync(join(out, p), { recursive: true, force: true });
  for (const [id, serial] of current) if (!certs.some((c) => c.serial === serial)) rmSync(join(out, "a", ...id.slice("agent:".length).split("/")), { recursive: true, force: true });
  for (const [rel, content] of made) {
    const p = join(out, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
  }
  return { files: [...made.keys()], agents: certs.length, warnings, skipped };
}

/**
 * The registry that says which certificates are revoked: the one the verifier chose (`--registry`, STET_REGISTRY),
 * else the Stet registry. Never one that a certificate, a file or a pasted URL names: whoever made that file would
 * then answer for its own revocation (since 0.24).
 */
export const chosenRegistry = (option?: string): string => option || process.env.STET_REGISTRY || DEFAULT_REGISTRY;

/**
 * The registry in the address of an entry (`<registry>/v1/agents/<serial>.json`, https only), else undefined. Only to
 * name it in a message: the address comes from a file that is not checked yet, so nothing but a plain URL is returned.
 */
export function namedRegistry(address: unknown): string | undefined {
  if (typeof address !== "string" || address.length > 500) return undefined;
  try {
    const u = new URL(address);
    const i = u.pathname.indexOf("/v1/agents/");
    const base = `${u.origin}${u.pathname.slice(0, i)}`;
    return u.protocol === "https:" && i >= 0 && /^https:\/\/[a-z0-9.:[\]-]+[A-Za-z0-9/._~-]*$/.test(base) ? base : undefined;
  } catch {
    return undefined;
  }
}

/**
 * One spelling per registry, for the cache: no trailing slashes; for a URL, scheme and host in lower case and no
 * default port. The path keeps its case. So "https://Stet.example/" and "https://stet.example" share one cache.
 */
export function normRegistry(registry: string): string {
  const r = registry.trim();
  if (isUrl(r)) {
    try {
      const u = new URL(r);
      return `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, "")}${u.search}`;
    } catch {}
  }
  return r.replace(/\/+$/, "") || r;
}

/** JSON.parse whose error names the source and never repeats its text: the file may be another one than meant. */
export function parseJson<T>(text: string, name: string): T {
  if (!text.trim()) throw new Error(`${name} is empty`);
  let v: T;
  try {
    v = JSON.parse(text) as T;
  } catch {
    throw new Error(`${name} is not JSON`);
  }
  // Since 0.31.1. The signature covers the last of two values: another reader could show the first one.
  const why = ambiguous(text, v);
  if (why !== undefined) throw new Error(`${name} ${why}`);
  return v;
}

/** Plain http only to this machine: over a network anyone on the way could answer. Throws and names the https address. */
export function requireHttps(url: string): void {
  const u = new URL(url);
  if (u.protocol === "http:" && !/^(localhost|127(\.\d{1,3}){3}|\[::1\])$/.test(u.hostname)) throw new Error(`${u.origin} is plain http, which is read only on this machine (localhost): use https://${u.host}`);
}

const MB = 1 << 20;
/** The most that is read of one registry file. The log grows by about 500 bytes per certificate. */
const limitOf = (rel: string) => (rel === PATHS.log ? 50 * MB : rel === PATHS.issuer || rel === PATHS.revoked || rel === PATHS.index ? 5 * MB : MB);

/**
 * GET over https as text, at most `max` bytes in 10 seconds (or `timeoutMs`), without redirects; undefined for a 404. The server may be
 * anyone's, so its answer must not fill the memory.
 */
export async function getText(url: string, max = MB, headers: Record<string, string> = {}, timeoutMs?: number): Promise<string | undefined> {
  requireHttps(url);
  try {
    return await readText(url, { max, headers, timeoutMs });
  } catch (e) {
    if (e instanceof NotRead && e.status === 404) return undefined;
    throw e;
  }
}

/** An address on the web, in any case ("HTTPS://…"); anything else is a folder. */
export const isUrl = (registry: string): boolean => /^https?:\/\//i.test(registry.trim());

/** Read one registry file from a folder or a URL. Returns undefined when it does not exist (404). */
export async function readRegistryFile(base: string, rel: string, timeoutMs?: number): Promise<string | undefined> {
  if (isUrl(base)) return getText(`${base.trim().replace(/\/+$/, "")}/${rel}`, limitOf(rel), undefined, timeoutMs);
  const p = join(base, rel);
  return existsSync(p) ? readFileSync(p, "utf8") : undefined;
}

/** The key id, when a key of this issuer signed the certificate and only the root's revocation of that key speaks against it. */
export function keyOnlyRevoked(cert: AgentCert, issuer: IssuerDoc | undefined, roots: string[], stops: KeyStops): string | undefined {
  const id = cert.issuer?.key_id;
  if (!issuer || typeof id !== "string" || typeof cert.issued !== "string" || !(stops.has(id) || keyRevoked(issuer, id))) return undefined;
  const k = trustedKey(issuer, id, roots, { on: cert.issued.slice(0, 10), roles: CERT_ROLES, evenRevoked: true });
  return k.ok && verifySealed(k.key.public_key, cert) && (k.key.role !== "auditor" || cert.auditor?.id === k.key.auditor) ? id : undefined;
}

/** Serial -> key id, for the certificates that fail because the root revoked their key. */
export function keyRevokedSerials(certs: AgentCert[], issuer: IssuerDoc | undefined, roots: string[], stops: KeyStops): Map<string, string> {
  return new Map(certs.flatMap((c) => ((k) => (k ? [[c.serial, k] as const] : []))(keyOnlyRevoked(c, issuer, roots, stops))));
}

export interface RegistryCheck {
  ok: boolean;
  source: string;
  problems: string[];
  warnings: string[];
  agents: { serial: string; status: string; valid: boolean; reasons: string[] }[];
  log_head?: LogHead; // since 0.24: the log that was checked
}

/** Check a whole registry: trusted issuer, valid log and revocation list, every certificate signed and logged, statuses honest. */
export async function verifyRegistry(source: string, opts: { roots: string[]; rootsSource?: "pinned" | "override"; on?: string; leftOut?: string[]; futureLines?: number[]; headFile?: string }): Promise<RegistryCheck> {
  const on = opts.on ?? today();
  const problems: string[] = [];
  const warnings: string[] = opts.rootsSource === "override" ? ["trust roots come from STET_TRUST_ROOTS (test or demo), not from the pinned Stet root"] : [];
  const parse = <T>(text: string | undefined, name: string): T | undefined => {
    if (text === undefined) return undefined;
    try {
      return parseJson<T>(text, name);
    } catch (e) {
      problems.push((e as Error).message);
      return undefined;
    }
  };
  const issuer = parse<IssuerDoc>(await readRegistryFile(source, PATHS.issuer), PATHS.issuer);
  if (!issuer) problems.push(`missing ${PATHS.issuer}`);
  const revoked = parse<RevocationList>(await readRegistryFile(source, PATHS.revoked), PATHS.revoked);
  const logText = await readRegistryFile(source, PATHS.log);
  const log = (logText ?? "").split("\n").filter(Boolean);
  const l = verifyLog(log, issuer, opts.roots, undefined, revoked);
  if (revoked) {
    const r = verifyRevocations(revoked, issuer, opts.roots, l.stops);
    if (!r.ok) problems.push(`revocation list: ${r.why}`);
  }
  for (const p of l.problems) problems.push(`log line ${p.seq}: ${p.problem}`);
  // Since 0.24. No line can be taken back, so the operator must see it before it is published. futureLines: known ones.
  // Not for a line of the root: on that day it would move the day that every later line must reach.
  for (const e of futureLines(l.entries)) {
    const root = e.key_id === "root";
    (!root && opts.futureLines?.includes(e.seq) ? warnings : problems).push(`log line ${e.seq}: dated ${e.ts}, later than now: a clock was wrong. The next line of the root puts it right (stet issuer delegate)${root ? ", and it is needed before the registry goes live: --future-lines does not cover a line of the root" : `; to go on until then: --future-lines ${e.seq}`}`);
  }
  const head = logHeadProblem(revoked, log);
  if (head) problems.push(`revocation list: ${head}`);
  const older = opts.headFile === undefined ? undefined : headFileProblem(opts.headFile, source, log);
  if (older) problems.push(older);
  const index = parse<RegistryIndex>(await readRegistryFile(source, PATHS.index), PATHS.index);
  if (!index) problems.push(`missing ${PATHS.index}`);
  const serials = [...new Set(Object.values(index?.domains ?? {}).flat())].sort();
  const logged = new Set(l.entries.filter((e) => e.event === "issue" || e.event === "renew").map((e) => e.serial));
  // leftOut: what the build itself named as left out. Only the caller can say so, never the (unsigned) index.
  for (const s of logged) if (s && !serials.includes(s)) (opts.leftOut?.includes(s) ? warnings : problems).push(`${s} is in the log but not in the index`);
  const agents: RegistryCheck["agents"] = [];
  const certKey = new Map<string, string>();
  const docs = new Map<string, RegistryAgentDoc | undefined>(); // read once, used by every loop below (review R-004)
  for (const serial of serials) {
    const d = SERIAL_RE.test(serial) ? parse<RegistryAgentDoc>(await readRegistryFile(source, PATHS.agent(serial)), PATHS.agent(serial)) : undefined;
    docs.set(serial, d);
    if (d?.certificate?.issuer?.key_id) certKey.set(serial, d.certificate.issuer.key_id);
  }
  // Since 0.24: what the log revokes must be in the list. Pages, badges and older verifiers read only the list.
  const listed = new Set((Array.isArray(revoked?.entries) ? revoked.entries : []).map((e) => e?.serial));
  const keyIn = new Map(l.entries.filter((e) => e.event === "issue" || e.event === "renew").map((e) => [e.serial, e.key_id]));
  for (const e of l.entries) {
    if (!e.serial || listed.has(e.serial) || !revokeLineCounts(e, issuer, certKey.get(e.serial) ?? keyIn.get(e.serial))) continue;
    listed.add(e.serial);
    problems.push(`${e.serial}: the log revokes it (line ${e.seq}), the revocation list does not: run stet issuer revoke for it again on the issuer, it only signs the list again`);
  }
  // Since 0.24: a renewal must not show what the certificate before it hides.
  for (const e of l.entries) {
    const [was, now] = [docs.get(e.renews ?? "")?.certificate, docs.get(e.serial ?? "")?.certificate] as (AgentCert & { _sd?: string[] } | undefined)[];
    if (e.event !== "renew" || !was || !now) continue;
    const open = newlyShown(renewChain(was, log, (s) => docs.get(s)?.certificate), now);
    const what = [...(open.fields.length ? [`shows ${open.fields.join(", ")}, and ${was.serial}, which it renews, or one before it hides fields`] : []), ...(open.changed.length ? [`shows ${open.changed.join(", ")} with another value than ${was.serial}, which it renews, and one of them hides fields`] : [])];
    if (what.length) warnings.push(`${now.serial}: ${what.join("; ")}. If nobody wanted that, tell the operator: these values are public. Issue a new certificate with --hide, and build the registry again`);
  }
  const superseded = supersededSerials(l.entries, issuer, (s) => certKey.get(s));
  // Since 0.24: a certificate with a key of one that was revoked for key_compromise. When it was issued after
  // the revocation, that is a problem. An older one is a warning: the job that publishes the revocation must go on.
  const allCerts = [...docs].flatMap(([s, d]) => (d?.certificate?.serial === s && d.certificate.agent ? [d.certificate] : []));
  const stolen = compromisedKeys(allCerts, { list: revoked?.entries, log: l.entries, issuer });
  for (const c of allCerts) {
    const k = agentKeys(c.agent).find((x) => stolen.has(x.sha256));
    if (!k || listed.has(c.serial) || superseded.has(c.serial) || on > c.expires) continue;
    const from = stolen.get(k.sha256)!;
    const at = l.entries.find((e) => e.event === "revoke" && e.serial === from)?.seq ?? Infinity;
    const later = l.entries.some((e) => (e.event === "issue" || e.event === "renew") && e.serial === c.serial && e.seq > at);
    (later ? problems : warnings).push(`${c.serial}: compromised_key: its ${k.name} is in ${from}, which was revoked for key_compromise: revoke ${c.serial} too, and issue a new certificate for a new key`);
  }
  const stopped = keyRevokedSerials([...docs].flatMap(([s, d]) => (d?.certificate?.serial === s ? [d.certificate] : [])), issuer, opts.roots, l.stops);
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
    // Since 0.24: the root revoked the key that signed it. That is a state of the registry, like a revoked
    // certificate, and no fault in it: the job that signs the list again must go on.
    const keyId = stopped.get(serial);
    if (keyId) warnings.push(`${serial}: its key ${keyId} was revoked by the root, so the certificate is not valid: issue it again with another key`);
    const hard = c.reasons.filter((r) => !["expired", "revoked", "superseded", "not_yet_valid"].includes(r) && !(keyId && r === "untrusted_issuer"));
    for (const r of hard) problems.push(`${serial}: ${r}`);
    const want = statusOf(doc.certificate, revoked, doc.status_on ?? on, superseded, stopped).status;
    if (doc.status !== want) problems.push(`${serial}: status says ${doc.status}, should be ${want} on ${doc.status_on}`);
    agents.push({ serial, status: statusOf(doc.certificate, revoked, on, superseded, stopped).status, valid: c.valid, reasons: c.reasons });
  }
  // Since 0.24: the index is unsigned, and a lookup by agent id follows it. Each id points to its current certificate.
  const held = [...docs].flatMap(([s, d]) => (d?.certificate?.serial === s && typeof d.certificate.agent?.id === "string" ? [d.certificate] : []));
  const current = currentSerials(held, (s) => !!revoked?.entries?.some((e) => e.serial === s) || superseded.has(s) || stopped.has(s));
  for (const [id, serial] of current) {
    const has = index?.agents?.[id];
    if (has === undefined) problems.push(`index: ${id} is missing, should point to ${serial}`);
    else if (has !== serial) problems.push(`index: ${id} points to ${String(has)}, should be ${serial}`);
  }
  for (const [id, serial] of Object.entries(index?.agents ?? {})) if (!current.has(id) && !opts.leftOut?.includes(String(serial))) problems.push(`index: ${id} points to ${String(serial)}, but no certificate is for it`);
  for (const [domain, list] of Object.entries(index?.domains ?? {}))
    for (const s of list) {
      const of = docs.get(s)?.certificate?.operator?.domain;
      if (of !== undefined && of !== domain) problems.push(`index: ${s} is listed under ${domain}, its operator is ${of}`);
    }
  // Since 0.22: each keyid entry names an active, current certificate with that key, and its key file agrees.
  for (const [keyid, serial] of Object.entries(index?.wba ?? {})) {
    if (!KEYID_RE.test(keyid) || !SERIAL_RE.test(serial)) {
      problems.push(`bad wba index entry: ${keyid} -> ${serial}`);
      continue;
    }
    const doc = parse<RegistryAgentDoc>(await readRegistryFile(source, PATHS.agent(serial)), PATHS.agent(serial));
    if (doc?.certificate?.agent?.web_bot_auth?.keyid !== keyid) problems.push(`wba index: ${serial} does not carry the key ${keyid}`);
    else if (statusOf(doc.certificate, revoked, on, superseded, stopped).status !== "active") problems.push(`wba index: ${serial} for key ${keyid} is not active`);
    const k = parse<WbaKeyDoc>(await readRegistryFile(source, PATHS.wbaKey(keyid)), PATHS.wbaKey(keyid));
    if (!k || k.type !== "stet-wba-key" || k.keyid !== keyid || k.serial !== serial) problems.push(`${PATHS.wbaKey(keyid)} does not match the index (${serial})`);
  }
  // Every active current certificate with a Web Bot Auth key is in the keyid index, unless two agents claim the key.
  const wbaActive = new Map<string, string[]>();
  for (const serial of serials.filter((s) => SERIAL_RE.test(s))) {
    const d = docs.get(serial);
    const k = d?.certificate?.agent?.web_bot_auth?.keyid;
    if (k && index?.agents?.[d!.certificate.agent.id] === serial && statusOf(d!.certificate, revoked, on, superseded, stopped).status === "active") wbaActive.set(k, [...(wbaActive.get(k) ?? []), serial]);
  }
  for (const [k, s] of wbaActive) {
    if (s.length > 1) {
      warnings.push(`Web Bot Auth key ${k} is named by ${s.join(" and ")}`);
      if (index?.wba?.[k] !== undefined) problems.push(`wba index: key ${k} is listed, but ${s.join(" and ")} both name it`);
    }
    else if (index?.wba?.[k] !== s[0]) problems.push(`wba index: active ${s[0]} with key ${k} is not listed`);
  }
  if (!revoked && serials.length) problems.push(`missing ${PATHS.revoked}`);
  // The files come from others: no control characters in the text for a person.
  return { ok: problems.length === 0, source, problems: problems.map(clean), warnings: warnings.map(clean), agents: agents.map((a) => ({ ...a, serial: clean(a.serial) })), log_head: logHeadOf(log) };
}
