// `stet agent start` and `stet agent bulk` (AGENT-CERT.md, "Confirmed by the domain", since 0.29): a mandate, a
// self-declared certificate and the files for the website in one step. No network: a person puts the files online.
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { AGENT_ID_RE, buildRequest, requestPath, selfDeclare, writeRequest, type AgentCert, type AgentRequest } from "./agentcert";
import { stetDir } from "./config";
import { CERT_FOLDER, certUrl, DOMAIN_FILE, domainEntries, MAX_CERT, MAX_LIST, ownEntry, type DomainEntry } from "./domainagent";
import { canonical, keyFingerprint } from "./keys";
import { parseMandate } from "./mandate";
import { writeInside, writeSecret } from "./safefs";
import { parseStrictJson } from "./strict-json";

export const NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
/** A page server reads at most this much of the file on a domain (PAGES.md). `stet agent verify` reads 1 MB. */
export const PAGE_LIST = 256 * 1024;
const PAGE_AGENTS = 1000; // and at most this many agents (page.ts)
const kept = (root: string) => join(stetDir(root), "agent", "mandate.json");
const certPath = (root: string) => join(stetDir(root), "agent", "self-declared.json");

export interface StartInput {
  domain: string;
  name: string;
  operator: string;
  by: string; // person:<email>
  purpose?: string;
  contact?: string;
  days?: number;
  warnings?: string[];
}
export interface MandateInput {
  actions: string[];
  amount_actions?: string[];
  limits?: { action: string; currency: string; max_per_action?: string; max_per_day?: string }[];
}
const text = (v: unknown) => `${JSON.stringify(v, null, 2)}\n`;

export function mandateText(agent: string, by: string, m: MandateInput, where: string): string {
  const doc = text({ v: 1, type: "stet-mandate", agent, actions: m.actions, ...(m.limits?.length ? { limits: m.limits } : {}), ...(m.amount_actions?.length ? { amount_actions: m.amount_actions } : {}), signed_by: by });
  parseMandate(doc, where); // the same strict check that act check makes
  return doc;
}

/** The request and the certificate of one folder, from a mandate file. The key of the folder is made when there is none. */
export function declareAgent(root: string, mandateFile: string, o: StartInput): AgentCert {
  let bytes: Buffer | undefined;
  const id = `agent:${o.domain}/${o.name}`;
  const req = buildRequest(root, { id, operator: o.operator, domain: o.domain, mandateFile, purpose: o.purpose, contact: o.contact, responsible: o.by, warnings: o.warnings, onMandate: (b) => (bytes = b) });
  const cert = fits(selfDeclare(root, req, { mandate: bytes, days: o.days })); // before the first file: the next try finds an empty folder
  writeRequest(root, req);
  writeSecret(root, kept(root), bytes!);
  return save(root, cert);
}
/** A reader takes no larger certificate. Throws before anything is written. */
const fits = (cert: AgentCert): AgentCert => {
  if (Buffer.byteLength(text(cert)) > MAX_CERT) throw new Error(`the certificate of ${cert.agent.id} is larger than ${MAX_CERT} bytes, and nobody reads more: make its mandate or its purpose shorter`);
  return cert;
};
const save = (root: string, cert: AgentCert): AgentCert => {
  writeInside(root, certPath(root), text(cert));
  return cert;
};

/** A new certificate from what the folder kept. The same key, so the entry on the domain stays as it is. */
export function renewAgent(root: string, days?: number, look?: (cert: AgentCert) => void): AgentCert {
  if (!existsSync(requestPath(root))) throw new Error("this folder has no agent yet: run stet agent start first");
  if (!existsSync(kept(root))) throw new Error("this folder has a request, but not the mandate that belongs to it: run stet agent init again with the mandate file, then stet agent self-declare, then stet agent start --renew --changed. The key stays the same");
  const old = existsSync(certPath(root)) ? (JSON.parse(readFileSync(certPath(root), "utf8")) as { _sd?: unknown[] }) : undefined;
  if (old?._sd?.length) throw new Error("the certificate of this folder hides fields: renew it with stet agent self-declare and the same --hide, so that nothing opens by mistake");
  const cert = fits(selfDeclare(root, JSON.parse(readFileSync(requestPath(root), "utf8")) as AgentRequest, { mandate: readFileSync(kept(root)), days }));
  look?.(cert); // throws when it must not go online: then nothing is written
  return save(root, cert);
}

export const nameOf = (id: string) => AGENT_ID_RE.exec(id)![2]!;
export const entryOf = (cert: AgentCert): DomainEntry => ({ id: cert.agent.id, key_sha256: keyFingerprint(cert.agent.receipt_key), cert: certUrl(cert.operator.domain, nameOf(cert.agent.id)) });

export interface Site {
  list: string;
  certs: string[];
  agents: number; // entries in the list now
  bytes: number;
  removed: string[];
  other: string[]; // agents with a key of their own that were in the list before and are not from here
}
/**
 * What is in the website folder for this domain and these agents. Throws before anything is written: a list that is not
 * one, a list of another domain, an agent with another key, or a file of somebody else is never written over.
 * `keys`: the fingerprint of the key that each agent has here.
 */
export function readSite(out: string, domain: string, keys: Map<string, string>): Record<string, unknown> {
  const listFile = join(out, DOMAIN_FILE);
  let file: Record<string, unknown> = { v: 1, type: "stet-agent-list", domain, agents: [] };
  if (existsSync(listFile)) {
    try {
      file = parseStrictJson(readFileSync(listFile, "utf8")) as Record<string, unknown>;
      domainEntries(file, domain);
    } catch (e) {
      throw new Error(`${listFile}: ${(e as Error).message}. It is not written over: move it away, or correct it`);
    }
  }
  for (const e of domainEntries(file, domain)) {
    const key = keys.get(e.id);
    if (key !== undefined && ownEntry(e) && e.key_sha256 !== key) throw new Error(`${listFile} names ${e.id} with another key than this folder has. Two folders for one agent? Use the first one. When that key is lost: take the entry out of the list, delete ${join(out, CERT_FOLDER, `${nameOf(e.id)}.json`)}, and run this again`);
  }
  // An address that a person chose: the new certificate would go to another place than the one that readers ask.
  const moved = domainEntries(file, domain).find((e) => keys.has(e.id) && ownEntry(e) && e.cert !== undefined && e.cert !== certUrl(domain, nameOf(e.id)));
  if (moved) throw new Error(`${listFile} has the certificate of ${moved.id} at ${JSON.stringify(moved.cert)}, and this command writes ${certUrl(domain, nameOf(moved.id))}. Nothing was written. Put that address into the list, or make the certificate with stet agent self-declare and put it online yourself`);
  for (const [id, key] of keys) {
    const f = join(out, CERT_FOLDER, `${nameOf(id)}.json`);
    if (!lstatSync(f, { throwIfNoEntry: false })) continue;
    let mine = false;
    try {
      const c = parseStrictJson(readFileSync(f, "utf8")) as AgentCert;
      mine = c.level === "self_declared" && c.agent.id === id && keyFingerprint(c.agent.receipt_key) === key;
    } catch {}
    if (!mine) throw new Error(`${f} is not a certificate of ${id} with the key of this folder. It is not written over: move it away`);
  }
  return file;
}

/**
 * What the certificate in the website folder says and the new one does not: the mandate, the operator or the agent. The
 * folder of the agent can be an old copy, for example the secret of a job, and must not bring back what was narrowed since.
 */
export function changedOnSite(out: string, cert: AgentCert): string[] {
  const f = join(out, CERT_FOLDER, `${nameOf(cert.agent.id)}.json`);
  if (!existsSync(f)) return [];
  const old = parseStrictJson(readFileSync(f, "utf8")) as AgentCert;
  return (["mandate", "operator", "agent"] as const).filter((k) => canonical(old[k] ?? null) !== canonical(cert[k] ?? null));
}

/** Writes the files for the website into `out`. A list that is there keeps its other entries. `gone`: agents whose entries with this key go out. */
export function writeSite(out: string, certs: AgentCert[], gone: Map<string, string> = new Map()): Site {
  const domain = certs[0]!.operator.domain;
  if (certs.some((c) => c.operator.domain !== domain)) throw new Error("one folder for one domain");
  const listFile = join(out, DOMAIN_FILE);
  const file = readSite(out, domain, new Map(certs.map((c) => [c.agent.id, keyFingerprint(c.agent.receipt_key)])));
  const ours = new Set(certs.map((c) => c.agent.id));
  const old = file.agents as Record<string, unknown>[];
  const own = (a: Record<string, unknown>) => !!a && typeof a === "object" && ownEntry(a as unknown as DomainEntry);
  const goes = (a: Record<string, unknown>) => own(a) && gone.get(String(a.id)) === a.key_sha256;
  const removed = [...new Set(old.filter(goes).map((a) => String(a.id)))];
  const stays = old.filter((a) => !(own(a) && ours.has(String(a.id))) && !goes(a));
  // An entry keeps its place and its other fields, so that a renewal does not change the list. One with a serial is the
  // stricter choice of a person: it gets the new serial.
  const todo = new Map(certs.map((c) => [c.agent.id, c]));
  const agents: Record<string, unknown>[] = [];
  for (const a of old) {
    if (stays.includes(a)) agents.push(a);
    else {
      const c = own(a) ? todo.get(String(a.id)) : undefined;
      if (!c || !todo.delete(c.agent.id)) continue;
      agents.push({ ...a, ...entryOf(c), ...(a.serial !== undefined ? { serial: c.serial } : {}) });
    }
  }
  agents.push(...[...todo.values()].map((c) => ({ ...entryOf(c) })));
  const same = existsSync(listFile) && canonical(agents) === canonical(old);
  const body = same ? readFileSync(listFile, "utf8") : JSON.stringify({ ...file, agents }, null, agents.length > 20 ? undefined : 2) + "\n";
  const bytes = Buffer.byteLength(body);
  if (bytes > MAX_LIST) throw new Error(`${agents.length} agents need ${bytes} bytes, and the file of one domain is read up to ${MAX_LIST}: use one subdomain for each group of agents`);
  certs.forEach(fits);
  mkdirSync(out, { recursive: true });
  const files = certs.map((c) => {
    const f = join(out, CERT_FOLDER, `${nameOf(c.agent.id)}.json`);
    writeInside(out, f, text(c)); // before the list: a list never names a file that is not there. Never through a link
    return f;
  });
  if (!same) writeInside(out, listFile, body);
  const other = [...new Set(stays.filter(own).map((a) => String(a.id)))];
  return { list: listFile, certs: files, agents: agents.length, bytes, removed, other };
}

// ---------- many agents of one platform ----------

export interface BulkAgent extends MandateInput {
  name: string;
  customer?: string; // the company that uses the agent: a declaration of the operator, nobody checked it
  purpose?: string;
}
export interface BulkFile {
  v: 1;
  domain: string;
  operator: string;
  by: string;
  contact?: string;
  agents: BulkAgent[];
}
const only = (v: unknown, keys: string[], where: string): Record<string, unknown> => {
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error(`${where} must be an object`);
  const odd = Object.keys(v).filter((k) => !keys.includes(k));
  if (odd.length) throw new Error(`${where}: unknown field ${odd.join(", ")}`); // a wrong name of a limit must not be a limit that is missing
  return v as Record<string, unknown>;
};
const line = (v: unknown, where: string, max: number): string => {
  if (typeof v !== "string" || !v.trim() || v.length > max || /[\p{Cc}\p{Cf}]/u.test(v)) throw new Error(`${where} must be one line of text, at most ${max} characters`);
  return v;
};

export function parseBulk(body: string): BulkFile {
  const f = only(parseStrictJson(body), ["v", "domain", "operator", "by", "contact", "agents"], "the file");
  if (f.v !== 1) throw new Error('the file needs "v": 1');
  for (const k of ["domain", "operator", "by"]) line(f[k], k, 200);
  if (f.contact !== undefined) line(f.contact, "contact", 200);
  if (!Array.isArray(f.agents) || !f.agents.length) throw new Error("agents must be a list with at least one agent");
  const names = new Set<string>();
  for (const [i, x] of f.agents.entries()) {
    const at = `agents[${i}]`;
    const a = only(x, ["name", "customer", "purpose", "actions", "amount_actions", "limits"], at);
    if (typeof a.name !== "string" || !NAME_RE.test(a.name)) throw new Error(`${at}.name must be small letters, digits, ".", "_" or "-", at most 64`);
    if (names.has(a.name)) throw new Error(`${at}.name ${a.name} is there twice`);
    names.add(a.name);
    if (a.customer !== undefined) line(a.customer, `${at}.customer`, 150);
    if (a.purpose !== undefined) line(a.purpose, `${at}.purpose`, 250);
    if (!Array.isArray(a.actions)) throw new Error(`${at}.actions must be a list`);
  }
  return f as unknown as BulkFile;
}

export interface BulkResult extends Site {
  made: number;
  renewed: number;
  warnings: string[];
}
/**
 * One folder with its own key for each agent under `state`, and one website folder. A second run keeps the keys. An agent
 * that is not in the file any more loses its entry: its domain does not confirm it from then on.
 */
export function bulk(file: BulkFile, state: string, out: string, o: { days?: number } = {}): BulkResult {
  const warnings = new Set<string>();
  // All mandates are checked before the first file is written.
  const ready = file.agents.map((a) => {
    const { name, customer, purpose, ...m } = a;
    try {
      return { name, mandate: mandateText(`agent:${file.domain}/${name}`, file.by, m, `the mandate of ${name}`), purpose: [purpose, customer && `for ${customer} (customer, named by the operator)`].filter(Boolean).join(", ") || undefined };
    } catch (e) {
      throw new Error(`agent ${name}: ${(e as Error).message}`);
    }
  });
  // The folder must be one that this command made: a folder in it with the name of an agent could else be a project of somebody.
  const mark = join(state, "stet-bulk.json");
  mkdirSync(state, { recursive: true, mode: 0o700 });
  if (existsSync(mark)) {
    const d = (parseStrictJson(readFileSync(mark, "utf8")) as { domain?: unknown }).domain;
    if (d !== file.domain) throw new Error(`${state} has the agents of ${String(d)}, and the file is for ${file.domain}: use one --state folder for each domain`);
  } else if (readdirSync(state).length) throw new Error(`${state} has files, and none of stet agent bulk: name an empty or a new folder`);
  const before = new Map<string, string>(); // the agents of earlier runs, with their keys
  for (const n of readdirSync(state)) {
    const f = join(stetDir(join(state, n)), "keys", "public.pem"); // the key, not the certificate: that file can be lost
    if (NAME_RE.test(n) && existsSync(f)) before.set(`agent:${file.domain}/${n}`, keyFingerprint(readFileSync(f, "utf8")));
  }
  readSite(out, file.domain, new Map(ready.flatMap((a) => (before.has(`agent:${file.domain}/${a.name}`) ? [[`agent:${file.domain}/${a.name}`, before.get(`agent:${file.domain}/${a.name}`)!] as const] : []))));
  writeInside(state, mark, text({ v: 1, domain: file.domain }));
  let made = 0;
  const certs = ready.map((a) => {
    const root = resolve(state, a.name);
    if (!existsSync(certPath(root))) made++;
    mkdirSync(root, { recursive: true });
    const mandate = join(root, "mandate.json");
    writeInside(root, mandate, a.mandate);
    const w: string[] = [];
    const cert = declareAgent(root, mandate, { domain: file.domain, name: a.name, operator: file.operator, by: file.by, contact: file.contact, purpose: a.purpose, days: o.days, warnings: w });
    for (const x of w) warnings.add(x);
    return cert;
  });
  for (const c of certs) before.delete(c.agent.id);
  const site = writeSite(out, certs, before);
  if (site.other.length) warnings.add(`the list also names ${site.other.length} agents that this command did not make here: ${site.other.slice(0, 5).join(", ")}${site.other.length > 5 ? ", …" : ""}. They stay. Is one of them not yours any more? Take its entry out by hand`);
  if (site.agents > PAGE_AGENTS) warnings.add(`the list has ${site.agents} agents. stet agent verify reads all of them, a trust page server only the first ${PAGE_AGENTS}`);
  if (site.bytes > PAGE_LIST) warnings.add(`the list has ${site.bytes} bytes. stet agent verify reads it, a trust page server reads at most ${PAGE_LIST}`);
  return { ...site, made, renewed: certs.length - made, warnings: [...warnings] };
}
