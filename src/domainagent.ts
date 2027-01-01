// An agent that only its own domain names (AGENT-CERT.md, "Confirmed by the domain", since 0.29): the file
// https://<domain>/.well-known/stet-agent.json has the fingerprint of the agent's key and the address of its certificate.
// SECURITY CODE: this proves who controls the website, never who the company is. Each failure throws or says no.
// Read only from a public address, over https, without a redirect, and only from the host that the agent id names.
import { AGENT_ID_RE, type AgentCert, type CertCheck } from "./agentcert";
import { unwrapCertificate } from "./disclose";
import { SERIAL_RE } from "./issuer";
import { canonical, keyFingerprint, sha } from "./keys";
import { detailOf, readText, type Net } from "./net";
import { PATHS, type RegistryIndex } from "./registry";
import { parseSigned, parseStrictJson } from "./strict-json";

export const DOMAIN_FILE = "/.well-known/stet-agent.json";
export const CERT_FOLDER = "/.well-known/stet-agents/";
export const domainFileUrl = (domain: string) => `https://${domain}${DOMAIN_FILE}`;
export const certUrl = (domain: string, name: string) => `https://${domain}${CERT_FOLDER}${name}.json`;
/** The only words for this state. Never "verified", never the Stet mark (TRADEMARKS.md). */
export const domainSays = (domain: string) => `The domain ${domain} confirms this agent. Stet did not check it.`;

export const MAX_LIST = 1 << 20;
export const MAX_CERT = 64 * 1024; // a self-declared certificate has about 2 KB
const TOTAL_MS = 20_000; // all reads of one look at a domain
const MAX_STET = 200; // certificates of Stet for one domain: each is one more file to read
const MAX_KEYS = 5; // entries of one agent that are tried: the old and the new key while a key changes

export interface DomainEntry {
  id: string;
  serial?: string; // needed for a certificate of Stet; for a self-declared one the key is enough
  key_sha256?: string;
  cert?: string; // https address on the same host
}
export interface DomainConfirmed {
  domain: string;
  key_sha256: string;
  read: string; // when this check read the file
}
export interface DomainRead {
  forAgent?: boolean; // an agent named the domain: a failure has one text (net.ts)
  net?: Net; // tests
  timeoutMs?: number;
  until?: number; // performance.now() at which all reads of this look end
}
/** One end for all reads of one look, so that a slow website cannot hold it for each file again. */
export const oneLook = <T extends DomainRead>(o: T): T => (o.until !== undefined ? o : { ...o, until: performance.now() + TOTAL_MS });

async function readJson(url: string, max: number, o: DomainRead): Promise<unknown> {
  let text: string;
  try {
    const left = o.until === undefined ? Infinity : o.until - performance.now();
    if (left <= 0) throw new Error(`GET ${url}: the website is too slow`);
    text = await readText(url, { publicOnly: true, max, headers: { accept: "application/json" }, net: o.net, timeoutMs: Math.max(1, Math.min(o.timeoutMs ?? 8000, left)) });
  } catch (e) {
    throw o.forAgent ? e : new Error(detailOf(e));
  }
  try {
    return parseStrictJson(text);
  } catch (e) {
    throw new Error(`${url} is not JSON, or it names a field twice (${(e as Error).message.slice(0, 100)})`);
  }
}

const OWN_SERIAL_RE = /^self_[0-9a-f]{16}$/;
/** The entries of the file. It must name its own domain, so that the file of another website says nothing here. */
export function domainEntries(v: unknown, domain: string): DomainEntry[] {
  const f = v as { type?: unknown; domain?: unknown; agents?: unknown } | null;
  if (!f || typeof f !== "object" || f.type !== "stet-agent-list" || !Array.isArray(f.agents)) throw new Error(`${domainFileUrl(domain)} is not a stet-agent-list`);
  if (f.domain !== domain) throw new Error(`${domainFileUrl(domain)} is for another domain than ${domain}`);
  const text = (x: unknown, max: number) => (typeof x === "string" && x.length <= max ? x : undefined);
  return (f.agents as unknown[]).flatMap((x) => {
    const a = x as Record<string, unknown> | null;
    const id = a && typeof a === "object" ? text(a.id, 400) : undefined;
    if (!id || AGENT_ID_RE.exec(id)?.[1] !== domain) return [];
    // A field that is there and is no good value: the entry says nothing. It must not count as an entry without the field.
    const [serial, key, cert] = [text(a!.serial, 100), text(a!.key_sha256, 64), text(a!.cert, 1000)];
    if ((a!.serial !== undefined && !(serial && (SERIAL_RE.test(serial) || OWN_SERIAL_RE.test(serial)))) || // its text goes into messages that an agent reads
       (a!.key_sha256 !== undefined && !/^[0-9a-f]{64}$/.test(key ?? "")) || (a!.cert !== undefined && !cert)) return [];
    return [{ id, ...(serial ? { serial } : {}), ...(key ? { key_sha256: key } : {}), ...(cert ? { cert } : {}) }];
  });
}
export const readDomain = async (domain: string, o: DomainRead): Promise<DomainEntry[]> => domainEntries(await readJson(domainFileUrl(domain), MAX_LIST, o), domain);

/** An entry that speaks for a self-declared certificate. One with a serial of Stet speaks only for that certificate. */
export const ownEntry = (e: DomainEntry): boolean => e.key_sha256 !== undefined && !(e.serial !== undefined && SERIAL_RE.test(e.serial));

/** Does the domain name this self-declared certificate now? undefined: yes. The signature and the dates are not checked here. */
export function notNamed(entries: DomainEntry[], cert: AgentCert): string | undefined {
  const domain = cert.operator.domain;
  if (cert.level !== "self_declared") return "only a self-declared certificate is confirmed by its domain";
  if (AGENT_ID_RE.exec(cert.agent.id)?.[1] !== domain) return "the certificate is for another domain than the agent id";
  const mine = entries.filter((e) => e.id === cert.agent.id && ownEntry(e));
  if (!mine.length) return `${domain} does not name ${cert.agent.id} with a key (key_sha256)`;
  const fp = keyFingerprint(cert.agent.receipt_key);
  const byKey = mine.filter((e) => e.key_sha256 === fp);
  if (!byKey.length) return `${domain} names ${cert.agent.id} with another key than the certificate`;
  return byKey.some((e) => e.serial === undefined || e.serial === cert.serial) ? undefined : `${domain} names another certificate (serial ${byKey[0]!.serial}). Take the serial out of the file: the key is enough`;
}

/** The address of a certificate: exactly the host of the agent id, https, written in the normal form. */
export function certAddress(cert: string, domain: string): string {
  const bad = new Error(`the address of the certificate must be https://${domain}/… without a port, a query or a fragment`);
  let u: URL;
  try {
    u = new URL(cert);
  } catch {
    throw bad;
  }
  if (u.href !== cert || u.protocol !== "https:" || u.hostname !== domain || u.port || u.username || u.password || u.search || u.hash || !/^\/[A-Za-z0-9._~/-]{1,200}$/.test(u.pathname)) throw bad; // plain letters: the address stands in messages
  return u.href;
}

export interface Found {
  doc: unknown; // the certificate or a presentation, as it was served. Nothing in it is checked
  entry: DomainEntry;
}
/** What the domain serves for this agent: one document for each entry that has a key and an address. */
export async function certsAtDomain(entries: DomainEntry[], agent: string, o: DomainRead): Promise<Found[]> {
  const domain = AGENT_ID_RE.exec(agent)![1]!;
  const all = entries.filter((e) => e.id === agent);
  if (!all.length) throw new Error(`${domain} does not name ${agent}`);
  const own = all.filter(ownEntry);
  if (!own.length) throw new Error(all.some((e) => e.serial && SERIAL_RE.test(e.serial)) ? `${domain} names a certificate of Stet (${all[0]!.serial}) that the registry does not have` : `${domain} names ${agent} without a key (key_sha256)`);
  const at = own.filter((e) => e.cert !== undefined);
  if (!at.length) throw new Error(`${domain} names ${agent} without the address of its certificate (cert)`);
  if (at.length > MAX_KEYS) throw new Error(`${domain} names ${agent} more than ${MAX_KEYS} times`);
  return Promise.all(at.map(async (entry) => ({ entry, doc: await readJson(certAddress(entry.cert!, domain), MAX_CERT, o) })));
}

/** What the registry has for one domain. */
export interface StetHas {
  agents: Map<string, string>; // agent id -> serial, also of a revoked certificate
  keys: Map<string, string>; // fingerprint of a receipt key or a gateway key -> serial of the certificate that has it
}
/** The fingerprints of all keys that can sign for this agent. Throws for a key that cannot be read: nobody can compare it. */
export const keysOf = (agent: Pick<AgentCert["agent"], "receipt_key" | "gateway_key">): string[] => [agent.receipt_key, ...(agent.gateway_key === undefined ? [] : [agent.gateway_key])].map(keyFingerprint);
/**
 * The agents and the keys of a domain that the registry knows. For these the domain never speaks: a revoked agent could
 * else come back with a certificate of its own making. SECURITY CODE: throws when the registry cannot answer. The index
 * is not signed and is made from files that can be lost, so each certificate in the log must be in it: a certificate that
 * is in the log and not in the index could be for this agent. `read` gives the text of a registry file.
 */
export async function stetHas(domain: string, read: (rel: string) => Promise<string | undefined>): Promise<StetHas> {
  const plain = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
  const parse = (text: string | undefined, name: string): unknown => {
    try {
      return text === undefined ? undefined : parseSigned(text);
    } catch {
      throw new Error(`${name} of the registry is not JSON: nobody can say which agents Stet knows`);
    }
  };
  const [indexText, log] = await Promise.all([read(PATHS.index), read(PATHS.log)]);
  const index = parse(indexText, PATHS.index) as Partial<RegistryIndex> | undefined;
  if (!plain(index) || !plain(index.agents) || (index.domains !== undefined && !plain(index.domains))) throw new Error("the registry has no index that can be read: nobody can say if Stet knows this agent");
  if (log === undefined) throw new Error("the registry has no log: nobody can say if Stet knows this agent");
  const damaged = (what: string) => new Error(`the registry index is damaged (${what}): nobody can say if Stet knows this agent`);
  const lists = Object.entries(index.domains ?? {});
  if ([...Object.keys(index.agents), ...lists.map(([d]) => d)].some((k) => k !== k.toLowerCase())) throw damaged("a name with capital letters");
  if (lists.some(([, l]) => !Array.isArray(l) || l.some((x) => typeof x !== "string" || !SERIAL_RE.test(x)))) throw damaged("a list of serials");
  const named = new Set([...lists.flatMap(([, l]) => l as unknown as string[]), ...Object.values(index.agents)]);
  for (const line of log.split("\n")) {
    if (!line.trim()) continue;
    const e = parse(line, PATHS.log) as { event?: unknown; serial?: unknown } | null;
    if ((e?.event === "issue" || e?.event === "renew") && !named.has(e.serial as string)) throw damaged(`${String(e.serial).slice(0, 20)} is only in the log`);
  }
  const has: StetHas = { agents: new Map(), keys: new Map() };
  for (const [id, serial] of Object.entries(index.agents)) if (id.startsWith(`agent:${domain}/`)) has.agents.set(id, String(serial).slice(0, 40));
  // Also the certificates that only the line of an agent names: the registry leaves out one that it cannot show, and its
  // key must not count as unknown. Its file is then missing, so the reading below ends with an error.
  const mine = [...new Set([...(index.domains && Object.hasOwn(index.domains, domain) ? index.domains[domain]! : []), ...has.agents.values()])];
  if (mine.some((s) => !SERIAL_RE.test(s))) throw damaged(`the serial of an agent of ${domain}`);
  if (mine.length > MAX_STET) throw new Error(`the registry has ${mine.length} certificates of ${domain}, more than this check reads (${MAX_STET})`);
  for (let i = 0; i < mine.length; i += 10) {
    await Promise.all(
      mine.slice(i, i + 10).map(async (s) => {
        const a = (unwrapCertificate(parse(await read(PATHS.agent(s)), s)) as AgentCert | undefined)?.agent;
        if (typeof a?.id !== "string" || typeof a.receipt_key !== "string") throw new Error(`the registry lists ${s} for ${domain}, and it cannot be read`);
        if (!has.agents.has(a.id)) has.agents.set(a.id, s);
        for (const k of keysOf(a)) has.keys.set(k, s);
      }),
    );
  }
  return has;
}
/** Why the domain cannot speak for this agent with these keys (keysOf). undefined: it can. */
export function stetSays(has: StetHas, agent: string, keys: string[] = []): string | undefined {
  const own = has.agents.get(agent);
  if (own !== undefined) return `Stet has a certificate for ${agent} (${own}), so only that one counts, also when it is revoked. A certificate that the agent signed itself does not replace it`;
  const same = keys.map((k) => has.keys.get(k)).find((s) => s !== undefined);
  return same === undefined ? undefined : `a key of ${agent} is a key of another agent that has a certificate of Stet (${same}). That certificate can be revoked, so its key never counts under another name: give each agent a key of its own`;
}

/** The website serves exactly this certificate. The key alone would also cover one with a wider mandate that was never put there. */
export const sameCert = (a: unknown, b: unknown): boolean => sha(canonical(a)) === sha(canonical(b));

/** Writes the result of the domain into a check that is otherwise good. It never touches valid, status or reasons. */
export function confirm(r: CertCheck, entries: DomainEntry[], cert: AgentCert, read: string, has: StetHas): string | undefined {
  if (r.status !== "self_declared" || r.reasons.some((x) => x !== "self_declared")) return `the certificate does not hold: ${r.reasons.filter((x) => x !== "self_declared").join(", ")}`;
  const why = stetSays(has, cert.agent.id, keysOf(cert.agent)) ?? notNamed(entries, cert);
  if (why) return why;
  r.domain_confirmed = { domain: cert.operator.domain, key_sha256: keyFingerprint(cert.agent.receipt_key), read };
  return undefined;
}

/** `--accept domain-confirmed`: is each certificate either valid, or good and confirmed by its domain? Never changes `valid`. */
export const acceptedBy = (results: CertCheck[]): boolean =>
  results.length > 0 && results.every((r) => r.valid || (r.domain_confirmed !== undefined && r.status === "self_declared" && r.reasons.every((x) => x === "self_declared")));
