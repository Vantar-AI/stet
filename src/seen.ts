// What this machine has seen of a registry before (since 0.24; AGENT-CERT.md, Memory of a registry).
// A registry that shows an older copy of itself (a mirror, a cache on the way, someone who replays a snapshot) can hide
// a revocation until the old list's next_update. A verifier that has seen the revocation does not forget it.
//
// One small file per registry address and root key, outside every fact folder (anchor.ts, stateDir). Per address,
// because the lines and the list are signed by issuing keys: a stolen key can continue a copied log on its own host, and
// what a wrong address served must never count against the right one. The rules:
//   - Lines are compared by what they say (lineId), never as text: a space can be added to a signed line.
//   - Only a log that goes on from the one seen before adds anything, and only the lines that its signed list covers.
//   - A revocation is kept with the key that signed it, and that key is judged again on every use.
// The file is the user's own and holds no secret. It is never repaired or deleted on its own: a person runs `stet agent
// forget-registry --registry <url>`, and every message names it.
import { mkdirSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { stateDir, writeRecord } from "./anchor";
import { command, say, shellFlag, type Shown } from "./show";
import { keyFingerprint, sha } from "./keys";
import { coveredLines, isStopped, lineId, NEXT_UPDATE_SKEW_MS, SERIAL_RE, trustedKey, withStateLock, type IssuerDoc, type LogCheck, type RevocationList } from "./issuer";
import { isUrl, normRegistry } from "./registry";
import { DEFAULT_REGISTRY } from "./trust";

const MAX_BYTES = 16 << 20; // more than the largest list and log that are read can fill

/** Who said that a certificate is revoked: a log line of an issuing key or of an auditor key, or the signed list. */
interface Revoked {
  serial: string;
  from: "issuing" | "auditor" | "list";
  key_id: string;
  reason: string;
  at: string;
}

interface Memory {
  v: 1;
  type: "stet-registry-memory";
  registry: string;
  root_sha256: string;
  seen_at: string; // when this file was written, for people
  list_updated?: string; // newest `updated` seen
  log: { count: number; first: string; last: string }; // longest log seen, as far as its list covers it: lines, lineId of the first and the last one
  keys: Record<string, string>; // key id -> sha256 of the key, as the root signed them: which certificates of a copy this is about
  stops: Record<string, string>; // key id -> the root's log line that revokes it; its signature is checked again on every use
  revoked: Revoked[];
}

/** What the checks need of it (VerifyOptions.seen). */
export interface Seen {
  keyLines: string[];
  /** The remembered revocation of this certificate, if one counts. `stopped`: the root revoked that key. */
  revoked: (serial: string, certKeyId: string, stopped: (keyId: string) => boolean) => { reason: string; at: string; why: string } | undefined;
}

export interface Recall {
  seen?: Seen;
  /** Two histories: the registry shows another line where this machine saw one. */
  fork?: Shown;
  /** The registry shows an older list or a shorter log than before. A cache on the way can lag, so this alone is no failure. */
  older?: string;
  /** The memory is there and cannot be used: what this machine has seen is not known. */
  bad?: Shown;
}

interface Docs {
  issuer?: IssuerDoc;
  revoked?: RevocationList;
  log?: string[];
}

const dir = () => join(stateDir(), "registry");
export const address = (registry: string) => (isUrl(registry) ? normRegistry(registry) : resolve(registry));
const prefix = (registry: string) => `${sha(address(registry)).slice(0, 16)}-`;
const code = (e: unknown) => String((e as NodeJS.ErrnoException)?.code ?? "error");

function fileOf(registry: string, d: Docs): string | undefined {
  try {
    return d.issuer ? join(dir(), `${prefix(registry)}${keyFingerprint(d.issuer.root).slice(0, 32)}.json`) : undefined;
  } catch {
    return undefined; // no usable root key: nothing here can verify
  }
}

/** For the messages. An agent reads them too, so they say who decides. `registry` as an argument that a person can paste. */
export const forgetAdvice = (registry: string): Shown => say`this is a decision of a person, who runs: ${command(`stet agent forget-registry ${shellFlag("registry", address(registry)) ?? "--registry <the registry: its address is not safe to paste>"}`)}`;

const isRecord = (x: unknown, value: (v: unknown) => boolean) => !!x && typeof x === "object" && !Array.isArray(x) && Object.values(x).every(value);
const isString = (v: unknown) => typeof v === "string";
const isMemory = (m: Memory): boolean =>
  isRecord(m, () => true) && m.type === "stet-registry-memory" && m.v === 1 && !!m.log && Number.isInteger(m.log.count) && m.log.count > 0 && isString(m.log.first) && isString(m.log.last) &&
  isRecord(m.keys, isString) && isRecord(m.stops, isString) && Array.isArray(m.revoked) && m.revoked.every((r) => isRecord(r, isString) && isString(r.serial) && isString(r.key_id));

function load(file: string): { m?: Memory; bad?: string; blind?: string } {
  try {
    const st = statSync(file);
    if (!st.isFile()) return { bad: "is not a regular file" };
    if (st.size > MAX_BYTES) return { bad: `is larger than ${MAX_BYTES >> 20} MB` };
    const m = JSON.parse(readFileSync(file, "utf8")) as Memory;
    if (typeof m?.v === "number" && m.v > 1) return { bad: "was written by a newer version of stet" };
    return isMemory(m) ? { m } : { bad: "is not a registry memory" };
  } catch (e) {
    if (e instanceof SyntaxError) return { bad: "is not JSON" };
    if (["ENOENT", "ENOTDIR"].includes(code(e))) return {};
    return ["EACCES", "EPERM"].includes(code(e)) ? { blind: `cannot be read (${code(e)})` } : { bad: `cannot be read (${code(e)})` };
  }
}

const get = (r: Record<string, string>, k: string) => (Object.hasOwn(r, k) ? r[k] : undefined);

/** The keys in an issuer document that its own root signed. */
function keysOf(issuer: IssuerDoc): Record<string, string> {
  const out: [string, string][] = [];
  for (const k of Array.isArray(issuer.keys) ? issuer.keys : []) {
    const t = typeof k?.key_id === "string" ? trustedKey(issuer, k.key_id, [issuer.root], { evenRevoked: true }) : undefined;
    if (t?.ok) out.push([t.key.key_id, keyFingerprint(t.key.public_key)]);
  }
  return Object.fromEntries(out);
}

/**
 * Compare what a registry shows with what this machine saw there. `current` false: the files were given on purpose
 * (a file, --offline), so an older one is no news; a remembered revocation still counts. `logOk`: the shown log
 * verifies. When it does not, that is the news, and no message here may send a person to forget what was seen.
 * `readAt`: the copy is this folder's own cache, read then. When the newer state was seen after that, the cache is
 * older and the registry shows nothing old.
 */
export function recall(registry: string, d: Docs, now: Date, logOk: () => boolean, current = true, readAt?: string): Recall {
  const file = fileOf(registry, d);
  if (!file) return {};
  const { m, bad } = load(file);
  if (bad) return { bad: say`the memory of the registry ${address(registry)} (${file}) ${bad}, so what this machine has seen there is not known. To start again without it: ${forgetAdvice(registry)}` };
  // The public registry is the pinned one: what was seen there counts for a copy at another address, never the reverse.
  // One root can have more than one registry (a test one), with the same serials: the key says which certificate is meant.
  const pinned = address(registry) === address(DEFAULT_REGISTRY) ? undefined : load(fileOf(DEFAULT_REGISTRY, d)!).m;
  const shown = m || pinned ? keysOf(d.issuer!) : {};
  const unlike = (id: string) => get(shown, id) !== undefined && get(m!.keys, id) !== undefined && get(shown, id) !== get(m!.keys, id);
  const from: { m: Memory; about: (keyId: string) => boolean }[] = [
    ...(m ? [{ m, about: (id: string) => !unlike(id) }] : []),
    ...(pinned ? [{ m: pinned, about: (id: string) => get(shown, id) !== undefined && get(shown, id) === get(pinned.keys, id) }] : []),
  ];
  const out: Recall = {};
  if (from.length)
    out.seen = {
      keyLines: from.flatMap((x) => Object.entries(x.m.stops).filter(([id]) => x.about(id)).map(([, line]) => line)),
      revoked: (serial, certKeyId, stopped) => {
        for (const x of from) {
          if (!x.about(certKeyId)) continue;
          // An auditor key speaks for its own certificates only. The list of a key that the root stopped proves nothing
          // on its own; a revocation of the issuer has its line in the log too.
          const r = x.m.revoked.find((y) => y.serial === serial && (y.from === "issuing" || (y.from === "auditor" ? y.key_id === certKeyId : !stopped(y.key_id))));
          if (r) return { reason: r.reason, at: r.at, why: `${r.reason} at ${r.at}; seen at ${x.m.registry}` };
        }
        return undefined;
      },
    };
  if (!m || !current || !d.log?.length) return out;
  const lines = d.log;
  if (!sameHistory(m, lines)) {
    if (logOk()) out.fork = say`the log at ${address(registry)} is not the one this machine saw there (${m.seen_at}): two histories. Do not go on before the operator of the registry says why. After a real reset of the registry, ${forgetAdvice(registry)}`;
    return out;
  }
  const seenAt = Date.parse(m.seen_at);
  if (readAt && Date.parse(readAt) <= seenAt && seenAt <= now.getTime() + NEXT_UPDATE_SKEW_MS) return out;
  const older: string[] = [];
  if (lines.length < m.log.count) older.push(`the log has ${lines.length} lines, ${m.log.count} were seen before`);
  // A time from the future (a wrong clock, a wrong list) is no measure: it would call every later list old.
  const seen = Date.parse(String(m.list_updated));
  if (seen <= now.getTime() + NEXT_UPDATE_SKEW_MS && Date.parse(String(d.revoked?.updated)) < seen) older.push(`the revocation list is from ${String(d.revoked?.updated)}, one from ${m.list_updated} was seen before`);
  if (older.length && logOk()) out.older = `${address(registry)} shows an older state than before: ${older.join("; ")}`;
  return out;
}

/** What this machine saw there when the registry shows no issuer document now: found by the trusted root keys. */
export function recallAlone(registry: string, roots: string[], now: Date): Recall & { issuer?: IssuerDoc } {
  for (const root of roots) {
    const issuer = { root, keys: [] } as unknown as IssuerDoc;
    const r = recall(registry, { issuer }, now, () => false, false);
    if (r.seen || r.bad) return { ...r, issuer };
  }
  return {};
}

/** The first line is the same, and so is the last one that was seen, when the log is long enough to have it. */
const sameHistory = (m: Memory, lines: string[]): boolean => lineId(lines[0]!) === m.log.first && (lines.length < m.log.count || lineId(lines[m.log.count - 1]!) === m.log.last);

/** What to keep after this look, or undefined: nothing new, or a log that does not go on from the one seen before. */
function updated(old: Memory | undefined, registry: string, d: Required<Docs>, log: LogCheck, now: Date): Memory | undefined {
  // Only the lines that the signed list covers. What comes after them counts today and is kept once a list covers it.
  const count = coveredLines(d.revoked, d.log);
  const entries = log.entries.slice(0, count);
  if (old && (count < old.log.count || !sameHistory(old, d.log))) return undefined;
  const stopped = (id: string) => isStopped(id, d.issuer, log.stops);
  const m: Memory = {
    v: 1,
    type: "stet-registry-memory",
    registry: address(registry),
    root_sha256: keyFingerprint(d.issuer.root),
    seen_at: now.toISOString(),
    log: { count, first: lineId(d.log[0]!), last: lineId(d.log[count - 1]!) },
    keys: { ...old?.keys, ...keysOf(d.issuer) },
    stops: { ...Object.fromEntries([...log.stops].map(([id, s]) => [id, d.log[s.seq]!])), ...old?.stops },
    revoked: (old?.revoked ?? []).filter((r) => r.from !== "list" || !stopped(r.key_id)),
  };
  const soon = now.getTime() + NEXT_UPDATE_SKEW_MS;
  const newest = [old?.list_updated, d.revoked.updated].filter((t): t is string => typeof t === "string" && Date.parse(t) <= soon).sort((a, b) => Date.parse(b) - Date.parse(a))[0];
  if (newest) m.list_updated = newest;
  const id = (r: Revoked) => `${r.serial} ${r.from} ${r.key_id}`;
  const have = new Set(m.revoked.map(id));
  const add = (r: Omit<Revoked, "serial" | "reason" | "at"> & { serial: unknown; reason: unknown; at: unknown }) => {
    const x: Revoked = { ...r, serial: String(r.serial), reason: String(r.reason ?? "revoked").slice(0, 40), at: String(r.at).slice(0, 30) };
    if (!SERIAL_RE.test(x.serial) || have.has(id(x))) return;
    have.add(id(x));
    m.revoked.push(x);
  };
  const role = new Map(d.issuer.keys.map((k) => [k?.key_id, k?.role]));
  const own = new Set(entries.filter((e) => e.event === "issue" || e.event === "renew").map((e) => `${e.serial} ${e.key_id}`));
  for (const e of entries) {
    if (e.event !== "revoke") continue;
    if (role.get(e.key_id) === "issuing") add({ serial: e.serial, from: "issuing", key_id: e.key_id, reason: e.reason, at: e.ts });
    else if (own.has(`${e.serial} ${e.key_id}`)) add({ serial: e.serial, from: "auditor", key_id: e.key_id, reason: e.reason, at: e.ts });
  }
  for (const e of d.revoked.entries) add({ serial: e?.serial, from: "list", key_id: d.revoked.key_id, reason: e?.reason, at: e?.revoked_at });
  const same = (x: Memory) => JSON.stringify({ ...x, seen_at: "" });
  return old && same(old) === same(m) ? undefined : m;
}

/** Keep what verified. Call it only when the list and the log are good. Returns why it could not be kept, if so. */
export function remember(registry: string, d: Required<Docs>, log: LogCheck, now: Date, waitMs = 3000): string | undefined {
  const file = d.log.length ? fileOf(registry, d) : undefined;
  if (!file) return undefined;
  const first = load(file);
  if (first.bad) return undefined; // recall says it; never replaced on its own
  if (first.blind) return `${file} ${first.blind}`;
  if (!updated(first.m, registry, d, log, now)) return undefined;
  try {
    mkdirSync(dir(), { recursive: true });
    // Two checks at the same time must not undo each other: read again and write under a lock.
    return withStateLock(
      dir(),
      () => {
        const { m: old, bad, blind } = load(file);
        const m = bad || blind ? undefined : updated(old, registry, d, log, now);
        if (!m) return undefined;
        if (JSON.stringify(m, null, 2).length > MAX_BYTES / 2) return `${file} would be too large`;
        writeRecord(file, m);
        return undefined;
      },
      { timeoutMs: waitMs, what: "registry memory" },
    );
  } catch (e) {
    return `${file} cannot be written (${code(e) === "error" ? (e as Error).message : code(e)})`;
  }
}

/** Forget everything seen at this address. For a person, after a real reset of the registry or a damaged file. */
export function forgetRegistry(registry: string): string[] {
  let names: string[];
  try {
    names = readdirSync(dir());
  } catch (e) {
    if (code(e) === "ENOENT") return [];
    throw e;
  }
  const gone = names.filter((f) => f.startsWith(prefix(registry)) && f.endsWith(".json")).map((f) => join(dir(), f));
  for (const f of gone) rmSync(f, { recursive: true, force: true });
  return gone;
}
