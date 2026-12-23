// Kill switch for `stet act check` (RECEIPTS.md, "Kill switch"): a local stop file, STET_STOP=1, and the
// status of the agent's certificate. Every unknown state denies (fail closed, as stet agent verify).
import { randomUUID } from "node:crypto";
import { closeSync, existsSync, fstatSync, ftruncateSync, linkSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync, writeSync, appendFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { AGENT_ID_RE, verifyCert, type AgentCert, type Reason } from "./agentcert";
import { clean } from "./audit";
import { stetDir } from "./config";
import { unwrapCertificate } from "./disclose";
import { MAX_NEXT_UPDATE_HOURS, NEXT_UPDATE_SKEW_MS, SERIAL_RE, verifyLog, verifyRevocations, type IssuerDoc, type RevocationList } from "./issuer";
import { canonical, keyFingerprint, samePublicKey, sha, verifySealed } from "./keys";
import { PATHS, readRegistryFile, type RegistryIndex } from "./registry";
import { today } from "./spec";
import { DEFAULT_REGISTRY, trustRoots, type TrustRoots } from "./trust";

export const DEFAULT_STATUS_MAX_AGE = 300; // seconds
/** No revocation list lives longer than this (the issuer's largest next_update), so a longer cache age changes nothing. */
export const MAX_STATUS_MAX_AGE = MAX_NEXT_UPDATE_HOURS * 3600; // seconds

/**
 * --status-max-age as the kill switch uses it. More than the default is allowed with a warning (a revocation then
 * takes that long to stop the agent); more than MAX_STATUS_MAX_AGE is capped; not a number of seconds counts as 0.
 */
export function statusMaxAge(v: number | undefined): { seconds: number; warning?: string } {
  if (v === undefined) return { seconds: DEFAULT_STATUS_MAX_AGE };
  if (!Number.isFinite(v) || v < 0) return { seconds: 0, warning: "--status-max-age is not a number of seconds: 0 is used (the status is read every time)" };
  if (v > MAX_STATUS_MAX_AGE) return { seconds: MAX_STATUS_MAX_AGE, warning: `--status-max-age ${v} is capped at ${MAX_STATUS_MAX_AGE} s (31 days, the longest life of a revocation list): a revocation takes up to that long to stop this agent (default ${DEFAULT_STATUS_MAX_AGE} s)` };
  if (v > DEFAULT_STATUS_MAX_AGE) return { seconds: v, warning: `--status-max-age ${v}: a revocation takes up to ${v} s to stop this agent (default ${DEFAULT_STATUS_MAX_AGE} s)` };
  return { seconds: v };
}

export const stopPath = (root: string) => join(stetDir(root), "agent", "STOP");
/** Where a drill moves STOP for a moment before it deletes its own stop or puts another one back. It stops the agent too. */
export const clearingPath = (root: string) => `${stopPath(root)}.clearing`;
export const statusCachePath = (root: string) => join(stetDir(root), "cache", "status.json");
/**
 * Since 0.15: requesters' certificates have their own cache, one file per registry, so a requester from another
 * registry never replaces the agent's own status cache (or another registry's peer cache).
 */
export const peerCachePath = (root: string, registry: string) => join(stetDir(root), "cache", `peer-status-${sha(normRegistry(registry)).slice(0, 16)}.json`);

/**
 * One spelling per registry, for the cache: no trailing slashes; for a URL, scheme and host in lower case and no
 * default port. The path keeps its case. So "https://Stet.example/" and "https://stet.example" share one cache.
 */
export function normRegistry(registry: string): string {
  const r = registry.trim();
  if (/^https?:\/\//i.test(r)) {
    try {
      const u = new URL(r);
      return `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, "")}${u.search}`;
    } catch {}
  }
  return r.replace(/\/+$/, "") || r;
}

const MAX_STOP_BYTES = 1024 * 1024;
const errCode = (e: unknown) => (e as NodeJS.ErrnoException)?.code ?? "error";

/**
 * The STOP file as this user sees it. `absent` only for a clean "does not exist": every folder on the way could be
 * searched and has no such entry. Any other state is `error`, and that stops (fail closed): no permission, a
 * directory, a symlink to nothing or in a loop, .stet/agent is a file. The file is read only when it is a regular
 * file of at most 1 MiB: a FIFO or a device at that path would make a reader wait for ever.
 */
function readStop(file: string): { absent: true } | { text: string } | { error: string; byHand?: true } {
  let st: ReturnType<typeof statSync>;
  try {
    st = statSync(file);
  } catch (e) {
    if (errCode(e) !== "ENOENT") return { error: errCode(e) };
    try {
      lstatSync(file);
      return { error: "a symlink to nothing" };
    } catch (e2) {
      if (errCode(e2) !== "ENOENT") return { error: errCode(e2) };
    }
    // No such file. But a .stet/agent that is a symlink to nothing gives the same answer, and stet act stop cannot
    // write a STOP file there: that is not a clean "does not exist".
    try {
      lstatSync(dirname(file));
    } catch {
      return { absent: true }; // no agent folder at all
    }
    try {
      statSync(dirname(file));
      return { absent: true };
    } catch (e3) {
      return { error: `the folder ${dirname(file)} cannot be checked (${errCode(e3)})`, byHand: true };
    }
  }
  if (!st.isFile()) return { error: st.isDirectory() ? "it is a directory" : "it is not a regular file", ...(st.isDirectory() ? { byHand: true as const } : {}) };
  if (st.size > MAX_STOP_BYTES) return { error: "it is larger than 1 MiB" };
  try {
    return { text: readFileSync(file, "utf8") };
  } catch (e) {
    return { error: errCode(e) };
  }
}

/**
 * What stops the agent: STOP, or a STOP under move (clearingPath). STOP is read again at the end: a reader that found
 * no STOP before the move back and nothing at the other name after it would else see neither.
 */
function readStops(root: string): { file: string; cur: ReturnType<typeof readStop> } {
  for (const file of [stopPath(root), clearingPath(root)]) {
    const cur = readStop(file);
    if (!("absent" in cur)) return { file, cur };
  }
  return { file: stopPath(root), cur: readStop(stopPath(root)) };
}

const MAX_LATER_STOPS = 100;
const MAX_STORED_REASON = 1000; // characters: with 101 of them the file stays under MAX_STOP_BYTES in any encoding
const MAX_SHOWN = 200; // characters

/**
 * Free text (a stop's reason, a time in a file written by hand, a tool's name) as it goes into a line that people
 * read: no control or invisible characters (clean, audit.ts), cut at MAX_SHOWN with a mark, and in quotes with the
 * quotes in it escaped, so that it cannot look like another entry. `quote` false: for a JSON value of its own.
 */
export function shownText(v: unknown, quote = true): string {
  const s = String(v ?? "");
  const head = [...s.slice(0, 2 * MAX_SHOWN)].slice(0, MAX_SHOWN).join("");
  const t = clean(head);
  return (quote ? JSON.stringify(t) : t) + (head.length < s.length ? `… (cut, ${s.length} characters)` : "");
}
const TIME_RE = /^\d{4}-\d{2}-\d{2}T[\d:.]{5,18}(?:Z|[+-]\d{2}:\d{2})$/;
const shownTime = (v: string) => (TIME_RE.test(v) ? v : shownText(v));

const lst = (file: string) => {
  try {
    return lstatSync(file, { bigint: true });
  } catch {
    return undefined;
  }
};
type Entry = ReturnType<typeof lst>;
const sameEntry = (a: Entry, b: Entry) => a?.ino === b?.ino && a?.mtimeNs === b?.mtimeNs && a?.size === b?.size;

export interface StopResult {
  file: string;
  stopped_at: string;
  already_stopped?: true;
  not_recorded?: string; // the agent is stopped, but this time and reason are not in the STOP file: why
  reason_cut?: number; // the reason had this many characters: the STOP file has the first MAX_STORED_REASON
  kept_file?: string; // the STOP file that was there and is not a stop record (damaged, unreadable, too large), under its new name
  not_kept?: true; // that file could not be kept
}

interface StopDoc {
  stopped_at: string;
  reason?: unknown;
  later?: unknown;
  later_dropped?: unknown; // how many later stops the cap left out
  temporary?: unknown; // true: whoever set this stop takes it away again (a drill), so it is no person's stop
}

/** The stop record in the STOP file, or undefined (no file, or not a record). */
function stopDoc(file: string): StopDoc | undefined {
  const cur = readStop(file);
  if (!("text" in cur)) return undefined;
  try {
    const d = JSON.parse(cur.text);
    return d && typeof d === "object" && d.type === "stet-stop" && typeof d.stopped_at === "string" ? d : undefined;
  } catch {
    return undefined;
  }
}

/**
 * STOP is there and nobody takes it away without a person. A drill clears only a small regular file with its own
 * record. So a file that cannot be read may be a drill's: false. A folder, a FIFO or a damaged file cannot: true.
 */
function stopHolds(file: string): boolean {
  const st = lst(file);
  if (!st) return false;
  if (!st.isFile() || st.size > BigInt(MAX_STOP_BYTES)) return true;
  return "text" in readStop(file) && stopDoc(file)?.temporary !== true;
}

/** At most MAX_LATER_STOPS: the oldest half and the newest half, and how many are left out in between. */
function capLater<T>(all: T[], dropped: unknown): { later: T[]; later_dropped?: number } {
  const before = Number.isSafeInteger(dropped) && (dropped as number) > 0 ? (dropped as number) : 0;
  const n = before + Math.max(0, all.length - MAX_LATER_STOPS);
  const half = MAX_LATER_STOPS / 2;
  return { later: all.length > MAX_LATER_STOPS ? [...all.slice(0, half), ...all.slice(-half)] : all, ...(n ? { later_dropped: n } : {}) };
}

/** The record `d` with one more later stop, or undefined when it cannot be written so that it can be read again. */
function addLater(d: StopDoc, own: object): string | undefined {
  try {
    const text = JSON.stringify({ ...d, later_dropped: undefined, ...capLater([...(Array.isArray(d.later) ? d.later : []), own], d.later_dropped) }, null, 2) + "\n";
    return Buffer.byteLength(text) <= MAX_STOP_BYTES ? text : undefined;
  } catch {
    return undefined; // nested too deep
  }
}

/**
 * Write a new file and give it the name STOP in one step, never into the file that is there (since 0.24): STOP is
 * never half written, and a FIFO at STOP cannot make a stop wait. `seen` is what STOP was when `text` was made. False
 * when another stop came since: read STOP again. Any other failure throws.
 */
function placeStop(file: string, text: string, seen: Entry, last: boolean, keepAs?: string): boolean {
  // One name per version of STOP: of two stops that read the same version only one can make it. A name that a killed
  // stop left behind must not block for ever, so the last try has a name of its own.
  const tmp = `${file}.new-${last ? randomUUID() : seen ? `${seen.ino}-${seen.mtimeNs}` : "first"}`;
  try {
    writeFileSync(tmp, text, { flag: "wx" });
  } catch (e) {
    if (errCode(e) === "EEXIST") return false; // not ours to remove
    rmSync(tmp, { force: true });
    throw e;
  }
  try {
    if (!sameEntry(seen, lst(file))) return false;
    try {
      if (keepAs) linkSync(file, keepAs); // a second name first, so there is no moment without a STOP
    } catch {}
    renameSync(tmp, file);
    return true;
  } finally {
    rmSync(tmp, { force: true });
  }
}

/**
 * No new file can be made (a full disk, no right in the folder): write into STOP itself, but only when there is none
 * or when it is a drill's. An empty or cut file stops too, and the drill then leaves it alone. Never throws.
 */
function writeInPlace(file: string, text: string): void {
  try {
    const st = lst(file);
    if (st && stopDoc(file)?.temporary !== true) return;
    const fd = openSync(file, st ? "r+" : "wx");
    try {
      if (st && fstatSync(fd, { bigint: true }).ino !== st.ino) return; // a person's stop took its place
      ftruncateSync(fd);
      writeSync(fd, text);
    } finally {
      closeSync(fd);
    }
  } catch {}
}

const STOP_TRIES = 50; // a few milliseconds in all

/**
 * Stop every action of this agent until `stet act resume`. A second stop keeps the first time and reason and adds its
 * own under `later`; a drill's stop is replaced. It returns only when, after its last write, STOP holds without a
 * drill (stopHolds, or this stop is in it). Else it throws. No lock and no wait: when two people stop at the same
 * moment, each reads STOP again and adds a reason that is missing.
 */
export function stopAgent(root: string, reason?: string, at = new Date().toISOString()): StopResult {
  const file = stopPath(root);
  const cut = reason !== undefined && reason.length > MAX_STORED_REASON;
  const own = { stopped_at: at, reason: cut ? `${reason.slice(0, MAX_STORED_REASON)}… (cut, ${reason.length} characters)` : reason };
  const isOwn = (x: unknown) => !!x && typeof x === "object" && (x as LaterStop).stopped_at === at && (x as LaterStop).reason === own.reason;
  const first = () => {
    const d = stopDoc(file);
    return { file, ...(d && !isOwn(d) ? { stopped_at: shownText(d.stopped_at, false), already_stopped: true as const } : { stopped_at: at }) };
  };
  const keepAs = `${file}.replaced-${randomUUID()}`;
  let replaced = false; // a STOP that is not a stop record
  let failed = "";
  for (let i = 1; i <= STOP_TRIES; i++) {
    const seen = lst(file);
    const d = stopDoc(file);
    const more = d && d.temporary !== true ? addLater(d, own) : undefined;
    const text = more ?? JSON.stringify({ v: 1, type: "stet-stop", ...own }, null, 2) + "\n";
    const damaged = !more && d?.temporary !== true && !!seen?.isFile() && seen.size > 0n;
    try {
      failed = "";
      mkdirSync(dirname(file), { recursive: true });
      if (placeStop(file, text, seen, i === STOP_TRIES, damaged ? keepAs : undefined)) replaced ||= damaged;
    } catch (e) {
      failed = errCode(e);
      writeInPlace(file, text);
    }
    const now = stopDoc(file);
    if (isOwn(now) || (now?.temporary !== true && Array.isArray(now?.later) && now.later.some(isOwn)))
      return { ...first(), ...(cut ? { reason_cut: reason.length } : {}), ...(!replaced ? {} : lst(keepAs) ? { kept_file: keepAs } : { not_kept: true as const }) };
    if (failed && stopHolds(file)) break;
  }
  if (!replaced) rmSync(keepAs, { force: true }); // STOP itself still has that text
  if (!stopHolds(file)) throw new Error(`the agent may NOT be stopped (${failed || "STOP was deleted at the same moment"}): ${file} ${lst(file) ? "is the stop of a drill that takes it away again, or cannot be read" : "is not there"}. Run stet act stop again, or set STET_STOP=1 for the agent, and check with stet act check`);
  return { ...first(), not_recorded: failed || "STOP changed at the same moment" };
}

export function resumeAgent(root: string): { file: string; was_stopped: boolean; also_removed?: string } {
  const file = stopPath(root);
  if ("absent" in readStops(root).cur) return { file, was_stopped: false };
  // The moved one first: a drill that puts it back in between puts it at STOP, which goes last.
  const both = [clearingPath(root), file];
  // Never remove a folder for the operator: what is in it is not ours to judge.
  for (const f of both) if (lst(f)?.isDirectory()) throw new Error(`${f} is a directory, not a STOP file: stet act resume does not remove folders. Look at what is in it and remove it by hand (rmdir, or rm -r); the agent stays stopped until then`);
  const also = lst(both[0]!) ? { also_removed: both[0]! } : {};
  for (const f of both) {
    try {
      rmSync(f, { force: true });
    } catch (e) {
      throw new Error(`cannot remove ${f} (${errCode(e)}): remove it by hand as its owner; the agent stays stopped until then`);
    }
  }
  // Say "resumed" only when the check now says so (a .stet/agent that is a symlink to nothing has nothing to remove).
  const { file: left, cur: after } = readStops(root);
  if (!("absent" in after)) throw new Error(`the agent is still stopped: ${"error" in after ? `${left} cannot be checked, ${after.error}` : `${left} is still there`}. Repair it by hand, then check with stet act check`);
  return { file, was_stopped: true, ...also };
}

/** A stop set while the agent was stopped already (`later` in the STOP file). */
export interface LaterStop {
  stopped_at?: string;
  reason?: string;
}

const SHOWN_LATER_STOPS = 5;
const laterText = (s: LaterStop) => [s.stopped_at !== undefined ? ` at ${shownTime(s.stopped_at)}` : "", s.reason ? `: ${shownText(s.reason)}` : ""].join("");

const shownStop = (s: LaterStop): LaterStop => ({ ...(s.stopped_at !== undefined ? { stopped_at: shownText(s.stopped_at, false) } : {}), ...(s.reason !== undefined ? { reason: shownText(s.reason, false) } : {}) });

/** The later stops of a STOP file, oldest first. Only for people to read: whatever is in it, the agent stays stopped. */
function laterStops(v: unknown): LaterStop[] {
  if (!Array.isArray(v)) return [];
  return v
    .filter((x): x is Record<string, unknown> => !!x && typeof x === "object")
    .map((x) => ({ ...(typeof x.stopped_at === "string" ? { stopped_at: x.stopped_at } : {}), ...(typeof x.reason === "string" && x.reason ? { reason: x.reason } : {}) }))
    .filter((x) => x.stopped_at !== undefined || x.reason !== undefined);
}

/**
 * Whether the agent is stopped, with a code: `stopped` (STET_STOP, or a STOP file, also one whose text is not a
 * stop document) or `stop_unreadable` (the STOP path cannot be checked). Only a clean "does not exist" is undefined.
 * `why` names the first stop and the newest later ones; `later_stops` has the later ones, at most
 * MAX_LATER_STOPS (left out when there is none), their text cleaned and cut like in `why`, and `later_dropped` says how many are not in that list.
 */
export function stopState(root: string, env: string | undefined = process.env.STET_STOP): { code: "stopped" | "stop_unreadable"; why: string; later_stops?: LaterStop[]; later_dropped?: number } | undefined {
  if (env !== undefined && env.trim() !== "" && env.trim() !== "0") return { code: "stopped", why: "stopped by the operator (STET_STOP is set)" };
  const { file, cur } = readStops(root);
  if ("absent" in cur) return undefined;
  if ("error" in cur) return { code: "stop_unreadable", why: `stopped by the operator (stop_unreadable: the STOP file ${clean(file)} cannot be checked, ${clean(cur.error)}); ${cur.byHand ? "stet act resume cannot remove this: look at it and remove or repair it by hand" : "make it readable for this user, or run stet act resume as its owner"}` };
  let reason: string | undefined;
  let later: LaterStop[] = [];
  let dropped: number | undefined;
  try {
    const d = JSON.parse(cur.text) as { reason?: unknown; stopped_at?: unknown; later?: unknown; later_dropped?: unknown };
    reason = [typeof d.stopped_at === "string" ? `since ${shownTime(d.stopped_at)}` : "", typeof d.reason === "string" && d.reason ? `: ${shownText(d.reason)}` : ""].join("");
    later = laterStops(d.later);
    dropped = capLater([], d.later_dropped).later_dropped;
  } catch {}
  const more = Math.max(0, later.length - SHOWN_LATER_STOPS);
  const between = dropped ? `; ${more + dropped} more in between: ${more} are in .stet/agent/STOP, ${dropped} were dropped` : more ? `; ${more} more in between, see .stet/agent/STOP` : "";
  const also = later.length ? `; stopped again${later.slice(-SHOWN_LATER_STOPS).map(laterText).join(";")}${between}` : "";
  return { code: "stopped", why: `stopped by the operator (${basename(file)} file${reason ? ` ${reason}` : ""}${also}); run stet act resume to go on`, ...(later.length ? (({ later: l, ...n }) => ({ later_stops: l.map(shownStop), ...n }))(capLater(later, dropped)) : {}) };
}

/** Why the agent is stopped, or undefined (the text of stopState). */
export function stopped(root: string, env: string | undefined = process.env.STET_STOP): string | undefined {
  return stopState(root, env)?.why;
}

/** The registry files as fetched. Signatures are checked every time they are used, never when stored. */
interface StatusDocs {
  issuer?: IssuerDoc;
  revoked?: RevocationList;
  log?: string[];
}

interface StatusCache {
  v: 1;
  type: "stet-status-cache";
  registry: string;
  fetched_at: string; // when the files were read (not signed: it only decides when to read again)
  issuer?: IssuerDoc;
  revoked?: RevocationList;
  log?: string[];
  certs?: Record<string, AgentCert>; // certificates found by serial or agent id
}

/**
 * Only the key documents and key revocations the root signed. The issuer document itself is not signed, so anyone
 * on the way can add members: an unsigned one must never be remembered (it would look like a rollback when it is
 * gone again) and never counts in the comparison.
 */
function signedOnly(doc: IssuerDoc): IssuerDoc {
  let fp: string | undefined;
  try {
    fp = keyFingerprint(doc.root);
  } catch {}
  const good = (x: unknown): boolean => {
    try {
      return !!x && typeof x === "object" && fp !== undefined && (x as { root_sha256?: unknown }).root_sha256 === fp && verifySealed(doc.root, x as { sig?: unknown });
    } catch {
      return false;
    }
  };
  return { ...doc, keys: (Array.isArray(doc.keys) ? doc.keys : []).filter(good), revoked_keys: (Array.isArray(doc.revoked_keys) ? doc.revoked_keys : []).filter(good) };
}

/**
 * A cache file: `absent` only for a clean "does not exist". A file that is there but cannot be read, is not JSON,
 * is cut short, or has no issuer document is `bad`: what this folder has seen is then not known, so the caller
 * denies. It is never treated as "no cache" (that would forget a revocation and let the next answer in).
 */
function loadCache(path: string): { cache: StatusCache } | { absent: true } | { bad: string } {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    return errCode(e) === "ENOENT" ? { absent: true } : { bad: `cannot be read (${errCode(e)})` };
  }
  let c: StatusCache;
  try {
    c = JSON.parse(text) as StatusCache;
  } catch {
    return { bad: "is not JSON (cut short?)" };
  }
  if (!c || typeof c !== "object" || Array.isArray(c) || c.type !== "stet-status-cache") return { bad: "is not a stet status cache" };
  // A newer Stet wrote it: what it holds cannot be judged here, and it is not ours to replace.
  if (typeof c.v !== "number" || c.v > 1) return { bad: `was written by a newer version of stet (v ${String(c.v)}): use that version in this folder` };
  if (c.v !== 1 || typeof c.registry !== "string" || typeof c.fetched_at !== "string") return { bad: "is not a stet status cache" };
  // No issuer root (0.23 stored whatever a registry answered, also an error page): nothing in it can verify, so it
  // holds no memory. It counts as "no cache" and the next good answer replaces it.
  if (!c.issuer || typeof c.issuer !== "object" || typeof c.issuer.root !== "string") return { absent: true };
  return { cache: { ...c, issuer: signedOnly(c.issuer) } };
}

/** A deny for a cache file that cannot be used. How to recover is for the operator (operator_hint), not for the agent. */
const badCache = (path: string, why: string): { why: string; hint: string } => ({
  why: `status unknown: the status cache ${path} ${why}, so what this folder has seen before is not known`,
  hint: `look at ${path}; to start again without that memory, delete it and check again`,
});

/**
 * Store the cache in one step (temp file, then rename), so no reader sees half a file. What is on disk is merged
 * in first: a process that fetched earlier and writes later never lowers the newest list and log seen.
 * Exported for tests.
 */
export function writeStatusCache(root: string, p: string, c: StatusCache, roots: string[], nowMs: number) {
  mkdirSync(dirname(p), { recursive: true });
  const cur = loadCache(p);
  if ("bad" in cur) return; // not ours to replace: the next check denies and names the file
  let out = c;
  if ("cache" in cur && c.issuer && c.revoked && c.log) {
    const m = mergeWithCache({ issuer: c.issuer, revoked: c.revoked, log: c.log }, cur.cache, roots, nowMs);
    if ("rollback" in m) return; // the file holds something newer that does not fit: keep it
    out = { ...c, ...m.docs, certs: { ...(normRegistry(cur.cache.registry) === normRegistry(c.registry) ? cur.cache.certs : {}), ...c.certs } };
  }
  const tmp = `${p}.${process.pid}.${Math.random().toString(36).slice(2, 10)}.tmp`;
  try {
    writeFileSync(tmp, JSON.stringify(out) + "\n");
    renameSync(tmp, p);
  } catch (e) {
    rmSync(tmp, { force: true });
    throw e;
  }
  const gi = join(stetDir(root), ".gitignore");
  const text = existsSync(gi) ? readFileSync(gi, "utf8") : "";
  if (!text.split("\n").includes("cache/")) appendFileSync(gi, `${text && !text.endsWith("\n") ? "\n" : ""}cache/\n`);
}

/** status.json and every status-<16 hex>.json in the folder's cache (the own registry's and any other's): what this folder has seen. */
function seenCaches(root: string): { caches: StatusCache[] } | { bad: { why: string; hint: string } } {
  const dir = join(stetDir(root), "cache");
  let names: string[];
  try {
    // Only the names Stet writes: a stray file in the folder (a copy, notes) is nobody's memory.
    names = readdirSync(dir).filter((f) => /^status(-[0-9a-f]{16})?\.json$/.test(f)).sort();
  } catch (e) {
    return errCode(e) === "ENOENT" ? { caches: [] } : { bad: badCache(dir, `cannot be listed (${errCode(e)})`) };
  }
  const caches: StatusCache[] = [];
  for (const f of names) {
    const c = loadCache(join(dir, f));
    if ("bad" in c) return { bad: badCache(join(dir, f), c.bad) };
    if ("cache" in c) caches.push(c.cache);
  }
  return { caches };
}

const ids = (xs: unknown, k: string) => new Set((Array.isArray(xs) ? xs : []).map((x) => (x as Record<string, unknown>)?.[k]).filter((v): v is string => typeof v === "string"));

/**
 * Never go back. The cache keeps the issuer document, list and log it has seen (each checked against the cached
 * issuer document). When the registry now serves an issuer document with fewer keys or key revocations, an older
 * list, or a shorter or different log, that is a possible rollback: keep the newer cached item when it still
 * verifies with the served issuer document, else deny. A cached item is never dropped silently.
 */
function mergeWithCache(fetched: Required<StatusDocs>, cached: StatusCache | undefined, roots: string[], nowMs: number, otherRegistry = false): { docs: Required<StatusDocs> } | { rollback: string } {
  if (!cached?.issuer) return { docs: fetched };
  const ci = cached.issuer;
  const fi = fetched.issuer;
  // The memory is per issuer root, not per registry address: a mirror of the same issuer is compared, another issuer is not.
  let sameRoot = false;
  try {
    sameRoot = samePublicKey(ci.root, fi.root);
  } catch {}
  if (!sameRoot) return { docs: fetched };
  // One root may sign more than one issuer state (staging, a licensee), each with its own keys and its own log.
  // A cache of another registry address is the same state only when its log starts with the same line.
  if (otherRegistry && !(Array.isArray(cached.log) && cached.log.length > 0 && cached.log[0] === fetched.log[0])) return { docs: fetched };
  const lostKeys = [...ids(ci.keys, "key_id")].filter((k) => !ids(fi.keys, "key_id").has(k));
  const lostRevs = [...ids(ci.revoked_keys, "key_id")].filter((k) => !ids(fi.revoked_keys, "key_id").has(k));
  if (lostKeys.length || lostRevs.length) return { rollback: `the registry's issuer document lacks ${[...lostKeys.map((k) => `key ${k}`), ...lostRevs.map((k) => `the revocation of key ${k}`)].join(", ")} that this folder has seen before (possible rollback)` };
  const out = { ...fetched };
  // A cached list dated in the future (a cache written before 0.24) is not "newer": it is ignored, not kept.
  const cachedAt = cached.revoked ? Date.parse(String(cached.revoked.updated)) : NaN;
  if (cached.revoked && !(cachedAt > nowMs + NEXT_UPDATE_SKEW_MS) && verifyRevocations(cached.revoked, ci, roots).ok && !(cachedAt <= Date.parse(String(fetched.revoked.updated)))) {
    if (!verifyRevocations(cached.revoked, fi, roots).ok) return { rollback: `the registry serves a revocation list from ${fetched.revoked.updated}, older than the one seen before (${cached.revoked.updated}) (possible rollback)` };
    out.revoked = cached.revoked;
  }
  if (Array.isArray(cached.log) && cached.log.length && verifyLog(cached.log, ci, roots).ok) {
    const c = cached.log;
    const f = fetched.log;
    const extends_ = f.length >= c.length && c.every((l, i) => f[i] === l);
    const prefix = f.length < c.length && f.every((l, i) => c[i] === l);
    if (!extends_) {
      if (!prefix) return { rollback: "the registry log differs from the log seen before (possible rollback)" };
      if (!verifyLog(c, fi, roots).ok) return { rollback: `the registry log has ${f.length} lines, ${c.length} were seen before (possible rollback)` };
      out.log = c;
    }
  }
  return { docs: out };
}

export { NEXT_UPDATE_SKEW_MS };

/** Why a signed revocation list is too old (or dated in the future) to stop a revoked agent, or undefined. */
function staleness(list: RevocationList | undefined, nowMs: number, maxAge: number): string | undefined {
  if (!list) return undefined;
  // A list from "later than now" would outrank every real list in the cache, and its window starts when its signer likes.
  const signed = Date.parse(String(list.updated));
  if (Number.isNaN(signed)) return "the revocation list has a bad updated time";
  if (signed > nowMs + NEXT_UPDATE_SKEW_MS) return `the revocation list is dated in the future (updated ${list.updated}, this machine's clock says ${new Date(nowMs).toISOString()}): check this machine's clock`;
  if (list.next_update !== undefined) {
    const nu = Date.parse(String(list.next_update));
    if (typeof list.next_update !== "string" || Number.isNaN(nu) || nu <= Date.parse(list.updated)) return "the revocation list has a bad next_update";
    if (nowMs > nu + NEXT_UPDATE_SKEW_MS) return `the revocation list was due for an update at ${list.next_update}`;
    return undefined;
  }
  // A list without next_update (registries before 0.13) is fresh only for --status-max-age after it was signed.
  const up = Date.parse(list.updated);
  if (Number.isNaN(up) || nowMs - up > maxAge * 1000) return `the revocation list has no next_update and was signed at ${list.updated}, more than ${maxAge} s ago`;
  return undefined;
}

export interface CertStatusOptions {
  registry?: string;
  offline?: boolean;
  maxAge?: number; // seconds a cached status counts as fresh; default 300
  receiptsFile?: string; // build_changed is checked when given
  roots?: TrustRoots;
  now?: Date;
  on?: string;
  gatewayKey?: string; // stet gateway (GATEWAY.md): the certificate must name this key as agent.gateway_key
  // Since 0.15 (on behalf of another agent): the certificate is a requester's, not this folder's. It must be for this
  // agent id, Stet issued (never self-declared) and hide no fields; the receipt key is not compared with this folder's.
  peer?: string;
}

/** What the kill switch said: `halt` is why the call is denied; `cert` is the certificate status when one was checked. */
export interface KillSwitch {
  halt?: string;
  reason?: "stopped" | "cert_invalid";
  /** With reason "stopped": the code of stopState, `stopped` or `stop_unreadable` (the STOP path cannot be checked). */
  code?: "stopped" | "stop_unreadable";
  /** The stops after the first one, as stopState gives them. */
  later_stops?: LaterStop[];
  later_dropped?: number;
  cert?: CertStatus;
}

/**
 * The kill switch as `stet act check` runs it (RECEIPTS.md, Kill switch): the operator stop first, then, with a
 * certificate, its status. Since 0.24 one function, so that `stet agent drill` probes the code that `act check` runs.
 */
export async function killSwitch(root: string, cert?: { ref: string; options?: CertStatusOptions }): Promise<KillSwitch> {
  const stop = stopState(root);
  if (stop) return { halt: stop.why, reason: "stopped", code: stop.code, ...(stop.later_stops ? { later_stops: stop.later_stops } : {}), ...(stop.later_dropped ? { later_dropped: stop.later_dropped } : {}) };
  if (!cert) return {};
  const s = await certStatus(root, cert.ref, cert.options);
  return s.ok ? { cert: s } : { halt: s.why, reason: "cert_invalid", cert: s };
}

/**
 * Since 0.21 (RECEIPTS.md, Status at decision time): which revocation list a decision used, and when THIS folder
 * fetched it. fetched_at is the one time the list's issuer does not control; the gateway signs it with the receipt.
 */
export interface StatusAsOf {
  source: "registry" | "cache";
  fetched_at: string;
  list_key: string;
  list_updated: string;
  list_sha256: string;
}

/**
 * Times are written as ISO UTC with Z (toISOString), whatever form the list or the cache used, so a receipt is never
 * lost to a bad status shape (review Q-002). A list whose key id or time cannot be written gives no status.
 */
export function statusAsOf(list: RevocationList | undefined, source: "registry" | "cache", fetchedAt: string): StatusAsOf | undefined {
  if (!list || typeof list.key_id !== "string" || !list.key_id || list.key_id.length > 200 || typeof list.updated !== "string") return undefined;
  const iso = (v: string) => {
    const t = Date.parse(v);
    if (Number.isNaN(t)) return undefined;
    const s = new Date(t).toISOString();
    return /^\d{4}-/.test(s) ? s : undefined; // a year past 9999 ("+010000-…") is not ISO UTC (review R-001)
  };
  const fetched = iso(fetchedAt);
  const updated = iso(list.updated);
  if (!fetched || !updated) return undefined;
  return { source, fetched_at: fetched, list_key: list.key_id, list_updated: updated, list_sha256: sha(canonical(list)) };
}

export interface CertStatus {
  ok: boolean;
  why: string;
  serial?: string;
  level?: string;
  agent?: string;
  mandate_sha256?: string; // the certificate's mandate hash (stet gateway compares it with its --mandate)
  reasons: string[];
  source: "self_declared" | "cache" | "registry" | "none";
  age_s?: number;
  status_as_of?: StatusAsOf; // since 0.21: the revocation list this decision used and when this folder fetched it
  warnings: string[];
  cert?: AgentCert; // only with `peer`: the requester's certificate (its mandate summary and receipt key)
  /** Since 0.24: how to recover, for the person who runs the folder. For the log and stderr, never for the agent. */
  operator_hint?: string;
}

// Since 0.24: only the known wrappers (disclose.ts unwrapCertificate), never any object with a `certificate` member.
// A registry entry's own serial and agent are not compared here: `bound` below checks the certificate against the
// serial or agent id that was looked up, and says which one it got instead.
const unwrap = (v: unknown) => unwrapCertificate(v, { entryFields: false });

/** Reasons that stop the agent. bad_receipts (a past call broke the mandate) is a warning here: verify reports it. */
const WARN_ONLY: Reason[] = ["bad_receipts", "self_declared", "domain_mismatch"];

/** A failure inside the status check is a deny, never an allow (fail closed). */

/**
 * The status of the agent's own certificate before an action. ok false means deny.
 * `ref`: a certificate file, a serial or an agent id (looked up in the registry).
 */
export async function certStatus(root: string, ref: string, o: CertStatusOptions = {}): Promise<CertStatus> {
  try {
    return await certStatusInner(root, ref, o);
  } catch (e) {
    return { ok: false, why: `status check failed: ${(e as Error).message}`, reasons: ["status_unchecked"], source: "none", warnings: [] };
  }
}

async function certStatusInner(root: string, ref: string, o: CertStatusOptions): Promise<CertStatus> {
  const now = o.now ?? new Date();
  const age = statusMaxAge(o.maxAge);
  const maxAge = age.seconds;
  const warnings: string[] = age.warning ? [age.warning] : [];
  const deny = (why: string, extra: Partial<CertStatus> = {}): CertStatus => ({ ok: false, why, reasons: [], source: "none", warnings, ...extra });
  let roots: TrustRoots;
  try {
    roots = o.roots ?? trustRoots();
  } catch (e) {
    return deny((e as Error).message, { reasons: ["status_unchecked"] });
  }
  const receipts = o.receiptsFile ? readFileSync(resolve(o.receiptsFile), "utf8").split("\n").filter(Boolean) : undefined;
  const byRef = !existsSync(ref) && (SERIAL_RE.test(ref) || AGENT_ID_RE.test(ref));
  if (!existsSync(ref) && !byRef) return deny(`--cert: no such file, and not a serial or agent id: ${ref}`, { reasons: ["cert_not_found"] });

  let cert: AgentCert | undefined;
  if (!byRef) {
    try {
      cert = unwrap(JSON.parse(readFileSync(ref, "utf8")));
    } catch (e) {
      return deny(`--cert: cannot read ${ref}: ${(e as Error).message}`, { reasons: ["cert_not_found"] });
    }
  }
  // Where the status comes from. Trust comes from the pinned roots, not from the location.
  let registry = o.registry ?? process.env.STET_REGISTRY;
  if (!registry && typeof cert?.status_uri === "string" && /^https:\/\/[^/]+\/.*v1\/agents\//.test(cert.status_uri)) registry = cert.status_uri.split("/v1/agents/")[0];
  registry ??= DEFAULT_REGISTRY;
  const reg = normRegistry(registry); // one spelling per registry, for the cache

  // The folder writes the receipts: the certificate must name its key, else it is someone else's certificate.
  const ownKey = () => {
    if (o.peer !== undefined) {
      if (!cert || cert.agent?.id !== o.peer) return `the requester's certificate is for ${String(cert?.agent?.id)}, not ${o.peer}`;
      if (cert.level === "self_declared") return "the requester's certificate is self-declared: anyone can make one, so it proves no mandate";
      const sd = (cert as unknown as { _sd?: unknown })._sd;
      if (Array.isArray(sd) && sd.length) return "the requester's certificate hides fields: its mandate cannot be checked";
      if (typeof cert.agent?.receipt_key !== "string") return "the requester's certificate has no receipt key";
      return undefined;
    }
    if (o.gatewayKey !== undefined) {
      if (!cert || typeof cert.agent?.gateway_key !== "string") return "the certificate names no gateway key (agent.gateway_key): stet agent init --gateway-key, then get it issued again";
      return samePublicKey(cert.agent.gateway_key, o.gatewayKey) ? undefined : "the certificate names another gateway key than this gateway's key";
    }
    const pub = join(stetDir(root), "keys", "public.pem");
    if (!existsSync(pub)) return "this folder has no signing key (run stet init)";
    if (!cert || typeof cert.agent?.receipt_key !== "string" || !samePublicKey(cert.agent.receipt_key, readFileSync(pub, "utf8"))) return "the certificate names another receipt key than this folder's key";
    return undefined;
  };
  const base = () => ({ serial: cert?.serial, level: cert?.level, agent: cert?.agent?.id, mandate_sha256: typeof cert?.mandate?.sha256 === "string" ? cert.mandate.sha256 : undefined });
  const decide = (docs: StatusDocs, source: CertStatus["source"], age_s?: number, fetchedAt?: string): CertStatus => {
    const asOf = (source === "registry" || source === "cache") && fetchedAt ? statusAsOf(docs.revoked, source, fetchedAt) : undefined;
    const at = asOf ? { status_as_of: asOf } : {};
    const wrong = ownKey();
    if (wrong) return deny(wrong, { ...base(), reasons: ["cert_mismatch"], source, age_s, ...at });
    const r = verifyCert(cert!, { roots: roots.roots, rootsSource: roots.source, issuer: docs.issuer, revoked: docs.revoked, log: docs.log, receipts, on: o.on ?? today(), now });
    warnings.push(...r.warnings.filter((w) => w !== "domain not checked"));
    const stop: string[] = r.reasons.filter((x) => !WARN_ONLY.includes(x));
    if (r.reasons.includes("bad_receipts")) warnings.push("bad_receipts: earlier calls broke the mandate; run stet agent verify --receipts");
    // Self-declared: signature, dates and key only (no registry). Others fail closed without a list and a log.
    if (cert!.level !== "self_declared" && (!docs.revoked || !docs.log)) stop.push("status_unchecked");
    const stale = cert!.level !== "self_declared" ? staleness(docs.revoked, now.getTime(), maxAge) : undefined;
    if (stale) stop.push("status_stale");
    if (stop.length) {
      const details = r.details.filter((d) => stop.some((s) => d.startsWith(`${s}:`)));
      if (stale) details.push(`status_stale: ${stale}`);
      return deny(`certificate ${cert!.serial ?? "?"}: ${stop.join(", ")}${details.length ? ` (${details.join("; ")})` : ""}`, { ...base(), reasons: stop, source, age_s, ...at });
    }
    return { ok: true, why: cert!.level === "self_declared" ? "self-declared certificate: signature and dates checked, not checked by Stet" : `certificate ${cert!.serial} is valid`, ...base(), reasons: [], source, age_s, ...at, warnings, ...(o.peer !== undefined ? { cert } : {}) };
  };

  if (cert?.level === "self_declared") return o.peer !== undefined ? deny("the requester's certificate is self-declared: anyone can make one, so it proves no mandate", { ...base(), reasons: ["cert_mismatch"] }) : decide({}, "self_declared");

  // The cache. status.json belongs to the first registry this folder used; any other registry has its own file.
  // A file that is there but cannot be used is a deny, never "no cache" (loadCache).
  const unknown = (why: string | { why: string; hint: string }) => (typeof why === "string" ? deny(why, { ...base(), reasons: ["status_unchecked"] }) : deny(why.why, { ...base(), reasons: ["status_unchecked"], operator_hint: why.hint }));
  // Never go back, for this issuer state: compare with every cache file of this folder (this registry's, a
  // mirror's, another spelling's), not only with the file of this registry address. Local files only.
  const withSeen = (start: Required<StatusDocs>): { docs: Required<StatusDocs> } | { denied: CertStatus } => {
    const seen = seenCaches(root);
    if ("bad" in seen) return { denied: unknown(seen.bad) };
    let docs = start;
    for (const [c, other] of [...(cached ? [[cached, false] as const] : []), ...seen.caches.map((x) => [x, normRegistry(x.registry) !== reg] as const)]) {
      const m = mergeWithCache(docs, c, roots.roots, now.getTime(), other);
      if ("rollback" in m) return { denied: deny(`status not trusted: ${m.rollback}`, { ...base(), reasons: ["status_rollback"], operator_hint: `if the registry is right and this folder's memory is wrong, delete ${join(stetDir(root), "cache")} (the folder then forgets what it has seen) and check again` }) };
      docs = m.docs;
    }
    return { docs };
  };
  let cachePath: string;
  if (o.peer !== undefined) cachePath = peerCachePath(root, registry);
  else {
    const main = loadCache(statusCachePath(root));
    if ("bad" in main) return unknown(badCache(statusCachePath(root), main.bad));
    cachePath = "absent" in main || normRegistry(main.cache.registry) === reg ? statusCachePath(root) : join(stetDir(root), "cache", `status-${sha(reg).slice(0, 16)}.json`);
  }
  const own = loadCache(cachePath);
  if ("bad" in own) return unknown(badCache(cachePath, own.bad));
  const cached = "cache" in own && normRegistry(own.cache.registry) === reg ? own.cache : undefined;

  // A certificate looked up by serial or agent id must be that certificate, and Stet issued (never self-declared).
  const bound = (c: AgentCert | undefined): string | undefined => {
    if (!c || typeof c !== "object") return `no certificate for ${ref}`;
    if (c.level === "self_declared") return `the registry entry for ${ref} is a self-declared certificate: a lookup by serial or agent id needs a Stet certificate`;
    if (SERIAL_RE.test(ref) && c.serial !== ref) return `the registry entry for ${ref} is the certificate ${String(c.serial)}`;
    if (AGENT_ID_RE.test(ref) && c.agent?.id !== ref) return `the registry entry for ${ref} is for ${String(c.agent?.id)}`;
    return undefined;
  };

  const fresh = cached ? (now.getTime() - Date.parse(cached.fetched_at)) / 1000 : NaN;
  const useCache = cached && fresh >= 0 && fresh <= maxAge;
  if (useCache) {
    if (byRef) {
      cert = cached!.certs?.[ref];
      const wrong = cert ? bound(cert) : undefined;
      if (wrong) return deny(wrong, { reasons: ["cert_mismatch"], source: "cache" });
    }
    if (cert) {
      // A fresh cache of this registry does not decide alone: another cache file of the same issuer state may
      // hold a newer list or log (a mirror that was read before a revocation).
      if (!cached!.issuer || !cached!.revoked || !cached!.log) return decide(cached!, "cache", Math.round(fresh), cached!.fetched_at);
      const all = withSeen({ issuer: cached!.issuer, revoked: cached!.revoked, log: cached!.log });
      if (!("denied" in all)) return decide(all.docs, "cache", Math.round(fresh), cached!.fetched_at);
      // A damaged cache file denies. A "rollback" here only says this cache is behind another local file (the
      // issuer added a key, a mirror was read later): that is no proof against the registry. Read the registry and
      // let its answer decide (it is compared with the same files below). No network: the status is not known.
      if (!all.denied.reasons.includes("status_rollback")) return all.denied;
      if (o.offline) return unknown(`offline: the cached status for ${registry} is older than another status cache of this folder`);
    } else if (o.offline) return deny(`offline: the status cache has no certificate for ${ref}`, { reasons: ["cert_not_found"] });
  } else if (o.offline) {
    return unknown(cached ? `offline: the cached status is ${Number.isNaN(fresh) ? "unreadable" : `${Math.round(fresh)} s old`}, more than --status-max-age ${maxAge}` : `offline: no cached status for ${registry} in ${cachePath}`);
  }
  if (o.offline) return unknown("offline: no status");

  // Read the registry now. Any failure: the status is unknown and the cache is too old, so deny.
  const docs: StatusDocs = {};
  const certs: Record<string, AgentCert> = { ...(cached?.certs ?? {}) };
  try {
    const json = async <T>(rel: string) => {
      const t = await readRegistryFile(registry!, rel);
      return t === undefined ? undefined : (JSON.parse(t) as T);
    };
    if (byRef) {
      let serial = ref;
      if (AGENT_ID_RE.test(ref)) {
        const index = await json<RegistryIndex>(PATHS.index);
        const s = index?.agents?.[ref];
        if (!s || !SERIAL_RE.test(s)) return deny(`${ref} is not in the registry ${registry}`, { reasons: ["cert_not_found"] });
        serial = s;
      }
      const doc = await json<unknown>(PATHS.agent(serial));
      if (!doc) return deny(`${serial} is not in the registry ${registry}`, { reasons: ["cert_not_found"] });
      cert = unwrap(doc);
      const wrong = bound(cert) ?? (AGENT_ID_RE.test(ref) && cert.serial !== serial ? `the registry index names ${serial} for ${ref}, the entry is ${String(cert.serial)}` : undefined);
      if (wrong) return deny(wrong, { reasons: ["cert_mismatch"] });
      certs[ref] = cert;
    }
    docs.issuer = await json<IssuerDoc>(PATHS.issuer);
    docs.revoked = await json<RevocationList>(PATHS.revoked);
    const logText = await readRegistryFile(registry, PATHS.log);
    docs.log = logText === undefined ? undefined : logText.split("\n").filter(Boolean);
  } catch (e) {
    return deny(`status unknown: ${(e as Error).message}; the cached status is ${Number.isNaN(fresh) ? "missing" : `${Math.round(fresh)} s old`} (max ${maxAge} s)`, { ...base(), reasons: ["status_unchecked"] });
  }
  if (!docs.issuer || !docs.revoked || !docs.log) {
    const missing = [!docs.issuer && "issuer document", !docs.revoked && "revocation list", !docs.log && "issuance log"].filter(Boolean).join(", ");
    return deny(`status unknown: no ${missing} at ${registry}`, { ...base(), reasons: ["status_unchecked"] });
  }
  // The issuer document is a container nobody signed: only what the root signed in it is compared and stored.
  if (typeof docs.issuer === "object" && typeof docs.issuer.root === "string") docs.issuer = signedOnly(docs.issuer);
  const all = withSeen(docs as Required<StatusDocs>);
  if ("denied" in all) return all.denied;
  const merged = all;
  const fetchedAt = now.toISOString();
  // Only documents that verify are stored: a failed fetch never replaces what this folder has seen, and a list
  // dated in the future never becomes the newest list seen.
  const m = merged.docs;
  const stored = verifyRevocations(m.revoked, m.issuer, roots.roots).ok && verifyLog(m.log, m.issuer, roots.roots).ok && !(Date.parse(String(m.revoked.updated)) > now.getTime() + NEXT_UPDATE_SKEW_MS);
  if (stored) writeStatusCache(root, cachePath, { v: 1, type: "stet-status-cache", registry: reg, fetched_at: fetchedAt, ...m, certs }, roots.roots, now.getTime());
  return decide(m, "registry", 0, fetchedAt);
}
