// Kill switch for `stet act check` (RECEIPTS.md, "Kill switch"): a local stop file, STET_STOP=1, and the
// status of the agent's certificate. Every unknown state denies (fail closed, as stet agent verify).
import { randomUUID } from "node:crypto";
import { closeSync, constants, existsSync, fstatSync, ftruncateSync, linkSync, lstatSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { currentBuild } from "./receipts";
import { AGENT_ID_RE, checkBuild, isLookup, verifyCert, type AgentCert, type Reason } from "./agentcert";
import { clean, command, failure, message, said, say, shellFlag, type Shown } from "./show";
import { ignoreLines, stetDir } from "./config";
import { unwrapCertificate } from "./disclose";
import { coveredLines, logHeadProblem, logKeyStops, MAX_NEXT_UPDATE_HOURS, NEXT_UPDATE_SKEW_MS, sameLine, SERIAL_RE, verifyLog, verifyRevocations, type IssuerDoc, type LogCheck, type RevocationList } from "./issuer";
import { canonical, keyFingerprint, samePublicKey, sha, verifySealed } from "./keys";
import { recall, recallAlone, remember, type Recall } from "./seen";
import { chosenRegistry, keyOnlyRevoked, namedRegistry, normRegistry, parseJson, PATHS, readRegistryFile, type RegistryIndex } from "./registry";
import { linkOnWay, LinkRefused, makeDir, openInside, readInside, readKey, writeInside } from "./safefs";
import { today } from "./spec";
import { DEFAULT_REGISTRY, trustRoots, type TrustRoots } from "./trust";
import { domainSays, keysOf, notNamed, readDomain, stetHas, stetSays, type DomainEntry } from "./domainagent";
import type { Net } from "./net";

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
/**
 * Next to .stet/agent and .stet: where a stop goes while that name is a link, and only then (who can write .stet.STOP
 * may have no right in .stet, so without a link a stop never relies on it). It stops the agent also when the link is gone.
 */
const besideStops = (root: string) => [`${dirname(stopPath(root))}.STOP`, `${stetDir(root)}.STOP`];
/** The first of them that is there. */
export const besideStop = (root: string): string | undefined => besideStops(root).find((f) => lst(f));
export const statusCachePath = (root: string) => join(stetDir(root), "cache", "status.json");
/**
 * Since 0.15: requesters' certificates have their own cache, one file per registry, so a requester from another
 * registry never replaces the agent's own status cache (or another registry's peer cache).
 */
export const peerCachePath = (root: string, registry: string) => join(stetDir(root), "cache", `peer-status-${sha(normRegistry(registry)).slice(0, 16)}.json`);

const MAX_STOP_BYTES = 1024 * 1024;
const errCode = (e: unknown) => (e as NodeJS.ErrnoException)?.code ?? "error";
/** The link at .stet or .stet/agent, if any. What is behind it is not this folder's: the link itself stops the agent (stopState). */
const stopLink = (root: string): string | undefined => {
  try {
    return linkOnWay(root, dirname(stopPath(root)));
  } catch {
    return undefined; // no permission, not a folder: readStop says so
  }
};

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
 * What stops the agent when there is no link on the way: STOP, a stop next to a link that is gone now (besideStops), or
 * a STOP under move (clearingPath). STOP is read again at the end: a reader that found no STOP before the move back and
 * nothing at the other name after it would else see neither.
 */
function readStops(root: string): { file: string; cur: ReturnType<typeof readStop> } {
  for (const file of [stopPath(root), ...besideStops(root), clearingPath(root)]) {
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
 * read: no control or invisible characters (clean, show.ts), cut at MAX_SHOWN with a mark, and in quotes with the
 * quotes in it escaped, so that it cannot look like another entry. `quote` false: for a JSON value of its own.
 */
export function shownText(v: unknown, quote = true): string {
  const s = String(v ?? "");
  const head = [...s.slice(0, 2 * MAX_SHOWN)].slice(0, MAX_SHOWN).join("");
  return clean(quote ? JSON.stringify(head) : head) + (head.length < s.length ? `… (cut, ${s.length} characters)` : "");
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
  held_by_link?: string; // the link at .stet or .stet/agent: it stops the agent too, and `file` is next to it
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
function placeStop(root: string, file: string, text: string, seen: Entry, last: boolean, keepAs?: string): boolean {
  // One name per version of STOP: of two stops that read the same version only one can make it. A name that a killed
  // stop left behind must not block for ever, so the last try has a name of its own.
  const tmp = `${file}.new-${last ? randomUUID() : seen ? `${seen.ino}-${seen.mtimeNs}` : "first"}`;
  try {
    writeInside(root, tmp, text, { exclusive: true });
  } catch (e) {
    if (errCode(e) === "EEXIST" || e instanceof LinkRefused) return false; // not ours to remove, or a link was put on the way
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
function writeInPlace(root: string, file: string, text: string): void {
  try {
    const st = lst(file);
    if (st && stopDoc(file)?.temporary !== true) return;
    const fd = openInside(root, file, st ? constants.O_WRONLY : constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL);
    try {
      if (st && fstatSync(fd, { bigint: true }).ino !== st.ino) return; // a person's stop took its place
      ftruncateSync(fd);
      writeSync(fd, text);
    } finally {
      closeSync(fd);
    }
  } catch {}
}

const STOP_TRIES = 50; // the first 10 at once, then one every 5 ms: at most about 200 ms on a busy machine

/**
 * Stop every action of this agent until `stet act resume`. A second stop keeps the first time and reason and adds its
 * own under `later`; a drill's stop is replaced. It returns only when, after its last write, STOP holds without a
 * drill (stopHolds, or this stop is in it). Else it throws. No lock: when two people stop at the same moment, each
 * reads STOP again and adds a reason that is missing.
 * A link at .stet or .stet/agent is not followed and never moved: it stops the agent, and to move it would free the
 * agent for a moment. The stop goes next to it (besideStops), where it holds also when the link is gone.
 */
export function stopAgent(root: string, reason?: string, at = new Date().toISOString()): StopResult {
  let file = stopPath(root);
  let held: string | undefined;
  const cut = reason !== undefined && reason.length > MAX_STORED_REASON;
  const own = { stopped_at: at, reason: cut ? `${reason.slice(0, MAX_STORED_REASON)}… (cut, ${reason.length} characters)` : reason };
  const isOwn = (x: unknown) => !!x && typeof x === "object" && (x as LaterStop).stopped_at === at && (x as LaterStop).reason === own.reason;
  const first = () => {
    const d = stopDoc(file);
    return { file, ...(d && !isOwn(d) ? { stopped_at: shownText(d.stopped_at, false), already_stopped: true as const } : { stopped_at: at }) };
  };
  const byLink = () => (held ? { held_by_link: held } : {});
  /** A link that came after `file` was chosen: `file` may be behind it. */
  const newLink = () => {
    const now = stopLink(root);
    return now !== undefined && now !== held;
  };
  const id = randomUUID();
  let kept: string | undefined; // where a STOP that is not a stop record went
  let failed = "";
  for (let i = 1; i <= STOP_TRIES; i++) {
    if (i > 10) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
    held = stopLink(root);
    file = held ? `${held}.STOP` : stopPath(root);
    const keepAs = `${file}.replaced-${id}`;
    const seen = lst(file);
    const d = stopDoc(file);
    const more = d && d.temporary !== true ? addLater(d, own) : undefined;
    const text = more ?? JSON.stringify({ v: 1, type: "stet-stop", ...own }, null, 2) + "\n";
    const damaged = !more && d?.temporary !== true && !!seen?.isFile() && seen.size > 0n;
    try {
      failed = "";
      makeDir(root, dirname(file));
      if (placeStop(root, file, text, seen, i === STOP_TRIES, damaged ? keepAs : undefined) && damaged) kept ??= keepAs;
    } catch (e) {
      failed = e instanceof LinkRefused ? "ELOOP" : errCode(e);
      writeInPlace(root, file, text);
    }
    try {
      if (damaged && !kept) rmSync(keepAs, { force: true }); // STOP itself still has that text
    } catch {} // a spare name that stays is no reason to refuse a stop
    if (newLink()) continue;
    const now = stopDoc(file);
    if (isOwn(now) || (now?.temporary !== true && Array.isArray(now?.later) && now.later.some(isOwn)))
      return { ...first(), ...(cut ? { reason_cut: reason.length } : {}), ...(!kept ? {} : lst(kept) ? { kept_file: kept } : { not_kept: true as const }), ...byLink() };
    if (failed && stopHolds(file) && !newLink()) break;
  }
  if (!newLink() && stopHolds(file)) return { ...first(), not_recorded: failed || "STOP changed at the same moment", ...byLink() };
  const again = say`Run ${stopCommand(root, "stop")} again, or set STET_STOP=1 for the agent, and check with stet act check`;
  const link = stopLink(root);
  if (link) throw failure(say`the agent may NOT be stopped (${failed || "the folder changed at the same moment"}): ${link} is a symbolic link, and the agent is stopped only while it is there; this stop could not be written to ${link}.STOP. ${again}`);
  throw failure(say`the agent may NOT be stopped (${failed || "STOP was deleted at the same moment"}): ${file} ${lst(file) ? "is the stop of a drill that takes it away again, or cannot be read" : "is not there"}. ${again}`);
}

/** `stet act resume` (or stop) as a person can paste it in any folder. */
export const stopCommand = (root: string, what: "resume" | "stop" = "resume") => command(`stet act ${what} ${shellFlag("root", resolve(root)) ?? "--root <the agent's folder>"}`);

export function resumeAgent(root: string): { file: string; was_stopped: boolean; also_removed?: string; removed_beside?: string[] } {
  const file = stopPath(root);
  const removed: string[] = [];
  const refuseLink = () => {
    const link = stopLink(root);
    if (!link) return;
    if (!removed.length) throw failure(say`the agent is still stopped: ${link} is a symbolic link, and stet act resume deletes nothing behind it or next to it. Look at who made it, put the real folder in its place, then run ${stopCommand(root)} again`);
    throw failure(say`${link} is a symbolic link that came while stet act resume ran. The stop is removed (${removed.join(", ")}), so the agent may be stopped only while the link is there: run ${stopCommand(root, "stop")} again if it must stay stopped. Then look at who made the link and put the real folder in its place`);
  };
  refuseLink();
  if ("absent" in readStops(root).cur) return { file, was_stopped: false };
  const clearing = clearingPath(root);
  // The moved one first: a drill that puts it back in between puts it at STOP, which goes last.
  const all = [clearing, ...besideStops(root), file];
  // Never remove a folder for the operator: what is in it is not ours to judge.
  for (const f of all) if (lst(f)?.isDirectory()) throw new Error(`${f} is a directory, not a STOP file: stet act resume does not remove folders. Look at what is in it and remove it by hand (rmdir, or rm -r); the agent stays stopped until then`);
  const beside = besideStops(root).filter((f) => lst(f));
  const also = { ...(lst(clearing) ? { also_removed: clearing } : {}), ...(beside.length ? { removed_beside: beside } : {}) };
  for (const f of all) {
    refuseLink(); // f can be behind it
    try {
      const there = lst(f);
      rmSync(f, { force: true });
      if (there) removed.push(f);
    } catch (e) {
      throw new Error(`cannot remove ${f} (${errCode(e)}): remove it by hand as its owner; the agent stays stopped until then`);
    }
  }
  // Say "resumed" only when the check now says so (a .stet/agent that is a symlink to nothing has nothing to remove).
  refuseLink();
  const after = stopState(root, "");
  if (after) throw new Error(`the agent is still stopped: ${after.why}. Repair it by hand, then check with stet act check`);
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
  const link = stopLink(root);
  const { file, cur } = link ? { file: `${link}.STOP`, cur: readStop(`${link}.STOP`) } : readStops(root);
  // The cause is the link, not a person. A stop that a person set while it was there is named too.
  const byLink = link ? say`stopped because ${link} is a symbolic link, and Stet does not use what is behind it (stop_unreadable); stet act resume cannot remove this: look at who made it and put the real folder in its place` : undefined;
  if ("absent" in cur) return byLink ? { code: "stop_unreadable", ...said("why", byLink) } : undefined;
  if ("error" in cur) return { code: "stop_unreadable", ...said("why", byLink ?? say`stopped by the operator (stop_unreadable: the STOP file ${clean(file)} cannot be checked, ${clean(cur.error)}); ${cur.byHand ? say`stet act resume cannot remove this: look at it and remove or repair it by hand` : say`a person must make it readable for this user, or run ${stopCommand(root)} as its owner`}`) };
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
  const where = clean(relative(root, file));
  const between = dropped ? `; ${more + dropped} more in between: ${more} are in ${where}, ${dropped} were dropped` : more ? `; ${more} more in between, see ${where}` : "";
  const also = later.length ? `; stopped again${later.slice(-SHOWN_LATER_STOPS).map(laterText).join(";")}${between}` : "";
  const others = link ? [] : besideStops(root).filter((f) => f !== file && lst(f)).map((f) => `; ${clean(relative(root, f))} stops it too`);
  const by = `stopped by the operator (${basename(file)} file${reason ? ` ${reason}` : ""}${also}${others.join("")})`;
  return { ...(byLink ? { code: "stop_unreadable", ...said("why", say`${byLink}; also ${by}`) } : { code: "stopped", ...said("why", say`${by}; a person must run ${stopCommand(root)} to go on`) }), ...(later.length ? (({ later: l, ...n }) => ({ later_stops: l.map(shownStop), ...n }))(capLater(later, dropped)) : {}) };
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
function loadCache(root: string, path: string): { cache: StatusCache } | { absent: true } | { bad: string; link?: string } {
  let text: string;
  try {
    const link = linkOnWay(root, path);
    if (link) return { bad: `is not used: ${link} is a symbolic link`, link };
    text = readInside(root, path).toString("utf8"); // a FIFO or a device there is an error, it never makes the check wait
  } catch (e) {
    if (e instanceof LinkRefused) return { bad: "is not a regular file, or changed while it was read" };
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
  // No issuer root (a cache from before 0.24 can have none): nothing in it can verify, so it
  // holds no memory. It counts as "no cache" and the next good answer replaces it.
  if (!c.issuer || typeof c.issuer !== "object" || typeof c.issuer.root !== "string") return { absent: true };
  return { cache: { ...c, issuer: signedOnly(c.issuer) } };
}

/** A deny for a cache file that cannot be used. How to recover is for the operator (operator_hint), not for the agent. */
const badCache = (path: string, { bad, link }: { bad: string; link?: string }): { why: string; hint: string } => ({
  why: `status unknown: the status cache ${path} ${bad}, so what this folder has seen before is not known`,
  hint: link ? `${link} is a symbolic link: look at who made it, remove the link (not what it leads to), put back what was there and check again` : `look at ${path}; to start again without that memory, delete it and check again`,
});

/**
 * Store the cache in one step (temp file, then rename), so no reader sees half a file. What is on disk is merged
 * in first: a process that fetched earlier and writes later never lowers the newest list and log seen.
 * Exported for tests.
 */
export function writeStatusCache(root: string, p: string, c: StatusCache, roots: string[], nowMs: number) {
  const cur = loadCache(root, p);
  if ("bad" in cur) return; // not ours to replace: the next check denies and names the file
  ignoreLines(root, ["cache/"]);
  makeDir(root, dirname(p));
  let out = c;
  if ("cache" in cur && c.issuer && c.revoked && c.log) {
    const m = mergeWithCache({ issuer: c.issuer, revoked: c.revoked, log: c.log }, cur.cache, roots, nowMs);
    if ("rollback" in m) return; // the file holds something newer that does not fit: keep it
    out = { ...c, ...m.docs, certs: { ...(normRegistry(cur.cache.registry) === normRegistry(c.registry) ? cur.cache.certs : {}), ...c.certs } };
  }
  const tmp = `${p}.${process.pid}.${Math.random().toString(36).slice(2, 10)}.tmp`;
  try {
    writeInside(root, tmp, JSON.stringify(out) + "\n", { exclusive: true });
    renameSync(tmp, p);
  } catch (e) {
    rmSync(tmp, { force: true });
    throw e;
  }
}

/** status.json and every status-<16 hex>.json in the folder's cache (the own registry's and any other's): what this folder has seen. */
export function seenCaches(root: string): { caches: StatusCache[] } | { bad: { why: string; hint: string } } {
  const dir = join(stetDir(root), "cache");
  let names: string[];
  try {
    // Only the names Stet writes: a stray file in the folder (a copy, notes) is nobody's memory.
    names = readdirSync(dir).filter((f) => /^status(-[0-9a-f]{16})?\.json$/.test(f)).sort();
  } catch (e) {
    return errCode(e) === "ENOENT" ? { caches: [] } : { bad: badCache(dir, { bad: `cannot be listed (${errCode(e)})` }) };
  }
  const caches: StatusCache[] = [];
  for (const f of names) {
    const c = loadCache(root, join(dir, f));
    if ("bad" in c) return { bad: badCache(join(dir, f), c) };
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
  if (otherRegistry && !(Array.isArray(cached.log) && cached.log.length > 0 && sameLine(cached.log[0], fetched.log[0]))) return { docs: fetched };
  const lostKeys = [...ids(ci.keys, "key_id")].filter((k) => !ids(fi.keys, "key_id").has(k));
  const lostRevs = [...ids(ci.revoked_keys, "key_id")].filter((k) => !ids(fi.revoked_keys, "key_id").has(k));
  if (lostKeys.length || lostRevs.length) return { rollback: `the registry's issuer document lacks ${[...lostKeys.map((k) => `key ${k}`), ...lostRevs.map((k) => `the revocation of key ${k}`)].join(", ")} that this folder has seen before (possible rollback)` };
  const out = { ...fetched };
  // A cached list dated in the future (a cache written before 0.24) is not "newer": it is ignored, not kept.
  const cachedAt = cached.revoked ? Date.parse(String(cached.revoked.updated)) : NaN;
  if (cached.revoked && !(cachedAt > nowMs + NEXT_UPDATE_SKEW_MS) && verifyRevocations(cached.revoked, ci, roots, logKeyStops(cached.log, ci, roots)).ok && !(cachedAt <= Date.parse(String(fetched.revoked.updated)))) {
    if (!verifyRevocations(cached.revoked, fi, roots, logKeyStops(fetched.log, fi, roots)).ok) return { rollback: `the registry serves a revocation list from ${fetched.revoked.updated}, older than the one seen before (${cached.revoked.updated}) (possible rollback)` };
    out.revoked = cached.revoked;
  }
  if (Array.isArray(cached.log) && cached.log.length && verifyLog(cached.log, ci, roots, undefined, cached.revoked).ok) {
    // Only what the cached list vouches for: a line that anybody with a key added behind it never locks this folder.
    const c = cached.log.slice(0, coveredLines(cached.revoked, cached.log));
    const f = fetched.log;
    const extends_ = f.length >= c.length && c.every((l, i) => sameLine(f[i], l));
    const prefix = f.length < c.length && f.every((l, i) => sameLine(c[i], l));
    if (!extends_) {
      if (!prefix) return { rollback: "the registry log differs from the log seen before (possible rollback)" };
      if (!verifyLog(c, fi, roots, undefined, out.revoked).ok) return { rollback: `the registry log has ${f.length} lines, ${c.length} were seen before (possible rollback)` };
      out.log = c;
    }
  }
  return { docs: out };
}

export { NEXT_UPDATE_SKEW_MS, normRegistry };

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

/** The longest that one status may take, over all files of the registry. Every action of the agent waits for it. */
export const STATUS_TOTAL_MS = 12_000;

export interface CertStatusOptions {
  registry?: string;
  offline?: boolean;
  maxAge?: number; // seconds a cached status counts as fresh; default 300
  receiptsFile?: string; // build_changed is checked when given
  roots?: TrustRoots;
  now?: Date;
  on?: string;
  /** Since 0.24: all reads of the registry together end at this time of performance.now(). Default: STATUS_TOTAL_MS from now. */
  until?: number;
  /**
   * Since 0.24 (--allow-self-declared): a self-declared certificate counts. Without it such a certificate denies:
   * whoever can write the file could swap a revoked Stet certificate for one of the agent's own making.
   */
  allowSelfDeclared?: boolean;
  /**
   * Since 0.29 (--accept domain-confirmed): a self-declared certificate counts only while its own domain names it with
   * its key, and only when the registry does not know the agent (domainagent.ts): a revoked Stet certificate cannot be
   * swapped for one of the agent's own making. Stronger than allowSelfDeclared, which it replaces: the company stops the
   * agent when it takes the entry out. Kept only in memory: a file in the folder could be forged.
   */
  acceptDomain?: boolean;
  net?: Net; // tests
  gatewayKey?: string; // stet gateway (GATEWAY.md): the certificate must name this key as agent.gateway_key
  // Since 0.15 (on behalf of another agent): the certificate is a requester's, not this folder's. It must be for this
  // agent id, Stet issued (never self-declared) and hide no fields; the receipt key is not compared with this folder's.
  peer?: string;
  // Since 0.30, with peer (peercheck.ts): the other agent is a counterpart, such as a seller. Nothing is asked of its
  // mandate, so a certificate that hides fields counts too.
  counterpart?: true;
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
  if (stop) return { ...said("halt", message(stop.why, stop)), reason: "stopped", code: stop.code, ...(stop.later_stops ? { later_stops: stop.later_stops } : {}), ...(stop.later_dropped ? { later_dropped: stop.later_dropped } : {}) };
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

/** A --cert value as given to certStatus: a serial or agent id as it is, a file as an absolute path. */
export const certArg = (ref: string): string => (!isLookup(ref) && existsSync(ref) ? resolve(ref) : ref);

/** Reasons that stop the agent. bad_receipts (a past call broke the mandate) is a warning here: verify reports it. */
const WARN_ONLY: Reason[] = ["bad_receipts", "receipts_unchecked", "self_declared", "domain_mismatch"];

/** These say that nobody could tell the status now, not that it is bad. */
export const UNKNOWN_STATUS = ["status_unchecked", "status_stale"];

/**
 * A revocation and a renewal are final: when the status is not known now, what this folder's cache or this machine saw
 * of the certificate before still counts, however old it is (since 0.24). Why the certificate ended, or undefined.
 */
function endedBefore(root: string, cert: AgentCert, o: CertStatusOptions): { reason: "revoked" | "superseded" | "untrusted_issuer"; why: string } | undefined {
  const roots = (o.roots ?? trustRoots()).roots;
  const now = o.now ?? new Date();
  const registry = chosenRegistry(o.registry);
  const reg = normRegistry(registry);
  const seen = seenCaches(root);
  const peer = o.peer === undefined ? undefined : loadCache(root, peerCachePath(root, registry));
  for (const c of [...(peer && "cache" in peer ? [peer.cache] : []), ...("caches" in seen ? seen.caches : [])]) {
    // As in withSeen: what another address served never counts against the pinned registry.
    if (!c.issuer || (normRegistry(c.registry) !== reg && reg === normRegistry(DEFAULT_REGISTRY))) continue;
    const r = verifyCert(cert, { roots, issuer: c.issuer, revoked: c.revoked, log: c.log, on: o.on ?? today(), now });
    if (r.reasons.includes("bad_format")) return undefined;
    const key = keyOnlyRevoked(cert, c.issuer, roots, logKeyStops(c.log, c.issuer, roots));
    if (key) return { reason: "untrusted_issuer", why: `the root revoked the key ${key} that signed it; seen at ${c.registry}` };
    if (r.reasons.includes("bad_signature") || r.reasons.includes("untrusted_issuer")) continue; // another issuer state with the same serial
    const reason = (["revoked", "superseded"] as const).find((x) => r.reasons.includes(x));
    if (reason) return { reason, why: `${r.details.find((d) => d.startsWith(`${reason}: `))?.slice(reason.length + 2) ?? ""}; seen at ${c.registry}` };
  }
  const mem = recallAlone(registry, roots, now);
  if (!mem.seen) return undefined;
  const stops = logKeyStops([], mem.issuer, roots, mem.seen.keyLines);
  if (stops.has(cert.issuer.key_id)) return { reason: "untrusted_issuer", why: `the root revoked the key ${cert.issuer.key_id}, which it names; seen at ${reg}` }; // the memory has no key to check the signature with
  const r = mem.seen.revoked(cert.serial, cert.issuer.key_id, (id) => stops.has(id));
  return r && { reason: "revoked", why: r.why };
}

interface DomainNow {
  entries: DomainEntry[];
  known?: string; // Stet has a certificate for this agent or this key: the text that says so
  at: number; // performance.now() and Date.now() at the start of the reading: one of them can stand still while a machine sleeps
  clock: number;
}
/** What this process read about an agent at the registry and at its domain. For the gateway, which asks at each call: a removed entry counts after maxAge at the latest. */
const domains = new Map<string, DomainNow>();
const newest = new Map<string, number>(); // the last reading that started: a slow older one must not bring back what it saw
let readings = 0;
const ageOf = (x: DomainNow) => Math.max(performance.now() - x.at, Math.abs(Date.now() - x.clock)) / 1000;
async function domainNow(agent: string, keys: string[], domain: string, registry: string, maxAge: number, left: () => number, net?: Net): Promise<DomainNow> {
  const key = `${normRegistry(registry)} ${agent} ${keys.join(" ")}`;
  const had = domains.get(key);
  if (had && maxAge > 0 && ageOf(had) <= maxAge) return had;
  domains.delete(key); // a reading that fails now must not leave the old one for the next call
  const mine = ++readings;
  newest.set(key, mine);
  const start = { at: performance.now(), clock: Date.now() };
  const ms = () => Math.max(1, Math.min(left(), 8000));
  const known = stetSays(await stetHas(domain, (rel) => readRegistryFile(registry, rel, ms())), agent, keys);
  const got: DomainNow = { ...start, ...(known ? { known, entries: [] } : { entries: await readDomain(domain, { net, timeoutMs: ms() }) }) };
  if (newest.get(key) === mine) domains.set(key, got);
  return got;
}

/** A failure inside the status check is a deny, never an allow (fail closed). */

/**
 * The status of the agent's own certificate before an action. ok false means deny.
 * `ref`: a certificate file, a serial or an agent id (looked up in the registry).
 */
export async function certStatus(root: string, ref: string, o: CertStatusOptions = {}): Promise<CertStatus> {
  const at: { cert?: AgentCert } = {};
  let s: CertStatus;
  try {
    s = await certStatusInner(root, ref, o, at);
  } catch (e) {
    s = { ok: false, why: `status check failed: ${(e as Error).message}`, reasons: ["status_unchecked"], source: "none", warnings: [] };
  }
  if (s.ok || !at.cert || at.cert.level === "self_declared" || !s.reasons.length || !s.reasons.every((r) => UNKNOWN_STATUS.includes(r))) return s;
  try {
    const was = endedBefore(root, at.cert, o);
    return was ? { ...s, serial: at.cert.serial, why: `certificate ${at.cert.serial}: ${was.reason} (${was.why}). This was seen before and is final; now: ${s.why}`, reasons: [was.reason, ...s.reasons] } : s;
  } catch {
    return s; // it is a deny already
  }
}

/**
 * Since 0.31: does this folder run another build than its certificate names? The same rule as for receipts (checkBuild),
 * for the receipt that would be written now: so the first call after the change is stopped, not only found later. A
 * folder that names no build is not stopped: nothing says that it changed. Why it is another build, or undefined.
 */
function buildNow(root: string, cert: AgentCert, now: Date): string | undefined {
  if (!cert.agent?.build) return undefined;
  // Under the certificate's mandate: a renewal that is prepared (stet agent init writes the new mandate's hash) changes
  // no running agent. That the mandate in use is the certificate's is a check of its own (mandate_changed).
  const b = currentBuild(root, typeof cert.mandate?.sha256 === "string" ? cert.mandate.sha256 : undefined);
  if (b.build_error !== undefined) return `the build of this folder could not be computed (${b.build_error}): run stet agent build`;
  if (b.build_material_sha256 === undefined) return undefined;
  // Never before the certificate: with a clock that is behind, the rule would see no receipt to compare.
  const ts = new Date(Math.max(now.getTime(), Date.parse(cert.issued) || 0)).toISOString();
  const { reasons } = checkBuild(cert, [JSON.stringify({ id: "now", ts, agent: cert.agent.id, ...b })]);
  return reasons.length ? "the model, a tool, an MCP server or a prompt that counts is another one than in the certificate: stet agent diff shows it. Get a new certificate for this build, or go back to the old one. While a new certificate is on order, STET_BUILD can name the build that still runs" : undefined;
}

async function certStatusInner(root: string, ref: string, o: CertStatusOptions, at: { cert?: AgentCert }): Promise<CertStatus> {
  const now = o.now ?? new Date();
  const until = o.until ?? performance.now() + STATUS_TOTAL_MS;
  const age = statusMaxAge(o.maxAge);
  const maxAge = age.seconds;
  const warnings: string[] = age.warning ? [age.warning] : [];
  let registryHint: string | undefined;
  const deny = (why: string, extra: Partial<CertStatus> = {}): CertStatus => ({ ok: false, why, reasons: [], source: "none", warnings, ...extra, ...(extra.operator_hint || registryHint ? { operator_hint: extra.operator_hint ?? registryHint } : {}) });
  let roots: TrustRoots;
  try {
    roots = o.roots ?? trustRoots();
  } catch (e) {
    return deny((e as Error).message, { reasons: ["status_unchecked"] });
  }
  const receipts = o.receiptsFile ? readFileSync(resolve(o.receiptsFile), "utf8").split("\n").filter(Boolean) : undefined;
  const byRef = isLookup(ref);
  if (!byRef && !existsSync(ref)) return deny(`--cert: no such file, and not a serial or agent id: ${ref}`, { reasons: ["cert_not_found"] });

  let cert: AgentCert | undefined;
  if (!byRef) {
    try {
      at.cert = cert = unwrap(parseJson(readFileSync(ref, "utf8"), "it"));
    } catch (e) {
      return deny(`--cert: cannot read ${ref}: ${(e as Error).message}`, { reasons: ["cert_not_found"] });
    }
  }
  // Where the status comes from: the operator's choice, never the certificate's own status_uri (since 0.24).
  const registry = chosenRegistry(o.registry);
  const reg = normRegistry(registry); // one spelling per registry, for the cache
  // An operator with a registry of its own, which only the certificate named until 0.23, must choose it now. Not for
  // a requester's certificate: what a stranger's file names is no advice.
  const named = o.peer === undefined && !o.registry && !process.env.STET_REGISTRY ? namedRegistry(cert?.status_uri) : undefined;
  if (named && normRegistry(named) !== reg) registryHint = `the certificate names the registry ${named}. Since 0.24 only a registry that you choose is read (now: ${registry}). If this is your registry, add --registry ${named} or set STET_REGISTRY=${named}`;

  // The folder writes the receipts: the certificate must name its key, else it is someone else's certificate.
  const ownKey = () => {
    if (o.peer !== undefined) {
      const its = o.counterpart ? "the certificate" : "the requester's certificate";
      if (!cert || cert.agent?.id !== o.peer) return `${its} is for ${String(cert?.agent?.id)}, not ${o.peer}`;
      if (cert.level === "self_declared") return `${its} is self-declared: anyone can make one, so it proves ${o.counterpart ? "nothing" : "no mandate"}`;
      if (o.counterpart) return undefined;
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
    if (!cert || typeof cert.agent?.receipt_key !== "string" || !samePublicKey(cert.agent.receipt_key, readKey(pub))) return "the certificate names another receipt key than this folder's key";
    return undefined;
  };
  const base = () => ({ serial: cert?.serial, level: cert?.level, agent: cert?.agent?.id, mandate_sha256: typeof cert?.mandate?.sha256 === "string" ? cert.mandate.sha256 : undefined });
  // What this machine saw at this registry (seen.ts), also from another folder or before .stet/cache was deleted.
  // `stop` ends the check; a remembered revocation counts in decide; an older copy alone is a warning.
  const compared = (docs: StatusDocs, at: Partial<CertStatus>, cachedAt?: string): { mem: Recall; stop?: CertStatus } => {
    const mem = recall(registry, docs, now, () => verifyLog(docs.log ?? [], docs.issuer, roots.roots, undefined, docs.revoked).ok, true, cachedAt);
    if (mem.bad) return { mem, stop: deny("status unknown: this machine's memory of the registry cannot be used", { ...base(), ...at, reasons: ["status_unchecked"], ...said("operator_hint", mem.bad) }) };
    if (mem.fork) return { mem, stop: deny("status not trusted: the registry log differs from the log this machine saw before (possible rollback)", { ...base(), ...at, reasons: ["status_rollback"], ...said("operator_hint", mem.fork) }) };
    if (mem.older) warnings.push(`status_rollback: ${mem.older}`);
    return { mem };
  };
  const decide = (docs: StatusDocs, source: CertStatus["source"], age_s?: number, fetchedAt?: string): CertStatus => {
    const asOf = (source === "registry" || source === "cache") && fetchedAt ? statusAsOf(docs.revoked, source, fetchedAt) : undefined;
    const at = asOf ? { status_as_of: asOf } : {};
    const wrong = ownKey();
    if (wrong) return deny(wrong, { ...base(), reasons: ["cert_mismatch"], source, age_s, ...at });
    const { mem, stop: halt } = cert!.level === "self_declared" ? { mem: {} as Recall, stop: undefined } : compared(docs, { source, age_s, ...at }, source === "cache" ? fetchedAt : undefined);
    if (halt) return halt;
    const r = verifyCert(cert!, { seen: mem.seen, roots: roots.roots, rootsSource: roots.source, issuer: docs.issuer, revoked: docs.revoked, log: docs.log, receipts, on: o.on ?? today(), now });
    warnings.push(...r.warnings.filter((w) => w !== "domain not checked"));
    const stop: string[] = r.reasons.filter((x) => !WARN_ONLY.includes(x));
    if (r.reasons.includes("receipts_unchecked")) warnings.push("receipts_unchecked: calls for another agent were not checked, because its certificate is missing; run stet agent verify --receipts --for-cert <its certificate>");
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
    const other = o.peer === undefined ? buildNow(root, cert!, now) : undefined;
    if (other) return deny(`certificate ${cert!.serial ?? "?"}: build_changed (${other})`, { ...base(), reasons: ["build_changed"], source, age_s, ...at });
    return { ok: true, why: cert!.level === "self_declared" ? "self-declared certificate: signature and dates checked, not checked by Stet" : `certificate ${cert!.serial} is valid`, ...base(), reasons: [], source, age_s, ...at, warnings, ...(o.peer !== undefined ? { cert } : {}) };
  };

  // First the certificate itself (key, signature, dates), then the domain: a file that does not hold asks no website.
  const domainDecides = async (own: CertStatus): Promise<CertStatus> => {
    if (!own.ok) return own;
    const domain = cert!.operator.domain;
    if (o.offline) return deny(`offline: nobody can ask ${domain} if it still names this agent`, { ...base(), reasons: ["status_unchecked"], source: "self_declared" });
    let got: DomainNow;
    try {
      got = await domainNow(cert!.agent.id, keysOf(cert!.agent), domain, registry, maxAge, () => until - performance.now(), o.net);
    } catch (e) {
      return deny(`status unknown: the registry or the domain could not be asked: ${(e as Error).message}`, { ...base(), reasons: ["status_unchecked"], source: "self_declared" });
    }
    if (got.known) return deny(got.known, { ...base(), reasons: ["self_declared"], source: "self_declared" });
    const why = notNamed(got.entries, cert!);
    if (why) return deny(why, { ...base(), reasons: ["domain_mismatch"], source: "self_declared" });
    return { ...own, why: domainSays(domain), age_s: Math.round(ageOf(got)) };
  };
  if (cert?.level === "self_declared") return o.peer !== undefined ? deny(ownKey()!, { ...base(), reasons: ["cert_mismatch"] }) : o.acceptDomain ? domainDecides(decide({}, "self_declared")) : o.allowSelfDeclared ? decide({}, "self_declared") : deny("the certificate is self-declared: the agent signed it itself, and nobody can revoke it", { ...base(), reasons: ["self_declared"], source: "self_declared", operator_hint: `if this agent has no Stet certificate and must run with a self-declared one, add --allow-self-declared, or set STET_ALLOW_SELF_DECLARED=1 (needed since 0.24)` });

  // The cache. status.json belongs to the first registry this folder used; any other registry has its own file.
  // A file that is there but cannot be used is a deny, never "no cache" (loadCache).
  const unknown = (why: string | { why: string; hint: string }) => (typeof why === "string" ? deny(why, { ...base(), reasons: ["status_unchecked"] }) : deny(why.why, { ...base(), reasons: ["status_unchecked"], operator_hint: why.hint }));
  // Never go back, for this issuer state: compare with every cache file of this folder (this registry's, a
  // mirror's, another spelling's), not only with the file of this registry address. Local files only.
  // `own`: without what another address served, for the memory of this one (seen.ts).
  const withSeen = (start: Required<StatusDocs>): { docs: Required<StatusDocs>; own: Required<StatusDocs> } | { denied: CertStatus } => {
    const seen = seenCaches(root);
    if ("bad" in seen) return { denied: unknown(seen.bad) };
    let docs = start;
    let own = start;
    for (const [c, other] of [...(cached ? [[cached, false] as const] : []), ...seen.caches.map((x) => [x, normRegistry(x.registry) !== reg] as const)]) {
      // Since 0.24 what another address served never counts against the pinned registry: a registry that was chosen
      // once by mistake can go on with a copied log. (The reverse holds: seen.ts.)
      if (other && reg === normRegistry(DEFAULT_REGISTRY)) continue;
      const m = mergeWithCache(docs, c, roots.roots, now.getTime(), other);
      if ("rollback" in m) return { denied: deny(`status not trusted: ${m.rollback}`, { ...base(), reasons: ["status_rollback"], operator_hint: `if the registry is right and this folder's memory is wrong, delete ${join(stetDir(root), "cache")} (the folder then forgets what it has seen) and check again` }) };
      docs = m.docs;
      if (c === cached) own = docs;
    }
    return { docs, own };
  };
  let cachePath: string;
  if (o.peer !== undefined) cachePath = peerCachePath(root, registry);
  else {
    const main = loadCache(root, statusCachePath(root));
    if ("bad" in main) return unknown(badCache(statusCachePath(root), main));
    cachePath = "absent" in main || normRegistry(main.cache.registry) === reg ? statusCachePath(root) : join(stetDir(root), "cache", `status-${sha(reg).slice(0, 16)}.json`);
  }
  const own = loadCache(root, cachePath);
  if ("bad" in own) return unknown(badCache(cachePath, own));
  const cached = "cache" in own && normRegistry(own.cache.registry) === reg ? own.cache : undefined;

  // A certificate looked up by serial or agent id must be that certificate, and Stet issued (never self-declared).
  const bound = (c: AgentCert | undefined): string | undefined => {
    if (!c || typeof c !== "object") return `no certificate for ${ref}`;
    if (c.level === "self_declared") return `the registry entry for ${ref} is a self-declared certificate: a lookup by serial or agent id needs a Stet certificate`;
    if (SERIAL_RE.test(ref) && c.serial !== ref) return `the registry entry for ${ref} is the certificate ${String(c.serial)}`;
    if (AGENT_ID_RE.test(ref) && c.agent?.id !== ref) return `the registry entry for ${ref} is for ${String(c.agent?.id)}`;
    return undefined;
  };

  if ((SERIAL_RE.test(ref) || (o.peer !== undefined && AGENT_ID_RE.test(ref))) && cached?.certs?.[ref] && !bound(cached.certs[ref])) at.cert = cached.certs[ref]; // for endedBefore

  // What a fresh cache says of a certificate that its log does not have: it can be older than the certificate.
  let notYet: CertStatus | undefined;
  let endedSerial: string | undefined; // since 0.30: only the index is read again, unless it names another certificate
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
      if (!("denied" in all)) {
        const said = warnings.length;
        const r = decide(all.docs, "cache", Math.round(fresh), cached!.fetched_at);
        // A new or renewed certificate, perhaps by a new key: ask the registry once instead of a deny until the cache is old (since 0.24).
        const unknownKey = r.reasons.includes("untrusted_issuer") ? ["untrusted_issuer", "bad_signature"] : []; // a wrong signature of a known key stays one
        const unseen = r.reasons.includes("not_in_log") && r.reasons.every((x) => ["not_in_log", ...unknownKey].includes(x)) && !all.docs.log.some((l) => l.includes(JSON.stringify(cert!.serial)));
        // Since 0.30: the certificate that this cache has for another agent ended. The agent can have a new one, and only
        // the registry's index names it. A refetch for one agent keeps the certificates of the others, so without this
        // question an agent with a renewed certificate could stay denied for ever.
        const ended = o.peer !== undefined && AGENT_ID_RE.test(ref) && r.reasons.some((x) => ["superseded", "revoked", "expired"].includes(x));
        if (o.offline || !(unseen || ended)) return r;
        if (!unseen) endedSerial = cert.serial;
        notYet = { ...r, warnings: [...warnings] };
        warnings.length = said;
      }
      // A damaged cache file denies. A "rollback" here only says this cache is behind another local file (the
      // issuer added a key, a mirror was read later): that is no proof against the registry. Read the registry and
      // let its answer decide (it is compared with the same files below). No network: the status is not known.
      else if (!all.denied.reasons.includes("status_rollback")) return all.denied;
      if (o.offline) return unknown(`offline: the cached status for ${registry} is older than another status cache of this folder`);
    } else if (o.offline) return deny(`offline: the status cache has no certificate for ${ref}`, { reasons: ["cert_not_found"] });
  } else if (o.offline) {
    return unknown(cached ? `offline: the cached status is ${Number.isNaN(fresh) ? "unreadable" : `${Math.round(fresh)} s old`}, more than --status-max-age ${maxAge}` : `offline: no cached status for ${registry} in ${cachePath}`);
  }
  if (o.offline) return unknown("offline: no status");

  // Read the registry now. Any failure: the status is unknown and the cache is too old, so deny.
  const failed = (why: string, inCache: string) => (notYet ? { ...notYet, why: `${notYet.why}. The cached status is ${Math.round(fresh)} s old, and the registry could not be asked again: ${why}` } : deny(`status unknown: ${why}${inCache}`, { ...base(), reasons: ["status_unchecked"] }));
  const docs: StatusDocs = {};
  const certs: Record<string, AgentCert> = { ...(cached?.certs ?? {}) };
  try {
    const read = (rel: string) => {
      const left = until - performance.now();
      if (left <= 0) throw new Error(`the registry ${registry} was too slow: all files together may take ${STATUS_TOTAL_MS / 1000} s`);
      return readRegistryFile(registry, rel, Math.min(left, 10_000));
    };
    const json = async <T>(rel: string) => {
      const t = await read(rel);
      return t === undefined ? undefined : parseJson<T>(t, `${registry}/${rel}`);
    };
    if (byRef) {
      let serial = ref;
      if (AGENT_ID_RE.test(ref)) {
        const index = await json<RegistryIndex>(PATHS.index);
        const s = index?.agents?.[ref];
        if (notYet && endedSerial !== undefined && (!s || s === endedSerial)) return notYet;
        if (!s || !SERIAL_RE.test(s)) return deny(`${ref} is not in the registry ${registry}`, { reasons: ["cert_not_found"] });
        serial = s;
      }
      const doc = await json<unknown>(PATHS.agent(serial));
      if (!doc) return deny(`${serial} is not in the registry ${registry}`, { reasons: ["cert_not_found"] });
      cert = unwrap(doc);
      const wrong = bound(cert) ?? (AGENT_ID_RE.test(ref) && cert.serial !== serial ? `the registry index names ${serial} for ${ref}, the entry is ${String(cert.serial)}` : undefined);
      if (wrong) return deny(wrong, { reasons: ["cert_mismatch"] });
      certs[ref] = cert;
      if (o.peer !== undefined) at.cert = cert; // for endedBefore: not the one of the cache any more
    }
    docs.issuer = await json<IssuerDoc>(PATHS.issuer);
    docs.revoked = await json<RevocationList>(PATHS.revoked);
    const logText = await read(PATHS.log);
    docs.log = logText === undefined ? undefined : logText.split("\n").filter(Boolean);
  } catch (e) {
    return failed((e as Error).message, `; the cached status is ${Number.isNaN(fresh) ? "missing" : `${Math.round(fresh)} s old`} (max ${maxAge} s)`);
  }
  if (!docs.issuer || !docs.revoked || !docs.log) {
    const missing = [!docs.issuer && "issuer document", !docs.revoked && "revocation list", !docs.log && "issuance log"].filter(Boolean).join(", ");
    return failed(`no ${missing} at ${registry}`, "");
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
  const log = verifyLog(m.log, m.issuer, roots.roots, undefined, m.revoked);
  const holds = (d: Required<StatusDocs>, l: LogCheck) => l.ok && verifyRevocations(d.revoked, d.issuer, roots.roots, l.stops).ok && logHeadProblem(d.revoked, d.log) === undefined;
  const verified = holds(m, log);
  const stored = verified && !(Date.parse(String(m.revoked.updated)) > now.getTime() + NEXT_UPDATE_SKEW_MS);
  if (stored) writeStatusCache(root, cachePath, { v: 1, type: "stet-status-cache", registry: reg, fetched_at: fetchedAt, ...m, certs }, roots.roots, now.getTime());
  const result = decide(m, "registry", 0, fetchedAt);
  // After the comparison: what is new now is remembered for the next check, in any folder of this user.
  const mine = merged.own;
  const mineLog = mine.log === m.log && mine.issuer === m.issuer ? log : verifyLog(mine.log, mine.issuer, roots.roots, undefined, mine.revoked);
  const lost = holds(mine, mineLog) ? remember(registry, mine, mineLog, now, 300) : undefined;
  if (lost) warnings.push(`registry memory not kept: ${lost}`);
  return result;
}
