import { createHash, createPublicKey, generateKeyPairSync, randomUUID, type Hash, type KeyObject } from "node:crypto";
import type { Approval } from "./approval";
import type { OnBehalfRequest } from "./onbehalf";
import { canonical, privateKeyFromPem, sha, signWith, verifyWith, type AlgOpts, type SigningKey } from "./keys";
import { hardwarePath, loadHardwareSigner, readHardwareKeyFile } from "./hwkeys";
import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { join, resolve } from "node:path";
import { advanceHead, readHead } from "./anchor";
import { loadConfig, stetDir } from "./config";
import { withStateLock } from "./issuer";
import { factValidity } from "./validity";
import type { FactFile } from "./scan";
import { BuildError, buildManifest, buildPath, loadBuildInput, mandateHash, manifestProblems, type BuildManifest } from "./build";

export interface FactRef {
  file: string;
  sha256: string;
  valid: boolean;
  reason?: string;
  expires?: string;
  checked_by?: string;
}

/**
 * Since 0.24, kind act: the record of one kill-switch drill (GATEWAY.md, Kill-switch drill). Written by
 * `stet agent drill` only, on a receipt with outcome blocked (the probe never runs a tool).
 */
export interface DrillRecord {
  mode: "local_stop" | "revocation";
  started_at: string;
  ended_at: string;
  result: "pass" | "fail";
  reasons: string[]; // reason codes: why it failed, and notes like stop_already_active
  probes: { before?: string; stopped?: string; after?: string; status?: string }; // the reason code of each probe
  time_to_deny_ms?: number; // local_stop: from writing the STOP file to the first denied probe
  restored?: boolean; // local_stop: the stop is cleared and the earlier decision is back
  by?: string; // who ran it, as given with --by (a claim; the signature names the key)
  revocation?: {
    expect: "good" | "revoked";
    max_age_s: number; // --status-max-age: how long this folder uses its copy of the list
    list_updated?: string;
    next_update?: string;
    list_age_s?: number; // now minus list_updated
    fetch_age_s?: number; // age of this folder's copy of the list
    serial?: string;
    revoked_at?: string;
    revocation_age_s?: number; // now minus revoked_at: how long after the revocation this folder denied
  };
}

export interface Receipt {
  v: 1;
  id: string;
  ts: string;
  kind: "read" | "attest" | "sign" | "deal" | "act";
  agent: string;
  tool: string;
  query?: string;
  facts: FactRef[];
  mandate?: string; // id or URI of the permission the agent acted under (VISION.md level 4)
  mandate_sha256?: string; // hash of the mandate document, when it is a local file
  deal_sha256?: string; // kind "deal": the stet-deal it offers, accepts or cancels (DEALS.md)
  build_sha256?: string; // the agent build this receipt was made with (AGENT-CERT.md, Build fingerprint)
  build_material_sha256?: string;
  build_prompts_sha256?: string;
  build_error?: string; // agent.build is set but could not be computed (BuildError code)
  // kind "act" (RECEIPTS.md, Actions): one tool call, hashes only
  action?: string;
  amount?: string;
  currency?: string;
  args_sha256?: string;
  result_sha256?: string;
  outcome?: "ok" | "error" | "blocked" | "unknown";
  decision?: "allow" | "ask" | "deny";
  approved_by?: string;
  started_at?: string; // since 0.13, kind act: when the call started (the check time)
  approval?: Approval; // since 0.13: the signed approval for an ask (RECEIPTS.md, Signed approvals)
  args_checked?: string[]; // since 0.15, kind act: the mandate's argument rules that passed (names), RECEIPTS.md
  args_rules_sha256?: string; // since 0.15, kind act: sha256 of the action's arg_rules as written in the mandate
  checked_by?: "gateway"; // since 0.13, kind act: checked by stet gateway, signed with agent.gateway_key (GATEWAY.md)
  on_behalf_of?: string; // since 0.15, kind act: the agent the call was made for (RECEIPTS.md, On behalf of another agent)
  on_behalf_request?: OnBehalfRequest; // since 0.15: the requester's signed request for this call, when it signed one
  status?: { source: "registry" | "cache"; fetched_at: string; list_key: string; list_updated: string; list_sha256: string }; // since 0.21, kind act: the revocation list the decision used (RECEIPTS.md, Status at decision time)
  drill?: DrillRecord; // since 0.24, kind act, outcome blocked: a kill-switch drill (GATEWAY.md, Kill-switch drill)
  seq?: number; // since 0.17, opt-in (receipts.seq): 0-based position of this line in the log, signed (RECEIPTS.md, Sequence numbers)
  prev: string | null; // sha256 of the previous receipt line: a hash chain
  sig?: string; // ed25519 over canonical JSON of all other fields
}

// Canonical JSON and hashing live in keys.ts; re-exported so existing imports keep working.
export { canonical, sha };

function keyPaths(root: string) {
  const dir = join(stetDir(root), "keys");
  return { dir, priv: join(dir, "private.pem"), pub: join(dir, "public.pem") };
}

export function ensureKeys(root: string): { created: boolean; pub: string } {
  const k = keyPaths(root);
  // Since 0.13 the folder key may be a hardware key (hwkeys.ts). Then never use or make a file key next to it
  // (review F-1): a private.pem next to hardware.json is an error, and a missing public.pem comes back from hardware.json.
  if (existsSync(hardwarePath(k.dir))) {
    if (existsSync(k.priv)) throw new Error(`${k.dir} has both hardware.json and private.pem: the folder key is the hardware key; move private.pem away`);
    if (!existsSync(k.pub)) writeFileSync(k.pub, readHardwareKeyFile(k.dir).public_key);
    return { created: false, pub: k.pub };
  }
  if (existsSync(k.priv) && existsSync(k.pub)) return { created: false, pub: k.pub };
  // A file key without public.pem: derive it, never replace the key.
  if (existsSync(k.priv)) {
    writeFileSync(k.pub, createPublicKey(privateKeyFromPem(readFileSync(k.priv, "utf8"), { allowP256: true })).export({ type: "spki", format: "pem" }));
    return { created: false, pub: k.pub };
  }
  mkdirSync(k.dir, { recursive: true });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  writeFileSync(k.priv, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  writeFileSync(k.pub, publicKey.export({ type: "spki", format: "pem" }));
  return { created: true, pub: k.pub };
}

export function factRef(f: FactFile, on?: string, conflicted = false): FactRef {
  const base = factValidity(f, on);
  const v = base.valid && conflicted ? ({ valid: false, reason: "conflict" } as const) : base;
  return {
    file: f.path,
    sha256: sha(readFileSync(f.abs)),
    valid: v.valid,
    reason: v.valid ? undefined : v.reason,
    expires: f.cert?.expires,
    checked_by: f.cert?.checked_by,
  };
}

function receiptDir(root: string) {
  return join(stetDir(root), "receipts");
}

export function lastLine(root: string): string | null {
  const dir = receiptDir(root);
  if (!existsSync(dir)) return null;
  const files = readdirSync(dir).filter((f) => f.endsWith(".jsonl")).sort();
  for (let i = files.length - 1; i >= 0; i--) {
    // No trim: the last line exactly as the readers see it (a torn line may end in a space).
    const path = join(dir, files[i]!);
    let { lines, whole } = tailLines(path);
    if (!lines.length && !whole) lines = readFileSync(path, "utf8").split("\n").filter(Boolean);
    if (lines.length) return lines[lines.length - 1]!;
  }
  return null;
}

/** Bytes read from the end of a log file to find its last lines (a receipt line is far smaller). */
const TAIL_BYTES = 64 * 1024;

/**
 * The last non-empty lines of a file, read from its end only (since 0.18; before, writers read the whole day file,
 * so each receipt took longer as the log grew). `whole`: the lines are all the lines of the file. Else they are its
 * last lines exactly (the first, maybe cut, piece of the read is dropped), and a caller that needs more reads the file.
 */
export function tailLines(path: string, bytes = TAIL_BYTES): { lines: string[]; whole: boolean } {
  const size = statSync(path).size;
  if (size <= bytes) return { lines: readFileSync(path, "utf8").split("\n").filter(Boolean), whole: true };
  const buf = Buffer.alloc(bytes);
  const fd = openSync(path, "r");
  let n: number;
  try {
    n = readSync(fd, buf, 0, bytes, size - bytes);
  } finally {
    closeSync(fd);
  }
  // The file got shorter between stat and read: read it whole instead of using zero bytes.
  if (n < bytes) return { lines: readFileSync(path, "utf8").split("\n").filter(Boolean), whole: true };
  // Cut at the first newline in the chunk: the bytes before it may be part of a longer line (or a split UTF-8 char).
  const nl = buf.indexOf(0x0a);
  if (nl < 0) return { lines: [], whole: false };
  return { lines: buf.subarray(nl + 1).toString("utf8").split("\n").filter(Boolean), whole: false };
}

/** Sign the canonical JSON of `body` (all fields except `sig`) with the folder key. */
export function signCanonical(root: string, body: object): string {
  return signWith(folderPrivateKey(root), body);
}

/** Ed25519 by default; `allowP256` for what the receipt key or the gateway key signs (receipts, checkpoints, reports). */
export function verifyCanonical(body: object, sig: string | undefined, publicPem: string, opts: AlgOpts = {}): boolean {
  return verifyWith(publicPem, body, sig, opts);
}

/**
 * The folder's private key (receipt key). Used to sign agent requests and self-declared certificates.
 * A file key (Ed25519, or P-256 since 0.13) or, with .stet/keys/hardware.json, a hardware Signer (hwkeys.ts).
 */
export function folderPrivateKey(root: string): SigningKey {
  ensureKeys(root);
  const k = keyPaths(root);
  if (existsSync(hardwarePath(k.dir))) return loadHardwareSigner(k.dir);
  return privateKeyFromPem(readFileSync(k.priv, "utf8"), { allowP256: true });
}

export function publicKeyPem(root: string): string {
  ensureKeys(root);
  return readFileSync(keyPaths(root).pub, "utf8");
}

/** The mandate a receipt points to: STET_MANDATE (or --mandate). A local file is also hashed. */
export function currentMandate(): Pick<Receipt, "mandate" | "mandate_sha256"> {
  const ref = process.env.STET_MANDATE?.trim();
  if (!ref) return {};
  const abs = resolve(ref);
  if (existsSync(abs) && statSync(abs).isFile()) return { mandate: ref, mandate_sha256: sha(readFileSync(abs)) };
  return { mandate: ref };
}

const buildFields = (m: BuildManifest): Pick<Receipt, "build_sha256" | "build_material_sha256" | "build_prompts_sha256"> => ({
  build_sha256: m.sha256,
  build_material_sha256: m.material_sha256,
  build_prompts_sha256: m.prompts_sha256,
});

/**
 * The build a receipt is made with. Order: STET_BUILD (a build.json path), else recomputed from agent.build in
 * .stet/config.yml (so a prompt edited without `stet agent build` still shows up), else .stet/agent/build.json.
 * A manifest whose hashes do not match its content, or a build that cannot be computed, gives no build fields:
 * the verifier then reports build_unreported instead of trusting a wrong hash. Never throws.
 */
export function currentBuild(root: string): Pick<Receipt, "build_sha256" | "build_material_sha256" | "build_prompts_sha256" | "build_error"> {
  const fromFile = (p: string) => {
    try {
      const m = JSON.parse(readFileSync(p, "utf8")) as BuildManifest;
      return manifestProblems(m).length ? { build_error: "BAD_MANIFEST" } : buildFields(m);
    } catch {
      return { build_error: existsSync(p) ? "BAD_MANIFEST" : "NO_MANIFEST" };
    }
  };
  const env = process.env.STET_BUILD?.trim();
  if (env) return fromFile(resolve(env));
  let input: ReturnType<typeof loadBuildInput>;
  try {
    input = loadBuildInput(root);
  } catch {
    return { build_error: "BAD_CONFIG" };
  }
  if (input) {
    try {
      return buildFields(buildManifest(root, input, mandateHash(root)));
    } catch (e) {
      // Never block a receipt, but never stay silent: the verifier treats this as build_changed (review F-001).
      return { build_error: e instanceof BuildError ? e.code : "BUILD_FAILED" };
    }
  }
  return existsSync(buildPath(root)) ? fromFile(buildPath(root)) : {};
}

/** `key`: sign with this key instead of the folder key (stet gateway signs with the gateway key, GATEWAY.md). */
/** The newest day file name (YYYY-MM-DD.jsonl), and the seq of the newest line that parses (torn or non-JSON lines are skipped). */
const DAY_FILE = /^\d{4}-\d{2}-\d{2}\.jsonl$/;

function logTail(dir: string): { lastDayFile?: string; lastSeq?: unknown; lastIsParsed: boolean } {
  if (!existsSync(dir)) return { lastIsParsed: false };
  const files = readdirSync(dir).filter((f) => f.endsWith(".jsonl")).sort();
  const lastDayFile = files.filter((f) => DAY_FILE.test(f)).at(-1);
  let first = true;
  const scan = (lines: string[]) => {
    for (let j = lines.length - 1; j >= 0; j--) {
      try {
        const r = JSON.parse(lines[j]!) as { seq?: unknown };
        if (r !== null && typeof r === "object" && !Array.isArray(r)) return { lastDayFile, lastSeq: r.seq, lastIsParsed: first };
      } catch {}
      first = false;
    }
    return undefined;
  };
  for (let i = files.length - 1; i >= 0; i--) {
    const path = join(dir, files[i]!);
    // The end of the file first; the rest only when no line there parses (torn lines at the end).
    const tail = tailLines(path);
    const hit = scan(tail.lines);
    if (hit) return hit;
    if (!tail.whole) {
      const all = readFileSync(path, "utf8").split("\n").filter(Boolean);
      const rest = scan(all.slice(0, all.length - tail.lines.length));
      if (rest) return rest;
    }
  }
  return { lastDayFile, lastIsParsed: false };
}

/**
 * How long a writer waits for the receipt log lock. Signing happens outside the lock (see writeReceipt), so the lock is
 * normally held for milliseconds; only a writer that lost a race signs under it (one hardware prompt at most).
 */
const RECEIPT_LOCK_TIMEOUT_MS = 15_000;
/** STET_RECEIPT_LOCK_TIMEOUT_MS (100 ms to 10 min) changes the wait, for tests and slow shared disks. */
function receiptLockTimeout(): number {
  const n = Number(process.env.STET_RECEIPT_LOCK_TIMEOUT_MS);
  return Number.isSafeInteger(n) && n >= 100 && n <= 600_000 ? n : RECEIPT_LOCK_TIMEOUT_MS;
}

/** Unsigned receipt fields kept when the lock cannot be taken (RECEIPTS.md, One writer at a time). Not part of the log. */
export const failedDir = (root: string) => join(stetDir(root), "receipts-failed");

type ReceiptInput = Omit<Receipt, "v" | "id" | "ts" | "prev" | "seq" | "sig">;

/** What the next line depends on: the raw last line and the newest day file (same snapshot = same prev and file; seq is compared too, see planSeq). */
interface LogSnapshot {
  prevLine: string | null;
  lastDayFile?: string;
  lastSeq?: unknown;
  lastIsParsed: boolean;
}

function snapshot(root: string): LogSnapshot {
  const tail = logTail(receiptDir(root));
  return { prevLine: lastLine(root), ...tail };
}

const sameSnapshot = (a: LogSnapshot, b: LogSnapshot) => a.prevLine === b.prevLine && a.lastDayFile === b.lastDayFile;

/**
 * The seq the next line gets for this snapshot, or undefined when seq is off. On when the config says so, and kept on
 * once a line has it (switching it off later would hide gaps; a torn last line does not switch it off).
 */
function planSeq(root: string, snap: LogSnapshot): number | undefined {
  const seqOn = loadConfig(root).receipts.seq === true || snap.lastSeq !== undefined;
  if (!seqOn) return undefined;
  const n = snap.lastSeq;
  // Fast path: the last line is a receipt with a valid seq. Else (first switch-on, torn line) count the lines.
  // The fast path also needs the kept head to agree (same last line, count = seq + 1): a log edited by hand or a
  // foreign line with a wild seq is counted instead, so the true position is written.
  const head = readHead(root);
  const fast = snap.lastIsParsed && typeof n === "number" && Number.isSafeInteger(n) && n >= 0 && snap.prevLine !== null && head?.last_sha256 === sha(snap.prevLine) && head.count === n + 1;
  return fast ? (n as number) + 1 : readReceiptLines(root).length;
}

/** Build and sign the next line for this snapshot and seq. Does not write. */
function buildLine(root: string, r: ReceiptInput, snap: LogSnapshot, seq: number | undefined, key?: SigningKey): { body: Receipt; line: string; file: string } {
  const { prevLine } = snap;
  const body = { v: 1, id: randomUUID(), ts: new Date().toISOString(), prev: null, ...(seq !== undefined ? { seq } : {}), ...currentMandate(), ...currentBuild(root), ...r } as Receipt;
  // Set after the caller's fields (same key order as before): a caller cannot set v, prev or seq, which carry the
  // chain. id and ts stay overridable as before (tests write back-dated receipts; no product caller passes them).
  body.v = 1;
  body.prev = prevLine ? sha(prevLine) : null;
  if (seq !== undefined) body.seq = seq;
  else delete body.seq;
  delete body.sig;
  body.sig = key ? signWith(key, body) : signCanonical(root, body);
  // Never append to a day file older than the newest one: readers order lines by file name, so a clock behind the
  // newest file (NTP step, another host) would otherwise put this line before its own prev.
  // Only day files (YYYY-MM-DD.jsonl) count: a stray name like backup.jsonl never captures the log.
  const today = `${body.ts.slice(0, 10)}.jsonl`;
  const file = snap.lastDayFile && snap.lastDayFile > today ? snap.lastDayFile : today;
  return { body, line: JSON.stringify(body), file };
}

function appendLine(root: string, b: { body: Receipt; line: string; file: string }): Receipt {
  const f = join(receiptDir(root), b.file);
  // A crash in the middle of an append leaves a line without its newline: end it first, so the torn line stays one
  // bad_json line and does not swallow this receipt.
  if (existsSync(f)) {
    const size = statSync(f).size;
    if (size > 0) {
      const fd = openSync(f, "r");
      try {
        const last = Buffer.alloc(1);
        readSync(fd, last, 0, 1, size - 1);
        if (last[0] !== 0x0a) appendFileSync(f, "\n");
      } finally {
        closeSync(fd);
      }
    }
  }
  appendFileSync(f, b.line + "\n");
  advanceHead(root, b.body.prev, b.line, () => readReceiptLines(root).length); // raw lines: a torn line must not block the next receipt
  return b.body;
}

/** How often a writer that lost the race signs again outside the lock before it signs under it. */
const OPTIMISTIC_TRIES = 3;

/**
 * `key`: sign with this key instead of the folder key (stet gateway signs with the gateway key, GATEWAY.md).
 * One writer at a time (since 0.17), without holding the lock while signing (a hardware key can take seconds):
 * 1. without the lock: snapshot the log, build and sign the line;
 * 2. under the lock (short): if the log is still as in the snapshot (and the seq plan is the same), append; done;
 * 3. else (another writer was first): back to 1, up to OPTIMISTIC_TRIES times; then snapshot, build, sign and append
 *    under the lock as a last resort.
 * Two processes in one operating system on a local disk cannot take the same `prev` or `seq`. A shared, synced or
 * mounted folder, or hosts with clocks far apart, are not covered (RECEIPTS.md, One writer at a time).
 * When the lock cannot be taken, the unsigned fields go to .stet/receipts-failed/ and the error names the file.
 * A signer error is thrown as it is (no failed file).
 */
/** Remove a lock file left by this very process (same host and pid). Never touches another holder's lock. */
function dropOwnLock(path: string): void {
  try {
    const d = JSON.parse(readFileSync(path, "utf8")) as { pid?: unknown; host?: unknown };
    if (d.pid === process.pid && d.host === hostname()) unlinkSync(path);
  } catch {}
}

/** withStateLock failed before `fn` ran: the lock was not taken (timeout, or the lock file could not be made). */
class LockNotTaken extends Error {}

export function writeReceipt(root: string, r: ReceiptInput, key?: SigningKey): Receipt {
  ensureKeys(root);
  const dir = receiptDir(root);
  mkdirSync(dir, { recursive: true });
  let written: Receipt | undefined;
  let last: { body: Receipt } | undefined;
  const locked = (fn: () => void) => {
    let entered = false;
    let done = false;
    try {
      withStateLock(dir, () => {
        entered = true;
        fn();
        done = true;
      }, { what: "receipt log", timeoutMs: receiptLockTimeout() });
    } catch (e) {
      if (!entered) throw new LockNotTaken((e as Error).message);
      if (!done) throw e; // fn itself failed (signer, disk): thrown as it is
      // fn ran, only the unlock failed. Our lock file may still be there: remove it if it is ours (same host, this
      // process), else every later writer would wait for it.
      dropOwnLock(join(dir, ".lock"));
      if (written) {
        process.stderr.write(`stet: receipt ${(written as Receipt).id} written, but the receipt log lock was not released cleanly: ${(e as Error).message}\n`);
        return;
      }
      throw new LockNotTaken(`the receipt log lock was not released cleanly: ${(e as Error).message}`);
    }
  };
  try {
    // Sign outside the lock, append under it when nothing changed. A writer that keeps losing the race (another
    // process appends during every signature) signs under the lock as a last resort.
    for (let i = 0; i < OPTIMISTIC_TRIES && !written; i++) {
      const snap = snapshot(root);
      const seq = planSeq(root, snap);
      const built = buildLine(root, r, snap, seq, key); // a signer error goes straight to the caller
      last = built;
      locked(() => {
        const now = snapshot(root);
        if (sameSnapshot(snap, now) && planSeq(root, now) === seq) written = appendLine(root, built);
      });
    }
    if (!written) {
      locked(() => {
        const snap = snapshot(root);
        written = appendLine(root, buildLine(root, r, snap, planSeq(root, snap), key));
      });
    }
    return written!;
  } catch (e) {
    if (written) return written;
    if (!(e instanceof LockNotTaken)) throw e;
    // The lock was never taken: keep what the receipt would have said, so the call is not lost without a trace.
    const reason = e.message;
    let kept: string;
    try {
      const fd = failedDir(root);
      mkdirSync(fd, { recursive: true, mode: 0o700 });
      const at = new Date().toISOString();
      const f = join(fd, `${at.replace(/[:.]/g, "-")}-${randomUUID()}.json`);
      // The fields as they would have been signed (mandate and build included), without the chain fields.
      const fields: Record<string, unknown> = last ? { ...last.body } : { ...r };
      for (const k of ["sig", "prev", "seq"]) delete fields[k];
      writeFileSync(f, JSON.stringify({ v: 1, type: "stet-receipt-failed", at, reason, fields }, null, 2) + "\n", { mode: 0o600 });
      kept = `Its fields are kept in ${f} (not part of the log; a person decides what to do with it)`;
    } catch (e2) {
      kept = `Keeping its fields failed too: ${(e2 as Error).message}`;
    }
    throw new Error(`receipt not written: ${reason}. ${kept}`);
  }
}

/** Files in .stet/receipts-failed/ (receipts that could not be written). */
export function failedReceipts(root: string): string[] {
  const fd = failedDir(root);
  return existsSync(fd) ? readdirSync(fd).filter((f) => f.endsWith(".json")).sort() : [];
}

/** The raw lines of the folder's receipt log, in order, without parsing (a line that is not JSON stays in). */
export function readReceiptLines(root: string): string[] {
  const dir = receiptDir(root);
  if (!existsSync(dir)) return [];
  const out: string[] = [];
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".jsonl")).sort()) out.push(...readFileSync(join(dir, f), "utf8").split("\n").filter(Boolean));
  return out;
}

export function readReceipts(root: string): { line: string; receipt: Receipt }[] {
  const dir = receiptDir(root);
  if (!existsSync(dir)) return [];
  const out: { line: string; receipt: Receipt }[] = [];
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".jsonl")).sort()) for (const e of readParsedFile(join(dir, f), f)) out.push(e);
  return out;
}

type ParsedLine = { line: string; receipt: Receipt };

/**
 * Parsed receipt files of this process (since 0.18). A long-running process (stet gateway, stet mcp) checks limits
 * and nonces on every call; before, each check read and parsed the whole log, so a call took longer as the log grew.
 * A file is read again from the start when it is shorter than before, is another file (device or inode), changed
 * without growing, or its bytes before the cached end are not the cached ones. Else only the bytes added since are read.
 * Only complete lines (ending in a newline) are kept; a last line without one is parsed on each call.
 */
interface ParsedFile {
  dev: number;
  ino: number;
  size: number;
  mtimeNs: bigint;
  ctimeNs: bigint;
  hash: Hash; // sha256 of bytes [0, upto)
  verifiedAt: number; // Date.now() when [0, upto) was last compared with the file in full
  upto: number; // byte offset after the last newline that is cached
  tail: Buffer; // the bytes before `upto` (up to TAIL_CHECK), compared before reuse
  entries: ParsedLine[];
}
const parsedFiles = new Map<string, ParsedFile>();
const TAIL_CHECK = 256;
/**
 * At most this long (ms) a file is reused without comparing all cached bytes with it. A file system with coarse
 * time stamps can keep size and times the same after an edit in place; this bounds how long such an edit stays
 * unseen (review P-001). STET_RECEIPT_CACHE_VERIFY_MS changes it (0: compare on every read, as slow as no cache).
 */
function verifyEveryMs(): number {
  const n = Number(process.env.STET_RECEIPT_CACHE_VERIFY_MS);
  return Number.isFinite(n) && n >= 0 && n <= 60_000 ? n : 1000;
}
/** Above this many cached lines in all files, the cache is dropped (memory bound; reads stay correct, only slower). */
const MAX_CACHED_LINES = 500_000;
let cachedLines = 0;

function parseInto(out: ParsedLine[], text: string, f: string): void {
  for (const line of text.split("\n")) {
    if (!line) continue;
    let receipt: Receipt;
    try {
      receipt = JSON.parse(line) as Receipt;
    } catch {
      // Fail closed: limits, nonces and proofs must not be computed over a log with a line nobody can read.
      throw new Error(`the receipt log has a line that is not JSON (${f}, line ${out.length + 1}; a torn append?): stet receipts verify shows it as bad_json. Commands that read receipts stop until a person repairs the log (RECEIPTS.md, One writer at a time)`);
    }
    // Shared by later reads in this process: frozen, so no caller can change what the next one sees.
    if (receipt !== null && typeof receipt === "object") Object.freeze(receipt);
    out.push(Object.freeze({ line, receipt }));
  }
}

function readBytes(path: string, from: number, to: number): Buffer {
  const buf = Buffer.alloc(to - from);
  if (!buf.length) return buf;
  const fd = openSync(path, "r");
  try {
    let n = 0;
    while (n < buf.length) {
      const r = readSync(fd, buf, n, buf.length - n, from + n);
      if (r <= 0) break;
      n += r;
    }
    return n === buf.length ? buf : buf.subarray(0, n);
  } finally {
    closeSync(fd);
  }
}

function readParsedFile(path: string, f: string): ParsedLine[] {
  const st = statSync(path, { bigint: true });
  const size = Number(st.size);
  let c = parsedFiles.get(path);
  const now = Date.now();
  let verifiedAt = c?.verifiedAt ?? now;
  let reuse =
    c !== undefined &&
    c.dev === Number(st.dev) &&
    c.ino === Number(st.ino) &&
    size >= c.upto &&
    !(size === c.size && (st.mtimeNs !== c.mtimeNs || st.ctimeNs !== c.ctimeNs)) &&
    readBytes(path, c.upto - c.tail.length, c.upto).equals(c.tail);
  if (reuse && now - c!.verifiedAt >= verifyEveryMs()) {
    // Compare every cached byte with the file (bounded staleness for edits the checks above cannot see).
    reuse = createHash("sha256").update(readBytes(path, 0, c!.upto)).digest().equals(c!.hash.copy().digest());
    verifiedAt = now;
  }
  if (!reuse) {
    if (c) cachedLines -= c.entries.length;
    parsedFiles.delete(path);
    c = { dev: Number(st.dev), ino: Number(st.ino), size: 0, mtimeNs: 0n, ctimeNs: 0n, hash: createHash("sha256"), verifiedAt: now, upto: 0, tail: Buffer.alloc(0), entries: [] };
    verifiedAt = now;
  }
  const cur = c!;
  // Read what was added (everything on a fresh read). The size is the one from stat: bytes appended after it wait for the next call.
  const added = readBytes(path, cur.upto, size);
  const nl = added.lastIndexOf(0x0a);
  const entries = cur.entries.slice();
  if (nl >= 0) parseInto(entries, added.subarray(0, nl + 1).toString("utf8"), f);
  const complete = entries.length;
  const rest = nl >= 0 ? added.subarray(nl + 1) : added;
  if (rest.length) parseInto(entries, rest.toString("utf8"), f); // a last line without a newline: not cached
  // Keep the complete lines for the next call (only when nothing threw above).
  const upto = cur.upto + (nl >= 0 ? nl + 1 : 0);
  if (cachedLines - cur.entries.length + complete > MAX_CACHED_LINES) {
    parsedFiles.clear();
    cachedLines = 0;
  } else {
    cachedLines += complete - cur.entries.length;
    const newBytes = nl >= 0 ? added.subarray(0, nl + 1) : Buffer.alloc(0);
    const prefix = Buffer.concat([cur.tail, newBytes]);
    const hash = cur.hash.copy().update(newBytes);
    parsedFiles.set(path, { dev: Number(st.dev), ino: Number(st.ino), size, mtimeNs: st.mtimeNs, ctimeNs: st.ctimeNs, hash, verifiedAt, upto, tail: Buffer.from(prefix.subarray(Math.max(0, prefix.length - TAIL_CHECK))), entries: entries.slice(0, complete) });
  }
  return entries;
}

export interface VerifyResult {
  ok: boolean;
  count: number;
  warnings?: string[]; // since 0.17, folder mode: receipts_failed, receipt_lock_held (verify --strict exits 1 on these)
  problems: { id: string; problem: "bad_signature" | "broken_chain" | "bad_json" | "truncated" | "bad_seq" | "seq_missing" | import("./witness").WitnessProblem; detail?: string }[];
}

/**
 * Verify receipt lines in order against one public key. Usable by any third party (see RECEIPTS.md).
 * `gatewayPem` (since 0.13, GATEWAY.md): also accept an `act` receipt with checked_by "gateway" signed by this key.
 */
export function verifyLines(lines: string[], publicPem: string, gatewayPem?: string, opts: { signatures?: boolean } = {}): VerifyResult {
  const problems: VerifyResult["problems"] = [];
  let prevLine: string | null = null;
  let count = 0;
  let seqStarted = false; // since 0.17: once a line has seq, every later line must have it
  for (const [i, line] of lines.entries()) {
    count++;
    let receipt: Receipt;
    try {
      receipt = JSON.parse(line) as Receipt;
    } catch {
      problems.push({ id: `line ${i + 1}`, problem: "bad_json" });
      prevLine = line;
      continue;
    }
    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
      problems.push({ id: `line ${i + 1}`, problem: "bad_json", detail: "not a JSON object" });
      prevLine = line;
      continue;
    }
    const { sig, ...rest } = receipt;
    const byGateway = () => gatewayPem !== undefined && receipt.kind === "act" && receipt.checked_by === "gateway" && verifyCanonical(rest, sig, gatewayPem, { allowP256: true });
    // signatures: false (since 0.18) only for a caller that checks every signature itself (checkReceipts).
    if (opts.signatures !== false && !verifyCanonical(rest, sig, publicPem, { allowP256: true }) && !byGateway()) problems.push({ id: receipt.id, problem: "bad_signature" });
    if (receipt.prev !== (prevLine ? sha(prevLine) : null)) problems.push({ id: receipt.id, problem: "broken_chain" });
    if (receipt.seq !== undefined) {
      if (receipt.seq !== i) problems.push({ id: receipt.id, problem: "bad_seq", detail: `seq ${JSON.stringify(receipt.seq)} on line ${i + 1} (expected ${i})` });
      seqStarted = true;
    } else if (seqStarted) problems.push({ id: receipt.id, problem: "seq_missing", detail: `line ${i + 1} has no seq after a line that had one` });
    prevLine = line;
  }
  return { ok: problems.length === 0, count, problems };
}

export function verifyReceipts(root: string): VerifyResult {
  // Raw lines: a line that is not JSON (a torn append) is reported as bad_json, it does not stop the check.
  const all = readReceiptLines(root).map((line) => ({ line }));
  const head = readHead(root);
  // A folder that stet gateway writes to also holds the gateway's public key (GATEWAY.md).
  const gw = join(keyPaths(root).dir, "gateway.pub.pem");
  const r = all.length ? verifyLines(all.map((x) => x.line), readFileSync(keyPaths(root).pub, "utf8"), existsSync(gw) ? readFileSync(gw, "utf8") : undefined) : { ok: true, count: 0, problems: [] as VerifyResult["problems"] };
  // The head kept outside the folder: lines at the end cannot be deleted or rewritten unnoticed.
  if (head && (all.length < head.count || sha(all[head.count - 1]!.line) !== head.last_sha256)) {
    r.problems.push({ id: `head ${head.count}`, problem: "truncated" });
    r.ok = false;
  }
  // Receipts that could not be written (lock not taken): not a log problem, but a person must look at them.
  const warnings: string[] = [];
  const failed = failedReceipts(root);
  if (failed.length) warnings.push(`receipts_failed: ${failed.length} receipt(s) could not be written, see ${failedDir(root)}`);
  // A lock file that stays for minutes blocks every writer (a hung process, or a planted file). Show it.
  const lock = join(receiptDir(root), ".lock");
  if (existsSync(lock)) {
    const age = Date.now() - statSync(lock).mtimeMs;
    if (age > 120_000) warnings.push(`receipt_lock_held: ${lock} is ${Math.round(age / 1000)} s old; if no stet process runs, remove it`);
  }
  if (warnings.length) r.warnings = warnings;
  return r;
}
