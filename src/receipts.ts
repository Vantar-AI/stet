import { createHash, createPublicKey, generateKeyPairSync, randomUUID, type Hash, type KeyObject } from "node:crypto";
import type { Approval } from "./approval";
import type { OnBehalfRequest } from "./onbehalf";
import { canonical, privateKeyFromPem, publicPemOf, samePublicKey, sha, signWith, verifyWith, type AlgOpts, type SigningKey } from "./keys";
import { hardwarePath, loadHardwareSigner, readHardwareKeyFile } from "./hwkeys";
import { constants, existsSync, fstatSync, readdirSync, readFileSync, readSync, statSync, unlinkSync } from "node:fs";
import { hostname } from "node:os";
import { dirname, join, resolve } from "node:path";
import { acceptHead, acceptHint, advanceHead, checkHead, filePin, headWritable, keepPin, keyProblem, pathPinned, readHead } from "./anchor";
import { bounded, MAX_LINE, MAX_TEXT } from "./bounds";
import { clean, failure, said, say, warn } from "./show";
import { ignoreKeys, loadConfig, stetDir } from "./config";
import { ambiguous } from "./strict-json";
import { withStateLock } from "./issuer";
import { factValidity, rootOf } from "./validity";
import { readFactBytes, type FactFile } from "./scan";
import { makeDir, readInside, readKey, refuseLinks, withFile, writeAll, writeInside } from "./safefs";
import { BuildError, buildManifest, buildPath, loadBuildInput, mandateHash, manifestProblems, underMandate, type BuildManifest } from "./build";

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

/** Since 0.31: an approval that was there for the call and did not count (RECEIPTS.md, Why a call was stopped). Codes only. */
export interface RejectedApproval {
  sha256: string; // of the file
  approver?: string; // the name that the file claims; left out when its form is not valid
  nonce?: string;
  codes: string[];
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
  payee_lists?: Record<string, string>; // since 0.32, kind act: payee list -> sha256 of the signed file that the decision used
  sum_keys?: Record<string, string>; // since 0.28, kind act: argument name -> keyed hash of its value (approval_sum_by), RECEIPTS.md
  checked_by?: "gateway"; // since 0.13, kind act: checked by stet gateway, signed with agent.gateway_key (GATEWAY.md)
  on_behalf_of?: string; // since 0.15, kind act: the agent the call was made for (RECEIPTS.md, On behalf of another agent)
  on_behalf_request?: OnBehalfRequest; // since 0.15: the requester's signed request for this call, when it signed one
  status?: { source: "registry" | "cache"; fetched_at: string; list_key: string; list_updated: string; list_sha256: string }; // since 0.21, kind act: the revocation list the decision used (RECEIPTS.md, Status at decision time)
  reason_code?: string; // since 0.31, kind act, decision not allow: why, as a code (the reason of stet gateway), RECEIPTS.md
  reason_rule?: string; // since 0.31, with reason_code: the rule behind it, such as over_action_limit
  approvals_rejected?: RejectedApproval[]; // since 0.31, kind act, decision not allow: approvals for this call that did not count
  approvals_rejected_total?: number; // since 0.31, only when there were more than the list holds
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

/** `accept`: a person accepts a new key for a path that was pinned with another one (stet pin). */
export function ensureKeys(root: string, accept = false): { created: boolean; pub: string } {
  const k = keyPaths(root);
  // Since 0.13 the folder key may be a hardware key (hwkeys.ts). Then never use or make a file key next to it
  // (review F-1): a private.pem next to hardware.json is an error, and a missing public.pem comes back from hardware.json.
  if (existsSync(hardwarePath(k.dir))) {
    if (existsSync(k.priv)) throw new Error(`${k.dir} has both hardware.json and private.pem: the folder key is the hardware key; move private.pem away`);
    // Written as exported by the parser, never the raw text: a PEM may have other text around the key.
    if (!existsSync(k.pub)) writeInside(root, k.pub, createPublicKey(readHardwareKeyFile(k.dir).public_key).export({ type: "spki", format: "pem" }));
    return { created: false, pub: k.pub };
  }
  if (existsSync(k.priv) && existsSync(k.pub)) return { created: false, pub: k.pub };
  // A file key without public.pem: derive it, never replace the key.
  if (existsSync(k.priv)) {
    writeInside(root, k.pub, createPublicKey(privateKeyFromPem(readKey(k.priv), { allowP256: true })).export({ type: "spki", format: "pem" }));
    return { created: false, pub: k.pub };
  }
  if (!accept && pathPinned(root)) throw failure(keyProblem(root));
  for (const f of [k.priv, k.pub]) refuseLinks(root, f); // both, before the first of them is written
  ignoreKeys(root); // before the key exists: a folder without stet init has no .stet/.gitignore
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  keepPin(root, () => {
    writeInside(root, k.priv, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    writeInside(root, k.pub, publicKey.export({ type: "spki", format: "pem" }));
  });
  return { created: true, pub: k.pub };
}

export function factRef(f: FactFile, on?: string, conflicted = false): FactRef {
  const root = rootOf(f);
  const base = factValidity(f, on);
  const v = base.valid && conflicted ? ({ valid: false, reason: "conflict" } as const) : base;
  return {
    file: f.path,
    sha256: sha(root ? readFactBytes(root, f.abs) : readFileSync(f.abs)),
    valid: v.valid,
    reason: v.valid ? undefined : v.reason,
    expires: f.cert?.expires,
    checked_by: f.cert?.checked_by,
  };
}

function receiptDir(root: string) {
  return join(stetDir(root), "receipts");
}

/** The files of the log, in order. A link is refused: it would show lines of a file outside the folder, or take new ones there. */
function logFiles(root: string): string[] {
  const dir = receiptDir(root);
  if (!existsSync(dir)) return [];
  refuseLinks(root, dir);
  const files = readdirSync(dir, { withFileTypes: true }).filter((f) => f.name.endsWith(".jsonl"));
  for (const f of files) if (f.isSymbolicLink()) refuseLinks(root, join(dir, f.name));
  return files.map((f) => f.name).sort();
}

export function lastLine(root: string): string | null {
  const dir = receiptDir(root);
  const files = logFiles(root);
  for (let i = files.length - 1; i >= 0; i--) {
    // No trim: the last line exactly as the readers see it (a torn line may end in a space).
    const path = join(dir, files[i]!);
    let { lines, whole } = tailLines(path, TAIL_BYTES, root);
    if (!lines.length && !whole) lines = readLines(root, path);
    if (lines.length) return lines[lines.length - 1]!;
  }
  return null;
}

const splitLines = (b: Buffer) => b.toString("utf8").split("\n").filter(Boolean);
const readLines = (root: string, path: string) => splitLines(readInside(root, path));

/** Bytes read from the end of a log file to find its last lines (a receipt line is far smaller). */
const TAIL_BYTES = 64 * 1024;

/**
 * The last non-empty lines of a file, read from its end only (since 0.18; before, writers read the whole day file,
 * so each receipt took longer as the log grew). `whole`: the lines are all the lines of the file. Else they are its
 * last lines exactly (the first, maybe cut, piece of the read is dropped), and a caller that needs more reads the file.
 */
export function tailLines(path: string, bytes = TAIL_BYTES, base = dirname(path)): { lines: string[]; whole: boolean } {
  return withFile(base, path, constants.O_RDONLY, (fd) => tailOf(fd, bytes));
}

function tailOf(fd: number, bytes: number): { lines: string[]; whole: boolean } {
  const size = fstatSync(fd).size;
  if (size <= bytes) return { lines: splitLines(readFileSync(fd)), whole: true };
  const buf = Buffer.alloc(bytes);
  const n = readSync(fd, buf, 0, bytes, size - bytes);
  // The file got shorter between stat and read: read it whole instead of using zero bytes.
  if (n < bytes) return { lines: splitLines(readBytes(fd, 0, fstatSync(fd).size)), whole: true };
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
  const key = privateKeyFromPem(readKey(k.priv), { allowP256: true });
  // As for a hardware key: a swapped public.pem would make verifiers trust another key.
  if (!samePublicKey(readKey(k.pub), publicPemOf(key))) throw new Error(`${k.pub} is not the public key of ${k.priv}: one of them was replaced, restore the right pair`);
  return key;
}

export function publicKeyPem(root: string): string {
  ensureKeys(root);
  return readKey(keyPaths(root).pub);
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
 * `mandate` (since 0.31): the build as it is under this mandate, for a comparison with a certificate. A receipt never
 * uses it.
 */
export function currentBuild(root: string, mandate?: string): Pick<Receipt, "build_sha256" | "build_material_sha256" | "build_prompts_sha256" | "build_error"> {
  const fromFile = (p: string) => {
    try {
      const m = JSON.parse(readFileSync(p, "utf8")) as BuildManifest;
      return manifestProblems(m).length ? { build_error: "BAD_MANIFEST" } : buildFields(mandate === undefined ? m : underMandate(m, mandate));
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
      return buildFields(buildManifest(root, input, mandate ?? mandateHash(root)));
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

function logTail(root: string): { lastDayFile?: string; lastSeq?: unknown; lastIsParsed: boolean } {
  const dir = receiptDir(root);
  const files = logFiles(root);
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
    const tail = tailLines(path, TAIL_BYTES, root);
    const hit = scan(tail.lines);
    if (hit) return hit;
    if (!tail.whole) {
      const all = readLines(root, path);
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
  const tail = logTail(root);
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
  // Text that a client chose (a path, a query, a tool or client name) is written short when it is long (since 0.24).
  r = { ...r };
  if (typeof r.tool === "string") r.tool = bounded(r.tool);
  if (r.kind === "read" && typeof r.query === "string") r.query = bounded(r.query, MAX_TEXT);
  if (r.kind !== "act" && typeof r.agent === "string") r.agent = bounded(r.agent, MAX_TEXT); // act: an agent id or the operator's flag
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
  const line = JSON.stringify(body);
  // The last guard: readers read a day file as one string, so one writer must not be able to fill it with a few lines.
  if (line.length > MAX_LINE) throw new Error(`the receipt line is too long (${line.length} characters, at most ${MAX_LINE})`);
  return { body, line, file };
}

function appendLine(root: string, b: { body: Receipt; line: string; file: string }, signedByFolder: boolean): Receipt {
  const f = join(receiptDir(root), b.file);
  // A crash in the middle of an append leaves a line without its newline: end it first, so the torn line stays one
  // bad_json line and does not swallow this receipt.
  withFile(root, f, constants.O_RDWR | constants.O_APPEND | constants.O_CREAT, (fd) => {
    const size = fstatSync(fd).size;
    const last = readBytes(fd, Math.max(0, size - 1), size);
    if (last.length && last[0] !== 0x0a) writeAll(fd, "\n");
    writeAll(fd, b.line + "\n");
  });
  advanceHead(root, b.body.prev, b.line, () => readReceiptLines(root), signedByFolder); // raw lines: a torn line must not block the next receipt
  filePin(root, signedByFolder);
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

/** Run `fn` under the lock of the receipt log: no line is added meanwhile (the reserved amounts, spend.ts). */
export function withReceiptLock<T>(root: string, fn: () => T): T {
  const dir = receiptDir(root);
  makeDir(root, dir);
  return withStateLock(dir, fn, { what: "receipt log", timeoutMs: receiptLockTimeout() });
}

/**
 * Why the next receipt could not be written, or undefined. Takes the lock, opens the day file for append and looks at
 * the folder of the kept head; writes nothing. It cannot see a signer that fails, or a disk that fills up after it.
 */
export function logProblem(root: string): string | undefined {
  try {
    withReceiptLock(root, () => {
      const today = `${new Date().toISOString().slice(0, 10)}.jsonl`;
      const last = logFiles(root).filter((f) => DAY_FILE.test(f)).at(-1);
      const file = join(receiptDir(root), last && last > today ? last : today);
      if (existsSync(file)) withFile(root, file, constants.O_RDWR | constants.O_APPEND, () => {});
      headWritable(root);
    });
  } catch (e) {
    return (e as Error).message;
  }
}

/** `then` runs under the lock right after the line is in the log. */
export function writeReceipt(root: string, r: ReceiptInput, key?: SigningKey, then?: () => void): Receipt {
  ensureKeys(root);
  const dir = receiptDir(root);
  makeDir(root, dir);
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
        warn(say`stet: receipt ${(written as Receipt).id} written, but the receipt log lock was not released cleanly: ${(e as Error).message}`);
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
        if (sameSnapshot(snap, now) && planSeq(root, now) === seq) {
          written = appendLine(root, built, !key);
          then?.();
        }
      });
    }
    if (!written) {
      locked(() => {
        const snap = snapshot(root);
        written = appendLine(root, buildLine(root, r, snap, planSeq(root, snap), key), !key);
        then?.();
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
      makeDir(root, fd, 0o700);
      const at = new Date().toISOString();
      const f = join(fd, `${at.replace(/[:.]/g, "-")}-${randomUUID()}.json`);
      // The fields as they would have been signed (mandate and build included), without the chain fields.
      const fields: Record<string, unknown> = last ? { ...last.body } : { ...r };
      for (const k of ["sig", "prev", "seq"]) delete fields[k];
      writeInside(root, f, JSON.stringify({ v: 1, type: "stet-receipt-failed", at, reason, fields }, null, 2) + "\n", { mode: 0o600 });
      kept = `Its fields are kept in ${f} (not part of the log; a person decides what to do with it)`;
    } catch (e2) {
      kept = `Keeping its fields failed too: ${(e2 as Error).message}`;
    }
    throw new Error(`receipt not written: ${reason}. ${kept}`);
  }
}

/** An amount as Stet writes it. */
export const PLAIN_AMOUNT = /^\d+(?:\.\d+)?$/;
const lineHashes = new WeakMap<ParsedLine, string>();
/** The sha256 of a line, kept as long as the parsed line is (a gateway checks the same log at every call). */
function lineSha(l: ParsedLine): string {
  let h = lineHashes.get(l);
  if (h === undefined) lineHashes.set(l, (h = sha(l.line)));
  return h;
}

/**
 * The log for a decision that needs every line of it (a daily limit), from one read: use only these receipts. The kept
 * head vouches for its line, and each line for the one before (`prev`), back to the first or to the lines that a person
 * accepted, which have a hash of their own. `problem`: a line was changed or is missing. Throws on a line that is not JSON.
 */
export function checkedLog(root: string): { receipts: ParsedLine[]; problem?: { id: string; problem: string; detail: string } } {
  let all: ParsedLine[] = [];
  const head = checkHead(root, () => (all = readReceipts(root)).map((r) => r.line), (i) => lineSha(all[i]!));
  if (head.problem) return { receipts: all, problem: head.problem };
  for (let i = all.length - 1; i >= (head.from ?? 0); i--) {
    const r = all[i]!.receipt;
    const bad = (problem: string, what: string) => ({ receipts: all, problem: { id: `line ${i + 1}`, problem, ...said("detail", say`line ${i + 1} of the log ${what}. ${acceptHint(root)}`) } });
    if (r?.prev !== (i ? lineSha(all[i - 1]!) : null)) return bad("broken_chain", "was not written after the line before it (changed, deleted or added lines)");
    // Stet writes no other amounts: a negative one, in a line that someone added without a key, would lower the sum.
    if (r?.kind === "act" && r.amount !== undefined && !(typeof r.amount === "string" && PLAIN_AMOUNT.test(r.amount))) return bad("bad_amount", `has an amount that is not a plain decimal (${JSON.stringify(r.amount)?.slice(0, 40)})`);
  }
  return { receipts: all };
}

/** A person looked at a log that lost lines and goes on with it. The receipt keeps the reason in the log. */
export function acceptLog(root: string, agent: string, reason: string): { accepted: string; receipt: string } {
  const p = checkHead(root, () => readReceiptLines(root)).problem ?? checkedLog(root).problem;
  if (!p) throw new Error("nothing to accept: the log holds the head that is kept outside the folder");
  const accepted = `${p.problem} ${p.id}`;
  const r = writeReceipt(root, { kind: "sign", agent, tool: "receipts accept-head", query: `${accepted}: ${reason}`, facts: [] });
  withStateLock(receiptDir(root), () => acceptHead(root, readReceiptLines(root)), { what: "receipt log", timeoutMs: receiptLockTimeout() });
  return { accepted, receipt: r.id };
}

/** Files in .stet/receipts-failed/ (receipts that could not be written). */
export function failedReceipts(root: string): string[] {
  const fd = failedDir(root);
  return existsSync(fd) ? readdirSync(fd).filter((f) => f.endsWith(".json")).sort() : [];
}

/** The raw lines of the folder's receipt log, in order, without parsing (a line that is not JSON stays in). */
export function readReceiptLines(root: string): string[] {
  const out: string[] = [];
  for (const f of logFiles(root)) out.push(...readLines(root, join(receiptDir(root), f)));
  return out;
}

export function readReceipts(root: string): { line: string; receipt: Receipt }[] {
  const out: { line: string; receipt: Receipt }[] = [];
  for (const f of logFiles(root)) {
    const path = join(receiptDir(root), f);
    for (const e of withFile(root, path, constants.O_RDONLY, (fd) => readParsedFile(fd, path, f))) out.push(e);
  }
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

function readBytes(fd: number, from: number, to: number): Buffer {
  const buf = Buffer.alloc(to - from);
  let n = 0;
  while (n < buf.length) {
    const r = readSync(fd, buf, n, buf.length - n, from + n);
    if (r <= 0) break;
    n += r;
  }
  return n === buf.length ? buf : buf.subarray(0, n);
}

function readParsedFile(fd: number, path: string, f: string): ParsedLine[] {
  const st = fstatSync(fd, { bigint: true });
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
    readBytes(fd, c.upto - c.tail.length, c.upto).equals(c.tail);
  if (reuse && now - c!.verifiedAt >= verifyEveryMs()) {
    // Compare every cached byte with the file (bounded staleness for edits the checks above cannot see).
    reuse = createHash("sha256").update(readBytes(fd, 0, c!.upto)).digest().equals(c!.hash.copy().digest());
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
  const added = readBytes(fd, cur.upto, size);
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
  warnings?: string[]; // since 0.17, folder mode: receipts_failed, receipt_lock_held; since 0.24 always: bad_ts, since 0.31.1 unknown_fields (verify --strict exits 1 on these)
  problems: { id: string; problem: "bad_signature" | "broken_chain" | "bad_json" | "bad_version" | "truncated" | "key_changed" | "bad_seq" | "seq_missing" | import("./witness").WitnessProblem; detail?: string }[];
}

/** The time of a receipt's ts; NaN when it is not the form Stet writes (ISO, UTC). Another form is read by the local clock. */
export const tsMs = (ts: unknown): number => (typeof ts === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(ts) ? Date.parse(ts) : NaN);

/** Every field of a receipt that this version knows (schema/receipt.v1.schema.json, compared in test/strict-receipts.test.ts). */
export const RECEIPT_FIELDS: ReadonlySet<string> = new Set([
  "v", "id", "ts", "kind", "agent", "tool", "facts", "prev", "sig", "seq", "query", "mandate", "mandate_sha256", "deal_sha256", "build_sha256", "build_material_sha256", "build_prompts_sha256", "build_error",
  "action", "amount", "currency", "args_sha256", "result_sha256", "outcome", "decision", "approved_by", "approval", "started_at", "checked_by", "args_checked", "args_rules_sha256", "payee_lists", "sum_keys", "on_behalf_of", "on_behalf_request",
  "status", "drill", "reason_code", "reason_rule", "approvals_rejected", "approvals_rejected_total",
]);

/**
 * Verify receipt lines in order against one public key. Usable by any third party (see RECEIPTS.md).
 * `gatewayPem` (since 0.13, GATEWAY.md): also accept an `act` receipt with checked_by "gateway" signed by this key.
 * `warnings`: receipts whose signature and chain hold, but whose id or ts no Stet writes. The log check goes on past them
 * (an export needs that); stet agent verify counts them as problems (bad_ts, bad_act).
 * Since 0.31.1 a line with a key twice is bad_json (the signature covers only the last of the two values), another `v`
 * is bad_version, and fields that this version does not know are a warning: a newer Stet can write them.
 */
export function verifyLines(lines: string[], publicPem: string, gatewayPem?: string, opts: { signatures?: boolean } = {}): VerifyResult {
  const problems: VerifyResult["problems"] = [];
  let prevLine: string | null = null;
  let count = 0;
  const odd: number[] = [];
  const newer: number[] = []; // lines with a field that this version does not know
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
    const twofold = ambiguous(line, receipt);
    if (twofold !== undefined) problems.push({ id: receipt.id, problem: "bad_json", detail: `line ${i + 1} ${twofold}` });
    if (receipt.v !== 1) problems.push({ id: receipt.id, problem: "bad_version", detail: `line ${i + 1} is not a receipt of version 1: this Stet cannot read it` });
    for (const k of Object.keys(receipt)) if (!RECEIPT_FIELDS.has(k)) newer.push(i + 1);
    if (typeof receipt.id !== "string" || !receipt.id || Number.isNaN(tsMs(receipt.ts))) odd.push(i + 1);
    const { sig, ...rest } = receipt;
    // The gateway key first where it may sign: such a line is nearly always signed by it. Either key is enough.
    const byGateway = () => gatewayPem !== undefined && receipt.kind === "act" && receipt.checked_by === "gateway" && verifyCanonical(rest, sig, gatewayPem, { allowP256: true });
    // signatures: false (since 0.18) only for a caller that checks every signature itself (checkReceipts).
    if (opts.signatures !== false && !byGateway() && !verifyCanonical(rest, sig, publicPem, { allowP256: true })) problems.push({ id: receipt.id, problem: "bad_signature" });
    if (receipt.prev !== (prevLine ? sha(prevLine) : null)) problems.push({ id: receipt.id, problem: "broken_chain" });
    if (receipt.seq !== undefined) {
      if (receipt.seq !== i) problems.push({ id: receipt.id, problem: "bad_seq", detail: `seq ${JSON.stringify(receipt.seq)} on line ${i + 1} (expected ${i})` });
      seqStarted = true;
    } else if (seqStarted) problems.push({ id: receipt.id, problem: "seq_missing", detail: `line ${i + 1} has no seq after a line that had one` });
    prevLine = line;
  }
  const warnings: string[] = [];
  if (odd.length) warnings.push(`bad_ts: ${odd.length} receipt(s) with no readable time or id (first: line ${odd[0]}). Their signature and their place in the chain are checked, their day and order cannot be: stet agent verify --receipts reports them as problems`);
  if (newer.length) warnings.push(`unknown_fields: ${new Set(newer).size} receipt(s) with a field that this version of Stet does not know (first: line ${newer[0]}). The signature covers it, nothing else was checked about it: use the newest Stet`);
  return { ok: problems.length === 0, count, problems, ...(warnings.length ? { warnings } : {}) };
}

/** `use` gets the lines that were checked, for a caller that goes on with them. */
export function verifyReceipts(root: string, use?: (lines: string[]) => void): VerifyResult {
  // Raw lines: a line that is not JSON (a torn append) is reported as bad_json, it does not stop the check.
  let all: string[] = [];
  const head = checkHead(root, () => (all = readReceiptLines(root)));
  use?.(all);
  // A folder that stet gateway writes to also holds the gateway's public key (GATEWAY.md).
  const gw = join(keyPaths(root).dir, "gateway.pub.pem");
  const pub = keyPaths(root).pub;
  if (all.length && !existsSync(pub)) throw new Error(`${pub} is missing: without it the signatures in the log cannot be checked. Put it back (from git or a backup)${head.problem ? `. Also: ${head.problem.detail}` : ""}`);
  const r = all.length ? verifyLines(all, readKey(pub), existsSync(gw) ? readKey(gw) : undefined) : ({ ok: true, count: 0, problems: [] } as VerifyResult);
  if (head.problem) {
    r.problems.push(head.problem);
    r.ok = false;
  }
  // Receipts that could not be written (lock not taken): not a log problem, but a person must look at them.
  const warnings: string[] = [...(head.warning ? [head.warning] : []), ...(r.warnings ?? [])];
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

/** One receipt in the list of stet receipts. A tool call served no facts: its line shows what was decided. */
export function receiptText(r: Receipt): string {
  const facts = r.facts.map((f) => `${f.file}${f.valid ? "" : `[${f.reason}]`}`).join(", ");
  const call = [r.action, r.amount !== undefined ? `${r.amount} ${r.currency ?? ""}`.trim() : "", `${r.decision ?? "no decision"}${r.outcome ? `, ${r.outcome}` : ""}`].filter(Boolean).join(" ");
  return clean(`${r.agent} ${r.tool ?? ""}${r.query ? ` "${r.query}"` : ""} → ${r.kind === "act" ? `${call}${facts ? ` (${facts})` : ""}` : facts || "(no facts served)"}`);
}
