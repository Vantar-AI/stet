// Witness log for receipt checkpoints (RECEIPTS.md, "SCITT export and witness").
// SECURITY CODE (rope 1).
// The operator signs a checkpoint over its receipt log (proofs.ts: size, RFC 9162 root, sha256 of the last
// line). A witness, someone other than the operator, appends it to an append-only JSONL log: each entry is
// hash-chained to the previous line and signed by the witness key. A new checkpoint for a key the witness
// has seen must come with an RFC 9162 consistency proof from the last witnessed size, so the witness never
// signs a fork. Later, `stet receipts verify --witness` checks that the operator's log still has, at each
// witnessed size, the same last line and root: a rewrite gives witness_mismatch, a cut log gives truncated.
import { closeSync, existsSync, lstatSync, openSync, readFileSync, renameSync, rmSync, statSync, writeFileSync, writeSync } from "node:fs";
import { randomUUID, type KeyObject } from "node:crypto";
import { canonical, keyFingerprint, publicPemOf, sealWith, sha, verifySealed } from "./keys";
import { AmbiguousJson, parseSigned } from "./strict-json";
import { readUrl } from "./net";
import { merkleRoot, verifyConsistency } from "./merkle";
import type { Checkpoint } from "./proofs";

export interface Consistency {
  from_size: number; // the last size this witness signed for this key
  path: string[]; // RFC 9162 2.1.4 consistency proof from from_size to checkpoint.size, hex
}

export interface WitnessRequest {
  v: 1;
  type: "stet-witness-request";
  agent: string; // the agent (or issuer) the receipt log belongs to
  key: string; // the receipt public key, SPKI PEM
  checkpoint: Checkpoint; // signed with that key
  consistency?: Consistency; // required when the witness already has a smaller checkpoint for this key
}

export interface WitnessEntry {
  v: 1;
  type: "stet-witness-entry";
  seq: number; // 0-based position in the witness log
  prev: string | null; // sha256 of the previous line exactly as written, null for the first
  agent: string;
  key_sha256: string; // sha256 of the receipt public key (SPKI DER)
  key: string;
  checkpoint: Checkpoint;
  witnessed_at: string;
  witness_key_sha256: string;
  sig?: string; // Ed25519 by the witness key over the canonical JSON of all other fields
}

/** The witness's signed statement of its own log size, so a verifier can tell a cut log (served at `<url>/head`). */
export interface WitnessHead {
  v: 1;
  type: "stet-witness-head";
  count: number;
  head_sha256: string | null; // sha256 of line `count`, null for an empty log
  ts: string;
  witness_key_sha256: string;
  sig?: string;
}

export type WitnessProblem =
  | "witness_bad" // an entry is not valid JSON, not in its one serialized form, has a bad shape, or a signature that does not verify
  | "witness_broken_chain" // an entry's prev or seq does not follow the line before it
  | "witness_mismatch" // the receipt log differs from a witnessed checkpoint at its size
  | "witness_truncated" // the witness log is shorter than a pinned head, a minimum, its signed head, or a saved entry
  | "truncated" // the receipt log is shorter than a witnessed checkpoint
  | "witness_stale_head" // the witness's signed head is older than the allowed age (or its time does not parse)
  | "witness_none"; // no entry in the witness log is for this receipt key

export type WitnessWarning =
  | "witness_key_changed" // the same agent name is in the witness log under other receipt keys (names are not authenticated)
  | "witness_unpinned"; // no pinned head, minimum or signed head: a cut witness log would not show

export interface WitnessCheck {
  ok: boolean;
  entries: number; // entries in the witness log
  checkpoints: number; // entries for this receipt key that were checked
  witness_pinned: boolean; // a head, a minimum or a signed head bounded the witness log
  problems: { id: string; problem: WitnessProblem; detail?: string }[];
  warnings: { id: string; warning: WitnessWarning; detail: string; keys?: string[] }[];
}

const HEX64 = /^[0-9a-f]{64}$/;
const sameKeys = (o: object, keys: string[]) => {
  const k = Object.keys(o).sort();
  return k.length === keys.length && [...keys].sort().every((x, i) => x === k[i]);
};

const CHECKPOINT_KEYS = ["v", "type", "size", "root", "last", "ts", "sig"];
const ENTRY_KEYS = ["v", "type", "seq", "prev", "agent", "key_sha256", "key", "checkpoint", "witnessed_at", "witness_key_sha256", "sig"];

function checkpointShape(c: Checkpoint | undefined): boolean {
  return !!c && typeof c === "object" && !Array.isArray(c) && sameKeys(c, CHECKPOINT_KEYS) && c.v === 1 && c.type === "stet-receipt-checkpoint" && Number.isSafeInteger(c.size) && c.size > 0 && HEX64.test(c.root) && HEX64.test(c.last) && typeof c.ts === "string";
}

function fingerprintOrNull(pem: unknown): string | null {
  try {
    return typeof pem === "string" ? keyFingerprint(pem) : null;
  } catch {
    return null;
  }
}

/** Shape and signatures of a request: the checkpoint must verify with the key it names. Unknown fields are refused. */
export function requestProblems(r: WitnessRequest): string[] {
  if (!r || typeof r !== "object" || r.v !== 1 || r.type !== "stet-witness-request") return ["not a stet-witness-request v1"];
  const p: string[] = [];
  const allowed = ["v", "type", "agent", "key", "checkpoint", "consistency"];
  if (Object.keys(r).some((k) => !allowed.includes(k))) p.push("unknown request field");
  if (typeof r.agent !== "string" || !r.agent) p.push("agent missing");
  if (!fingerprintOrNull(r.key)) p.push("key is not a public key PEM");
  if (!checkpointShape(r.checkpoint)) p.push("checkpoint has a bad shape or unknown fields");
  else if (!verifySealed(r.key, r.checkpoint, { allowP256: true })) p.push("checkpoint signature does not verify with key");
  if (r.consistency !== undefined) {
    const c = r.consistency;
    if (!c || typeof c !== "object" || !sameKeys(c, ["from_size", "path"]) || !Number.isSafeInteger(c.from_size) || c.from_size < 1 || !Array.isArray(c.path)) p.push("consistency has a bad shape");
  }
  return p;
}

/** Parse witness log text into raw lines (empty lines dropped). */
export const witnessLines = (text: string) => text.split("\n").filter((l) => l.length > 0);

/** Check a witness log on its own: JSON, one serialized form, chain, witness signatures and the operator checkpoint signatures. */
export function checkWitnessLog(lines: string[], witnessPublicPem: string): { entries: WitnessEntry[]; problems: WitnessCheck["problems"] } {
  const problems: WitnessCheck["problems"] = [];
  const entries: WitnessEntry[] = [];
  const wfp = fingerprintOrNull(witnessPublicPem);
  if (!wfp) return { entries, problems: [{ id: "witness key", problem: "witness_bad", detail: "not a public key PEM" }] };
  let prevLine: string | null = null;
  for (const [i, line] of lines.entries()) {
    const id = `witness ${i + 1}`;
    let e: WitnessEntry;
    try {
      e = parseSigned(line) as WitnessEntry;
    } catch {
      problems.push({ id, problem: "witness_bad", detail: "not JSON (a torn last line?)" });
      prevLine = line;
      continue;
    }
    if (!e || typeof e !== "object" || Array.isArray(e)) {
      problems.push({ id, problem: "witness_bad", detail: "not an object" });
      prevLine = line;
      continue;
    }
    if (e.prev !== (prevLine === null ? null : sha(prevLine)) || e.seq !== i) problems.push({ id, problem: "witness_broken_chain" });
    prevLine = line;
    // One serialized form per entry: the last line is not covered by a later prev, so whitespace or escapes must not vary.
    if (JSON.stringify(e) !== line) {
      problems.push({ id, problem: "witness_bad", detail: "not in its serialized form (JSON.stringify of the entry)" });
      continue;
    }
    if (!sameKeys(e, ENTRY_KEYS) || e.v !== 1 || e.type !== "stet-witness-entry" || e.witness_key_sha256 !== wfp || !verifySealed(witnessPublicPem, e)) {
      problems.push({ id, problem: "witness_bad", detail: "witness signature does not verify with the witness key" });
      continue;
    }
    if (typeof e.agent !== "string" || fingerprintOrNull(e.key) !== e.key_sha256 || !checkpointShape(e.checkpoint) || !verifySealed(e.key, e.checkpoint, { allowP256: true })) {
      problems.push({ id, problem: "witness_bad", detail: "the operator checkpoint does not verify with its key" });
      continue;
    }
    entries.push(e);
  }
  return { entries, problems };
}

export interface WitnessPins {
  head?: string; // sha256 of a witness log line the verifier saw before: the log must still contain it
  minEntries?: number; // the witness log must have at least this many entries
  signedHead?: WitnessHead; // the witness's signed head (URL witness): the log must reach it
  known?: WitnessEntry[]; // entries saved when anchoring: each must be in the log at its seq
  headMaxAgeSeconds?: number; // a signed head older than this is witness_stale_head (default 3600)
  now?: Date;
}

/**
 * Check a receipt log against a witness log: every checkpoint for this receipt key must still match the
 * log at its size (sha256 of line `size` and the Merkle root of the first `size` lines). The receipt key
 * must be the pinned one; only its history is checked. The same agent name under other keys is a warning
 * (witness_key_changed): agent names in a witness log are not authenticated.
 */
export function checkAgainstWitness(receiptLines: string[], receiptPublicPem: string, witnessText: string, witnessPublicPem: string, pins: WitnessPins = {}): WitnessCheck {
  const lines = witnessLines(witnessText);
  const { entries, problems } = checkWitnessLog(lines, witnessPublicPem);
  const fp = fingerprintOrNull(receiptPublicPem);
  if (!fp) problems.push({ id: "receipt key", problem: "witness_bad", detail: "not a public key PEM" });
  const mine = entries.filter((e) => e.key_sha256 === fp);
  for (const e of mine) {
    const c = e.checkpoint;
    const id = `witness ${e.seq + 1} (size ${c.size})`;
    if (receiptLines.length < c.size) problems.push({ id, problem: "truncated", detail: `the log has ${receiptLines.length} lines, ${c.size} were witnessed` });
    else if (sha(receiptLines[c.size - 1]!) !== c.last || merkleRoot(receiptLines.slice(0, c.size)) !== c.root) problems.push({ id, problem: "witness_mismatch", detail: `the first ${c.size} lines changed after they were witnessed` });
  }
  const warnings: WitnessCheck["warnings"] = [];
  for (const agent of new Set(mine.map((e) => e.agent))) {
    const keys = [...new Set(entries.filter((e) => e.agent === agent).map((e) => e.key_sha256))];
    if (keys.length > 1) warnings.push({ id: "witness", warning: "witness_key_changed", detail: `agent ${agent} is in the witness log under ${keys.length} receipt keys; only the pinned key's history was checked`, keys });
  }
  if (fp && mine.length === 0) problems.push({ id: "witness", problem: "witness_none", detail: "no witnessed checkpoint for this receipt key" });
  const shas = lines.map((l) => sha(l));
  if (pins.minEntries !== undefined && lines.length < pins.minEntries) problems.push({ id: "witness", problem: "witness_truncated", detail: `${lines.length} entries, at least ${pins.minEntries} expected` });
  if (pins.head !== undefined && !shas.includes(pins.head)) problems.push({ id: "witness", problem: "witness_truncated", detail: "the pinned witness head is not in the log" });
  if (pins.signedHead) {
    const h = pins.signedHead;
    const age = (pins.now ?? new Date()).getTime() - Date.parse(h.ts);
    const maxAge = (pins.headMaxAgeSeconds ?? 3600) * 1000;
    if (!Number.isFinite(age) || age > maxAge || age < -300_000) problems.push({ id: "witness", problem: "witness_stale_head", detail: `the signed head is from ${h.ts}, older than ${maxAge / 1000} s or in the future` });
    if (lines.length < h.count || (h.count > 0 && shas[h.count - 1] !== h.head_sha256)) problems.push({ id: "witness", problem: "witness_truncated", detail: `the witness signed a head at ${h.count} entries that this log does not reach` });
  }
  let reach = 0; // the last entry that the folder saved
  for (const k of (pins.known ?? []) as (WitnessEntry | null)[]) {
    const at = k?.seq;
    if (typeof at !== "number" || !Number.isSafeInteger(at) || at < 0) {
      problems.push({ id: "witness", problem: "witness_bad", detail: "a line saved when anchoring (.stet/witness) is not a witness entry" });
      continue;
    }
    reach = Math.max(reach, at + 1);
    if (lines[at] !== JSON.stringify(k)) problems.push({ id: `witness ${at + 1}`, problem: "witness_truncated", detail: "an entry saved when anchoring is not in the log at its place" });
  }
  // Since 0.24 saved entries are no pin: they come from the folder under check, and an old one says nothing about
  // what came after it.
  const pinned = pins.head !== undefined || pins.minEntries !== undefined || !!pins.signedHead;
  if (!pinned) warnings.push({ id: "witness", warning: "witness_unpinned", detail: `no --witness-head, --witness-min-entries or signed head: a witness log cut at the end would not show${reach ? ` (the entries saved in this folder show it only up to entry ${reach})` : ""}` });
  return { ok: problems.length === 0, entries: lines.length, checkpoints: mine.length, witness_pinned: pinned, problems, warnings };
}

/** The last entry this witness log holds for a receipt key, after checking the log. Throws when the log does not verify. */
export function lastFor(witnessText: string, witnessPublicPem: string, receiptPublicPem: string): WitnessEntry | undefined {
  const { entries, problems } = checkWitnessLog(witnessLines(witnessText), witnessPublicPem);
  if (problems.length) throw new Error(`the witness log does not verify (${problems.map((p) => `${p.id} ${p.problem}`).join(", ")})`);
  const fp = keyFingerprint(receiptPublicPem);
  return entries.filter((e) => e.key_sha256 === fp).at(-1);
}

const LOCK_STALE_MS = 60_000;
const BREAK_STALE_MS = 10_000;
const LOCK_TRIES = 100;

/** Only a normal file is a lock. A pipe with this name would stop Stet for ever, and a folder or a link is never one of ours. */
const notALock = (lock: string): boolean => {
  try {
    return !lstatSync(lock).isFile();
  } catch {
    return false;
  }
};
const readLock = (lock: string): string | null => {
  if (notALock(lock)) return null;
  try {
    return readFileSync(lock, "utf8");
  } catch {
    return null;
  }
};

/** A lock is stale when its process is gone or it is older than a minute. An empty lock (just made) only by age. */
function lockStale(lock: string, text: string): boolean {
  let age: number;
  try {
    age = Date.now() - statSync(lock).mtimeMs;
  } catch {
    return false;
  }
  // More than a day in the future is no clock of a share that runs ahead: no running Stet made that lock.
  if (age > LOCK_STALE_MS || age < -86_400_000) return true;
  const pid = Number(text.split(" ")[0]);
  if (!text || !Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code !== "EPERM";
  }
}

const sleepMs = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

/** One try at the lock. Returns our lock text, or null when another writer holds it. */
function tryLock(lock: string): string | null {
  const mine = `${process.pid} ${Date.now()} ${randomUUID()}`;
  try {
    const fd = openSync(lock, "wx");
    try {
      writeSync(fd, mine);
    } finally {
      closeSync(fd);
    }
    return mine;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
  }
  const seen = readLock(lock);
  if (seen === null || !lockStale(lock, seen)) return null;
  // Take over a stale lock under a second exclusive lock, so only one process can do it, and only while
  // the lock still holds what we judged stale. The new lock replaces the old one in one rename.
  const brk = `${lock}.break`;
  let bfd: number;
  try {
    bfd = openSync(brk, "wx");
  } catch {
    try {
      const age = Date.now() - statSync(brk).mtimeMs;
      if (age > BREAK_STALE_MS || age < -86_400_000) rmSync(brk, { force: true });
    } catch {
      // gone already
    }
    return null;
  }
  closeSync(bfd);
  try {
    if (readLock(lock) !== seen) return null;
    const tmp = `${lock}.${randomUUID()}`;
    writeFileSync(tmp, mine, { flag: "wx" });
    renameSync(tmp, lock);
    return readLock(lock) === mine ? mine : null;
  } finally {
    rmSync(brk, { force: true });
  }
}

export function takeLock(lock: string, busy?: string): string {
  for (const p of [lock, `${lock}.break`]) if (notALock(p)) throw new Error(`${p} is not a normal file, so Stet did not make it: look who did, remove it, then try again. Nothing was written`);
  for (let i = 0; i < LOCK_TRIES; i++) {
    const mine = tryLock(lock);
    if (mine) return mine;
    sleepMs(10 + Math.floor(Math.random() * 20));
  }
  throw new Error(busy ?? `witness: ${lock} exists (another append is running)`);
}

/** Remove the lock only when it is still ours. */
export function releaseLock(lock: string, mine: string) {
  if (readLock(lock) === mine) rmSync(lock, { force: true });
}

/**
 * The witness side, for a file-based witness log: check the request and the log so far. Per receipt key,
 * the history must only grow: refuse a checkpoint that goes back, contradicts the last one, or grows
 * without a valid consistency proof. Agent names are labels: another key under a known name is allowed
 * (verify warns). Then append one signed entry. A lock file (with a random nonce) keeps writers apart, and
 * the log is read again just before the write: if it changed, nothing is appended.
 */
export function appendWitness(file: string, req: WitnessRequest, witnessKey: KeyObject, now = new Date()): WitnessEntry {
  const bad = requestProblems(req);
  if (bad.length) throw new Error(`witness: ${bad.join("; ")}`);
  const lock = `${file}.lock`;
  const mine = takeLock(lock);
  try {
    const pub = publicPemOf(witnessKey);
    const text = existsSync(file) ? readFileSync(file, "utf8") : "";
    if (text.length && !text.endsWith("\n")) throw new Error(`witness: the last line of ${file} is incomplete (a torn write). Check it and remove the partial line by hand; nothing appended`);
    const lines = witnessLines(text);
    const { entries, problems } = checkWitnessLog(lines, pub);
    if (problems.length) throw new Error(`witness: the witness log does not verify (${problems.map((p) => `${p.id} ${p.problem}`).join(", ")}); nothing appended`);
    const fp = keyFingerprint(req.key);
    const last = entries.filter((e) => e.key_sha256 === fp).at(-1);
    const c = req.checkpoint;
    if (last) {
      const l = last.checkpoint;
      if (c.size < l.size) throw new Error(`witness: checkpoint size ${c.size} is below the witnessed size ${l.size} (the log went back)`);
      if (c.size === l.size && (c.root !== l.root || c.last !== l.last)) throw new Error("witness_mismatch: same size as the last witnessed checkpoint, other content");
      if (c.size > l.size) {
        const k = req.consistency;
        if (!k || k.from_size !== l.size || !verifyConsistency(l.size, c.size, l.root, c.root, k.path)) throw new Error(`witness_mismatch: no valid consistency proof from the witnessed size ${l.size} to ${c.size} (a fork or a rewrite)`);
      }
    }
    const entry = sealWith(witnessKey, {
      v: 1,
      type: "stet-witness-entry",
      seq: lines.length,
      prev: lines.length ? sha(lines.at(-1)!) : null,
      agent: req.agent,
      key_sha256: fp,
      key: req.key,
      checkpoint: c,
      witnessed_at: now.toISOString(),
      witness_key_sha256: keyFingerprint(pub),
    } as WitnessEntry);
    const now2 = existsSync(file) ? readFileSync(file, "utf8") : "";
    if (now2 !== text || readLock(lock) !== mine) throw new Error("witness: the witness log or its lock changed during the append; nothing appended, try again");
    const fileFd = openSync(file, "a");
    try {
      writeSync(fileFd, JSON.stringify(entry) + "\n");
    } finally {
      closeSync(fileFd);
    }
    return entry;
  } finally {
    releaseLock(lock, mine);
  }
}

/** The witness's signed head over its log (what a URL witness serves at `<url>/head`). */
export function signHead(witnessText: string, witnessKey: KeyObject, now = new Date()): WitnessHead {
  const lines = witnessLines(witnessText);
  return sealWith(witnessKey, { v: 1, type: "stet-witness-head", count: lines.length, head_sha256: lines.length ? sha(lines.at(-1)!) : null, ts: now.toISOString(), witness_key_sha256: keyFingerprint(publicPemOf(witnessKey)) } as WitnessHead);
}

// ---------- remote witness (client) ----------

export const ENTRY_MAX_BYTES = 1 << 20;
export const LOG_MAX_BYTES = 32 << 20;
const TIMEOUT_MS = 15_000;

/** https only; http only to this machine (localhost, 127.0.0.0/8, ::1). */
export function witnessUrl(ref: string): URL {
  let u: URL;
  try {
    u = new URL(ref);
  } catch {
    throw new Error(`witness: not a URL: ${ref}`);
  }
  const loop = u.hostname === "localhost" || /^127\.\d+\.\d+\.\d+$/.test(u.hostname) || u.hostname === "[::1]";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && loop)) throw new Error("witness: the URL must be https (http only for localhost)");
  if (u.username || u.password) throw new Error("witness: no credentials in the URL");
  return u;
}

async function fetchCapped(u: URL, max: number, post?: string): Promise<string> {
  try {
    const { body } = await readUrl(u.href, { max, timeoutMs: TIMEOUT_MS, ...(post === undefined ? {} : { method: "POST" as const, headers: { "content-type": "application/json" }, body: post }) });
    return new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch (e) {
    throw new Error(`witness: ${(e as Error).message}`);
  }
}

/** Check an entry a remote witness returned for a request: every field, and the pinned witness key. */
export function entryProblems(e: WitnessEntry, req: WitnessRequest, witnessPublicPem: string): string[] {
  const p: string[] = [];
  const wfp = fingerprintOrNull(witnessPublicPem);
  if (!e || typeof e !== "object" || Array.isArray(e) || !sameKeys(e, ENTRY_KEYS)) return ["not a stet-witness-entry v1 with exactly its fields"];
  if (e.v !== 1 || e.type !== "stet-witness-entry") p.push("bad v or type");
  if (!Number.isSafeInteger(e.seq) || e.seq < 0) p.push("bad seq");
  if (!(e.prev === null ? e.seq === 0 : typeof e.prev === "string" && HEX64.test(e.prev))) p.push("bad prev");
  if (e.agent !== req.agent || e.key !== req.key || e.key_sha256 !== fingerprintOrNull(req.key)) p.push("agent or key differ from the request");
  if (canonical(e.checkpoint) !== canonical(req.checkpoint)) p.push("the entry does not hold the checkpoint that was sent");
  if (typeof e.witnessed_at !== "string" || !Number.isFinite(Date.parse(e.witnessed_at))) p.push("bad witnessed_at");
  if (!wfp || e.witness_key_sha256 !== wfp || !verifySealed(witnessPublicPem, e)) p.push("the entry signature does not verify with the pinned witness key");
  return p;
}

/** A remote witness: POST the request as JSON, get the signed entry back. The witness key must be pinned. */
export async function submitWitness(url: string, req: WitnessRequest, witnessPublicPem: string): Promise<WitnessEntry> {
  if (!witnessPublicPem) throw new Error("witness: a URL witness needs the pinned witness key (--witness-pub)");
  const text = await fetchCapped(witnessUrl(url), ENTRY_MAX_BYTES, JSON.stringify(req));
  let e: WitnessEntry;
  try {
    e = parseSigned(text) as WitnessEntry;
  } catch (err) {
    throw new Error(`witness: the answer ${err instanceof AmbiguousJson ? err.message : "is not JSON"}`);
  }
  const bad = entryProblems(e, req, witnessPublicPem);
  if (bad.length) throw new Error(`witness: ${bad.join("; ")}`);
  return e;
}

/** Witness log text from a file or a URL (GET, capped). */
export async function readWitness(ref: string, maxBytes = LOG_MAX_BYTES): Promise<string> {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(ref)) return fetchCapped(witnessUrl(ref), maxBytes);
  return readFileSync(ref, "utf8");
}

/** The signed head of a URL witness (`<url>/head`), checked with the pinned witness key. */
export async function readWitnessHead(url: string, witnessPublicPem: string): Promise<WitnessHead> {
  const u = witnessUrl(url);
  u.pathname = u.pathname.replace(/\/?$/, "/head");
  const h = parseSigned(await fetchCapped(u, ENTRY_MAX_BYTES)) as WitnessHead;
  const ok = h && typeof h === "object" && sameKeys(h, ["v", "type", "count", "head_sha256", "ts", "witness_key_sha256", "sig"]) && h.v === 1 && h.type === "stet-witness-head" && Number.isSafeInteger(h.count) && h.count >= 0 && (h.count === 0 ? h.head_sha256 === null : typeof h.head_sha256 === "string" && HEX64.test(h.head_sha256)) && h.witness_key_sha256 === fingerprintOrNull(witnessPublicPem) && verifySealed(witnessPublicPem, h);
  if (!ok) throw new Error("witness: the signed head does not verify with the pinned witness key");
  return h;
}

export const isUrl = (ref: string) => /^[a-z][a-z0-9+.-]*:\/\//i.test(ref);
