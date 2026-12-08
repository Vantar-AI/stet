// Witness log for receipt checkpoints (RECEIPTS.md, "SCITT export and witness").
// SECURITY CODE (rope 1).
// The operator signs a checkpoint over its receipt log (proofs.ts: size, RFC 9162 root, sha256 of the last
// line). A witness, someone other than the operator, appends it to an append-only JSONL log: each entry is
// hash-chained to the previous line and signed by the witness key. A new checkpoint for a key the witness
// has seen must come with an RFC 9162 consistency proof from the last witnessed size, so the witness never
// signs a fork. Later, `stet receipts verify --witness` checks that the operator's log still has, at each
// witnessed size, the same last line and root: a rewrite gives witness_mismatch, a cut log gives truncated.
import { closeSync, existsSync, openSync, readFileSync, rmSync, statSync, writeSync } from "node:fs";
import type { KeyObject } from "node:crypto";
import { canonical, keyFingerprint, publicPemOf, sealWith, sha, verifySealed } from "./keys";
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
  | "witness_key_changed" // the witness log has entries for the same agent under another receipt key
  | "witness_truncated" // the witness log is shorter than a pinned head, a minimum, its signed head, or a saved entry
  | "truncated" // the receipt log is shorter than a witnessed checkpoint
  | "witness_none"; // no entry in the witness log is for this receipt key

export interface WitnessCheck {
  ok: boolean;
  entries: number; // entries in the witness log
  checkpoints: number; // entries for this receipt key that were checked
  problems: { id: string; problem: WitnessProblem; detail?: string }[];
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
  else if (!verifySealed(r.key, r.checkpoint)) p.push("checkpoint signature does not verify with key");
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
      e = JSON.parse(line) as WitnessEntry;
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
    if (typeof e.agent !== "string" || fingerprintOrNull(e.key) !== e.key_sha256 || !checkpointShape(e.checkpoint) || !verifySealed(e.key, e.checkpoint)) {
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
}

/**
 * Check a receipt log against a witness log: every checkpoint for this receipt key must still match the
 * log at its size (sha256 of line `size` and the Merkle root of the first `size` lines). The receipt key
 * must be the pinned one: entries for the same agent under another key are reported (witness_key_changed).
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
  const agents = new Set(mine.map((e) => e.agent));
  for (const e of entries) {
    if (agents.has(e.agent) && e.key_sha256 !== fp) problems.push({ id: `witness ${e.seq + 1}`, problem: "witness_key_changed", detail: `agent ${e.agent} was also witnessed under another receipt key (${e.key_sha256.slice(0, 16)}…)` });
  }
  if (fp && mine.length === 0) problems.push({ id: "witness", problem: "witness_none", detail: "no witnessed checkpoint for this receipt key" });
  const shas = lines.map((l) => sha(l));
  if (pins.minEntries !== undefined && lines.length < pins.minEntries) problems.push({ id: "witness", problem: "witness_truncated", detail: `${lines.length} entries, at least ${pins.minEntries} expected` });
  if (pins.head !== undefined && !shas.includes(pins.head)) problems.push({ id: "witness", problem: "witness_truncated", detail: "the pinned witness head is not in the log" });
  if (pins.signedHead) {
    const h = pins.signedHead;
    if (lines.length < h.count || (h.count > 0 && shas[h.count - 1] !== h.head_sha256)) problems.push({ id: "witness", problem: "witness_truncated", detail: `the witness signed a head at ${h.count} entries that this log does not reach` });
  }
  for (const k of pins.known ?? []) {
    if (lines[k.seq] !== JSON.stringify(k)) problems.push({ id: `witness ${k.seq + 1}`, problem: "witness_truncated", detail: "an entry saved when anchoring is not in the log at its place" });
  }
  return { ok: problems.length === 0, entries: lines.length, checkpoints: mine.length, problems };
}

/** The last entry this witness log holds for a receipt key, after checking the log. Throws when the log does not verify. */
export function lastFor(witnessText: string, witnessPublicPem: string, receiptPublicPem: string): WitnessEntry | undefined {
  const { entries, problems } = checkWitnessLog(witnessLines(witnessText), witnessPublicPem);
  if (problems.length) throw new Error(`the witness log does not verify (${problems.map((p) => `${p.id} ${p.problem}`).join(", ")})`);
  const fp = keyFingerprint(receiptPublicPem);
  return entries.filter((e) => e.key_sha256 === fp).at(-1);
}

const LOCK_STALE_MS = 60_000;

function takeLock(lock: string): number {
  const attempt = () => openSync(lock, "wx");
  try {
    return attempt();
  } catch {
    // A lock is stale when its process is gone or it is older than a minute.
    let stale = false;
    try {
      const [pidText] = readFileSync(lock, "utf8").split(" ");
      const pid = Number(pidText);
      const age = Date.now() - statSync(lock).mtimeMs;
      // No pid yet: another process has just made the lock. Only its age can make it stale.
      let alive = !pidText || (Number.isSafeInteger(pid) && pid > 0);
      if (pidText && alive) {
        try {
          process.kill(pid, 0);
        } catch (e) {
          alive = (e as NodeJS.ErrnoException).code === "EPERM";
        }
      }
      stale = !alive || age > LOCK_STALE_MS;
    } catch {
      stale = false;
    }
    if (!stale) throw new Error(`witness: ${lock} exists (another append is running)`);
    rmSync(lock, { force: true });
    try {
      return attempt();
    } catch {
      throw new Error(`witness: ${lock} exists (another append is running)`);
    }
  }
}

/**
 * The witness side, for a file-based witness log: check the request and the log so far. Refuse a new
 * receipt key for an agent it has seen, a checkpoint that goes back, contradicts the last one, or grows
 * without a valid consistency proof. Then append one signed entry. A lock file keeps two writers apart.
 */
export function appendWitness(file: string, req: WitnessRequest, witnessKey: KeyObject, now = new Date()): WitnessEntry {
  const bad = requestProblems(req);
  if (bad.length) throw new Error(`witness: ${bad.join("; ")}`);
  const lock = `${file}.lock`;
  const fd = takeLock(lock);
  try {
    writeSync(fd, `${process.pid} ${Date.now()}`);
    const pub = publicPemOf(witnessKey);
    const text = existsSync(file) ? readFileSync(file, "utf8") : "";
    if (text.length && !text.endsWith("\n")) throw new Error(`witness: the last line of ${file} is incomplete (a torn write). Check it and remove the partial line by hand; nothing appended`);
    const lines = witnessLines(text);
    const { entries, problems } = checkWitnessLog(lines, pub);
    if (problems.length) throw new Error(`witness: the witness log does not verify (${problems.map((p) => `${p.id} ${p.problem}`).join(", ")}); nothing appended`);
    const fp = keyFingerprint(req.key);
    const other = entries.find((e) => e.agent === req.agent && e.key_sha256 !== fp);
    if (other) throw new Error(`witness_key_changed: agent ${req.agent} is witnessed under another receipt key. After a key rotation, start a new witness log (see RECEIPTS.md)`);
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
    const fileFd = openSync(file, "a");
    try {
      writeSync(fileFd, JSON.stringify(entry) + "\n");
    } finally {
      closeSync(fileFd);
    }
    return entry;
  } finally {
    closeSync(fd);
    rmSync(lock, { force: true });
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

async function fetchCapped(u: URL, init: RequestInit, maxBytes: number): Promise<string> {
  const res = await fetch(u, { ...init, redirect: "error", signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!res.ok) throw new Error(`witness: ${u.href} answered ${res.status}`);
  const declared = Number(res.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) throw new Error(`witness: answer larger than ${maxBytes} bytes`);
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error(`witness: answer larger than ${maxBytes} bytes`);
    }
    chunks.push(value);
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks));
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
  const text = await fetchCapped(witnessUrl(url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(req) }, ENTRY_MAX_BYTES);
  let e: WitnessEntry;
  try {
    e = JSON.parse(text) as WitnessEntry;
  } catch {
    throw new Error("witness: the answer is not JSON");
  }
  const bad = entryProblems(e, req, witnessPublicPem);
  if (bad.length) throw new Error(`witness: ${bad.join("; ")}`);
  return e;
}

/** Witness log text from a file or a URL (GET, capped). */
export async function readWitness(ref: string, maxBytes = LOG_MAX_BYTES): Promise<string> {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(ref)) return fetchCapped(witnessUrl(ref), {}, maxBytes);
  return readFileSync(ref, "utf8");
}

/** The signed head of a URL witness (`<url>/head`), checked with the pinned witness key. */
export async function readWitnessHead(url: string, witnessPublicPem: string): Promise<WitnessHead> {
  const u = witnessUrl(url);
  u.pathname = u.pathname.replace(/\/?$/, "/head");
  const h = JSON.parse(await fetchCapped(u, {}, ENTRY_MAX_BYTES)) as WitnessHead;
  const ok = h && typeof h === "object" && sameKeys(h, ["v", "type", "count", "head_sha256", "ts", "witness_key_sha256", "sig"]) && h.v === 1 && h.type === "stet-witness-head" && Number.isSafeInteger(h.count) && h.count >= 0 && (h.count === 0 ? h.head_sha256 === null : typeof h.head_sha256 === "string" && HEX64.test(h.head_sha256)) && h.witness_key_sha256 === fingerprintOrNull(witnessPublicPem) && verifySealed(witnessPublicPem, h);
  if (!ok) throw new Error("witness: the signed head does not verify with the pinned witness key");
  return h;
}

export const isUrl = (ref: string) => /^[a-z][a-z0-9+.-]*:\/\//i.test(ref);
