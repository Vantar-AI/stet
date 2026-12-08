// Witness log for receipt checkpoints (RECEIPTS.md, "SCITT export and witness").
// The operator signs a checkpoint over its receipt log (proofs.ts: size, RFC 9162 root, sha256 of the last
// line). A witness, someone other than the operator, appends it to an append-only JSONL log: each entry is
// hash-chained to the previous line and signed by the witness key. Later, `stet receipts verify --witness`
// checks that the operator's log still has, at each witnessed size, the same last line and the same root.
// A rewrite after anchoring gives witness_mismatch, a log cut below a witnessed size gives truncated.
import { closeSync, existsSync, openSync, readFileSync, rmSync, writeSync } from "node:fs";
import type { KeyObject } from "node:crypto";
import { keyFingerprint, publicPemOf, sealWith, sha, verifySealed } from "./keys";
import { merkleRoot } from "./merkle";
import type { Checkpoint } from "./proofs";

export interface WitnessRequest {
  v: 1;
  type: "stet-witness-request";
  agent: string; // the agent (or issuer) the receipt log belongs to
  key: string; // the receipt public key, SPKI PEM
  checkpoint: Checkpoint; // signed with that key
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

export type WitnessProblem =
  | "witness_bad" // an entry is not valid JSON, has a bad shape, or a signature that does not verify
  | "witness_broken_chain" // an entry's prev or seq does not follow the line before it
  | "witness_mismatch" // the receipt log differs from a witnessed checkpoint at its size
  | "truncated" // the receipt log is shorter than a witnessed checkpoint
  | "witness_none"; // no entry in the witness log is for this receipt key

export interface WitnessCheck {
  ok: boolean;
  entries: number; // entries in the witness log
  checkpoints: number; // entries for this receipt key that were checked
  problems: { id: string; problem: WitnessProblem; detail?: string }[];
}

const isHex = (s: unknown, n = 64) => typeof s === "string" && new RegExp(`^[0-9a-f]{${n}}$`).test(s);

function checkpointShape(c: Checkpoint | undefined): boolean {
  return !!c && c.v === 1 && c.type === "stet-receipt-checkpoint" && Number.isInteger(c.size) && c.size > 0 && isHex(c.root) && isHex(c.last) && typeof c.ts === "string";
}

/** Shape and signatures of a request: the checkpoint must verify with the key it names. */
export function requestProblems(r: WitnessRequest): string[] {
  const p: string[] = [];
  if (r?.v !== 1 || r.type !== "stet-witness-request") return ["not a stet-witness-request v1"];
  if (typeof r.agent !== "string" || !r.agent) p.push("agent missing");
  if (!checkpointShape(r.checkpoint)) p.push("checkpoint has a bad shape");
  else if (!verifySealed(r.key, r.checkpoint)) p.push("checkpoint signature does not verify with key");
  return p;
}

/** Parse witness log text into raw lines (empty lines dropped). */
export const witnessLines = (text: string) => text.split("\n").filter((l) => l.length > 0);

/** Check a witness log on its own: JSON, chain, witness signatures and the operator checkpoint signatures. */
export function checkWitnessLog(lines: string[], witnessPublicPem: string): { entries: WitnessEntry[]; problems: WitnessCheck["problems"] } {
  const problems: WitnessCheck["problems"] = [];
  const entries: WitnessEntry[] = [];
  let wfp: string;
  try {
    wfp = keyFingerprint(witnessPublicPem);
  } catch {
    return { entries, problems: [{ id: "witness key", problem: "witness_bad", detail: "not a public key PEM" }] };
  }
  let prevLine: string | null = null;
  for (const [i, line] of lines.entries()) {
    const id = `witness ${i + 1}`;
    let e: WitnessEntry;
    try {
      e = JSON.parse(line) as WitnessEntry;
    } catch {
      problems.push({ id, problem: "witness_bad", detail: "not JSON" });
      prevLine = line;
      continue;
    }
    if (e?.prev !== (prevLine === null ? null : sha(prevLine)) || e.seq !== i) problems.push({ id, problem: "witness_broken_chain" });
    prevLine = line;
    if (e?.v !== 1 || e.type !== "stet-witness-entry" || e.witness_key_sha256 !== wfp || !verifySealed(witnessPublicPem, e)) {
      problems.push({ id, problem: "witness_bad", detail: "witness signature does not verify with the witness key" });
      continue;
    }
    let keyOk = false;
    try {
      keyOk = keyFingerprint(e.key) === e.key_sha256;
    } catch {
      keyOk = false;
    }
    if (!keyOk || !checkpointShape(e.checkpoint) || !verifySealed(e.key, e.checkpoint)) {
      problems.push({ id, problem: "witness_bad", detail: "the operator checkpoint does not verify with its key" });
      continue;
    }
    entries.push(e);
  }
  return { entries, problems };
}

/**
 * Check a receipt log against a witness log: every checkpoint for this receipt key must still match the
 * log at its size (sha256 of line `size` and the Merkle root of the first `size` lines).
 */
export function checkAgainstWitness(receiptLines: string[], receiptPublicPem: string, witnessText: string, witnessPublicPem: string): WitnessCheck {
  const lines = witnessLines(witnessText);
  const { entries, problems } = checkWitnessLog(lines, witnessPublicPem);
  let fp = "";
  try {
    fp = keyFingerprint(receiptPublicPem);
  } catch {
    problems.push({ id: "receipt key", problem: "witness_bad", detail: "not a public key PEM" });
  }
  const mine = entries.filter((e) => e.key_sha256 === fp);
  for (const e of mine) {
    const c = e.checkpoint;
    const id = `witness ${e.seq + 1} (size ${c.size})`;
    if (receiptLines.length < c.size) problems.push({ id, problem: "truncated", detail: `the log has ${receiptLines.length} lines, ${c.size} were witnessed` });
    else if (sha(receiptLines[c.size - 1]!) !== c.last || merkleRoot(receiptLines.slice(0, c.size)) !== c.root) problems.push({ id, problem: "witness_mismatch", detail: `the first ${c.size} lines changed after they were witnessed` });
  }
  if (fp && mine.length === 0) problems.push({ id: "witness", problem: "witness_none", detail: "no witnessed checkpoint for this receipt key" });
  return { ok: problems.length === 0, entries: lines.length, checkpoints: mine.length, problems };
}

/**
 * The witness side, for a file-based witness log: check the request, check the log so far, refuse a
 * checkpoint that goes back (smaller size) or contradicts an earlier one (same size, other root), then
 * append one signed entry. A lock file keeps two writers from appending at the same time.
 */
export function appendWitness(file: string, req: WitnessRequest, witnessKey: KeyObject, now = new Date()): WitnessEntry {
  const bad = requestProblems(req);
  if (bad.length) throw new Error(`witness: ${bad.join("; ")}`);
  const lock = `${file}.lock`;
  let fd: number;
  try {
    fd = openSync(lock, "wx");
  } catch {
    throw new Error(`witness: ${lock} exists (another append is running, or remove a stale lock)`);
  }
  try {
    const pub = publicPemOf(witnessKey);
    const lines = existsSync(file) ? witnessLines(readFileSync(file, "utf8")) : [];
    const { entries, problems } = checkWitnessLog(lines, pub);
    if (problems.length) throw new Error(`witness: the witness log does not verify (${problems.map((p) => `${p.id} ${p.problem}`).join(", ")}); nothing appended`);
    const fp = keyFingerprint(req.key);
    const last = entries.filter((e) => e.key_sha256 === fp).at(-1);
    if (last && req.checkpoint.size < last.checkpoint.size) throw new Error(`witness: checkpoint size ${req.checkpoint.size} is below the witnessed size ${last.checkpoint.size} (the log went back)`);
    if (last && req.checkpoint.size === last.checkpoint.size && (req.checkpoint.root !== last.checkpoint.root || req.checkpoint.last !== last.checkpoint.last)) throw new Error("witness_mismatch: same size as the last witnessed checkpoint, other content");
    const entry = sealWith(witnessKey, {
      v: 1,
      type: "stet-witness-entry",
      seq: lines.length,
      prev: lines.length ? sha(lines.at(-1)!) : null,
      agent: req.agent,
      key_sha256: fp,
      key: req.key,
      checkpoint: req.checkpoint,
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

/** A remote witness: POST the request as JSON, get the signed entry back. Checks it when the witness key is known. */
export async function submitWitness(url: string, req: WitnessRequest, witnessPublicPem?: string): Promise<WitnessEntry> {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(req), signal: AbortSignal.timeout(15000) });
  if (!res.ok) throw new Error(`witness: ${url} answered ${res.status}`);
  const e = (await res.json()) as WitnessEntry;
  if (JSON.stringify(e?.checkpoint) !== JSON.stringify(req.checkpoint) || e.key !== req.key) throw new Error("witness: the entry does not hold the checkpoint that was sent");
  if (witnessPublicPem && !verifySealed(witnessPublicPem, e)) throw new Error("witness: the entry signature does not verify with --witness-pub");
  return e;
}

/** Witness log text from a file or an http(s) URL (GET). */
export async function readWitness(ref: string): Promise<string> {
  if (/^https?:\/\//i.test(ref)) {
    const res = await fetch(ref, { signal: AbortSignal.timeout(15000) });
    if (!res.ok) throw new Error(`witness: ${ref} answered ${res.status}`);
    return await res.text();
  }
  return readFileSync(ref, "utf8");
}
