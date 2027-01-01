// Signed checkpoints over the receipt log and inclusion proofs for single receipts (RECEIPTS.md,
// "Proof for one receipt"). An auditor or insurer gets one receipt, its path and the checkpoint,
// and checks all three with the folder's public key, without the other receipts.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { stetDir } from "./config";
import { AmbiguousJson, parseSigned } from "./strict-json";
import { inclusionPath, merkleRoot, rootFromPath } from "./merkle";
import { publicKeyPem, readReceipts, sha, signCanonical, verifyCanonical, verifyReceipts, type Receipt } from "./receipts";
import { writeInside } from "./safefs";

export interface Checkpoint {
  v: 1;
  type: "stet-receipt-checkpoint";
  size: number; // number of receipts covered (the first `size` lines, in log order)
  root: string; // RFC 9162 Merkle tree hash, hex
  last: string; // sha256 of the last covered line, ties the checkpoint to the hash chain
  ts: string;
  sig?: string;
}

export interface ReceiptProof {
  v: 1;
  type: "stet-receipt-proof";
  receipt: string; // the raw receipt line
  index: number;
  path: string[];
  checkpoint: Checkpoint;
}

const dir = (root: string) => join(stetDir(root), "checkpoints");

/** The lines of a log that verifies. Throws with the first problems for any other: the folder key signs no such log. */
export function verifiedLines(root: string): string[] {
  let lines: string[] = [];
  const v = verifyReceipts(root, (checked) => (lines = checked));
  if (!v.ok) throw new Error(`the receipt log does not verify (${v.problems.slice(0, 5).map((p) => `${p.id} ${p.problem}`).join(", ")}${v.problems.length > 5 ? `, and ${v.problems.length - 5} more` : ""}): no checkpoint is signed over it. See stet receipts verify`);
  return lines;
}

/** Sign a checkpoint over every receipt written so far. `lines`: from verifiedLines, by a caller that has them. */
export function writeCheckpoint(root: string, lines = verifiedLines(root)): Checkpoint {
  if (!lines.length) throw new Error("no receipts yet");
  const body: Checkpoint = { v: 1, type: "stet-receipt-checkpoint", size: lines.length, root: merkleRoot(lines), last: sha(lines.at(-1)!), ts: new Date().toISOString() };
  body.sig = signCanonical(root, body);
  writeInside(root, join(dir(root), `${String(body.size).padStart(9, "0")}.json`), JSON.stringify(body, null, 2) + "\n");
  return body;
}

export function listCheckpoints(root: string): Checkpoint[] {
  if (!existsSync(dir(root))) return [];
  return readdirSync(dir(root))
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => JSON.parse(readFileSync(join(dir(root), f), "utf8")) as Checkpoint);
}

/** Proof that the receipt with this id is in the log: uses the newest checkpoint that covers it, or signs a new one. */
export function proveReceipt(root: string, id: string): ReceiptProof {
  const all = readReceipts(root);
  const index = all.findIndex((r) => r.receipt.id === id);
  if (index < 0) throw new Error(`no receipt with id ${id}`);
  const lines = all.map((r) => r.line);
  let cp = listCheckpoints(root)
    .filter((c) => c.size > index && c.size <= lines.length && merkleRoot(lines.slice(0, c.size)) === c.root)
    .at(-1);
  cp ??= writeCheckpoint(root);
  return { v: 1, type: "stet-receipt-proof", receipt: lines[index]!, index, path: inclusionPath(lines.slice(0, cp.size), index), checkpoint: cp };
}

export interface ProofCheck {
  valid: boolean;
  problems: string[];
  receipt?: Receipt;
}

/** Check a proof with the folder's public key (the agent certificate's receipt_key). */
export function verifyProof(p: ReceiptProof, publicPem: string): ProofCheck {
  const problems: string[] = [];
  if (p?.type !== "stet-receipt-proof" || p.v !== 1 || typeof p.receipt !== "string" || !Array.isArray(p.path)) return { valid: false, problems: ["not a stet-receipt-proof v1"] };
  const { sig: cpSig, ...cpBody } = p.checkpoint ?? ({} as Checkpoint);
  if (p.checkpoint?.type !== "stet-receipt-checkpoint" || !verifyCanonical(cpBody, cpSig, publicPem, { allowP256: true })) problems.push("checkpoint signature does not match the key");
  let receipt: Receipt | undefined;
  try {
    receipt = parseSigned(p.receipt) as Receipt;
    const { sig, ...body } = receipt;
    if (!verifyCanonical(body, sig, publicPem, { allowP256: true })) problems.push("receipt signature does not match the key");
  } catch (e) {
    problems.push(e instanceof AmbiguousJson ? `receipt: ${e.message}` : "receipt is not JSON");
  }
  if (!Number.isInteger(p.index) || p.index < 0) problems.push("index must be a whole number");
  // Since 0.17: a receipt that carries seq states its own position; it must be the position the path proves.
  if (receipt && typeof receipt === "object" && receipt.seq !== undefined && receipt.seq !== p.index) problems.push(`seq_index_mismatch: the receipt says seq ${JSON.stringify(receipt.seq)}, the proof is for index ${p.index}`);
  if (rootFromPath(p.receipt, p.index, p.checkpoint?.size, p.path) !== p.checkpoint?.root) problems.push("the path does not lead to the checkpoint root");
  return { valid: problems.length === 0, problems, ...(receipt ? { receipt } : {}) };
}

export const proofKey = (root: string) => publicKeyPem(root);
