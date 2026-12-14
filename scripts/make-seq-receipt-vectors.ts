// Regenerates test/vectors/receipts/seq (since 0.17): receipts with the signed sequence number (receipts.seq).
// Only the public key is kept; the private key is thrown away.
// valid.jsonl: one line without seq, then seq switched on (seq 1, 2, 3).
// bad-seq.jsonl: valid.jsonl with line 3 re-signed as seq 5 (bad_seq).
// seq-missing.jsonl: valid.jsonl plus a fourth line, chained and signed, without seq (seq_missing).
// equivocation-a.json / equivocation-b.json: two different receipts, both signed, both seq 2 (compare: equivocation).
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, cpSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readReceipts, sha, signCanonical, writeReceipt, type Receipt } from "../src/receipts";

const out = join(import.meta.dir, "..", "test", "vectors", "receipts", "seq");
const root = mkdtempSync(join(tmpdir(), "stet-vec-seq-"));
process.env.STET_STATE_DIR = join(root, "state");
const fact = { file: "pricing/pro-plan.md", sha256: "9f2c".padEnd(64, "0"), valid: true, expires: "2026-12-20", checked_by: "person:anna@acme.example" };
writeReceipt(root, { kind: "read", agent: "agent:support-bot", tool: "search", query: "pro plan price", facts: [fact] });
writeFileSync(join(root, ".stet", "config.yml"), "receipts:\n  seq: true\n");
writeReceipt(root, { kind: "read", agent: "agent:support-bot", tool: "get", facts: [fact] });
writeReceipt(root, { kind: "read", agent: "agent:support-bot", tool: "get", facts: [{ ...fact, valid: false, reason: "expired" }] });
writeReceipt(root, { kind: "read", agent: "agent:support-bot", tool: "search", query: "refund policy", facts: [] });
const lines = readReceipts(root).map((r) => r.line);

const resign = (r: Receipt): string => {
  const { sig: _old, ...body } = r;
  return JSON.stringify({ ...body, sig: signCanonical(root, body) });
};
const parse = (l: string) => JSON.parse(l) as Receipt;

// Line 3 claims seq 5: chain and signature fine, position wrong.
const badSeq = [lines[0]!, lines[1]!, resign({ ...parse(lines[2]!), seq: 5 })];
// A fourth line after seq started, without seq: chained to line 3 and signed.
const { seq: _s, ...noSeq } = parse(lines[3]!);
const missing = [lines[0]!, lines[1]!, lines[2]!, resign({ ...(noSeq as Receipt), prev: sha(lines[2]!) })];
// A second receipt for seq 2 with other content (same prev as the real line 3).
const other = resign({ ...parse(lines[2]!), id: "00000000-0000-4000-8000-000000000002", tool: "search", query: "pro plan price" });

mkdirSync(out, { recursive: true });
cpSync(join(root, ".stet", "keys", "public.pem"), join(out, "public.pem"));
writeFileSync(join(out, "valid.jsonl"), lines.join("\n") + "\n");
writeFileSync(join(out, "bad-seq.jsonl"), badSeq.join("\n") + "\n");
writeFileSync(join(out, "seq-missing.jsonl"), missing.join("\n") + "\n");
writeFileSync(join(out, "equivocation-a.json"), lines[2]! + "\n");
writeFileSync(join(out, "equivocation-b.json"), other + "\n");
rmSync(root, { recursive: true, force: true });
console.log(readFileSync(join(out, "valid.jsonl"), "utf8"));
