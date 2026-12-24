// Signed sequence numbers in receipts (RECEIPTS.md, Sequence numbers, since 0.17) and stet receipts compare.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { createPrivateKey } from "node:crypto";
import { appendFileSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { compareReceipts, receiptFromText } from "../src/compare";
import { generateEd25519, generateP256 } from "../src/keys";
import { proveReceipt, verifyProof } from "../src/proofs";
import { ensureKeys, publicKeyPem, readReceiptLines, readReceipts, sha, signCanonical, verifyLines, verifyReceipts, writeReceipt, type Receipt } from "../src/receipts";
import { statementFor, verifyStatements } from "../src/scitt";

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "stet-seq-"));
  process.env.STET_STATE_DIR = join(root, "state");
  ensureKeys(root);
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
  delete process.env.STET_STATE_DIR;
});

const seqOn = (on = true) => writeFileSync(join(root, ".stet", "config.yml"), `receipts:\n  seq: ${on}\n`);
const w = (tool = "search") => writeReceipt(root, { kind: "read", agent: "agent:t", tool, facts: [] });
const lines = () => readReceiptLines(root);
const parse = (l: string) => JSON.parse(l) as Receipt;
const resign = (r: Receipt): string => {
  const { sig: _s, ...body } = r;
  return JSON.stringify({ ...body, sig: signCanonical(root, body) });
};
const pub = () => publicKeyPem(root);
const vec = (f: string) => join(import.meta.dir, "vectors", "receipts", "seq", f);

test("off by default: no seq field", () => {
  w();
  w();
  expect(readReceipts(root).every((r) => r.receipt.seq === undefined)).toBe(true);
  expect(verifyReceipts(root).ok).toBe(true);
});

test("on from an empty log: seq 0, 1, 2 and the log verifies", () => {
  seqOn();
  [w(), w(), w()].forEach((r, i) => expect(r.seq).toBe(i));
  expect(verifyReceipts(root)).toMatchObject({ ok: true, count: 3 });
});

test("switched on after 3 lines: the first seq is the line position 3", () => {
  w();
  w();
  w();
  seqOn();
  expect(w().seq).toBe(3);
  expect(w().seq).toBe(4);
  expect(verifyReceipts(root).ok).toBe(true);
});

test("once on, it stays on when the config is switched off (a gap must stay visible)", () => {
  seqOn();
  w();
  seqOn(false);
  expect(w().seq).toBe(1);
  writeFileSync(join(root, ".stet", "config.yml"), "ttl_days:\n  low: 90\n");
  expect(w().seq).toBe(2);
});

test("bad_seq: a line whose seq is not its position (signature and chain fine)", () => {
  seqOn();
  w();
  w();
  const l = lines();
  const bad = [l[0]!, resign({ ...parse(l[1]!), seq: 7 })];
  const v = verifyLines(bad, pub());
  expect(v.ok).toBe(false);
  expect(v.problems).toEqual([expect.objectContaining({ problem: "bad_seq" })]);
  // seq that is not a number
  expect(verifyLines([resign({ ...parse(l[0]!), seq: "0" as unknown as number })], pub()).problems[0]?.problem).toBe("bad_seq");
});

test("seq_missing: a later line without seq after one that had it", () => {
  seqOn();
  w();
  const first = lines()[0]!;
  const { seq: _s, ...rest } = parse(first);
  const second = resign({ ...(rest as Receipt), id: "00000000-0000-4000-8000-000000000009", prev: sha(first) });
  const v = verifyLines([first, second], pub());
  expect(v.problems).toEqual([expect.objectContaining({ problem: "seq_missing" })]);
});

test("verify-proof: seq must be the index the proof shows (seq_index_mismatch)", () => {
  seqOn();
  const rs = [w(), w(), w(), w()];
  const p = proveReceipt(root, rs[2]!.id);
  expect(verifyProof(JSON.parse(JSON.stringify(p)), pub())).toMatchObject({ valid: true, problems: [] });
  // A proof that moves the receipt to another index fails on the path anyway; a receipt re-signed with another seq at
  // the same index fails on seq and on the path.
  const forged = { ...p, receipt: resign({ ...parse(p.receipt), seq: 3 }) };
  const v = verifyProof(forged, pub());
  expect(v.valid).toBe(false);
  expect(v.problems.some((x) => x.startsWith("seq_index_mismatch"))).toBe(true);
});

test("compare: equivocation, fork, distinct, same, bad signature", () => {
  seqOn();
  const [a, b] = [w(), w()];
  const [la, lb] = lines();
  const twin = parse(resign({ ...parse(lb!), id: "00000000-0000-4000-8000-000000000001", tool: "get" }));
  expect(compareReceipts(parse(lb!), twin, pub())).toMatchObject({ ok: false, result: "equivocation" });
  // Same prev without seq: a fork (works for logs without seq).
  const { seq: _1, ...bNoSeq } = parse(lb!);
  const { seq: _2, ...twinNoSeq } = twin;
  expect(compareReceipts(parse(resign(bNoSeq as Receipt)), parse(resign(twinNoSeq as Receipt)), pub())).toMatchObject({ ok: false, result: "fork" });
  expect(compareReceipts(parse(la!), parse(lb!), pub())).toMatchObject({ ok: true, result: "distinct" });
  expect(compareReceipts(a, parse(la!), pub())).toMatchObject({ ok: true, result: "same" });
  // Pretty-printed file of the same receipt: still the same.
  expect(compareReceipts(receiptFromText(JSON.stringify(b, null, 2)), parse(lb!), pub()).result).toBe("same");
  // Another key: nothing is judged.
  const other = generateEd25519().publicPem;
  expect(compareReceipts(parse(la!), parse(lb!), other)).toMatchObject({ ok: false, problems: ["a: signature does not match the key", "b: signature does not match the key"] });
  expect(compareReceipts(parse(la!), parse(lb!), other).result).toBeUndefined();
  // A changed field without a new signature does not count as equivocation.
  expect(compareReceipts(parse(lb!), { ...parse(lb!), tool: "get" }, pub()).result).toBeUndefined();
});

test("compare: one body signed twice with randomized ES256 is the same receipt, not equivocation", () => {
  const k = generateP256();
  writeFileSync(join(root, ".stet", "keys", "private.pem"), k.privatePem, { mode: 0o600 });
  writeFileSync(join(root, ".stet", "keys", "public.pem"), k.publicPem);
  seqOn();
  w();
  const r = parse(lines()[0]!);
  const again = parse(resign(r));
  expect(again.sig).not.toBe(r.sig);
  expect(compareReceipts(r, again, k.publicPem)).toMatchObject({ ok: true, result: "same" });
});

test("compare: a proof file works as input; garbage is refused", () => {
  seqOn();
  w();
  const r = w();
  const p = proveReceipt(root, r.id);
  expect(receiptFromText(JSON.stringify(p)).id).toBe(r.id);
  expect(() => receiptFromText("not json")).toThrow("not JSON");
  expect(() => receiptFromText("[1]")).toThrow("not a receipt");
  expect(() => receiptFromText(JSON.stringify({ type: "stet-receipt-proof" }))).toThrow("no receipt line");
  expect(compareReceipts({ ...r, seq: -1 }, r, pub()).problems).toContain("a: seq must be a whole number from 0");
});

test("lock: 12 processes writing at once give one unbroken chain with seq 0..n-1", async () => {
  seqOn();
  const mod = join(import.meta.dir, "..", "src", "receipts.ts");
  const script = `import { writeReceipt } from ${JSON.stringify(mod)}; for (let i = 0; i < 3; i++) writeReceipt(${JSON.stringify(root)}, { kind: "read", agent: "agent:p", tool: "search", facts: [] });`;
  const procs = Array.from({ length: 12 }, () => Bun.spawn(["bun", "-e", script], { env: { ...process.env }, stdout: "pipe", stderr: "pipe" }));
  const codes = await Promise.all(procs.map((p) => p.exited));
  expect(codes.every((c) => c === 0)).toBe(true);
  const all = readReceipts(root);
  expect(all.length).toBe(36);
  expect(all.map((r) => r.receipt.seq)).toEqual(Array.from({ length: 36 }, (_, i) => i));
  expect(verifyReceipts(root)).toMatchObject({ ok: true, count: 36, problems: [] });
}, 60_000);

test("gateway-signed act receipt in the same log gets seq and verifies with the gateway key", () => {
  seqOn();
  w();
  const g = generateEd25519();
  const r = writeReceipt(root, { kind: "act", agent: "agent:t", tool: "pay", action: "pay", facts: [], outcome: "ok", decision: "allow", checked_by: "gateway" }, createPrivateKey(g.privatePem));
  expect(r.seq).toBe(1);
  expect(verifyLines(lines(), pub(), g.publicPem)).toMatchObject({ ok: true, count: 2 });
});

test("an old log without seq still verifies (regression)", () => {
  const v = verifyLines(readFileSync(join(import.meta.dir, "vectors", "receipts", "valid.jsonl"), "utf8").split("\n").filter(Boolean), readFileSync(join(import.meta.dir, "vectors", "receipts", "public.pem"), "utf8"));
  expect(v.ok).toBe(true);
});

test("schema: receipt.v1 lists seq (0.17) as a whole number from 0", () => {
  seqOn();
  const r = JSON.parse(JSON.stringify(w()));
  const schema = JSON.parse(readFileSync(join(import.meta.dir, "..", "schema", "receipt.v1.schema.json"), "utf8"));
  for (const k of schema.required as string[]) expect(r).toHaveProperty(k);
  for (const k of Object.keys(r)) expect(Object.keys(schema.properties)).toContain(k);
  expect(schema.properties.seq).toMatchObject({ type: "integer", minimum: 0 });
  expect(schema.required).not.toContain("seq");
});

test("SCITT export: a statement for a receipt with seq verifies and its payload is the log line", () => {
  seqOn();
  w();
  const l = lines();
  const priv = createPrivateKey(readFileSync(join(root, ".stet", "keys", "private.pem"), "utf8"));
  const bytes = statementFor(l[0]!, priv, "agent:t");
  const v = verifyStatements([{ name: "0.cose", bytes }], pub(), l, true);
  expect(v.ok).toBe(true);
});

test("vectors: test/vectors/receipts/seq", () => {
  const key = readFileSync(vec("public.pem"), "utf8");
  const read = (f: string) => readFileSync(vec(f), "utf8").split("\n").filter(Boolean);
  expect(verifyLines(read("valid.jsonl"), key)).toMatchObject({ ok: true, count: 4 });
  expect(read("valid.jsonl").map((l) => parse(l).seq)).toEqual([undefined, 1, 2, 3]);
  expect(verifyLines(read("bad-seq.jsonl"), key).problems.map((p) => p.problem)).toEqual(["bad_seq"]);
  expect(verifyLines(read("seq-missing.jsonl"), key).problems.map((p) => p.problem)).toEqual(["seq_missing"]);
  const c = compareReceipts(receiptFromText(readFileSync(vec("equivocation-a.json"), "utf8")), receiptFromText(readFileSync(vec("equivocation-b.json"), "utf8")), key);
  expect(c).toMatchObject({ ok: false, result: "equivocation" });
});

// ---- review round 1 (R-001 .. R-011) ----

test("R-001 compare: a line signed again after an earlier one was removed is a rewrite, not distinct", () => {
  seqOn();
  w();
  w("get");
  const [, l1] = lines();
  const old = parse(l1!);
  // The key drops line 0 and signs line 1 again as the first line.
  const again = parse(resign({ ...old, prev: null, seq: 0 }));
  expect(verifyLines([JSON.stringify(again)], pub()).ok).toBe(true); // the rewritten log alone looks fine
  expect(compareReceipts(old, again, pub())).toMatchObject({ ok: false, result: "rewrite" });
});

test("R-002: a day file newer than the clock gets the next line; no false fork", () => {
  seqOn();
  w();
  // A line from a host whose clock was ahead, in a later-named file.
  const dir = join(root, ".stet", "receipts");
  const future = parse(resign({ ...parse(lines()[0]!), id: "00000000-0000-4000-8000-0000000000aa", ts: "2099-01-01T00:00:00.000Z", prev: sha(lines()[0]!), seq: 1 }));
  writeFileSync(join(dir, "2099-01-01.jsonl"), JSON.stringify(future) + "\n");
  w();
  w();
  expect(readdirSync(dir).filter((f) => f.endsWith(".jsonl")).length).toBe(2);
  expect(verifyReceipts(root)).toMatchObject({ ok: true, count: 4, problems: [] });
  expect(readReceipts(root).map((r) => r.receipt.seq)).toEqual([0, 1, 2, 3]);
});

test("R-005 compare: a gateway-signed receipt at the same place is mixed_signers, and each side names its signer", () => {
  seqOn();
  const g = generateEd25519();
  w();
  const gw = writeReceipt(root, { kind: "act", agent: "agent:t", tool: "pay", action: "pay", facts: [], outcome: "ok", decision: "allow", checked_by: "gateway" }, createPrivateKey(g.privatePem));
  // A log-key receipt with the same seq but another prev (it could come from another log that shares the gateway key).
  const rival = parse(resign({ ...parse(lines()[0]!), id: "00000000-0000-4000-8000-0000000000bb", prev: "e".repeat(64), seq: gw.seq }));
  const c = compareReceipts(gw, rival, pub(), g.publicPem);
  expect(c).toMatchObject({ ok: false, result: "mixed_signers", a: { signer: "gateway" }, b: { signer: "log" } });
  const same = compareReceipts(parse(lines()[0]!), parse(lines()[0]!), pub(), g.publicPem);
  expect(same.a?.signer).toBe("log");
});

test("R-008: a torn last line does not switch seq off", () => {
  seqOn();
  w();
  w();
  seqOn(false);
  const dir = join(root, ".stet", "receipts");
  const f = readdirSync(dir).filter((x) => x.endsWith(".jsonl")).sort().at(-1)!;
  appendFileSync(join(dir, f), '{"v":1,"id":"torn\n');
  const r = w();
  expect(r.seq).toBe(3); // counted: two receipts, one torn line, then this one
});

test("R-009 / R2-004: seq continues from the last line when the head agrees, else the true position is counted", () => {
  seqOn();
  w();
  w();
  expect(w().seq).toBe(2); // fast path (head count 2 = last seq 1 + 1)
  const dir = join(root, ".stet", "receipts");
  const f = readdirSync(dir).filter((x) => x.endsWith(".jsonl")).sort().at(-1)!;
  // A hand-edited last line with a wild seq: the head no longer agrees, so the writer counts and writes 3.
  const l = lines();
  writeFileSync(join(dir, f), [l[0]!, l[1]!, resign({ ...parse(l[2]!), seq: 41 })].join("\n") + "\n");
  expect(w().seq).toBe(3);
  expect(verifyReceipts(root).problems.map((p) => p.problem)).toEqual(["bad_seq", "truncated"]); // the rewritten line stays known after the next receipt
});

test("R-010: a caller cannot set v, prev or seq at runtime; key order stays as before", () => {
  seqOn();
  w();
  const r = writeReceipt(root, { kind: "read", agent: "agent:t", tool: "x", facts: [], seq: 99, prev: "f".repeat(64), v: 2 } as unknown as Parameters<typeof writeReceipt>[1]);
  expect(r).toMatchObject({ v: 1, seq: 1, prev: sha(lines()[0]!) });
  expect(Object.keys(parse(lines()[1]!)).slice(0, 5)).toEqual(["v", "id", "ts", "prev", "seq"]);
  expect(verifyReceipts(root).ok).toBe(true);
});

test("R-011: receiptFromText refuses nested proofs, huge input and objects that are not receipts", () => {
  const inner = JSON.stringify({ type: "stet-receipt-proof", receipt: JSON.stringify({ v: 1, ts: "x", kind: "read" }) });
  expect(() => receiptFromText(JSON.stringify({ type: "stet-receipt-proof", receipt: inner }))).toThrow("proof inside a proof");
  expect(() => receiptFromText(" ".repeat(1_000_001))).toThrow("too large");
  expect(() => receiptFromText(JSON.stringify({ v: 1 }))).toThrow("no ts or kind");
});

// ---- review round 2 (R2-001 .. R2-007) ----

const gatewayAct = (g: { privatePem: string }) => writeReceipt(root, { kind: "act", agent: "agent:t", tool: "pay", action: "pay", facts: [], outcome: "ok", decision: "allow", checked_by: "gateway" }, createPrivateKey(g.privatePem));

test("R2-001: one gateway key in two logs, same seq on both sides: mixed_signers, not equivocation", () => {
  const g = generateEd25519();
  seqOn();
  w();
  const x = gatewayAct(g);
  const other = mkdtempSync(join(tmpdir(), "stet-seq-y-"));
  try {
    ensureKeys(other);
    writeFileSync(join(other, ".stet", "config.yml"), "receipts:\n  seq: true\n");
    writeReceipt(other, { kind: "read", agent: "agent:y", tool: "search", facts: [] });
    const y = writeReceipt(other, { kind: "act", agent: "agent:y", tool: "pay", action: "pay", facts: [], outcome: "ok", decision: "allow", checked_by: "gateway" }, createPrivateKey(g.privatePem));
    expect(x.seq).toBe(y.seq);
    expect(compareReceipts(x, y, pub(), g.publicPem)).toMatchObject({ ok: false, result: "mixed_signers", a: { signer: "gateway" }, b: { signer: "gateway" } });
  } finally {
    rmSync(other, { recursive: true, force: true });
  }
});

test("R2-002: a rewrite or a fork on a non-null prev is judged even when the gateway key signed one side", () => {
  const g = generateEd25519();
  seqOn();
  w();
  const gw = gatewayAct(g);
  // The operator signs the same act again with the log key, changed.
  const relog = parse(resign({ ...gw, outcome: "error" }));
  expect(compareReceipts(gw, relog, pub(), g.publicPem)).toMatchObject({ ok: false, result: "rewrite", a: { signer: "gateway" }, b: { signer: "log" } });
  const sibling = parse(resign({ ...gw, id: "00000000-0000-4000-8000-0000000000cc", outcome: "error" }));
  expect(compareReceipts(gw, sibling, pub(), g.publicPem)).toMatchObject({ ok: false, result: "equivocation" }); // same seq and prev
  const { seq: _s1, ...gwNoSeq } = gw;
  const siblingNoSeq = parse(resign({ ...(gwNoSeq as Receipt), id: "00000000-0000-4000-8000-0000000000dd", outcome: "error" }));
  const gwRelogged = parse(resign({ ...(gwNoSeq as Receipt), outcome: "blocked" }));
  expect(compareReceipts({ ...gwRelogged, id: gwRelogged.id }, siblingNoSeq, pub(), g.publicPem)).toMatchObject({ ok: false, result: "fork" }); // prev only
});

test("R2-005: a stray .jsonl name does not capture new lines", () => {
  seqOn();
  w();
  const dir = join(root, ".stet", "receipts");
  writeFileSync(join(dir, "zz-backup.jsonl"), "");
  const r = w();
  expect(readFileSync(join(dir, `${r.ts.slice(0, 10)}.jsonl`), "utf8")).toContain(r.id);
  expect(readFileSync(join(dir, "zz-backup.jsonl"), "utf8")).toBe("");
});

test("R2-007: a --key that is not a public key is an input problem, not a match", () => {
  seqOn();
  w();
  const r = parse(lines()[0]!);
  expect(compareReceipts(r, r, "not a pem")).toEqual({ ok: false, problems: ["--key is not a public key (PEM)"] });
  expect(compareReceipts(r, r, pub(), "nope").problems).toEqual(["--gateway-key is not a public key (PEM)"]);
});
