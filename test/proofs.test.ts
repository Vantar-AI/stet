import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateEd25519 } from "../src/keys";
import { inclusionPath, merkleRoot, rootFromPath } from "../src/merkle";
import { listCheckpoints, proveReceipt, verifyProof, writeCheckpoint } from "../src/proofs";
import { ensureKeys, publicKeyPem, readReceipts, writeReceipt } from "../src/receipts";

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "stet-proof-"));
  ensureKeys(root);
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

const write = (n: number) => Array.from({ length: n }, (_, i) => writeReceipt(root, { kind: i === 3 ? "deal" : "read", agent: "agent:t", tool: i === 3 ? "deal_offer" : "search", facts: [], ...(i === 3 ? { deal_sha256: "a".repeat(64) } : {}) }));

test("the Merkle tree matches the RFC 6962/9162 test values and proves every leaf of trees up to 33", () => {
  expect(merkleRoot([])).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  expect(merkleRoot([""])).toBe("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d");
  for (let n = 1; n <= 33; n++) {
    const lines = Array.from({ length: n }, (_, i) => `line ${i}`);
    const r = merkleRoot(lines);
    for (let m = 0; m < n; m++) {
      const p = inclusionPath(lines, m);
      expect(rootFromPath(lines[m]!, m, n, p)).toBe(r);
      expect(rootFromPath(lines[m]! + " ", m, n, p)).not.toBe(r);
    }
  }
});

test("prove one deal receipt: an insurer checks it with the public key alone", () => {
  const rs = write(7);
  const p = proveReceipt(root, rs[3]!.id);
  expect(p.checkpoint.size).toBe(7);
  const v = verifyProof(JSON.parse(JSON.stringify(p)), publicKeyPem(root));
  expect(v).toMatchObject({ valid: true, problems: [] });
  expect(v.receipt?.deal_sha256).toBe("a".repeat(64));
  // The proof carries one receipt, not the others.
  expect(JSON.stringify(p)).not.toContain(rs[2]!.id);
});

test("a newer receipt reuses an old checkpoint only when it covers it; later receipts get a new one", () => {
  const rs = write(4);
  writeCheckpoint(root);
  const more = write(3);
  expect(proveReceipt(root, rs[1]!.id).checkpoint.size).toBe(4);
  expect(proveReceipt(root, more[2]!.id).checkpoint.size).toBe(7);
  expect(listCheckpoints(root).map((c) => c.size)).toEqual([4, 7]);
});

test("tampering is caught: edited receipt, wrong key, edited root, moved index", () => {
  const rs = write(5);
  const p = proveReceipt(root, rs[2]!.id);
  const key = publicKeyPem(root);
  expect(verifyProof({ ...p, receipt: p.receipt.replace('"agent:t"', '"agent:x"') }, key).problems).toContain("receipt signature does not match the key");
  expect(verifyProof(p, generateEd25519().publicPem).valid).toBe(false);
  expect(verifyProof({ ...p, checkpoint: { ...p.checkpoint, root: "0".repeat(64) } }, key).problems).toContain("checkpoint signature does not match the key");
  expect(verifyProof({ ...p, index: 1 }, key).problems).toContain("the path does not lead to the checkpoint root");
});

test("after someone rewrites an old receipt, the old checkpoint is not reused and there is no proof", () => {
  const rs = write(3);
  const old = writeCheckpoint(root);
  const f = join(root, ".stet", "receipts", readdirSync(join(root, ".stet", "receipts")).filter((x) => x.endsWith(".jsonl"))[0]!);
  writeFileSync(f, readFileSync(f, "utf8").replace('"agent:t"', '"agent:z"'));
  // Since 0.24 (F121) no new checkpoint is signed over the changed log.
  expect(() => proveReceipt(root, rs[0]!.id)).toThrow("bad_signature");
  expect(listCheckpoints(root)).toEqual([old]);
});

test("F121: no checkpoint over a log that does not verify; a proof with an old checkpoint signs nothing and still works", () => {
  const rs = write(3);
  const old = writeCheckpoint(root);
  write(1);
  const f = join(root, ".stet", "receipts", readdirSync(join(root, ".stet", "receipts")).filter((x) => x.endsWith(".jsonl"))[0]!);
  const good = readFileSync(f, "utf8");
  const all = good.split("\n").filter(Boolean);
  // The last line changed, and the last line gone (the folder's own head knows it).
  for (const [bad, why] of [[[...all.slice(0, 3), all[3]!.replace('"search"', '"other"'), ""].join("\n"), "bad_signature"], [`${all.slice(0, 3).join("\n")}\n`, "truncated"]] as const) {
    writeFileSync(f, bad);
    expect(() => writeCheckpoint(root)).toThrow(why);
    expect(listCheckpoints(root)).toEqual([old]);
    expect(verifyProof(proveReceipt(root, rs[0]!.id), publicKeyPem(root)).valid).toBe(true);
  }
  writeFileSync(f, good);
  expect(writeCheckpoint(root).size).toBe(4);
});
