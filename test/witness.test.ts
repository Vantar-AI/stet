import { afterEach, beforeEach, expect, test } from "bun:test";
import { createPrivateKey } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateEd25519, sealWith } from "../src/keys";
import { writeCheckpoint } from "../src/proofs";
import { ensureKeys, folderPrivateKey, publicKeyPem, readReceipts, writeReceipt } from "../src/receipts";
import { appendWitness, checkAgainstWitness, type WitnessRequest } from "../src/witness";

let root: string;
let wdir: string;
let witness: { privatePem: string; publicPem: string };
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "stet-witness-"));
  wdir = mkdtempSync(join(tmpdir(), "stet-witness-log-"));
  ensureKeys(root);
  witness = generateEd25519();
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
  rmSync(wdir, { recursive: true, force: true });
});

const write = (n: number) => Array.from({ length: n }, () => writeReceipt(root, { kind: "read", agent: "agent:t", tool: "search", facts: [] }));
const lines = () => readReceipts(root).map((r) => r.line);
const request = (): WitnessRequest => ({ v: 1, type: "stet-witness-request", agent: "agent:acme.com/bot", key: publicKeyPem(root), checkpoint: writeCheckpoint(root) });
const wkey = () => createPrivateKey(witness.privatePem);
const logFile = () => join(wdir, "witness.jsonl");
const check = (ls = lines(), wpub = witness.publicPem) => checkAgainstWitness(ls, publicKeyPem(root), readFileSync(logFile(), "utf8"), wpub);

test("happy path: two anchors, the log grows, every witnessed checkpoint still matches", () => {
  write(3);
  const e1 = appendWitness(logFile(), request(), wkey());
  write(2);
  const e2 = appendWitness(logFile(), request(), wkey());
  expect([e1.seq, e2.seq, e1.checkpoint.size, e2.checkpoint.size]).toEqual([0, 1, 3, 5]);
  expect(e1.prev).toBeNull();
  write(1);
  expect(check()).toMatchObject({ ok: true, entries: 2, checkpoints: 2, problems: [] });
});

test("rewrite after anchoring: witness_mismatch, also when the operator re-signs the whole chain", () => {
  write(4);
  appendWitness(logFile(), request(), wkey());
  // Rewrite line 2 and re-sign everything from there with the operator's own key: the chain verifies again.
  const ls = lines();
  const priv = folderPrivateKey(root);
  const rebuilt: string[] = [ls[0]!];
  for (const l of ls.slice(1)) {
    const { sig: _s, ...r } = JSON.parse(l);
    const prev = rebuilt.at(-1)!;
    const body = { ...r, tool: "get", prev: new Bun.CryptoHasher("sha256").update(prev).digest("hex") };
    rebuilt.push(JSON.stringify(sealWith(priv, body)));
  }
  const c = check(rebuilt);
  expect(c.ok).toBe(false);
  expect(c.problems.map((p) => p.problem)).toEqual(["witness_mismatch"]);
});

test("truncated chain after anchoring: truncated", () => {
  write(5);
  appendWitness(logFile(), request(), wkey());
  const c = check(lines().slice(0, 3));
  expect(c.problems.map((p) => p.problem)).toEqual(["truncated"]);
});

test("the witness log itself: edited entry, removed entry, wrong witness key, no entry for this log", () => {
  write(2);
  appendWitness(logFile(), request(), wkey());
  write(1);
  appendWitness(logFile(), request(), wkey());
  const original = readFileSync(logFile(), "utf8");
  const [a, b] = original.trim().split("\n");

  // edit the size in the first entry: witness signature breaks, and the next prev no longer matches
  writeFileSync(logFile(), [a!.replace('"size":2', '"size":1'), b].join("\n") + "\n");
  expect(check().problems.map((p) => p.problem)).toEqual(["witness_bad", "witness_broken_chain"]);

  // drop the first entry
  writeFileSync(logFile(), b + "\n");
  expect(check().problems.map((p) => p.problem)).toContain("witness_broken_chain");

  // a witness key the verifier does not trust
  writeFileSync(logFile(), original);
  expect(check(lines(), generateEd25519().publicPem).problems.map((p) => p.problem)).toEqual(["witness_bad", "witness_bad", "witness_none"]);

  // a witness log for another receipt key only
  const other = mkdtempSync(join(tmpdir(), "stet-witness-other-"));
  try {
    const otherLines = lines();
    expect(checkAgainstWitness(otherLines, generateEd25519().publicPem, original, witness.publicPem).problems.map((p) => p.problem)).toEqual(["witness_none"]);
  } finally {
    rmSync(other, { recursive: true, force: true });
  }
});

test("the witness refuses a log that went back or contradicts an earlier checkpoint, and a forged checkpoint", () => {
  write(3);
  const first = request();
  appendWitness(logFile(), first, wkey());
  // same size, other content
  const forgedSame = { ...first, checkpoint: sealWith(folderPrivateKey(root), { ...first.checkpoint, sig: undefined, root: "0".repeat(64) }) };
  expect(() => appendWitness(logFile(), forgedSame, wkey())).toThrow(/witness_mismatch/);
  // smaller size
  const smaller = { ...first, checkpoint: sealWith(folderPrivateKey(root), { ...first.checkpoint, sig: undefined, size: 2 }) };
  expect(() => appendWitness(logFile(), smaller, wkey())).toThrow(/went back/);
  // a checkpoint not signed by the key in the request
  const notMine = { ...first, key: generateEd25519().publicPem };
  expect(() => appendWitness(logFile(), notMine, wkey())).toThrow(/does not verify/);
  // nothing was appended, and the lock is gone
  expect(readFileSync(logFile(), "utf8").trim().split("\n")).toHaveLength(1);
  expect(existsSync(`${logFile()}.lock`)).toBe(false);
});

test("CLI: anchor to a file witness, verify with --witness, then a rewrite is witness_mismatch", () => {
  write(3);
  const cli = join(import.meta.dir, "..", "src", "cli.ts");
  const env = { ...process.env, STET_STATE_DIR: join(root, "state-unused") };
  const run = (args: string[]) => Bun.spawnSync(["bun", cli, ...args, "--root", root, "--json"], { env });
  const keys = join(wdir, "keys");
  expect(run(["witness", "keygen", "--out", keys]).exitCode).toBe(0);
  expect(readdirSync(keys).sort()).toEqual(["witness.pem", "witness.pub.pem"]);
  const log = join(wdir, "log.jsonl");
  const a = run(["receipts", "anchor", "--witness", log, "--witness-key", join(keys, "witness.pem"), "--issuer", "agent:acme.com/bot"]);
  expect(a.exitCode).toBe(0);
  expect(JSON.parse(a.stdout.toString())).toMatchObject({ ok: true, seq: 0, size: 3 });
  const v = run(["receipts", "verify", "--witness", log, "--witness-pub", join(keys, "witness.pub.pem")]);
  expect(v.exitCode).toBe(0);
  expect(JSON.parse(v.stdout.toString()).witness).toMatchObject({ ok: true, checkpoints: 1 });
  // An auditor with an exported copy whose second line was changed (signatures are checked separately).
  const copy = join(wdir, "copy.jsonl");
  const ls = lines();
  ls[1] = ls[1]!.replace('"search"', '"get"');
  writeFileSync(copy, ls.join("\n") + "\n");
  const bad = run(["receipts", "verify", "--file", copy, "--key", join(root, ".stet", "keys", "public.pem"), "--witness", log, "--witness-pub", join(keys, "witness.pub.pem")]);
  expect(bad.exitCode).toBe(1);
  expect(JSON.parse(bad.stdout.toString()).problems.map((p: { problem: string }) => p.problem)).toContain("witness_mismatch");
  // --witness without --witness-pub is a usage error
  expect(run(["receipts", "verify", "--witness", log]).exitCode).toBe(2);
});

test("URL witness: POST the request, get the signed entry back, read the log with GET", async () => {
  const { readWitness, submitWitness } = await import("../src/witness");
  const server = Bun.serve({
    port: 0,
    async fetch(req) {
      if (req.method === "POST") return Response.json(appendWitness(logFile(), (await req.json()) as WitnessRequest, wkey()));
      return new Response(existsSync(logFile()) ? readFileSync(logFile(), "utf8") : "");
    },
  });
  try {
    const url = `http://localhost:${server.port}/v1/witness`;
    write(2);
    const e = await submitWitness(url, request(), witness.publicPem);
    expect(e.checkpoint.size).toBe(2);
    await expect(submitWitness(url, request(), generateEd25519().publicPem)).rejects.toThrow(/does not verify/);
    const text = await readWitness(url);
    expect(checkAgainstWitness(lines(), publicKeyPem(root), text, witness.publicPem).ok).toBe(true);
  } finally {
    server.stop(true);
  }
});
