// Receipt lock follow-up (R2-003, since 0.17): sign outside the lock, append under it; failed receipts are kept.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { sign } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import type { Signer } from "../src/keys";
import { failedDir, folderPrivateKey, publicKeyPem, readReceipts, verifyReceipts, writeReceipt } from "../src/receipts";
import type { KeyObject } from "node:crypto";

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "stet-lock-"));
  process.env.STET_STATE_DIR = join(root, "state");
  writeReceipt(root, { kind: "read", agent: "agent:t", tool: "search", facts: [] }); // keys + first line
  writeFileSync(join(root, ".stet", "config.yml"), "receipts:\n  seq: true\n");
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
  delete process.env.STET_STATE_DIR;
  delete process.env.STET_RECEIPT_LOCK_TIMEOUT_MS;
});

const lockFile = () => join(root, ".stet", "receipts", ".lock");
const read = (tool = "search") => ({ kind: "read" as const, agent: "agent:t", tool, facts: [] });

/** A signer over the folder's own Ed25519 key that runs `during` while it signs. */
function signerWith(during: (call: number) => void): Signer & { calls: number } {
  const key = folderPrivateKey(root) as KeyObject;
  const s = {
    alg: "ed25519" as const,
    kind: "test-fake",
    publicPem: publicKeyPem(root),
    calls: 0,
    signRaw(data: Buffer): Buffer {
      s.calls++;
      during(s.calls);
      return sign(null, data, key);
    },
  };
  return s;
}

test("no conflict: one signature, and the lock is not held while signing", () => {
  let lockedWhileSigning: boolean | undefined;
  const s = signerWith(() => {
    lockedWhileSigning = existsSync(lockFile());
  });
  const r = writeReceipt(root, read(), s);
  expect(s.calls).toBe(1);
  expect(lockedWhileSigning).toBe(false);
  expect(r.seq).toBe(1);
  expect(verifyReceipts(root)).toMatchObject({ ok: true, count: 2, problems: [] });
});

test("another writer appends while we sign: we sign again outside the lock, chain and seq stay right", () => {
  const locked: boolean[] = [];
  const s = signerWith((call) => {
    locked.push(existsSync(lockFile()));
    if (call === 1) writeReceipt(root, read("other")); // the other writer takes the lock and appends
  });
  const r = writeReceipt(root, read("mine"), s);
  expect(s.calls).toBe(2);
  expect(locked).toEqual([false, false]);
  const all = readReceipts(root).map((x) => x.receipt);
  expect(all.map((x) => x.tool)).toEqual(["search", "other", "mine"]);
  expect(all.map((x) => x.seq)).toEqual([undefined, 1, 2]);
  expect(r.seq).toBe(2);
  expect(verifyReceipts(root)).toMatchObject({ ok: true, count: 3, problems: [] });
});

test("R3-001: losing the race 3 times, the 4th signature happens under the lock", () => {
  const locked: boolean[] = [];
  const s = signerWith((call) => {
    locked.push(existsSync(lockFile()));
    if (call <= 3) writeReceipt(root, read(`other${call}`));
  });
  writeReceipt(root, read("mine"), s);
  expect(s.calls).toBe(4);
  expect(locked).toEqual([false, false, false, true]);
  expect(readReceipts(root).map((x) => x.receipt.tool)).toEqual(["search", "other1", "other2", "other3", "mine"]);
  expect(verifyReceipts(root)).toMatchObject({ ok: true, problems: [] });
});

test("R3-003: seq switched on while we sign: the line is signed again with seq", () => {
  writeFileSync(join(root, ".stet", "config.yml"), "receipts:\n  seq: false\n");
  const s = signerWith((call) => {
    if (call === 1) writeFileSync(join(root, ".stet", "config.yml"), "receipts:\n  seq: true\n");
  });
  const r = writeReceipt(root, read("mine"), s);
  expect(s.calls).toBe(2);
  expect(r.seq).toBe(1);
});

test("R3-002: a torn last line stays one bad_json line; the next receipt is whole and verify does not crash", () => {
  const dir = join(root, ".stet", "receipts");
  const f = readdirSync(dir).filter((x) => x.endsWith(".jsonl")).sort().at(-1)!;
  appendFileSync(join(dir, f), '{"v":1,"id":"torn');
  const r = writeReceipt(root, read("after"));
  const raw = readFileSync(join(dir, f), "utf8").split("\n").filter(Boolean);
  expect(raw.at(-2)).toBe('{"v":1,"id":"torn');
  expect(JSON.parse(raw.at(-1)!).id).toBe(r.id);
  const v = verifyReceipts(root);
  expect(v.problems.map((p) => p.problem)).toContain("bad_json");
});

test("a slow signer in one process does not stall quick writers in others", async () => {
  const mod = join(import.meta.dir, "..", "src", "receipts.ts");
  const slow = `
    import { sign } from "node:crypto";
    import { folderPrivateKey, publicKeyPem, writeReceipt } from ${JSON.stringify(mod)};
    const root = ${JSON.stringify(root)};
    const key = folderPrivateKey(root);
    const s = { alg: "ed25519", kind: "test-fake", publicPem: publicKeyPem(root), signRaw(d) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1500); return sign(null, d, key); } };
    writeReceipt(root, { kind: "read", agent: "agent:slow", tool: "search", facts: [] }, s);`;
  const quick = `import { writeReceipt } from ${JSON.stringify(mod)}; const t = Date.now(); writeReceipt(${JSON.stringify(root)}, { kind: "read", agent: "agent:q", tool: "search", facts: [] }); console.log(Date.now() - t);`;
  const a = Bun.spawn(["bun", "-e", slow], { env: { ...process.env }, stdout: "pipe", stderr: "pipe" });
  await Bun.sleep(400); // a is signing now (outside the lock)
  const qs = Array.from({ length: 8 }, () => Bun.spawn(["bun", "-e", quick], { env: { ...process.env }, stdout: "pipe", stderr: "pipe" }));
  const waits = await Promise.all(qs.map(async (p) => {
    expect(await p.exited).toBe(0);
    return Number((await new Response(p.stdout).text()).trim());
  }));
  expect(await a.exited).toBe(0);
  // Each quick write took far less than the slow signature (1.5 s), so none waited for it.
  expect(Math.max(...waits)).toBeLessThan(1000);
  const all = readReceipts(root);
  expect(all.length).toBe(10);
  expect(all.map((x) => x.receipt.seq)).toEqual([undefined, ...Array.from({ length: 9 }, (_, i) => i + 1)]);
  expect(all.at(-1)!.receipt.agent).toBe("agent:slow"); // it lost the race and wrote last
  expect(verifyReceipts(root)).toMatchObject({ ok: true, count: 10, problems: [] });
}, 60_000);

test("lock never free: the fields are kept in receipts-failed, the error names the file, verify warns", () => {
  process.env.STET_RECEIPT_LOCK_TIMEOUT_MS = "300";
  // A live holder (this process, not via withStateLock): never stale.
  writeFileSync(lockFile(), JSON.stringify({ pid: process.pid, host: hostname(), ts: Date.now(), token: "x" }));
  let msg = "";
  try {
    writeReceipt(root, { kind: "act", agent: "agent:t", tool: "pay", action: "pay", facts: [], outcome: "ok", decision: "allow" });
  } catch (e) {
    msg = (e as Error).message;
  }
  rmSync(lockFile());
  expect(msg).toContain("receipt not written");
  expect(msg).toContain("receipts-failed");
  const files = readdirSync(failedDir(root));
  expect(files.length).toBe(1);
  const doc = JSON.parse(readFileSync(join(failedDir(root), files[0]!), "utf8"));
  expect(doc).toMatchObject({ v: 1, type: "stet-receipt-failed", fields: { action: "pay", outcome: "ok" } });
  expect(readReceipts(root).length).toBe(1); // nothing went into the log
  const v = verifyReceipts(root);
  expect(v.ok).toBe(true);
  expect(v.warnings?.[0]).toContain("receipts_failed: 1");
});

test("an error while signing is not mistaken for a lock timeout (no failed file)", () => {
  const s = signerWith(() => {
    throw new Error("signer broke");
  });
  expect(() => writeReceipt(root, read("mine"), s)).toThrow("signer broke");
  expect(existsSync(failedDir(root))).toBe(false);
});

test("R3-005: the failed file name ignores a caller id, and it keeps mandate fields", () => {
  process.env.STET_RECEIPT_LOCK_TIMEOUT_MS = "200";
  process.env.STET_MANDATE = "https://acme.example/mandates/1";
  writeFileSync(lockFile(), JSON.stringify({ pid: process.pid, host: hostname(), ts: Date.now(), token: "x" }));
  try {
    expect(() => writeReceipt(root, { ...read(), id: "../../../escaped" } as unknown as Parameters<typeof writeReceipt>[1])).toThrow("receipt not written");
  } finally {
    rmSync(lockFile());
    delete process.env.STET_MANDATE;
  }
  expect(existsSync(join(root, ".stet", "escaped.json"))).toBe(false);
  const files = readdirSync(failedDir(root));
  expect(files.length).toBe(1);
  expect(files[0]).not.toContain("escaped");
  const doc = JSON.parse(readFileSync(join(failedDir(root), files[0]!), "utf8"));
  expect(doc.fields.mandate).toBe("https://acme.example/mandates/1");
  expect(doc.fields.sig).toBeUndefined();
  expect(doc.fields.prev).toBeUndefined();
});

test("R3-006: an old lock file is a warning; verify --strict exits 1 on warnings", () => {
  writeFileSync(lockFile(), JSON.stringify({ pid: 1, host: hostname(), ts: 0, token: "x" }));
  const old = new Date(Date.now() - 10 * 60_000);
  utimesSync(lockFile(), old, old);
  const v = verifyReceipts(root);
  expect(v.ok).toBe(true);
  expect(v.warnings?.some((w) => w.startsWith("receipt_lock_held"))).toBe(true);
  const cli = join(import.meta.dir, "..", "src", "cli.ts");
  const run = (args: string[]) => Bun.spawnSync(["bun", cli, ...args], { cwd: root, env: { ...process.env }, stdout: "pipe", stderr: "pipe" });
  expect(run(["receipts", "verify", "--json"]).exitCode).toBe(0);
  expect(run(["receipts", "verify", "--json", "--strict"]).exitCode).toBe(1);
  rmSync(lockFile());
}, 30_000);

test("R4-003: a torn line that ends in a space: the next prev is the hash of the raw line, the chain holds", () => {
  const dir = join(root, ".stet", "receipts");
  const f = readdirSync(dir).filter((x) => x.endsWith(".jsonl")).sort().at(-1)!;
  appendFileSync(join(dir, f), '{"v":1,"query":"foo ');
  writeReceipt(root, read("after"));
  expect(verifyReceipts(root).problems.map((p) => p.problem)).toEqual(["bad_json"]);
});

test("R4-002: commands that compute over receipts stop with a clear error on a torn line", () => {
  const dir = join(root, ".stet", "receipts");
  const f = readdirSync(dir).filter((x) => x.endsWith(".jsonl")).sort().at(-1)!;
  appendFileSync(join(dir, f), '{"v":1,"id":"torn');
  writeReceipt(root, read("after"));
  expect(() => readReceipts(root)).toThrow(/not JSON .*line 2.*repairs the log/);
});

test("R4-005: verify --strict with warnings says so and reports ok false", () => {
  mkdirSync(failedDir(root), { recursive: true });
  writeFileSync(join(failedDir(root), "a.json"), "{}");
  const cli = join(import.meta.dir, "..", "src", "cli.ts");
  const r = Bun.spawnSync(["bun", cli, "receipts", "verify", "--json", "--strict"], { cwd: root, env: { ...process.env }, stdout: "pipe", stderr: "pipe" });
  expect(r.exitCode).toBe(1);
  expect(JSON.parse(r.stdout.toString())).toMatchObject({ ok: false, strict_failed: true });
});
