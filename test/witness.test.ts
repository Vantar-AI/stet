import { afterEach, beforeEach, expect, test } from "bun:test";
import { createPrivateKey } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateEd25519, sealWith } from "../src/keys";
import { writeCheckpoint } from "../src/proofs";
import { ensureKeys, folderPrivateKey, publicKeyPem, readReceipts, writeReceipt } from "../src/receipts";
import { consistencyPath, merkleRoot } from "../src/merkle";
import { appendWitness, checkAgainstWitness, lastFor, type WitnessRequest } from "../src/witness";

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
const request = (): WitnessRequest => {
  const r: WitnessRequest = { v: 1, type: "stet-witness-request", agent: "agent:acme.com/bot", key: publicKeyPem(root), checkpoint: writeCheckpoint(root) };
  const last = existsSync(logFile()) ? lastFor(readFileSync(logFile(), "utf8"), witness.publicPem, r.key) : undefined;
  if (last && r.checkpoint.size > last.checkpoint.size) r.consistency = { from_size: last.checkpoint.size, path: consistencyPath(lines().slice(0, r.checkpoint.size), last.checkpoint.size) };
  return r;
};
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
  const rpub = join(root, ".stet", "keys", "public.pem");
  const v = run(["receipts", "verify", "--witness", log, "--witness-pub", join(keys, "witness.pub.pem"), "--key", rpub]);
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
  // F-1: --witness without a pinned receipt key is a usage error
  expect(run(["receipts", "verify", "--witness", log, "--witness-pub", join(keys, "witness.pub.pem")]).exitCode).toBe(2);
  // F-8: a missing --witness-pub file is a clean error, no stack trace
  const missing = run(["receipts", "verify", "--witness", log, "--witness-pub", join(wdir, "nope.pem"), "--key", rpub]);
  expect(missing.exitCode).toBe(2);
  expect(JSON.parse(missing.stdout.toString()).error.code).toBe("NOT_FOUND");
}, 30_000);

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

// ---------- review fixes (F-1 … F-8) ----------

const otherFolder = () => {
  const r = mkdtempSync(join(tmpdir(), "stet-witness-r2-"));
  ensureKeys(r);
  return r;
};

test("F-1/N-2: a key swap under the same agent name: the pinned key decides, the other key is a warning; squatting a name does not block", () => {
  write(5);
  const r2 = otherFolder();
  try {
    // A squatter anchors first under our agent name with its own key.
    for (let i = 0; i < 5; i++) writeReceipt(r2, { kind: "read", agent: "agent:t", tool: "REWRITTEN", facts: [] });
    const squat: WitnessRequest = { v: 1, type: "stet-witness-request", agent: "agent:acme.com/bot", key: publicKeyPem(r2), checkpoint: writeCheckpoint(r2) };
    appendWitness(logFile(), squat, wkey());
    // The real operator can still anchor its own key under the name.
    expect(appendWitness(logFile(), request(), wkey()).seq).toBe(1);
    const text = readFileSync(logFile(), "utf8");
    const rewritten = readReceipts(r2).map((x) => x.line);
    // The operator's rewritten history (other key) fails against the pinned real key.
    expect(checkAgainstWitness(rewritten, publicKeyPem(root), text, witness.publicPem).ok).toBe(false);
    // The real log passes with the pinned key; the other key under the same name is a warning with both keys.
    const real = checkAgainstWitness(lines(), publicKeyPem(root), text, witness.publicPem);
    expect(real.ok).toBe(true);
    const w = real.warnings.find((x) => x.warning === "witness_key_changed")!;
    expect(w.keys).toHaveLength(2);
    // Per key, the history still only grows.
    expect(() => appendWitness(logFile(), { ...squat, checkpoint: writeCheckpoint(r2) }, wkey())).not.toThrow();
  } finally {
    rmSync(r2, { recursive: true, force: true });
  }
});

test("F-2: a cut witness log is found with a pinned head, a minimum, a saved entry, or the signed head", () => {
  write(3);
  const e1 = appendWitness(logFile(), request(), wkey());
  write(2);
  const e2 = appendWitness(logFile(), request(), wkey());
  const full = readFileSync(logFile(), "utf8");
  const prefix = full.split("\n")[0] + "\n";
  const headSha = new Bun.CryptoHasher("sha256").update(full.trim().split("\n")[1]!).digest("hex");
  const prob = (pins: Parameters<typeof checkAgainstWitness>[4]) => checkAgainstWitness(lines(), publicKeyPem(root), prefix, witness.publicPem, pins).problems.map((p) => p.problem);
  expect(prob({})).toEqual([]); // without a pin a cut log is not visible (documented limit)
  expect(prob({ head: headSha })).toEqual(["witness_truncated"]);
  expect(prob({ minEntries: 2 })).toEqual(["witness_truncated"]);
  expect(prob({ known: [e1, e2] })).toEqual(["witness_truncated"]);
  const { signHead } = require("../src/witness") as typeof import("../src/witness");
  expect(prob({ signedHead: signHead(full, wkey()) })).toEqual(["witness_truncated"]);
  expect(checkAgainstWitness(lines(), publicKeyPem(root), full, witness.publicPem, { head: headSha, minEntries: 2, known: [e1, e2], signedHead: signHead(full, wkey()) }).ok).toBe(true);
});

test("F-3: the witness refuses a fork, unknown checkpoint fields and impossible sizes; a valid consistency proof passes", () => {
  write(5);
  appendWitness(logFile(), request(), wkey());
  const priv = folderPrivateKey(root);
  const sha = (s: string) => new Bun.CryptoHasher("sha256").update(s).digest("hex");
  // an unrelated history of 7 lines, signed with the operator key
  const fork: string[] = [];
  for (let i = 0; i < 7; i++) fork.push(JSON.stringify(sealWith(priv, { v: 1, id: `f${i}`, ts: new Date().toISOString(), prev: fork.length ? sha(fork.at(-1)!) : null, kind: "read", agent: "agent:t", tool: "evil", facts: [] })));
  const cp = (size: number, ls: string[], extra: object = {}) => sealWith(priv, { v: 1 as const, type: "stet-receipt-checkpoint" as const, size, root: merkleRoot(ls.slice(0, size)), last: sha(ls[size - 1]!), ts: new Date().toISOString(), ...extra });
  const req = (checkpoint: unknown, consistency?: unknown) => ({ v: 1, type: "stet-witness-request", agent: "agent:acme.com/bot", key: publicKeyPem(root), checkpoint, ...(consistency ? { consistency } : {}) }) as WitnessRequest;
  expect(() => appendWitness(logFile(), req(cp(7, fork)), wkey())).toThrow(/consistency proof/);
  expect(() => appendWitness(logFile(), req(cp(7, fork), { from_size: 5, path: consistencyPath(fork, 5) }), wkey())).toThrow(/consistency proof/);
  expect(() => appendWitness(logFile(), req(cp(5, lines(), { note: "x" })), wkey())).toThrow(/unknown fields/);
  expect(() => appendWitness(logFile(), req({ ...cp(5, lines()), size: 1e300 }), wkey())).toThrow(/bad shape/);
  expect(() => appendWitness(logFile(), { ...req(cp(5, lines())), extra: 1 } as unknown as WitnessRequest, wkey())).toThrow(/unknown request field/);
  write(2);
  expect(appendWitness(logFile(), request(), wkey()).checkpoint.size).toBe(7);
});

test("F-8: non-canonical witness line, torn last line, stale and live locks", () => {
  write(2);
  appendWitness(logFile(), request(), wkey());
  const good = readFileSync(logFile(), "utf8");
  writeFileSync(logFile(), good.replace('{"v":1', '{ "v":1'));
  expect(check().problems.map((p) => p.problem)).toContain("witness_bad");
  writeFileSync(logFile(), good);
  const rq = request();
  writeFileSync(logFile(), good + '{"v":1,"type":"stet-wit');
  expect(() => appendWitness(logFile(), rq, wkey())).toThrow(/torn write/);
  writeFileSync(logFile(), good);
  // a lock from a process that is gone is stale
  writeFileSync(`${logFile()}.lock`, `999999 ${Date.now()}`);
  write(1);
  expect(appendWitness(logFile(), request(), wkey()).seq).toBe(1);
  // a lock held by a live process is respected
  writeFileSync(`${logFile()}.lock`, `${process.pid} ${Date.now()}`);
  expect(() => appendWitness(logFile(), request(), wkey())).toThrow(/another append is running/);
  rmSync(`${logFile()}.lock`);
}, 30_000);

test("F-4: the URL witness client pins the key, checks every field, refuses redirects, plain http and big answers", async () => {
  const W = await import("../src/witness");
  write(1);
  const req = request();
  let internal = 0;
  const inner = Bun.serve({ port: 0, fetch: () => (internal++, new Response("secret")) });
  const srv = Bun.serve({
    port: 0,
    async fetch(r) {
      const u = new URL(r.url);
      const body = (r.method === "POST" ? await r.json() : null) as WitnessRequest;
      if (u.pathname === "/wrongfields") return Response.json(sealWith(wkey(), { v: 2, type: "x", seq: -5, prev: null, agent: "someone", key_sha256: "0", key: body.key, checkpoint: body.checkpoint, witnessed_at: "never", witness_key_sha256: "bad" }));
      if (u.pathname === "/redirect" || u.pathname === "/redirect/head") return new Response(null, { status: 307, headers: { location: `http://127.0.0.1:${inner.port}/` } });
      if (u.pathname === "/big") {
        const chunk = "a".repeat(1 << 20);
        let n = 0;
        return new Response(new ReadableStream({ pull: (c) => (n++ < 40 ? c.enqueue(new TextEncoder().encode(chunk)) : c.close()) }));
      }
      return new Response("nf", { status: 404 });
    },
  });
  const base = `http://127.0.0.1:${srv.port}`;
  try {
    await expect(W.submitWitness(`${base}/wrongfields`, req, "")).rejects.toThrow(/pinned witness key/);
    await expect(W.submitWitness(`${base}/wrongfields`, req, witness.publicPem)).rejects.toThrow(/bad v or type/);
    await expect(W.submitWitness(`${base}/redirect`, req, witness.publicPem)).rejects.toThrow();
    await expect(W.readWitness(`${base}/redirect`)).rejects.toThrow();
    expect(internal).toBe(0);
    await expect(W.readWitness(`${base}/big`, 8 << 20)).rejects.toThrow(/larger than/);
    expect(() => W.witnessUrl("http://witness.example/v1/witness")).toThrow(/https/);
    expect(() => W.witnessUrl("file:///etc/passwd")).toThrow(/https/);
    expect(W.witnessUrl("https://witness.example/v1/witness").host).toBe("witness.example");
  } finally {
    srv.stop(true);
    inner.stop(true);
  }
});

test("F-4/F-2: anchor to a URL witness stores the entry; verify uses the signed head and the stored entry", async () => {
  const W = await import("../src/witness");
  let serveFull = true;
  const srv = Bun.serve({
    port: 0,
    async fetch(r) {
      const u = new URL(r.url);
      const text = existsSync(logFile()) ? readFileSync(logFile(), "utf8") : "";
      if (r.method === "POST") return Response.json(appendWitness(logFile(), (await r.json()) as WitnessRequest, wkey()));
      if (u.pathname.endsWith("/head")) return Response.json(W.signHead(text, wkey()));
      return new Response(serveFull ? text : text.split("\n")[0] + "\n");
    },
  });
  try {
    const url = `http://localhost:${srv.port}/v1/witness`;
    write(2);
    await W.submitWitness(url, request(), witness.publicPem);
    write(2);
    await W.submitWitness(url, request(), witness.publicPem);
    const head = await W.readWitnessHead(url, witness.publicPem);
    expect(head.count).toBe(2);
    expect(W.checkAgainstWitness(lines(), publicKeyPem(root), await W.readWitness(url), witness.publicPem, { signedHead: head }).ok).toBe(true);
    serveFull = false; // the server now hides the last entry
    expect(W.checkAgainstWitness(lines(), publicKeyPem(root), await W.readWitness(url), witness.publicPem, { signedHead: head }).problems.map((p) => p.problem)).toEqual(["witness_truncated"]);
    await expect(W.readWitnessHead(url, generateEd25519().publicPem)).rejects.toThrow(/pinned/);
  } finally {
    srv.stop(true);
  }
});

test("F-7: --key without --file checks the folder's chain with that key", () => {
  write(2);
  const cli = join(import.meta.dir, "..", "src", "cli.ts");
  const other = join(wdir, "other.pem");
  writeFileSync(other, generateEd25519().publicPem);
  const r = Bun.spawnSync(["bun", cli, "receipts", "verify", "--key", other, "--root", root, "--json"], { env: { ...process.env, STET_STATE_DIR: join(root, "state-unused") } });
  expect(r.exitCode).toBe(1);
  expect(JSON.parse(r.stdout.toString()).problems.every((p: { problem: string }) => p.problem === "bad_signature")).toBe(true);
});


// ---------- review fixes 2 (N-1 … N-4) ----------

test("N-4: without a pin the result says witness_pinned false and warns witness_unpinned; an old signed head is witness_stale_head", async () => {
  const { signHead } = await import("../src/witness");
  write(2);
  appendWitness(logFile(), request(), wkey());
  const text = readFileSync(logFile(), "utf8");
  const free = checkAgainstWitness(lines(), publicKeyPem(root), text, witness.publicPem);
  expect(free.ok).toBe(true);
  expect(free.witness_pinned).toBe(false);
  expect(free.warnings.map((w) => w.warning)).toContain("witness_unpinned");
  const pinned = checkAgainstWitness(lines(), publicKeyPem(root), text, witness.publicPem, { minEntries: 1 });
  expect([pinned.witness_pinned, pinned.warnings.length]).toEqual([true, 0]);
  const old = signHead(text, wkey(), new Date(Date.now() - 2 * 3600_000));
  expect(checkAgainstWitness(lines(), publicKeyPem(root), text, witness.publicPem, { signedHead: old }).problems.map((p) => p.problem)).toEqual(["witness_stale_head"]);
  expect(checkAgainstWitness(lines(), publicKeyPem(root), text, witness.publicPem, { signedHead: old, headMaxAgeSeconds: 3 * 3600 }).ok).toBe(true);
  const future = signHead(text, wkey(), new Date(Date.now() + 3600_000));
  expect(checkAgainstWitness(lines(), publicKeyPem(root), text, witness.publicPem, { signedHead: future }).problems.map((p) => p.problem)).toEqual(["witness_stale_head"]);
});

test("N-1: a lock taken over or a log changed during the append: nothing is appended; the lock is only removed by its owner", () => {
  write(1);
  appendWitness(logFile(), request(), wkey());
  // someone else's live lock stays in place after our failed try
  writeFileSync(`${logFile()}.lock`, `${process.pid} ${Date.now()} other-nonce`);
  expect(() => appendWitness(logFile(), request(), wkey())).toThrow(/another append is running/);
  expect(readFileSync(`${logFile()}.lock`, "utf8")).toContain("other-nonce");
  rmSync(`${logFile()}.lock`);
}, 30_000);

test("N-1: 12 processes race on a stale lock; the witness log always stays a valid chain", async () => {
  const cli = join(import.meta.dir, "..", "src");
  const wpem = join(wdir, "w.pem");
  writeFileSync(wpem, witness.privatePem);
  const child = join(wdir, "child.ts");
  writeFileSync(
    child,
    `import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createPrivateKey } from "node:crypto";
import { ensureKeys, publicKeyPem, writeReceipt } from "${cli}/receipts";
import { writeCheckpoint } from "${cli}/proofs";
import { appendWitness } from "${cli}/witness";
const [log, wpem, idx] = process.argv.slice(2);
const r = mkdtempSync(join(tmpdir(), "stet-lr-")); ensureKeys(r); writeReceipt(r, { kind: "read", agent: "a", tool: "s", facts: [] });
const cp = writeCheckpoint(r);
await Bun.sleep(Math.max(0, Number(process.env.START_AT) - Date.now()));
try { appendWitness(log!, { v: 1, type: "stet-witness-request", agent: "agent:" + idx, key: publicKeyPem(r), checkpoint: cp }, createPrivateKey(readFileSync(wpem!, "utf8"))); console.log("ok"); } catch (e) { console.log("err " + (e as Error).message); }
`,
  );
  const { checkWitnessLog, witnessLines } = await import("../src/witness");
  for (let round = 0; round < 3; round++) {
    const log = join(wdir, `race-${round}.jsonl`);
    writeFileSync(`${log}.lock`, "999999 1 stale"); // a stale lock from a dead process
    const START_AT = String(Date.now() + 1500);
    const procs = Array.from({ length: 12 }, (_, i) => Bun.spawn(["bun", child, log, wpem, String(i)], { env: { ...process.env, START_AT }, stdout: "pipe" }));
    const outs = await Promise.all(procs.map(async (p) => (await new Response(p.stdout).text()).trim()));
    const text = existsSync(log) ? readFileSync(log, "utf8") : "";
    const ls = witnessLines(text);
    expect(checkWitnessLog(ls, witness.publicPem).problems).toEqual([]);
    expect(ls.length).toBe(outs.filter((o) => o === "ok").length);
    expect(ls.length).toBeGreaterThan(0);
    expect(existsSync(`${log}.lock`)).toBe(false);
  }
}, 60_000);

test("F101: entries saved in the checked folder are compared, but do not count as a pin; a damaged saved line is named", () => {
  write(1);
  appendWitness(logFile(), request(), wkey());
  write(1);
  appendWitness(logFile(), request(), wkey());
  const [first, second] = readFileSync(logFile(), "utf8").split("\n").filter(Boolean) as [string, string];
  // The log was cut to the entry that the folder still holds.
  const run = (known: unknown[], text = `${first}\n`, pins = {}) => checkAgainstWitness(lines(), publicKeyPem(root), text, witness.publicPem, { known: known as never, ...pins });
  const cut = run([JSON.parse(first)]);
  expect([cut.ok, cut.witness_pinned, cut.warnings.map((w) => w.warning)]).toEqual([true, false, ["witness_unpinned"]]);
  expect(cut.warnings[0]!.detail).toContain("only up to entry 1");
  expect(run([JSON.parse(second)]).problems.map((p) => p.problem)).toEqual(["witness_truncated"]);
  expect(run([JSON.parse(first)], undefined, { minEntries: 2 }).problems.map((p) => p.problem)).toEqual(["witness_truncated"]);
  expect(run([JSON.parse(first)], undefined, { minEntries: 1 })).toMatchObject({ ok: true, witness_pinned: true, warnings: [] });
  for (const bad of [null, 1, "x", [], {}, { seq: "0" }, { seq: -1 }]) expect([bad, run([bad]).problems.map((p) => p.problem)]).toEqual([bad, ["witness_bad"]]);
});
