// What this machine has seen of a registry (src/seen.ts): a revocation is not forgotten when an older copy comes back
// (F35), and the memory itself can never lock a user out without a named way back.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { applyStrict, verifyDocument, verifyTarget, type AgentVerifyOptions } from "../src/agentverify";
import { certStatus } from "../src/killswitch";
import { certSha, selfDeclare } from "../src/agentcert";
import { recordAction } from "../src/act";
import { loadIssuer, logHeadOf, refreshRevocations, signRevocations, verifyLog, type RevocationList } from "../src/issuer";
import { sealWith, sha } from "../src/keys";
import { readReceipts } from "../src/receipts";
import { verifyRegistry } from "../src/registry";
import { recall, remember } from "../src/seen";
import { at, json, keyPair, OFFICIAL, useHosts, world, type Pair, type World } from "./helpers/registry-world";

let tmp: string;
let net: ReturnType<typeof useHosts> | undefined;
const keep = { ...process.env };
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-rm-")));
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_CERT", "STET_MANDATE"]) delete process.env[k];
});
afterEach(() => {
  net?.restore();
  net = undefined;
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});
const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const memDir = () => join(tmp, "local-state", "registry");
const memFiles = () => (existsSync(memDir()) ? readdirSync(memDir()).map((f) => join(memDir(), f)) : []);
const cli = (...args: string[]) => {
  const p = Bun.spawnSync(["bun", CLI, ...args], { env: { ...process.env, NODE_ENV: "" } as Record<string, string> });
  return { code: p.exitCode, out: p.stdout.toString(), err: p.stderr.toString() };
};

/** Two certificates; `old` is a full copy of the registry from before `cb` was revoked, still fresh. */
function setup() {
  const w = world(tmp);
  const [a, b] = [w.op("a"), w.op("b")];
  const [ca, cb] = [w.issue(a), w.issue(b)];
  w.refresh(at(-0.1), 48);
  w.build();
  const old = join(tmp, "old");
  cpSync(w.reg, old, { recursive: true });
  let serve = w.reg;
  const o: AgentVerifyOptions = { roots: w.roots, wellKnown: () => "https://wk.test/none" };
  const hosts = (more: object = {}) => {
    net?.restore();
    net = useHosts({ [OFFICIAL]: (u) => { const f = Bun.file(join(serve, u.pathname)); return existsSync(join(serve, u.pathname)) ? new Response(f) : new Response("", { status: 404 }); }, "wk.test": () => new Response("", { status: 404 }), ...more });
  };
  hosts();
  const check = async (serial: string, x: Partial<AgentVerifyOptions> = {}) => (await verifyTarget(serial, { ...o, ...x })).results[0]!;
  const kill = (op: { root: string }, serial: string, x = {}) => {
    rmSync(join(op.root, ".stet/cache"), { recursive: true, force: true });
    return certStatus(op.root, serial, { roots: w.roots, ...x });
  };
  return { w, a, b, ca, cb, o, old, hosts, check, kill, show: (d: string) => { serve = d; }, strict: async (s: string) => applyStrict(await verifyTarget(s, o)) };
}

test("F35: after a revocation was seen, an older copy of the registry does not bring the certificate back", async () => {
  const s = setup();
  s.w.revoke(s.cb.serial);
  s.w.refresh();
  s.w.build();
  expect((await s.check(s.ca.serial)).valid).toBe(true); // a check of ANY certificate there is enough
  s.show(s.old);
  const r = await s.check(s.cb.serial);
  expect(r.reasons).toEqual(["revoked"]);
  expect(r.details.join()).toContain("seen at https://");
  expect((await s.kill(s.b, s.cb.serial)).reasons).toEqual(["revoked"]); // with .stet/cache deleted
  // The other certificate: a copy that lags is a warning, and --strict fails.
  const ok = await s.check(s.ca.serial);
  expect(ok.valid).toBe(true);
  expect(ok.warnings.join("\n")).toContain("status_rollback: https://");
  expect((await s.strict(s.ca.serial)).results[0]!.reasons).toEqual(["strict_unchecked"]);
  const k = await s.kill(s.a, s.ca.serial);
  expect(k.ok).toBe(true);
  expect(k.warnings.join()).toContain("status_rollback");
  s.show(s.w.reg);
  expect((await s.strict(s.ca.serial)).results[0]!.warnings.join()).not.toContain("status_rollback");
});

test("the kill switch fills the memory too, and a copy at another address, or files given by hand, meet it", async () => {
  const s = setup();
  s.w.revoke(s.cb.serial);
  s.w.refresh();
  s.w.build();
  expect((await s.kill(s.a, s.ca.serial)).ok).toBe(true);
  s.hosts({ "mirror.test": s.old });
  expect((await s.check(s.cb.serial, { registry: "https://mirror.test" })).reasons).toEqual(["revoked"]);
  const files = { issuerFile: join(s.old, ".well-known/stet-issuer.json"), revokedFile: join(s.old, "v1/revoked.json"), logFile: join(s.old, "v1/log.jsonl"), offline: true };
  const r = (await verifyTarget(s.w.file(s.cb), { ...s.o, ...files })).results[0]!;
  expect(r.reasons).toEqual(["revoked"]);
  expect(r.warnings.join()).not.toContain("status_rollback"); // old files were given on purpose
});

test("a key revocation that was seen stays, and stops only the lines after it", async () => {
  const s = setup();
  const cc = s.w.issue(s.w.op("c"), s.w.aud);
  s.w.refresh();
  s.w.build();
  const before = join(tmp, "before");
  cpSync(s.w.reg, before, { recursive: true });
  s.w.stopKey("aud-1");
  s.w.refresh();
  s.w.build();
  expect((await s.check(s.ca.serial)).valid).toBe(true);
  s.show(before);
  expect((await s.check(cc.serial)).reasons).toEqual(["untrusted_issuer"]);
  expect((await s.check(s.ca.serial)).valid).toBe(true); // the old log still verifies up to the stop
});

test("two histories: another line where one was seen is status_rollback, and the command in the message ends it", async () => {
  const s = setup();
  expect((await s.check(s.ca.serial)).valid).toBe(true);
  // The registry goes back and continues with another line.
  const log = s.w.log();
  writeFileSync(join(s.w.state, "log.jsonl"), log.slice(0, -1).join("\n") + "\n");
  rmSync(join(s.w.state, "revoked.json"));
  s.w.issue(s.w.op("z"));
  s.w.refresh();
  s.w.build();
  const r = await s.check(s.ca.serial);
  expect([r.valid, r.reasons]).toEqual([false, ["status_rollback"]]);
  const k = await s.kill(s.a, s.ca.serial);
  expect([k.ok, k.reasons]).toEqual([false, ["status_rollback"]]);
  const cmd = `stet agent forget-registry --registry https://${OFFICIAL}`;
  expect(r.details.join()).toContain(cmd);
  expect(k.operator_hint).toContain(cmd);
  const done = cli(...cmd.split(" ").slice(1), "--json");
  expect([done.code, JSON.parse(done.out).forgotten.length]).toEqual([0, 1]);
  expect((await s.check(s.ca.serial)).valid).toBe(true);
  expect((await s.kill(s.a, s.ca.serial)).ok).toBe(true);
  expect(cli("agent", "forget-registry").code).toBe(2);
}, 30_000);

test("a wrong registry that was chosen once never poisons the memory of the pinned one", async () => {
  const s = setup();
  // A thief of the issuing key copies the log, revokes the honest certificate there and goes on with own lines.
  const evil = join(tmp, "evil");
  const real = s.w.log();
  const revoked = readFileSync(join(s.w.state, "revoked.json"), "utf8");
  s.w.revoke(s.ca.serial);
  s.w.issue(s.w.op("thief"));
  s.w.refresh();
  s.w.build();
  cpSync(s.w.reg, evil, { recursive: true });
  writeFileSync(join(s.w.state, "log.jsonl"), real.join("\n") + "\n");
  writeFileSync(join(s.w.state, "revoked.json"), revoked);
  s.w.issue(s.w.op("honest"));
  s.w.refresh();
  s.w.build();
  s.hosts({ "evil.test": evil });
  expect((await s.check(s.ca.serial, { registry: "https://evil.test" })).reasons).toEqual(["revoked"]);
  expect((await s.kill(s.a, s.ca.serial, { registry: "https://evil.test" })).ok).toBe(false);
  expect(memFiles()).toHaveLength(1);
  const r = await s.strict(s.ca.serial);
  expect(r.results[0]!.reasons).toEqual(["strict_unchecked"]); // only the domain list, which is not there
  expect(r.results[0]!.warnings.join()).not.toContain("rollback");
  expect((await certStatus(s.a.root, s.ca.serial, { roots: s.w.roots })).ok).toBe(true); // .stet/cache still holds the wrong one
  expect((await s.kill(s.a, s.ca.serial)).ok).toBe(true);
  expect(memFiles()).toHaveLength(2);
});

test("a damaged, huge or newer memory: the plain check warns, --strict and the kill switch fail, each names the command", async () => {
  const s = setup();
  expect((await s.check(s.ca.serial)).valid).toBe(true);
  const [f] = memFiles();
  const cmd = `stet agent forget-registry --registry https://${OFFICIAL}`;
  for (const text of ["{ cut", "[]", '{"v":1}', '{"v":2,"type":"stet-registry-memory"}', " ".repeat((16 << 20) + 1)]) {
    writeFileSync(f!, text);
    const r = await s.check(s.ca.serial);
    expect(r.valid).toBe(true);
    expect(r.warnings.find((x) => x.startsWith("rollback not checked"))).toContain(cmd);
    expect((await s.strict(s.ca.serial)).valid).toBe(false);
    const k = await s.kill(s.a, s.ca.serial);
    expect([k.ok, k.reasons]).toEqual([false, ["status_unchecked"]]);
    expect(k.operator_hint).toContain(cmd);
    expect(readFileSync(f!, "utf8")).toBe(text); // never replaced on its own
  }
  expect(cli(...cmd.split(" ").slice(1)).code).toBe(0);
  expect((await s.kill(s.a, s.ca.serial)).ok).toBe(true);
}, 30_000);

test("a time from the future in the memory calls no honest list old, and a list from the future is not remembered as newest", async () => {
  const s = setup();
  await s.check(s.ca.serial);
  const [f] = memFiles();
  const m = JSON.parse(readFileSync(f!, "utf8"));
  writeFileSync(f!, JSON.stringify({ ...m, list_updated: at(400), seen_at: at(400) }));
  const r = await s.check(s.ca.serial);
  expect(r.valid).toBe(true);
  expect(r.warnings.join()).not.toContain("rollback");
  expect(JSON.parse(readFileSync(f!, "utf8")).list_updated).toBe(m.list_updated); // and it is put right
  s.w.refresh(at(1));
  s.w.build();
  await s.check(s.ca.serial);
  expect(JSON.parse(readFileSync(f!, "utf8")).list_updated).toBe(m.list_updated);
});

test("a state folder that cannot be written or read is a warning, and the check goes on", async () => {
  const s = setup();
  if (process.getuid?.() === 0) return;
  mkdirSync(memDir(), { recursive: true });
  for (const mode of [0o500, 0o000]) {
    chmodSync(memDir(), mode);
    try {
      const r = await s.check(s.ca.serial);
      expect([mode, r.valid]).toEqual([mode, true]);
      expect(r.warnings.join("\n")).toContain("registry memory not kept");
      expect((await s.kill(s.a, s.ca.serial)).ok).toBe(true);
    } finally {
      chmodSync(memDir(), 0o700);
    }
  }
});

test("nothing is remembered from a list or log that does not verify, offline, or in the web verifier", async () => {
  const s = setup();
  await verifyDocument(s.ca, { ...s.o, noFiles: true });
  await verifyTarget(s.w.file(s.ca), { ...s.o, offline: true, registry: s.w.reg });
  const bad = join(tmp, "bad");
  cpSync(s.w.reg, bad, { recursive: true });
  const p = join(bad, "v1/log.jsonl");
  writeFileSync(p, readFileSync(p, "utf8").replace(/"ts":"20/, '"ts":"19'));
  s.show(bad);
  expect((await s.check(s.ca.serial)).valid).toBe(false);
  expect(memFiles()).toEqual([]);
});

test("upgrade: a status cache from 0.23.0 goes on, and what it knows moves into the memory", async () => {
  const s = setup();
  s.w.revoke(s.cb.serial);
  s.w.refresh();
  s.w.build();
  const file = (r: string) => readFileSync(join(s.w.reg, r), "utf8");
  // As 0.23.0 wrote it: one file, the three documents as fetched.
  const cache = (age: number) => {
    for (const o of [s.a, s.b]) {
      mkdirSync(join(o.root, ".stet/cache"), { recursive: true });
      writeFileSync(join(o.root, ".stet/cache/status.json"), JSON.stringify({ v: 1, type: "stet-status-cache", registry: `https://${OFFICIAL}`, fetched_at: at(0, -age), issuer: JSON.parse(file(".well-known/stet-issuer.json")), revoked: JSON.parse(file("v1/revoked.json")), log: file("v1/log.jsonl").split("\n").filter(Boolean) }) + "\n");
    }
  };
  const run = async (o: { root: string }, c: object) => certStatus(o.root, s.w.file(c), { roots: s.w.roots });
  cache(60_000);
  net!.restore();
  net = useHosts({}); // a fresh cache needs no registry
  expect((await run(s.a, s.ca)).ok).toBe(true);
  expect((await run(s.b, s.cb)).reasons).toEqual(["revoked"]);
  // Too old to use alone: the registry is read, an old copy of it does not win, and the memory now knows it too.
  cache(3_600_000);
  s.hosts();
  s.show(s.old);
  expect((await run(s.b, s.cb)).reasons).toEqual(["revoked"]);
  expect((await s.kill(s.b, s.cb.serial)).reasons).toEqual(["revoked"]);
  expect((await s.check(s.cb.serial)).reasons).toEqual(["revoked"]);
});

// ---------- what an attacker controls, one test each ----------
// The bytes of a line, the first line, junk lines, a log that is shorter or goes another way, lines of an auditor key,
// lists of a status key, the unsigned issuer document, another address, the size, the moment, and what the agent reads.

const URL_ = `https://${OFFICIAL}`;
/** A log with one more line, signed by `k`. */
const plus = (lines: string[], k: Pair, keyId: string, e: object, ts = at(-0.4)) => [...lines, JSON.stringify(sealWith(k.priv, { v: 1, seq: lines.length, ts, ...e, key_id: keyId, prev: lines.length ? sha(lines.at(-1)!) : null }))];
const listFor = (k: Pair, keyId: string, log: string[], entries: RevocationList["entries"] = [], ts = at(0, -1000)) => signRevocations(k.priv, keyId, entries, ts, 48, logHeadOf(log));
/** Other bytes, the same meaning and the same signature. */
const rewrites = (line: string) => [line.replace('{"v"', '{ "v"'), line.replace('"event"', '"\\u0065vent"'), JSON.stringify(Object.fromEntries(Object.entries(JSON.parse(line)).reverse())), line.replace('"v":1', '"v":1.0'), line.replace('"v":1', '"v":7,"v":1')];
/** Since 0.31.1 the log check refuses the last one of these, a key twice. What the line says counts all the same. */
const twofold = (line: string) => line.startsWith('{"v":7,"v":1');
/** A copy of the registry with other documents. */
let copies = 0;
function copyWith(w: World, x: { log?: string[]; list?: object; issuer?: object }) {
  const d = join(tmp, `copy-${copies++}`);
  cpSync(w.reg, d, { recursive: true });
  if (x.log) writeFileSync(join(d, "v1/log.jsonl"), x.log.join("\n") + "\n");
  if (x.list) writeFileSync(join(d, "v1/revoked.json"), JSON.stringify(x.list));
  if (x.issuer) w.putIssuer(x.issuer, d);
  return d;
}

test("G3-001: a mirror with a revoked issuing key and a rewritten or another first line stays refused", async () => {
  const s = setup();
  const { w, b, cb } = s;
  const other = world(tmp, "other", w.root); // another registry of the same root
  const oldIssuer = loadIssuer(w.state);
  const before = w.log();
  w.del(keyPair(), "issuing", "iss-2");
  w.revoke(cb.serial);
  refreshRevocations(w.state, w.stat.priv, at(-0.3), 48);
  w.stopKey("iss-1");
  refreshRevocations(w.state, w.stat.priv, at(0), 48);
  w.build();
  expect((await s.check(cb.serial)).valid).toBe(false);
  for (const first of [before[0]!, ...rewrites(before[0]!), other.log()[0]!]) {
    expect(verifyLog([first], oldIssuer, w.roots.roots).ok).toBe(!twofold(first)); // the signature is good each time
    const log = plus([first], w.iss, "iss-1", { event: "issue", serial: cb.serial, cert_sha256: certSha(cb) }, at(-90));
    s.show(copyWith(w, { log, list: listFor(w.iss, "iss-1", log), issuer: oldIssuer }));
    const r = await s.check(cb.serial);
    expect([first.slice(0, 40), r.valid, r.reasons]).toEqual([first.slice(0, 40), false, expect.arrayContaining(["untrusted_issuer", "revoked"])]);
    expect((await s.strict(cb.serial)).valid).toBe(false);
    expect((await s.kill(b, cb.serial)).ok).toBe(false);
    // The same copy at another address, where this machine has seen nothing.
    s.hosts({ "mirror.test": copyWith(w, { log, list: listFor(w.iss, "iss-1", log), issuer: oldIssuer }) });
    expect((await s.check(cb.serial, { registry: "https://mirror.test" })).reasons).toEqual(expect.arrayContaining(["untrusted_issuer", "revoked"]));
  }
  expect(memFiles().filter((f) => json(f).registry === URL_)).toHaveLength(1);
});

test("G3-001: a rewritten last line, once, does not make the honest registry another history, in the memory and in the folder's cache", async () => {
  const s = setup();
  const { w, a, ca } = s;
  w.issue(w.op("c")); // after the last list, so no log_head names its bytes
  w.build();
  const log = w.log();
  const get = () => certStatus(a.root, w.file(ca), { roots: w.roots, maxAge: 0 }); // keeps .stet/cache
  for (const last of rewrites(log.at(-1)!)) {
    s.show(copyWith(w, { log: [...log.slice(0, -1), last] }));
    expect([(await s.check(ca.serial)).valid, (await get()).ok]).toEqual([!twofold(last), !twofold(last)]);
    s.show(w.reg);
    expect([(await s.check(ca.serial)).reasons, (await get()).reasons]).toEqual([[], []]);
  }
});

test("G3-002: an auditor key cannot revoke the certificate of another key through the memory, not even before it is issued", async () => {
  const s = setup();
  const { w, a, ca } = s;
  const cc = w.issue(w.op("c"), w.aud);
  const next = "sac_2026_000900";
  let log = w.log();
  for (const serial of [ca.serial, next, cc.serial]) {
    log = plus(log, w.aud, "aud-1", { event: "issue", serial, cert_sha256: "0".repeat(64) });
    log = plus(log, w.aud, "aud-1", { event: "revoke", serial, reason: "misstatement" });
  }
  writeFileSync(join(w.state, "log.jsonl"), log.join("\n") + "\n");
  writeFileSync(join(w.state, "revoked.json"), JSON.stringify(listFor(w.stat, "stat-1", log)));
  w.build();
  for (let i = 0; i < 2; i++) expect([(await s.check(ca.serial)).reasons, (await s.kill(a, ca.serial)).ok]).toEqual([[], true]);
  const late = w.issue(w.op("late"), w.iss, at(-0.1), { serial: next });
  writeFileSync(join(w.state, "revoked.json"), JSON.stringify(listFor(w.stat, "stat-1", w.log())));
  w.build();
  expect((await s.check(late.serial)).reasons).toEqual([]);
  // Its own certificate it does revoke, and that is remembered.
  s.show(s.old);
  expect((await s.check(w.file(cc))).reasons).toContain("revoked");
});

test("G3-006: a list of a status key counts until the root stops that key; what has a log line counts for ever", async () => {
  const s = setup();
  const { w, a, ca, cb } = s;
  w.revoke(cb.serial);
  const entries = json<RevocationList>(join(w.state, "revoked.json")).entries;
  w.build();
  s.show(copyWith(w, { list: listFor(w.stat, "stat-1", w.log(), [...entries, { serial: ca.serial, reason: "misstatement", revoked_at: at(-1) }]) }));
  expect((await s.check(ca.serial)).reasons).toEqual(["revoked"]);
  w.refresh();
  w.build();
  s.show(w.reg);
  expect((await s.check(ca.serial)).reasons).toEqual(["revoked"]); // seen, and the key still counts
  w.stopKey("stat-1");
  w.refresh();
  w.build();
  expect([(await s.check(ca.serial)).reasons, (await s.kill(a, ca.serial)).ok]).toEqual([[], true]);
  expect(readFileSync(memFiles()[0]!, "utf8")).not.toContain(`"${ca.serial}"`);
  s.show(s.old);
  expect((await s.check(cb.serial)).reasons).toEqual(["revoked"]);
  expect((await s.check(ca.serial)).valid).toBe(true);
});

test("a shorter or another log adds nothing: a stolen issuing key cannot leave a revocation behind", async () => {
  const s = setup();
  const { w, ca, cb } = s;
  w.issue(w.op("c"));
  w.issue(w.op("d"));
  w.refresh();
  w.build();
  expect((await s.check(ca.serial)).valid).toBe(true);
  const kept = readFileSync(memFiles()[0]!, "utf8");
  const short = plus(w.log().slice(0, 5), w.iss, "iss-1", { event: "revoke", serial: ca.serial, reason: "misstatement" });
  s.show(copyWith(w, { log: short, list: listFor(w.iss, "iss-1", short, [{ serial: ca.serial, reason: "misstatement", revoked_at: at(-1) }]) }));
  expect((await s.check(cb.serial)).warnings.join()).toContain("status_rollback");
  s.show(w.reg);
  expect((await s.check(ca.serial)).reasons).toEqual([]);
  expect(readFileSync(memFiles()[0]!, "utf8")).toBe(kept);
});

test("the issuer document is unsigned: left out or invented keys change nothing that is remembered", async () => {
  const s = setup();
  const { w } = s;
  const c = w.op("c");
  const cc = w.issue(c, w.aud);
  w.refresh(at(-0.05));
  w.build();
  w.revoke(cc.serial, at(-0.01)); // the issuing key revokes the certificate of the auditor key
  w.refresh();
  w.build();
  expect((await s.check(cc.serial)).valid).toBe(false);
  // The copy leaves out the issuing key, so it cannot say what role that key had.
  const issuer = loadIssuer(w.state);
  const roots = w.log().slice(0, 3);
  const log = plus(roots, w.aud, "aud-1", { event: "issue", serial: cc.serial, cert_sha256: certSha(cc) }, at(-90));
  s.show(copyWith(w, { log, list: listFor(w.stat, "stat-1", log), issuer: { ...issuer, keys: issuer.keys.filter((k) => k.key_id !== "iss-1") } }));
  expect((await s.check(w.file(cc))).reasons).toContain("revoked");
  s.show(copyWith(w, { issuer: { ...issuer, keys: [null, { key_id: "iss-9", role: "issuing" }, { key_id: 7 }, ...issuer.keys] } }));
  expect((await s.check(cc.serial)).valid).toBe(false);
  expect(readFileSync(memFiles()[0]!, "utf8")).not.toContain("iss-9");
});

test("what was seen at the public registry counts elsewhere only for certificates of the same key", async () => {
  const s = setup();
  s.w.revoke(s.ca.serial);
  s.w.stopKey("aud-1");
  s.w.refresh();
  s.w.build();
  await s.check(s.cb.serial);
  // A test registry of the same root: the same serials and key ids, other keys.
  const t = world(tmp, "staging", s.w.root);
  const x = t.issue(t.op("a"));
  const y = t.issue(t.op("b"), t.aud);
  t.refresh();
  t.build();
  expect(x.serial).toBe(s.ca.serial);
  s.hosts({ "staging.test": t.reg });
  for (const c of [x, y]) expect((await s.check(c.serial, { registry: "https://staging.test" })).reasons).toEqual([]);
});

test("what another address served and this folder's cache holds does not get into the memory of this address", async () => {
  const s = setup();
  const { w, a, ca } = s;
  const log = plus(w.log(), w.iss, "iss-1", { event: "revoke", serial: ca.serial, reason: "misstatement" });
  const evil = copyWith(w, { log, list: listFor(w.iss, "iss-1", log, [{ serial: ca.serial, reason: "misstatement", revoked_at: at(-1) }]) });
  s.hosts({ "evil.test": evil, "own.test": w.reg });
  const get = (h: string) => certStatus(a.root, w.file(ca), { roots: w.roots, registry: `https://${h}`, maxAge: 0 });
  expect((await get("evil.test")).ok).toBe(false);
  expect((await get("own.test")).ok).toBe(false); // the folder's cache says so, and its message names the cache
  expect((await s.check(ca.serial, { registry: "https://own.test" })).reasons).toEqual([]);
});

test("G3-004: junk lines and logs that do not verify never lead to forget-registry; a real fork leaves it to a person", async () => {
  const s = setup();
  const { w, a, ca } = s;
  expect((await s.check(ca.serial)).valid).toBe(true);
  const kept = readFileSync(memFiles()[0]!, "utf8");
  const log = w.log();
  for (const bad of [[...log.slice(0, -1), "{}"], ["{}", ...log.slice(1)], [...log.slice(0, -1), "junk"], ["{}"], plus(log.slice(0, -1), keyPair(), "iss-1", { event: "issue", serial: "sac_2026_000900" })]) {
    s.show(copyWith(w, { log: bad }));
    const r = await s.check(ca.serial);
    expect([r.valid, `${r.details.join()} ${r.warnings.join()}`.includes("forget-registry")]).toEqual([false, false]);
    const k = await s.kill(a, ca.serial);
    expect([k.ok, `${k.why} ${k.operator_hint} ${k.warnings.join()}`.includes("forget-registry")]).toEqual([false, false]);
    expect(readFileSync(memFiles()[0]!, "utf8")).toBe(kept);
  }
  const fork = plus(log.slice(0, -1), w.aud, "aud-1", { event: "issue", serial: "sac_2026_000900", cert_sha256: "0".repeat(64) });
  s.show(copyWith(w, { log: fork, list: listFor(w.stat, "stat-1", fork) }));
  expect((await s.check(ca.serial)).details.join()).toMatch(/a decision of a person, who runs: stet agent forget-registry/);
  // The command itself refuses an agent, by any of the ways an agent names itself.
  process.env.STET_AGENT = "agent:acme.example/bot";
  for (const args of [[], ["--agent", "agent:x.example/y"]]) {
    const p = cli("agent", "forget-registry", "--registry", URL_, "--json", ...args);
    expect([p.code === 0, (p.out + p.err).includes("PERSON_ONLY")]).toEqual([false, true]);
  }
  delete process.env.STET_AGENT;
  expect(readFileSync(memFiles()[0]!, "utf8")).toBe(kept);
  for (const f of ["AGENTS.md", "skills/stet/SKILL.md", "src/mcp.ts"]) expect(readFileSync(join(import.meta.dir, "..", f), "utf8")).toMatch(/`?stet agent forget-registry/);
}, 30_000);

test("G3-005: a requester's certificate (--for-cert) meets the memory and the age limit of the list", async () => {
  const s = setup();
  const { w } = s;
  const me = w.op("helper", ["answer", "pay"], { on_behalf: "both" });
  const peer = w.op("peer", ["answer", "pay"]);
  const [cm, cp] = [w.issue(me), w.issue(peer)];
  recordAction(me.root, { agent: me.id, action: "pay", argsSha256: "a".repeat(64), outcome: "ok", decision: "allow", onBehalfOf: peer.id });
  w.refresh(at(-0.05), 48);
  w.build();
  const before = copyWith(w, {});
  const x = { receiptsFile: w.file(readReceipts(me.root).map((l) => l.line).join("\n") + "\n", "r.jsonl"), forCerts: [w.file(cp, "peer.json")] };
  const own = w.file(selfDeclare(me.root, me.req()), "me.json");
  const problems = async (target: string, reg = URL_) => (await s.check(target, { ...x, registry: reg })).receipts!.problems.map((p) => p.problem);
  const clean = await problems(cm.serial);
  w.revoke(cp.serial, at(-0.5));
  w.refresh();
  w.build();
  const revoked = await problems(cm.serial);
  expect(revoked).not.toEqual(clean);
  s.show(before);
  expect(await problems(cm.serial)).toEqual(revoked);
  expect(await problems(own)).toEqual(revoked); // a self-declared executor too
  const beforeLog = readFileSync(join(before, "v1/log.jsonl"), "utf8").trim().split("\n");
  // A list 28 days late, at an address where nothing was seen.
  const late = copyWith(w, { log: beforeLog, list: listFor(w.iss, "iss-1", beforeLog, [], at(-30)) });
  rmSync(memDir(), { recursive: true });
  s.hosts({ "late.test": late });
  const r = await s.check(own, { ...x, registry: "https://late.test" });
  expect(r.receipts!.problems.map((p) => p.problem)).toContain("requester_status_unknown");
});

test("G3-009: checks at the same time do not undo each other, and a memory that would be too large is not written", async () => {
  const s = setup();
  const { w, cb } = s;
  const docs = (d: string) => ({ issuer: json(join(d, ".well-known/stet-issuer.json")), revoked: json(join(d, "v1/revoked.json")), log: readFileSync(join(d, "v1/log.jsonl"), "utf8").trim().split("\n") });
  // Eight looks at the same log; each knows another list entry.
  const own = docs(w.reg);
  const files = Array.from({ length: 8 }, (_, i) => w.file({ ...own, revoked: listFor(w.iss, "iss-1", own.log, [{ serial: `sac_2026_00010${i}`, reason: "misstatement", revoked_at: at(-1) }]) }, `d${i}.json`));
  const code = `import { remember } from ${JSON.stringify(join(import.meta.dir, "../src/seen.ts"))}; import { verifyLog } from ${JSON.stringify(join(import.meta.dir, "../src/issuer.ts"))};
    const d = await Bun.file(process.argv[1]).json(); const l = verifyLog(d.log, d.issuer, ${JSON.stringify(w.roots.roots)}); while (Date.now() < Number(process.argv[2])); const e = remember(${JSON.stringify(URL_)}, d, l, new Date()); if (e) { console.error(e); process.exit(1); }`;
  for (let round = 0; round < 3; round++) {
    rmSync(memDir(), { recursive: true, force: true });
    const start = String(Date.now() + 500);
    const ps = files.map((f) => Bun.spawn(["bun", "-e", code, f, start], { env: { ...process.env } as Record<string, string>, stderr: "pipe" }));
    expect(await Promise.all(ps.map((p) => p.exited))).toEqual(Array(8).fill(0));
    expect(json(memFiles()[0]!).revoked.map((r: { serial: string }) => r.serial).sort()).toEqual(Array.from({ length: 8 }, (_, i) => `sac_2026_00010${i}`));
    expect(readdirSync(memDir())).toHaveLength(1); // no lock, no temp file
  }
  const kept = readFileSync(memFiles()[0]!, "utf8");
  const many = Array.from({ length: 70_000 }, (_, i) => ({ serial: `sac_2027_${String(i).padStart(6, "0")}`, reason: "misstatement" as const, revoked_at: at(-1) }));
  const d = { ...own, revoked: listFor(w.iss, "iss-1", own.log, many) };
  expect(remember(URL_, d, verifyLog(d.log, d.issuer, w.roots.roots), new Date())).toContain("too large");
  expect(readFileSync(memFiles()[0]!, "utf8")).toBe(kept);
  expect(recall(URL_, d, new Date(), () => true).seen!.revoked(cb.serial, "iss-1", () => false)).toBeUndefined();
}, 30_000);

// ---------- lines after the log_head of the signed list ----------

/** One issuing key ended 20 days ago (not revoked), its successor signs since then. The list is signed by the status key. */
function changed() {
  const s = setup();
  const { w } = s;
  const [old, nu] = [keyPair(), keyPair()];
  w.del(old, "issuing", "iss-old", { validUntil: at(-20).slice(0, 10), ts: at(-199) });
  const mine = w.op("mine");
  const cm = w.issue(mine, w.iss, at(-60));
  // Signed by the old key before its end. The world's issuer refuses to do that now, so the line is made by hand.
  const co = sealWith(old.priv, { ...without(cm), serial: "sac_2026_000800", issuer: { ...cm.issuer, key_id: "iss-old" }, issued: at(-60) });
  const log = plus(w.log(), old, "iss-old", { event: "issue", serial: co.serial, cert_sha256: certSha(co as never) }, at(-60));
  writeFileSync(join(w.state, "log.jsonl"), log.join("\n") + "\n");
  writeFileSync(join(w.state, "certs", `${co.serial}.json`), JSON.stringify(co));
  w.del(nu, "issuing", "iss-new", { validFrom: at(-25).slice(0, 10), ts: at(-25) });
  const daily = (days = -0.05) => refreshRevocations(w.state, w.stat.priv, at(days), 48);
  w.refresh(at(-0.06), 48, w.iss, `${log.length - 1}:${sha(log.at(-1)!)}`); // the hand-made line of the ended key: a person vouches for it (G3-025)
  daily();
  w.build();
  /** What the holder of the ended key writes: a certificate and a revocation of another one, dated before its end. */
  const forge = (victim: string, lines = w.log(), ts = at(-25)) => {
    const evil = sealWith(old.priv, { ...without(cm), serial: "sac_2026_000900", issuer: { ...cm.issuer, key_id: "iss-old" }, issued: ts });
    const more = plus(plus(lines, old, "iss-old", { event: "issue", serial: evil.serial, cert_sha256: certSha(evil as never) }, ts), old, "iss-old", { event: "revoke", serial: victim, reason: "misstatement" }, ts);
    return { evil: w.file(evil, "evil.json"), more };
  };
  return { ...s, old2: old, nu, mine, cm, co, daily, forge };
}
const without = <T extends { sig?: unknown }>(c: T) => { const { sig: _s, ...rest } = c; return rest; };

test("G3-014: an ended key that nobody revoked adds no line behind the signed list, and leaves nothing in the memory", async () => {
  const s = changed();
  const { w, cm, co, mine } = s;
  expect((await s.check(w.file(co))).valid).toBe(true); // what it signed in its time stays good
  for (const rootLineAfter of [false, true]) {
    if (rootLineAfter) w.del(keyPair(), "auditor", "aud-7", { auditor: "auditor:z", ts: at(-0.04) });
    s.daily(-0.03);
    w.build();
    const f = s.forge(cm.serial);
    for (const fresh of [true, false]) {
      if (fresh) rmSync(memDir(), { recursive: true, force: true });
      s.show(copyWith(w, { log: f.more }));
      for (const c of [f.evil, w.file(cm)]) {
        const r = await s.check(c);
        expect([r.valid, r.reasons]).toEqual([false, ["not_in_log"]]);
        expect((await s.kill(mine, c)).ok).toBe(false);
      }
      expect(JSON.stringify((await verifyRegistry(copyWith(w, { log: f.more }), { roots: w.roots.roots })).problems)).toMatch(/key iss-old is valid .*, not on/);
      s.show(w.reg);
      expect([(await s.check(w.file(cm))).reasons, (await s.kill(mine, w.file(cm))).ok]).toEqual([[], true]);
    }
  }
});

test("stays open: an ended key signs a list with its last day; that works until the list is too old, never longer", async () => {
  const s = changed();
  const { w, cm } = s;
  // The root has written nothing since the key ended (iss-new was delegated before it).
  const f = s.forge(cm.serial);
  const serve = (from: number) => {
    const { sig: _s, ...l } = listFor(s.old2, "iss-old", f.more, [], at(from));
    // From one time: a second at() can be 1 ms later, and 31 days and 1 ms is refused.
    const next_update = new Date(Date.parse(l.updated) + 31 * 86_400_000).toISOString();
    s.show(copyWith(w, { log: f.more, list: sealWith(s.old2.priv, { ...l, next_update }) }));
  };
  serve(-20.5);
  expect((await s.check(f.evil)).valid).toBe(true);
  serve(-18.5); // dated after its end: refused
  expect((await s.check(f.evil)).reasons).toContain("bad_revocation_list");
  serve(-33); // 31 days and 24 hours are over
  expect((await s.check(f.evil)).reasons).toContain("status_stale");
});

test("lines behind the list that are normal: a new certificate, a revocation, a renewal by the new key, a new key", async () => {
  const s = changed();
  const { w, nu, cm, co } = s;
  s.daily(-0.02); // the daily list; everything below comes after it, and the list is not signed again
  const list = readFileSync(join(w.state, "revoked.json"), "utf8");
  const c1 = w.issue(w.op("n1"), nu, at(-0.01));
  const two = keyPair();
  w.del(two, "issuing", "iss-3", { validFrom: at(-1).slice(0, 10), ts: at(-0.009) });
  const c2 = w.issue(w.op("n2"), two, at(-0.008));
  let log = plus(w.log(), nu, "iss-new", { event: "renew", serial: "sac_2026_000850", renews: co.serial, cert_sha256: "0".repeat(64), reason: "scheduled" }, at(-0.007));
  const before = copyWith(w, { log, list: JSON.parse(list), issuer: loadIssuer(w.state) });
  log = plus(log, nu, "iss-new", { event: "revoke", serial: cm.serial, reason: "mandate_breach" }, at(-0.006));
  const after = copyWith(w, { log, list: JSON.parse(list), issuer: loadIssuer(w.state) });
  s.show(before);
  for (const c of [c1, c2, cm]) expect([c.serial, (await s.check(w.file(c))).reasons]).toEqual([c.serial, []]);
  expect((await s.check(w.file(co))).reasons).toEqual(["superseded"]);
  s.show(after);
  expect((await s.check(w.file(cm))).reasons).toEqual(["revoked"]); // counts at once
  expect((await s.kill(s.mine, w.file(cm))).reasons).toEqual(["revoked"]);
  // The next list covers the line; from then on it is remembered.
  writeFileSync(join(w.state, "log.jsonl"), log.join("\n") + "\n");
  writeFileSync(join(w.state, "revoked.json"), JSON.stringify(listFor(w.stat, "stat-1", log, [{ serial: cm.serial, reason: "mandate_breach", revoked_at: at(-0.006) }])));
  s.show(copyWith(w, { log, list: json(join(w.state, "revoked.json")), issuer: loadIssuer(w.state) }));
  await s.check(w.file(c1));
  s.show(before);
  expect((await s.check(w.file(cm))).reasons).toEqual(["revoked"]);
});

test("a list without log_head, one for another log, and one of a wrong clock", async () => {
  const s = changed();
  const { w, cm } = s;
  const f = s.forge(cm.serial);
  // An issuer before 0.20 names no place in the log: its lines are judged by the root's lines only (AGENT-CERT.md, stays open).
  const { log_head: _h, sig: _s, ...plain } = listFor(w.iss, "iss-1", w.log());
  const headless = sealWith(w.iss.priv, plain);
  s.show(copyWith(w, { list: headless }));
  expect((await s.check(w.file(cm))).reasons).toEqual([]);
  s.show(s.old);
  // The head names a line that this log does not have: refused as before.
  s.show(copyWith(w, { log: f.more, list: listFor(w.stat, "stat-1", [...w.log(), "{}"]) }));
  expect((await s.check(f.evil)).valid).toBe(false);
  // A list dated tomorrow must not open the door either: then the day is today.
  s.show(copyWith(w, { log: f.more, list: listFor(w.stat, "stat-1", w.log(), [], at(1)) }));
  expect((await s.check(f.evil)).reasons).toContain("not_in_log");
});

test("G3-015: lines that no signed list covers do not move the memory or the folder's cache, so a true revocation is still kept", async () => {
  const s = setup();
  const { w, a, ca } = s;
  let log = w.log();
  for (let i = 0; i < 5; i++) log = plus(log, w.aud, "aud-1", { event: "revoke", serial: `sac_2030_99999${i}`, reason: "misstatement" }, at(-0.04));
  const mirror = copyWith(w, { log });
  const get = () => certStatus(a.root, w.file(ca), { roots: w.roots, maxAge: 0 }); // keeps .stet/cache
  s.show(mirror);
  expect([(await s.check(ca.serial)).valid, (await get()).ok]).toEqual([true, true]);
  w.issue(w.op("c"));
  w.refresh(at(-0.03));
  w.build();
  s.show(w.reg);
  const honest = await s.check(ca.serial);
  expect([honest.reasons, honest.warnings.filter((x) => x.includes("rollback"))]).toEqual([[], []]);
  expect((await get()).reasons).toEqual([]);
  w.revoke(ca.serial);
  w.refresh();
  w.build();
  expect((await s.check(ca.serial)).reasons).toEqual(["revoked"]);
  s.show(mirror); // its extra lines stand where the honest log goes on now
  expect((await s.check(ca.serial)).reasons).toEqual(["revoked", "status_rollback"]);
  expect((await s.kill(a, ca.serial)).ok).toBe(false);
});

test("G3-016: a certificate of another state of the same root is not called revoked, with files given by hand or a changed STET_REGISTRY", async () => {
  const s = setup();
  s.w.revoke(s.ca.serial);
  s.w.stopKey("aud-1");
  s.w.refresh();
  s.w.build();
  await s.check(s.cb.serial);
  const t = world(tmp, "staging", s.w.root);
  const [x, y] = [t.issue(t.op("a")), t.issue(t.op("b"), t.aud)];
  t.refresh();
  t.build();
  expect(x.serial).toBe(s.ca.serial);
  const files = { offline: true, issuerFile: join(t.reg, ".well-known/stet-issuer.json"), revokedFile: join(t.reg, "v1/revoked.json"), logFile: join(t.reg, "v1/log.jsonl") };
  for (const c of [x, y]) expect((await s.check(t.file(c), files)).reasons).toEqual([]);
  expect((await s.check(s.w.file(s.ca), { offline: true })).reasons).toContain("untrusted_issuer");
});

test("G3-017: without the log the status of a requester is not known", async () => {
  const s = setup();
  const { w } = s;
  const me = w.op("helper", ["answer", "pay"], { on_behalf: "both" });
  const peer = w.op("peer", ["answer", "pay"]);
  w.issue(me);
  const cp = w.issue(peer);
  recordAction(me.root, { agent: me.id, action: "pay", argsSha256: "a".repeat(64), outcome: "ok", decision: "allow", onBehalfOf: peer.id });
  w.refresh(at(-0.05), 48);
  w.build();
  const x = { receiptsFile: w.file(readReceipts(me.root).map((l) => l.line).join("\n") + "\n", "r.jsonl"), forCerts: [w.file(cp, "peer.json")], registry: URL_ };
  const own = w.file(selfDeclare(me.root, me.req()), "me.json");
  const problems = async () => (await s.check(own, x)).receipts!.problems.map((p) => p.problem);
  expect(await problems()).toEqual([]);
  rmSync(join(w.reg, "v1/log.jsonl"));
  expect(await problems()).toEqual(["requester_status_unknown"]);
});

test("G3-019: the kill switch does not wait long for the memory", async () => {
  const s = setup();
  mkdirSync(memDir(), { recursive: true });
  writeFileSync(join(memDir(), ".lock"), JSON.stringify({ pid: process.ppid, host: hostname(), ts: Date.now(), token: "x".repeat(32) }));
  const t = performance.now();
  const k = await s.kill(s.a, s.ca.serial);
  expect(k.ok).toBe(true);
  expect(k.warnings.join()).toContain("registry memory not kept");
  expect(performance.now() - t).toBeLessThan(1200);
});

test("G3-023: the folder's own cache is not called an older state of the registry; an old copy read later is", async () => {
  const s = setup();
  const { w } = s;
  w.revoke(s.cb.serial);
  w.refresh();
  w.build();
  const kill = async () => { // keeps .stet/cache
    const r = await certStatus(s.a.root, s.ca.serial, { roots: w.roots });
    return [r.ok, r.source, (r.warnings ?? []).join().includes("status_rollback")];
  };
  s.show(s.old);
  expect(await kill()).toEqual([true, "registry", false]);
  s.show(w.reg);
  expect((await s.check(w.file(s.ca))).valid).toBe(true); // another command sees the newer state
  expect(await kill()).toEqual([true, "cache", false]);
  // Now the registry itself shows the older copy: the warning stays, also from the cache that this look wrote.
  rmSync(join(s.a.root, ".stet", "cache"), { recursive: true, force: true });
  s.show(s.old);
  expect(await kill()).toEqual([true, "registry", true]);
  expect(await kill()).toEqual([true, "cache", true]);
});
