// Review of the kill switch hardening (K-R01 to K-R12): the rest of the fail-open and stuck-closed cases.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { chmodSync, cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, issueIntoState, verifyCert } from "./helpers/agentcert";
import { Gateway, ProxySession } from "../src/gateway";
import { delegate, readJson, revokeCert, verifyRevocations, type IssuerDoc, type RevocationList } from "../src/issuer";
import { generateEd25519, privateKeyFromPem, sealWith, sha } from "../src/keys";
import * as K from "../src/killswitch";
import { certStatus, resumeAgent, statusCachePath, stopAgent, stopPath, stopped } from "../src/killswitch";
import { readReceipts } from "../src/receipts";
import { buildRegistry } from "../src/registry";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const SRC = join(import.meta.dir, "..", "src");
const AGENT = "agent:acme.com/bot";
const isRoot = process.getuid?.() === 0;
const D = 24 * 3600_000;
const iso = (d = 0) => new Date(Date.now() + d).toISOString();
// New names are read through the namespace, so each test (not the whole file) fails on code without them.
const KS = K as unknown as Record<string, any>;

let tmp: string;
const restore: string[] = [];

const cli = (args: string[], cwd: string, env: Record<string, string> = {}, timeout = 20_000) => {
  const r = Bun.spawnSync(["bun", CLI, ...args, "--json"], { cwd, timeout, env: { ...(process.env as Record<string, string>), STET_TEST: "1", ...env } });
  let json: any;
  try {
    json = JSON.parse(r.stdout.toString());
  } catch {}
  return { code: r.exitCode, json, out: r.stdout.toString(), err: r.stderr.toString() };
};

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-ksr-"));
  process.env.STET_TEST = "1";
  for (const k of ["STET_TODAY", "STET_MANDATE", "STET_STOP", "STET_REGISTRY", "STET_CERT", "STET_TRUST_ROOTS"]) delete process.env[k];
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer"], signed_by: "person:jane@acme.com" }));
});
afterEach(() => {
  for (const p of restore.splice(0)) {
    try {
      chmodSync(p, 0o755);
    } catch {}
  }
  rmSync(tmp, { recursive: true, force: true });
});

function registrySetup(base = tmp, op = join(base, "op")) {
  mkdirSync(base, { recursive: true });
  const state = join(base, "state");
  const reg = join(base, "registry");
  mkdirSync(op, { recursive: true });
  const root = generateEd25519();
  const issuing = generateEd25519();
  const rootKey = privateKeyFromPem(root.privatePem);
  const issuingKey = privateKeyFromPem(issuing.privatePem);
  delegate(state, rootKey, { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validUntil: "2027-12-31" });
  const req = buildRequest(op, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
  const cert = issueIntoState(state, req, { level: "verified", checks: CHECKS, priv: issuingKey, registry: "https://registry.test" });
  const build = () => buildRegistry(state, reg, { url: "https://registry.test" });
  build();
  const certFile = join(base, "cert.json");
  writeFileSync(certFile, JSON.stringify(cert));
  const roots = { roots: [root.publicPem], source: "override" as const };
  const revoke = () => {
    revokeCert(state, issuingKey, cert.serial, "key_compromise");
    build();
  };
  /** Serve a list with exactly these members, signed by the real issuing key (or `key`). Entries and log_head as in the state. */
  const serveRaw = (body: Record<string, unknown>, key = issuingKey, keyId = "t-issuing-1") => {
    const cur = readJson<RevocationList>(join(state, "revoked.json"))!;
    const list = sealWith(key, { v: 1, type: "stet-revocations", key_id: keyId, entries: cur.entries, ...(cur.log_head ? { log_head: cur.log_head } : {}), ...body }) as unknown as RevocationList;
    writeFileSync(join(reg, "v1", "revoked.json"), JSON.stringify(list));
    return list;
  };
  const issuer = () => readJson<IssuerDoc>(join(reg, ".well-known", "stet-issuer.json"))!;
  const log = () => readFileSync(join(reg, "v1", "log.jsonl"), "utf8").split("\n").filter(Boolean);
  return { base, state, reg, op, cert, certFile, roots, revoke, serveRaw, issuer, log, build, rootKey, rootPem: root.publicPem, issuingKey };
}
const cacheDir = (op: string) => join(op, ".stet", "cache");
const clearCache = (op: string) => rmSync(cacheDir(op), { recursive: true, force: true });

// ---------- K-R01 ----------

test("K-R01: the newest list and log seen count for every spelling and every mirror of one issuer root", async () => {
  expect(KS.normRegistry?.("HTTPS://Stet.Vantar.XYZ/")).toBe("https://stet.vantar.xyz");
  expect(KS.normRegistry?.("https://x.test/reg//")).toBe("https://x.test/reg");
  expect(KS.normRegistry?.("https://x.test:443/Reg")).toBe("https://x.test/Reg"); // the path keeps its case
  expect(KS.normRegistry?.("/srv/registry/")).toBe("/srv/registry");
  const s = registrySetup();
  const o = { roots: s.roots, maxAge: 0 };
  expect((await certStatus(s.op, s.certFile, { ...o, registry: s.reg })).ok).toBe(true);
  const mirror = join(tmp, "mirror");
  cpSync(s.reg, mirror, { recursive: true }); // the validly signed files from before the revocation
  s.revoke();
  expect((await certStatus(s.op, s.certFile, { ...o, registry: s.reg })).reasons).toContain("revoked");
  // A mirror with the old snapshot: its own cache is empty, but this folder has seen the revocation from this root.
  const m = await certStatus(s.op, s.certFile, { ...o, registry: mirror });
  expect(m.ok).toBe(false);
  expect(m.reasons).toContain("revoked");
  // The first registry rolled back, asked with a trailing slash: the same registry, the same cache.
  rmSync(s.reg, { recursive: true });
  cpSync(mirror, s.reg, { recursive: true });
  const slash = await certStatus(s.op, s.certFile, { ...o, registry: s.reg + "/" });
  expect(slash.ok).toBe(false);
  expect(slash.reasons).toContain("revoked");
  expect(readdirSync(cacheDir(s.op)).filter((f) => f.startsWith("status")).length).toBeLessThanOrEqual(2); // no third file for the slash
  // Another issuer root in the same folder is not compared with this one: no false rollback.
  const b = registrySetup(join(tmp, "b"), s.op);
  const both = { roots: [...s.roots.roots, ...b.roots.roots], source: "override" as const };
  expect(await certStatus(s.op, b.certFile, { registry: b.reg, roots: both, maxAge: 0 })).toMatchObject({ ok: true });
  expect((await certStatus(s.op, s.certFile, { registry: s.reg, roots: both, maxAge: 0 })).reasons).toContain("revoked");
});

// ---------- K-R02 ----------

test("K-R02: unsigned keys and key revocations in one registry answer are not remembered (no lasting status_rollback)", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots, maxAge: 0 };
  const ip = join(s.reg, ".well-known", "stet-issuer.json");
  const honest = readFileSync(ip, "utf8");
  expect((await certStatus(s.op, s.certFile, o)).ok).toBe(true);
  const d = JSON.parse(honest);
  d.keys = [...d.keys, { key_id: "junk-1", role: "issuing", public_key: "x" }];
  d.revoked_keys = [...(d.revoked_keys ?? []), { key_id: "junk-2", reason: "retired", revoked_on: "2026-01-01" }];
  writeFileSync(ip, JSON.stringify(d));
  await certStatus(s.op, s.certFile, o);
  const cached = JSON.parse(readFileSync(statusCachePath(s.op), "utf8")).issuer;
  expect(cached.keys.map((k: { key_id: string }) => k.key_id)).toEqual(["t-issuing-1"]);
  expect(cached.revoked_keys ?? []).toEqual([]);
  writeFileSync(ip, honest);
  expect(await certStatus(s.op, s.certFile, o)).toMatchObject({ ok: true }); // before: status_rollback, for good
  // A cache as 0.23 wrote it, with the junk inside: the honest answer is not a rollback either.
  const c = JSON.parse(readFileSync(statusCachePath(s.op), "utf8"));
  c.issuer = d;
  writeFileSync(statusCachePath(s.op), JSON.stringify(c));
  expect(await certStatus(s.op, s.certFile, o)).toMatchObject({ ok: true });
  // A real rollback (a root-signed key is missing) still denies, and the text says how to recover.
  const before = join(tmp, "before");
  cpSync(s.reg, before, { recursive: true });
  delegate(s.state, s.rootKey, { publicPem: generateEd25519().publicPem, role: "issuing", keyId: "t-issuing-2", validUntil: "2027-12-31" });
  s.build();
  expect((await certStatus(s.op, s.certFile, o)).ok).toBe(true);
  rmSync(s.reg, { recursive: true });
  cpSync(before, s.reg, { recursive: true });
  const rolled = await certStatus(s.op, s.certFile, o);
  expect(rolled.reasons).toEqual(["status_rollback"]);
  // How to recover is for the operator (log, stderr), not for the agent that reads the deny text.
  expect(rolled.why).not.toContain("delete");
  expect((rolled as { operator_hint?: string }).operator_hint).toContain(cacheDir(s.op));
  expect((rolled as { operator_hint?: string }).operator_hint).toContain("delete");
});

// ---------- K-R03 ----------

test("K-R03: a list with a missing, malformed or oversized time does not verify anywhere; an old list without next_update warns", async () => {
  const s = registrySetup();
  const local = (d: number) => iso(d).replace("Z", "");
  const bad: [string, Record<string, unknown>][] = [
    ["missing updated", { next_update: iso(D) }],
    ["missing updated, 10 years", { next_update: iso(3650 * D) }],
    ["missing both", {}],
    ["next_update before updated", { updated: iso(), next_update: iso(-D) }],
    ["equal times", { updated: "2026-12-01T00:00:00.000Z", next_update: "2026-12-01T00:00:00.000Z" }],
    ["31 days and 1 ms", { updated: "2026-12-01T00:00:00.000Z", next_update: "2027-01-01T00:00:00.001Z" }],
    ["updated is not a time", { updated: "not a date", next_update: iso(3650 * D) }],
    ["updated empty", { updated: "", next_update: iso(3650 * D) }],
    ["updated null", { updated: null, next_update: iso(3650 * D) }],
    ["both numbers", { updated: Date.now(), next_update: Date.now() + 3650 * D }],
    ["next_update a number", { updated: iso(), next_update: Date.now() + 3650 * D }],
    ["updated a number", { updated: Date.now(), next_update: iso(3650 * D) }],
    ["no time zone", { updated: local(0), next_update: local(D) }],
    ["date only", { updated: iso().slice(0, 10), next_update: iso(30 * D).slice(0, 10) }],
    ["RFC 2822", { updated: new Date().toUTCString(), next_update: new Date(Date.now() + D).toUTCString() }],
    ["year 275000", { updated: "+275000-01-01T00:00:00.000Z", next_update: "+275000-01-02T00:00:00.000Z" }],
    ["next_update an array", { updated: iso(), next_update: [iso(D)] }],
    ["next_update null", { updated: iso(), next_update: null }],
    ["next_update empty", { updated: iso(), next_update: "" }],
    ["next_update a word", { updated: iso(), next_update: "never" }],
    ["next_update a year", { updated: iso(), next_update: "9999" }],
    ["month 13", { updated: "2026-13-01T00:00:00.000Z", next_update: "2026-13-02T00:00:00.000Z" }],
  ];
  for (const [name, body] of bad) {
    clearCache(s.op);
    const list = s.serveRaw(body);
    expect([name, verifyRevocations(list, s.issuer(), s.roots.roots).ok]).toEqual([name, false]);
    const ks = await certStatus(s.op, s.certFile, { registry: s.reg, roots: s.roots }); // the default --status-max-age
    expect([name, ks.ok]).toEqual([name, false]);
    expect([name, ks.reasons.includes("bad_revocation_list")]).toEqual([name, true]);
    expect([name, existsSync(statusCachePath(s.op))]).toEqual([name, false]);
    const av = verifyCert(s.cert, { roots: s.roots.roots, rootsSource: "override", issuer: s.issuer(), revoked: list, log: s.log() });
    expect([name, av.valid, av.reasons.includes("bad_revocation_list")]).toEqual([name, false, true]);
  }
  const good: [string, Record<string, unknown>][] = [
    ["24 hours", { updated: iso(), next_update: iso(D) }],
    ["no fraction", { updated: iso().slice(0, 19) + "Z", next_update: iso(D).slice(0, 19) + "Z" }],
    ["exactly 31 days", { updated: "2026-12-01T00:00:00.000Z", next_update: "2027-01-01T00:00:00.000Z" }],
  ];
  for (const [name, body] of good) expect([name, verifyRevocations(s.serveRaw(body), s.issuer(), s.roots.roots).ok]).toEqual([name, true]);
  // An issuer before 0.13: no next_update, signed by an issuing key. It verifies; reading a certificate warns.
  clearCache(s.op);
  const legacy = s.serveRaw({ updated: iso() });
  expect(verifyRevocations(legacy, s.issuer(), s.roots.roots).ok).toBe(true);
  const av = verifyCert(s.cert, { roots: s.roots.roots, rootsSource: "override", issuer: s.issuer(), revoked: legacy, log: s.log() });
  expect(av.valid).toBe(true);
  expect(av.warnings.join(" | ")).toContain("status_stale: the revocation list names no next_update");
  // The kill switch keeps its rule: fresh only for --status-max-age after `updated`; and the cap now holds here too (K-R11).
  expect((await certStatus(s.op, s.certFile, { registry: s.reg, roots: s.roots })).ok).toBe(true);
  clearCache(s.op);
  s.serveRaw({ updated: iso(-20 * D) });
  expect((await certStatus(s.op, s.certFile, { registry: s.reg, roots: s.roots })).reasons).toContain("status_stale");
  clearCache(s.op);
  expect((await certStatus(s.op, s.certFile, { registry: s.reg, roots: s.roots, maxAge: 2_678_400 })).ok).toBe(true);
  clearCache(s.op);
  s.serveRaw({ updated: iso(-40 * D) });
  expect((await certStatus(s.op, s.certFile, { registry: s.reg, roots: s.roots, maxAge: 999_999_999 })).reasons).toContain("status_stale");
  // A status key always writes next_update: a status-signed list without it is refused.
  const status = generateEd25519();
  delegate(s.state, s.rootKey, { publicPem: status.publicPem, role: "status", keyId: "t-status-1", validUntil: "2027-12-31" });
  s.build();
  const head = { log_head: { count: s.log().length, sha256: sha(s.log().at(-1)!) } };
  const byStatus = s.serveRaw({ updated: iso(), ...head }, privateKeyFromPem(status.privatePem), "t-status-1");
  expect(byStatus.log_head).toBeDefined();
  const v = verifyRevocations(byStatus, s.issuer(), s.roots.roots);
  expect(v.ok).toBe(false);
  expect(v.why).toContain("next_update");
  expect(verifyRevocations(s.serveRaw({ updated: iso(), next_update: iso(2 * D), ...head }, privateKeyFromPem(status.privatePem), "t-status-1"), s.issuer(), s.roots.roots).ok).toBe(true);
});

// ---------- K-R04 ----------

test("K-R04: a cache file that is there but cannot be used denies (status_unchecked); only a missing file is 'no cache'", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots, maxAge: 0 };
  const before = join(tmp, "before");
  cpSync(s.reg, before, { recursive: true });
  s.revoke();
  expect((await certStatus(s.op, s.certFile, o)).reasons).toContain("revoked");
  const cp = statusCachePath(s.op);
  const good = readFileSync(cp, "utf8");
  rmSync(s.reg, { recursive: true });
  cpSync(before, s.reg, { recursive: true }); // the registry now serves the snapshot from before the revocation
  const g = JSON.parse(good);
  const { issuer: _i, ...noIssuer } = g;
  const broken: [string, string][] = [
    ["cut short", good.slice(0, good.length / 2)],
    ["empty", ""],
    ["a newer version", JSON.stringify({ ...g, v: 2 })],
    ["an array", "[]"],
  ];
  for (const [name, text] of broken) {
    writeFileSync(cp, text);
    const r = await certStatus(s.op, s.certFile, o);
    expect([name, r.ok, r.reasons]).toEqual([name, false, ["revoked", "status_unchecked"]]); // this machine saw it at this registry (seen.ts)
    expect(r.why).toContain(cp);
    expect(r.why).not.toContain("delete");
    expect((r as { operator_hint?: string }).operator_hint).toContain("delete");
    expect([name, readFileSync(cp, "utf8")]).toEqual([name, text]); // never replaced by the rolled-back files
    // A check against another registry does not take the file over either.
    const other = await certStatus(s.op, s.certFile, { ...o, registry: before });
    expect([name, other.ok, other.reasons]).toEqual([name, false, ["status_unchecked"]]);
    expect(readFileSync(cp, "utf8")).toBe(text);
  }
  if (!isRoot) {
    writeFileSync(cp, good);
    chmodSync(cp, 0o000);
    const r = await certStatus(s.op, s.certFile, o);
    expect([r.ok, r.reasons]).toEqual([false, ["revoked", "status_unchecked"]]);
    chmodSync(cp, 0o644);
  }
  expect(JSON.stringify(noIssuer)).not.toContain("stet-issuer");
  // The intact cache still finds the rollback.
  writeFileSync(cp, good);
  expect((await certStatus(s.op, s.certFile, o)).reasons).toContain("revoked");
});

test("K-R04: the cache is replaced in one step (temp file + rename), and an older writer never lowers it", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots, maxAge: 0 };
  const cp = statusCachePath(s.op);
  expect((await certStatus(s.op, s.certFile, o)).ok).toBe(true);
  const first = statSync(cp).ino;
  const older = JSON.parse(readFileSync(cp, "utf8"));
  s.revoke();
  expect((await certStatus(s.op, s.certFile, o)).reasons).toContain("revoked");
  expect(statSync(cp).ino).not.toBe(first); // a new file took its place: no reader ever sees half a file
  expect(readdirSync(cacheDir(s.op)).filter((f) => !f.endsWith(".json"))).toEqual([]);
  // A second process that fetched before the revocation writes after us: the newer list and log stay.
  const newer = JSON.parse(readFileSync(cp, "utf8"));
  expect(typeof KS.writeStatusCache).toBe("function");
  KS.writeStatusCache(s.op, cp, { ...older, fetched_at: iso() }, s.roots.roots, Date.now());
  const now = JSON.parse(readFileSync(cp, "utf8"));
  expect(now.revoked).toEqual(newer.revoked);
  expect(now.log).toEqual(newer.log);
  // Two processes that check at the same time: the file is whole afterwards and the revocation is still seen.
  const script = join(tmp, "loop.ts");
  writeFileSync(script, `import { certStatus } from ${JSON.stringify(join(SRC, "killswitch.ts"))};
const [op, cert, reg, root] = process.argv.slice(2);
let bad = 0;
for (let i = 0; i < 12; i++) { const r = await certStatus(op!, cert!, { registry: reg, roots: { roots: [root!], source: "override" }, maxAge: 0 }); if (r.ok || !r.reasons.includes("revoked")) bad++; }
console.log(bad);`);
  const run = () => Bun.spawn(["bun", script, s.op, s.certFile, s.reg, s.rootPem], { env: { ...(process.env as Record<string, string>), STET_TEST: "1" }, stdout: "pipe" });
  const [a, b] = [run(), run()];
  const outs = await Promise.all([new Response(a.stdout).text(), new Response(b.stdout).text()]);
  expect(outs.map((x) => x.trim())).toEqual(["0", "0"]);
  expect(JSON.parse(readFileSync(cp, "utf8")).revoked.entries).toHaveLength(1);
  expect(readdirSync(cacheDir(s.op)).filter((f) => !f.endsWith(".json"))).toEqual([]);
}, 30_000);

// ---------- K-R05 ----------

test("K-R05: a cached list dated in the future (written by 0.23) does not keep the folder denied", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots, maxAge: 0 };
  const good = readFileSync(join(s.reg, "v1", "revoked.json"), "utf8");
  const future = s.serveRaw({ updated: iso(2 * D), next_update: iso(3 * D) });
  mkdirSync(cacheDir(s.op), { recursive: true });
  writeFileSync(statusCachePath(s.op), JSON.stringify({ v: 1, type: "stet-status-cache", registry: s.reg, fetched_at: iso(-600_000), issuer: s.issuer(), revoked: future, log: s.log() }));
  writeFileSync(join(s.reg, "v1", "revoked.json"), good); // the registry is correct again
  expect(await certStatus(s.op, s.certFile, o)).toMatchObject({ ok: true, source: "registry" });
  expect(JSON.parse(readFileSync(statusCachePath(s.op), "utf8")).revoked.updated).toBe(JSON.parse(good).updated);
});

// ---------- K-R06, K-R07 ----------

test("K-R06: a FIFO, a device or a huge file at the STOP path stops at once and is never read", () => {
  const mk = (name: string) => {
    const d = join(tmp, name);
    mkdirSync(join(d, ".stet", "agent"), { recursive: true });
    cpSync(join(tmp, "mandate.json"), join(d, "mandate.json"));
    return d;
  };
  const check = (d: string) => cli(["act", "check", "--action", "answer", "--mandate", "mandate.json"], d, {}, 8000);
  // A reader that opens a FIFO waits for a writer for ever: the check must not open it. (Run as a process, with a time limit.)
  const fifo = mk("fifo");
  expect(Bun.spawnSync(["mkfifo", stopPath(fifo)]).exitCode).toBe(0);
  const f = check(fifo);
  expect(f.code).toBe(3);
  expect(f.json).toMatchObject({ decision: "deny", kill_switch: true, reason: "stop_unreadable" });
  const dev = mk("dev");
  symlinkSync("/dev/zero", stopPath(dev));
  const z = check(dev);
  expect(z.code).toBe(3);
  expect(z.json).toMatchObject({ kill_switch: true, reason: "stop_unreadable" });
  const huge = mk("huge");
  writeFileSync(stopPath(huge), Buffer.alloc(2 * 1024 * 1024, 0x20));
  expect(KS.stopState?.(huge, undefined)).toMatchObject({ code: "stop_unreadable" });
  // Other odd paths: a symlink loop stops; an empty file stops (as before); a plain stop has the code "stopped".
  const loop = mk("loop");
  symlinkSync("STOP", stopPath(loop));
  expect(KS.stopState?.(loop, undefined)).toMatchObject({ code: "stop_unreadable" });
  const empty = mk("empty");
  writeFileSync(stopPath(empty), "");
  expect(KS.stopState?.(empty, undefined)).toMatchObject({ code: "stopped" });
  expect(check(empty).json).toMatchObject({ kill_switch: true, reason: "stopped" });
  expect(KS.stopState?.(mk("none"), undefined)).toBeUndefined();
  // .stet/agent is a symlink to nothing: no STOP file can be written there, so this is not "not stopped".
  const hole = join(tmp, "hole");
  mkdirSync(join(hole, ".stet"), { recursive: true });
  symlinkSync(join(tmp, "nowhere"), join(hole, ".stet", "agent"));
  expect(KS.stopState?.(hole, undefined)).toMatchObject({ code: "stop_unreadable" });
  // A symlink to a real stop file works as a stop.
  const link = mk("link");
  stopAgent(empty, "incident 42");
  symlinkSync(stopPath(empty), stopPath(link));
  expect(stopped(link, undefined)).toContain("incident 42");
  // STET_STOP: anything but empty or 0 stops.
  for (const v of ["1", "false", "no", "off", "00", "0.0", "０"]) expect([v, KS.stopState?.(tmp, v)?.code]).toEqual([v, "stopped"]);
  for (const v of ["", " ", "0", "0 ", " 0"]) expect([v, stopped(tmp, v)]).toEqual([v, undefined]);
  // A STOP file with odd members still stops, and a second stop still works.
  const odd = mk("odd");
  writeFileSync(stopPath(odd), JSON.stringify({ type: "stet-stop", stopped_at: "x", later: "notalist", reason: { a: 1 } }));
  expect(stopped(odd, undefined)).toContain('since "x"');
  expect(stopAgent(odd, "again")).toMatchObject({ stopped_at: "x", already_stopped: true });
  expect(JSON.parse(readFileSync(stopPath(odd), "utf8")).later).toHaveLength(1);
  if (isRoot) return;
  // .stet itself, or the root folder, cannot be searched.
  const shut = mk("shut");
  restore.push(join(shut, ".stet"));
  chmodSync(join(shut, ".stet"), 0o000);
  expect(KS.stopState?.(shut, undefined)).toMatchObject({ code: "stop_unreadable" });
}, 30_000);

test("K-R07: stet act resume on a STOP path that is a directory fails with a clear text and removes nothing", () => {
  mkdirSync(join(tmp, ".stet", "agent", "STOP", "inner"), { recursive: true });
  let msg = "";
  try {
    resumeAgent(tmp);
  } catch (e) {
    msg = (e as Error).message;
  }
  expect(msg).toContain(stopPath(tmp));
  expect(msg).toContain("by hand");
  expect(msg).not.toContain("EFAULT");
  expect(existsSync(join(stopPath(tmp), "inner"))).toBe(true);
  const r = cli(["act", "resume"], tmp);
  expect(r.code).not.toBe(0);
  expect(r.out + r.err).toContain("by hand");
  expect(stopped(tmp, undefined)).toContain("stop_unreadable"); // still stopped
});

// ---------- gateway: K-R08, K-R09, K-R12 ----------

type Msg = Record<string, unknown>;
function wires() {
  const up: Msg[] = [];
  const down: Msg[] = [];
  const transport = (sink: Msg[]) => ({ onmessage: undefined as ((m: unknown) => void) | undefined, onclose: undefined, onerror: undefined, start: async () => {}, close: async () => {}, send: async (m: unknown) => void sink.push(m as Msg) });
  const tDown = transport(down);
  const tUp = transport(up);
  const fromClient = (m: unknown) => tDown.onmessage!(Array.isArray(m) ? m : { jsonrpc: "2.0", ...(m as Msg) });
  const fromServer = (m: Msg) => tUp.onmessage!({ jsonrpc: "2.0", ...m });
  return { up, down, tDown, tUp, fromClient, fromServer };
}
const settle = () => new Promise((r) => setTimeout(r, 30));

test("K-R08: a stopped gateway forwards a response only when the server asked for it", async () => {
  const root = join(tmp, "gw");
  mkdirSync(root);
  const w = wires();
  const g = { root, o: {}, log: () => {}, listed: () => true } as unknown as Gateway;
  await new ProxySession(g, w.tDown as never, w.tUp as never).start();
  w.fromServer({ id: "srv-1", method: "elicitation/create", params: {} });
  w.fromServer({ id: 7, method: "sampling/createMessage", params: {} });
  expect(w.down.map((m) => m.id)).toEqual(["srv-1", 7]);
  stopAgent(root, "incident 42");
  w.fromClient({ id: "zzz", result: { smuggled: "data" } }); // nobody asked
  w.fromClient({ id: "zzz2", error: { code: 1, message: "smuggled" } });
  w.fromClient({ id: null, method: "resources/read", params: {} });
  w.fromClient({ id: 27, method: "prompts/get", params: {}, result: {} });
  w.fromClient([{ jsonrpc: "2.0", id: 25, method: "tools/call", params: { name: "answer", arguments: {} } }, { jsonrpc: "2.0", id: 26, method: "resources/read", params: {} }]); // a batch
  w.fromClient({ id: 21, method: "tools/list ", params: {} }); // lookalikes of the methods that pass
  w.fromClient({ id: 22, method: "TOOLS/LIST", params: {} });
  w.fromClient({ id: 23, method: "ping\u200b" });
  w.tDown.onmessage!({ id: 28, method: "resources/read", params: {} }); // no jsonrpc member
  expect(w.up).toEqual([]);
  // The answers the server waits for pass, once each.
  w.fromClient({ id: "srv-1", result: { action: "accept" } });
  w.fromClient({ id: 7, error: { code: -1, message: "user said no" } });
  w.fromClient({ id: "srv-1", result: { action: "accept", again: true } });
  expect(w.up.map((m) => m.id)).toEqual(["srv-1", 7]);
  // Not stopped: as before, every response passes.
  resumeAgent(root);
  w.fromClient({ id: "late", result: {} });
  expect(w.up.at(-1)).toMatchObject({ id: "late" });
});

/** A real gateway on a registry certificate (the folder key signs), with in-memory transports on both sides. */
async function realGateway() {
  const s = registrySetup();
  const logged: string[] = [];
  const g = await Gateway.open({ root: s.op, mandateFile: join(tmp, "mandate.json"), cert: s.certFile, status: { registry: s.reg, roots: s.roots, maxAge: 0 }, log: (l) => void logged.push(l) });
  const w = wires();
  // The upstream answers every request at once.
  const send = w.tUp.send;
  w.tUp.send = async (m: unknown) => {
    await send(m);
    const x = m as Msg;
    if (typeof x.method === "string" && x.id !== undefined) queueMicrotask(() => w.fromServer({ id: x.id, result: { content: [{ type: "text", text: `done ${String(x.method)}` }] } }));
  };
  await new ProxySession(g, w.tDown as never, w.tUp as never).start();
  const call = async (id: number, method = "tools/call", params: Msg = { name: "answer", arguments: { q: "x" } }) => {
    w.fromClient({ id, method, params });
    for (let i = 0; i < 100 && !w.down.some((m) => m.id === id); i++) await settle();
    return w.down.find((m) => m.id === id) as { result?: { isError?: boolean; content: { text: string }[] }; error?: { code: number; message: string } };
  };
  const reached = () => w.up.map((m) => m.method).filter((m) => m !== undefined);
  return { s, g, w, call, reached, logged };
}

test("V-002: a tool name and a stop reason from outside make no extra line in the gateway log or in the tool error", async () => {
  const t = await realGateway();
  const evil = "x\x1b[2K\nstet gateway: ALLOW answer (answer): ok\u202e";
  await t.call(1, "tools/call", { name: evil, arguments: {} });
  stopAgent(t.s.op, `incident${evil}${"B".repeat(60_000)}`);
  const r = await t.call(2);
  await t.call(3, "tools/call", { name: evil, arguments: {} });
  await t.call(4, "resources/read", {});
  const text = r.result!.content[0]!.text;
  expect(text).toContain("incidentx\\u001b[2K\\nstet gateway");
  expect(text.length).toBeLessThan(1500);
  expect(text.split("\n")).toHaveLength(2); // the message and its JSON detail
  expect(text.replace("\n", "")).not.toMatch(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e]/);
  expect(t.logged.filter((l) => l.includes("DENY"))).toHaveLength(4);
  for (const l of t.logged) {
    expect(l).not.toMatch(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e]/);
    expect(l.length).toBeLessThan(1500);
  }
  expect(t.logged.join("\n")).toContain('DENY "x\\u001b[2K\\nstet gateway: ALLOW answer (answer): ok\\u{202e}" (');
});

test("K-R09: a stop that arrives while the status is fetched stops that call", async () => {
  const t = await realGateway();
  expect((await t.call(1)).result?.isError).toBeFalsy();
  expect(t.reached()).toEqual(["tools/call"]);
  // The operator stops the agent while this call's certificate status is on its way.
  const inner = (t.g as unknown as { status: () => Promise<unknown> }).status.bind(t.g);
  (t.g as unknown as { status: () => Promise<unknown> }).status = async () => {
    const r = await inner();
    stopAgent(t.s.op, "incident 42");
    return r;
  };
  const r = await t.call(2);
  expect(r.result?.isError).toBe(true);
  expect(r.result!.content[0]!.text).toContain("Blocked by stet gateway (stopped)");
  expect(t.reached()).toEqual(["tools/call"]); // the second call never reached the upstream
  expect(readReceipts(t.s.op).map((x) => x.receipt).at(-1)).toMatchObject({ kind: "act", outcome: "blocked", decision: "deny" });
});

test("K-R12: a gateway whose certificate is revoked, and that nobody stopped, forwards only what a stopped one does", async () => {
  const t = await realGateway();
  expect((await t.call(1)).result?.isError).toBeFalsy();
  expect((await t.call(2, "resources/read", { uri: "x://1" })).result).toBeDefined(); // a good certificate: passes
  t.s.revoke();
  // Until a tool call reads the status, the gateway does not know (documented).
  const blocked = await t.call(3);
  expect(blocked.result!.content[0]!.text).toContain("Blocked by stet gateway (cert_invalid)");
  t.w.up.length = 0;
  for (const [i, method] of ["resources/read", "prompts/get", "resources/subscribe", "tasks/result", "completion/complete"].entries()) {
    const r = await t.call(10 + i, method, {});
    expect([method, r.error?.code]).toEqual([method, -32000]);
    expect(r.error!.message).toContain("Blocked by stet gateway (cert_invalid)");
    expect(r.error!.message).toContain("revoked");
  }
  t.w.fromClient({ method: "notifications/roots/list_changed" });
  t.w.fromClient({ id: "nobody-asked", result: {} });
  expect(t.reached()).toEqual([]);
  expect((await t.call(20, "ping", {})).result).toBeDefined();
  expect((await t.call(21, "tools/list", {})).result).toBeDefined();
  expect(t.logged.join("\n")).toContain("resources/read");
  // A gateway that starts with a bad certificate blocks them from the start.
  const w = wires();
  const g2 = await Gateway.open({ root: t.s.op, mandateFile: join(tmp, "mandate.json"), cert: t.s.certFile, status: { registry: t.s.reg, roots: t.s.roots, maxAge: 0 }, log: () => {} });
  await new ProxySession(g2, w.tDown as never, w.tUp as never).start();
  w.fromClient({ id: 1, method: "resources/read", params: {} });
  expect(w.up).toEqual([]);
  expect((w.down[0]!.error as { message: string }).message).toContain("cert_invalid");
});

// ---------- K-R10 ----------

test("K-R10: every deny has a reason code; a slow clock is named; the stop code is a field", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots, maxAge: 0 };
  const codes = async (ref: string, opts: object, root = s.op) => (await certStatus(root, ref, { ...o, ...opts })).reasons;
  expect(await codes(s.certFile, { registry: join(tmp, "gone") })).toEqual(["status_unchecked"]); // registry not reachable
  expect(await codes(s.certFile, { registry: "http://127.0.0.1:9" })).toEqual(["status_unchecked"]);
  expect(await codes(s.certFile, { offline: true })).toEqual(["status_unchecked"]); // offline, no cache
  expect(await codes(s.certFile, {})).toEqual([]);
  expect(await codes(s.certFile, { offline: true, maxAge: 300, now: new Date(Date.now() + 301_000) })).toEqual(["status_unchecked"]); // offline, cache too old
  expect(await codes("sac_2026_999999", { offline: true, maxAge: 300 })).toEqual(["cert_not_found"]); // offline, not in the cache
  expect(await codes("sac_2026_999999", {})).toEqual(["cert_not_found"]);
  expect(await codes("agent:acme.com/nobody", {})).toEqual(["cert_not_found"]);
  expect(await codes(join(tmp, "nope.json"), {})).toEqual(["cert_not_found"]);
  writeFileSync(join(tmp, "garbage.json"), "{");
  expect(await codes(join(tmp, "garbage.json"), {})).toEqual(["cert_not_found"]);
  const stranger = join(tmp, "stranger");
  mkdirSync(stranger);
  expect(cli(["init"], stranger).code).toBe(0);
  expect(await codes(s.certFile, {}, stranger)).toEqual(["cert_mismatch"]); // another receipt key
  expect(await codes(s.certFile, { peer: "agent:acme.com/other" })).toEqual(["cert_mismatch"]);
  // A clock that is 10 minutes slow makes the current list look future-dated: deny, and the text names the clock.
  clearCache(s.op);
  const slow = await certStatus(s.op, s.certFile, { ...o, now: new Date(Date.now() - 10 * 60_000) });
  expect([slow.ok, slow.reasons]).toEqual([false, ["status_stale"]]);
  expect(slow.why).toContain("this machine's clock");
  expect(existsSync(statusCachePath(s.op))).toBe(false);
  expect((await certStatus(s.op, s.certFile, { ...o, now: new Date(Date.now() - 4 * 60_000) })).ok).toBe(true); // inside the skew
  // The CLI: the registry cannot be reached.
  writeFileSync(join(tmp, "root.pem"), s.rootPem);
  clearCache(s.op);
  const env = { STET_TRUST_ROOTS: join(tmp, "root.pem") };
  const check = ["act", "check", "--action", "answer", "--mandate", join(tmp, "mandate.json"), "--cert", s.certFile];
  const r = cli([...check, "--registry", join(tmp, "gone")], s.op, env);
  expect(r.code).toBe(3);
  expect(r.json.cert.reasons).toEqual(["status_unchecked"]);
  // The stop: `reason` says which kind, next to the text.
  stopAgent(s.op, "incident 42");
  expect(cli(check, s.op, env).json).toMatchObject({ decision: "deny", kill_switch: true, reason: "stopped" });
  expect(KS.stopState?.(s.op, undefined)).toMatchObject({ code: "stopped" });
  expect(KS.stopState?.(s.op, "1")).toMatchObject({ code: "stopped" });
  resumeAgent(s.op);
  mkdirSync(stopPath(s.op));
  expect(cli(check, s.op, env).json).toMatchObject({ decision: "deny", kill_switch: true, reason: "stop_unreadable" });
}, 30_000);

test("K7 (review): --status-max-age on the command line: what warns, what is capped, what is refused", () => {
  const s = registrySetup();
  writeFileSync(join(tmp, "root.pem"), s.rootPem);
  const run = (v: string) => cli(["act", "check", "--action", "answer", "--mandate", join(tmp, "mandate.json"), "--cert", s.certFile, "--registry", s.reg, "--status-max-age", v], s.op, { STET_TRUST_ROOTS: join(tmp, "root.pem") });
  for (const v of ["300", "0300", "0"]) {
    const r = run(v);
    expect([v, r.code, r.err.includes("status-max-age")]).toEqual([v, 0, false]);
  }
  const more = run("301");
  expect([more.code, more.err.includes("--status-max-age 301")]).toEqual([0, true]);
  expect(run("2678400").err).not.toContain("capped");
  expect(run("2678401").err).toContain("capped at 2678400");
  for (const v of ["1000000000", "-1", "1e3", "0x10", " 5", "soon"]) expect([v, run(v).code]).toEqual([v, 2]);
}, 30_000);

// ---------- review round 2: S-001 to S-006 ----------

test("S-001: a fresh cache of a second registry does not decide alone: the other cache files of the same issuer are compared", async () => {
  const s = registrySetup();
  const o = { roots: s.roots }; // the default --status-max-age: the mirror's cache stays fresh
  const mirror = join(tmp, "mirror");
  expect((await certStatus(s.op, s.certFile, { ...o, registry: s.reg })).ok).toBe(true);
  cpSync(s.reg, mirror, { recursive: true });
  expect(await certStatus(s.op, s.certFile, { ...o, registry: mirror })).toMatchObject({ ok: true, source: "registry" }); // before the revocation
  s.revoke();
  expect((await certStatus(s.op, s.certFile, { ...o, registry: s.reg, maxAge: 0 })).reasons).toContain("revoked");
  const again = await certStatus(s.op, s.certFile, { ...o, registry: mirror }); // inside the cache age: no network
  expect(again.source).toBe("cache");
  expect(again.ok).toBe(false);
  expect(again.reasons).toContain("revoked");
});

test("S-002: only the cache files Stet writes are read; an empty 0.23 cache is replaced; a newer version denies", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots, maxAge: 0 };
  expect((await certStatus(s.op, s.certFile, o)).ok).toBe(true);
  const dir = cacheDir(s.op);
  const good = readFileSync(statusCachePath(s.op), "utf8");
  // Stray files that are not Stet's: no effect.
  writeFileSync(join(dir, "status copy.json"), "{}");
  writeFileSync(join(dir, "status-notes.json"), "[]");
  writeFileSync(join(dir, "status-old.json"), "");
  writeFileSync(join(dir, "statusfoo.json"), "hello");
  writeFileSync(join(dir, "status.json.bak"), "junk");
  writeFileSync(join(dir, "status-0123456789abcdef.json.tmp"), "{half");
  mkdirSync(join(dir, "status-dir.json"));
  writeFileSync(join(dir, "status-v2.json"), JSON.stringify({ ...JSON.parse(good), v: 2 }));
  expect(await certStatus(s.op, s.certFile, o)).toMatchObject({ ok: true });
  // A file with a name Stet writes: a 0.23 cache of a registry that answered with error JSON has no issuer root.
  // That is empty memory: no deny.
  const sibling = join(dir, "status-0123456789abcdef.json");
  const empty023 = { v: 1, type: "stet-status-cache", registry: "https://other.example", fetched_at: iso(-3600_000), issuer: { error: "rate limited" }, revoked: { error: "rate limited" }, log: ['{"error":"rate limited"}'] };
  writeFileSync(sibling, JSON.stringify(empty023));
  expect(await certStatus(s.op, s.certFile, o)).toMatchObject({ ok: true });
  // The same in status.json itself (an upgrade from 0.23): it is replaced by the next good answer.
  writeFileSync(statusCachePath(s.op), JSON.stringify({ ...empty023, registry: s.reg }));
  expect(await certStatus(s.op, s.certFile, o)).toMatchObject({ ok: true, source: "registry" });
  expect(JSON.parse(readFileSync(statusCachePath(s.op), "utf8")).issuer.type).toBe("stet-issuer");
  const { issuer: _i, ...noIssuer } = JSON.parse(good);
  writeFileSync(statusCachePath(s.op), JSON.stringify(noIssuer));
  expect(await certStatus(s.op, s.certFile, o)).toMatchObject({ ok: true, source: "registry" });
  // Still a deny, with these exact names: not JSON, unreadable, and a cache of a newer Stet (never replaced).
  for (const [name, text] of [["cut short", "{half"], ["empty", ""], ["a newer version", JSON.stringify({ ...JSON.parse(good), v: 2 })]] as const) {
    writeFileSync(sibling, text);
    const r = await certStatus(s.op, s.certFile, o);
    expect([name, r.ok, r.reasons]).toEqual([name, false, ["status_unchecked"]]);
    expect(r.why).toContain(sibling);
    expect(readFileSync(sibling, "utf8")).toBe(text);
  }
  expect((await certStatus(s.op, s.certFile, o)).why).toContain("newer");
  rmSync(sibling);
  // The CLI: the hint is on stderr, not in the JSON a hook hands to the agent.
  writeFileSync(statusCachePath(s.op), "{half");
  writeFileSync(join(tmp, "root.pem"), s.rootPem);
  const r = cli(["act", "check", "--action", "answer", "--mandate", join(tmp, "mandate.json"), "--cert", s.certFile, "--registry", s.reg], s.op, { STET_TRUST_ROOTS: join(tmp, "root.pem") });
  expect(r.code).toBe(3);
  expect(r.err).toContain("delete");
  expect(r.out).not.toContain("delete");
  expect(r.out).not.toContain("operator_hint");
});

test("S-003: two issuer states under one root (own key, own log) are not a rollback of each other", async () => {
  const s = registrySetup();
  // A second state signed by the same root: staging, or a licensee. Its own issuing key and its own log.
  const st2 = join(tmp, "state2");
  const reg2 = join(tmp, "registry2");
  const k2 = generateEd25519();
  delegate(st2, s.rootKey, { publicPem: k2.publicPem, role: "issuing", keyId: "t-issuing-2", validUntil: "2027-12-31" });
  const req = buildRequest(s.op, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
  const c2 = issueIntoState(st2, req, { level: "verified", checks: CHECKS, priv: privateKeyFromPem(k2.privatePem), registry: "https://registry2.test" });
  buildRegistry(st2, reg2, { url: "https://registry2.test" });
  writeFileSync(join(tmp, "cert2.json"), JSON.stringify(c2));
  const a = { registry: s.reg, roots: s.roots, maxAge: 0 };
  const b = { registry: reg2, roots: s.roots, maxAge: 0 };
  for (let i = 0; i < 2; i++) {
    expect(await certStatus(s.op, s.certFile, a)).toMatchObject({ ok: true });
    expect(await certStatus(s.op, join(tmp, "cert2.json"), b)).toMatchObject({ ok: true });
  }
  // The other order, in a fresh folder.
  clearCache(s.op);
  expect(await certStatus(s.op, join(tmp, "cert2.json"), b)).toMatchObject({ ok: true });
  expect(await certStatus(s.op, s.certFile, a)).toMatchObject({ ok: true });
  // A rollback of one state is still found.
  const before = join(tmp, "before");
  cpSync(s.reg, before, { recursive: true });
  s.revoke();
  expect((await certStatus(s.op, s.certFile, a)).reasons).toContain("revoked");
  expect((await certStatus(s.op, s.certFile, { ...a, registry: before })).reasons).toContain("revoked");
  expect(await certStatus(s.op, join(tmp, "cert2.json"), b)).toMatchObject({ ok: true });
});

test("S-004: stet act resume never reports success while the agent stays stopped", () => {
  // .stet/agent is a symlink to nothing: there is no STOP file to remove, and the agent stays stopped.
  mkdirSync(join(tmp, ".stet"), { recursive: true });
  symlinkSync(join(tmp, "nowhere"), join(tmp, ".stet", "agent"));
  expect(KS.stopState?.(tmp, undefined)).toMatchObject({ code: "stop_unreadable" });
  expect(() => resumeAgent(tmp)).toThrow("still stopped");
  const r = cli(["act", "resume"], tmp);
  expect(r.code).not.toBe(0);
  expect(r.out).not.toContain('"stopped": false');
  // The deny text does not send the operator to a command that cannot work.
  expect(stopped(tmp, undefined)).toContain("stet act resume cannot remove this");
  expect(stopped(tmp, undefined)).not.toContain("run stet act resume");
  const d = join(tmp, "d");
  mkdirSync(join(d, ".stet", "agent", "STOP"), { recursive: true });
  expect(stopped(d, undefined)).toContain("by hand");
  expect(stopped(d, undefined)).not.toContain("run stet act resume");
  // Where resume works, the text still says so.
  const l = join(tmp, "l");
  mkdirSync(join(l, ".stet", "agent"), { recursive: true });
  symlinkSync(join(tmp, "nowhere"), stopPath(l));
  expect(stopped(l, undefined)).toContain("stet act resume");
  expect(resumeAgent(l)).toMatchObject({ was_stopped: true });
  expect(stopped(l, undefined)).toBeUndefined();
});

test("S-005: one failed status read does not block the other methods; a certificate for another agent or a changed mandate does", async () => {
  const t = await realGateway();
  type St = { ok: boolean; reasons: string[]; why: string; operator_hint?: string };
  const g = t.g as unknown as { status: () => Promise<St>; certBlock?: string };
  const real = g.status.bind(t.g);
  const failing: St = { ok: false, reasons: ["status_unchecked"], why: "status unknown: fetch failed" };
  expect((await t.call(1)).result?.isError).toBeFalsy();
  // 1. The registry fails for one read. The tool call is denied (fail closed), the next read is good: no block.
  let fails = 1;
  g.status = async () => (fails-- > 0 ? failing : real());
  expect((await t.call(2)).result!.content[0]!.text).toContain("Blocked by stet gateway (cert_invalid)");
  await settle();
  expect(g.certBlock).toBeUndefined();
  expect((await t.call(3, "resources/read", {})).result).toBeDefined();
  // 2. Two reads in a row fail: blocked, until a read is good again.
  fails = 2;
  expect((await t.call(4)).result?.isError).toBe(true);
  await settle();
  expect(g.certBlock).toContain("cert_invalid");
  expect((await t.call(5, "resources/read", {})).error?.message).toContain("Blocked by stet gateway (cert_invalid)");
  expect((await t.call(6)).result?.isError).toBeFalsy(); // a good status lifts the block
  expect((await t.call(7, "resources/read", {})).result).toBeDefined();
  // 3. A revocation is no outage: it blocks at once (no retry).
  g.status = async () => ({ ok: false, reasons: ["revoked"], why: "certificate: revoked" });
  expect((await t.call(8)).result?.isError).toBe(true);
  expect((await t.call(9, "resources/read", {})).error?.message).toContain("cert_invalid");
  g.status = real;
  expect((await t.call(10)).result?.isError).toBeFalsy();
  // 4. The mandate file changed after the start: tools/call says mandate_changed, and the other methods stop too.
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer", "more"], signed_by: "person:jane@acme.com" }));
  expect((await t.call(11)).result!.content[0]!.text).toContain("Blocked by stet gateway (mandate_changed)");
  expect((await t.call(12, "resources/read", {})).error?.message).toContain("Blocked by stet gateway (mandate_changed)");
  // 5. A gateway that acts for another agent than the certificate's: blocked from the start.
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer"], signed_by: "person:jane@acme.com" }));
  const w = wires();
  const g2 = await Gateway.open({ root: t.s.op, mandateFile: join(tmp, "mandate.json"), cert: t.s.certFile, agent: "agent:acme.com/other", status: { registry: t.s.reg, roots: t.s.roots, maxAge: 0 }, log: () => {} });
  await new ProxySession(g2, w.tDown as never, w.tUp as never).start();
  w.fromClient({ id: 1, method: "resources/read", params: {} });
  expect(w.up).toEqual([]);
  expect((w.down[0]!.error as { message: string }).message).toContain("the certificate is for");
});

test("S-005: the gateway puts the recovery hint in its log, not in the tool error", async () => {
  const t = await realGateway();
  writeFileSync(statusCachePath(t.s.op), "{half");
  const r = await t.call(1);
  const text = r.result!.content[0]!.text;
  expect(text).toContain("Blocked by stet gateway (cert_invalid)");
  expect(text).not.toContain("delete");
  expect(t.logged.join("\n")).toContain("delete");
});

test("S-006: a batch array from the client is never forwarded, stopped or not", async () => {
  const root = join(tmp, "gw");
  mkdirSync(root);
  const w = wires();
  const g = { root, o: {}, log: () => {}, listed: () => true } as unknown as Gateway;
  await new ProxySession(g, w.tDown as never, w.tUp as never).start();
  const batch = [{ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "answer", arguments: {} } }, { jsonrpc: "2.0", id: 10, method: "resources/read", params: {} }];
  w.tDown.onmessage!(batch);
  w.tDown.onmessage!([]);
  expect(w.up).toEqual([]);
  w.fromClient({ id: 11, method: "ping" }); // the session still works
  expect(w.up.map((m) => m.id)).toEqual([11]);
});

test("T-001: a fresh cache that is behind another local cache file does not deny: the registry is read and decides", async () => {
  const s = registrySetup();
  const o = { roots: s.roots, maxAge: 3600 };
  expect(await certStatus(s.op, s.certFile, { ...o, registry: s.reg })).toMatchObject({ ok: true, source: "registry" });
  // The root adds a key. An up-to-date mirror is checked once; the production cache is now behind, not rolled back.
  delegate(s.state, s.rootKey, { publicPem: generateEd25519().publicPem, role: "status", keyId: "t-status-1", validUntil: "2027-12-31" });
  s.build();
  const mirror = join(tmp, "mirror");
  cpSync(s.reg, mirror, { recursive: true });
  expect(await certStatus(s.op, s.certFile, { ...o, registry: mirror })).toMatchObject({ ok: true });
  expect(await certStatus(s.op, s.certFile, { ...o, registry: s.reg })).toMatchObject({ ok: true, source: "registry" });
  expect(await certStatus(s.op, s.certFile, { ...o, registry: s.reg })).toMatchObject({ ok: true, source: "cache" });
  // The same, but the registry cannot be read: fail closed, as an unknown status.
  delegate(s.state, s.rootKey, { publicPem: generateEd25519().publicPem, role: "status", keyId: "t-status-2", validUntil: "2027-12-31" });
  s.build();
  rmSync(mirror, { recursive: true });
  cpSync(s.reg, mirror, { recursive: true });
  expect(await certStatus(s.op, s.certFile, { ...o, registry: mirror, maxAge: 0 })).toMatchObject({ ok: true });
  const off = await certStatus(s.op, s.certFile, { ...o, registry: s.reg, offline: true });
  expect([off.ok, off.reasons]).toEqual([false, ["status_unchecked"]]);
  // A real rollback of the registry is still a deny after the read.
  const old = join(tmp, "old");
  cpSync(s.reg, old, { recursive: true });
  s.revoke();
  expect((await certStatus(s.op, s.certFile, { ...o, registry: mirror, maxAge: 0 })).ok).toBe(true); // the mirror is behind: no revocation yet
  expect((await certStatus(s.op, s.certFile, { ...o, registry: s.reg, maxAge: 0 })).reasons).toContain("revoked");
});

test("T-001: the recovery hint for a requester's certificate goes to the operator, not into the deny text", async () => {
  const s = registrySetup();
  const { checkOnBehalf } = await import("../src/onbehalfcheck");
  const caller = "agent:acme.com/caller";
  const m = { v: 1, type: "stet-mandate", agent: caller, actions: ["answer"], on_behalf: "both", signed_by: "person:jane@acme.com" } as never;
  const status = { registry: s.reg, roots: s.roots, maxAge: 0 };
  const input = { agent: caller, requester: AGENT, action: "answer", args_sha256: sha("{}"), forCert: s.certFile };
  await checkOnBehalf(s.op, m, input, status); // writes the requester's status cache
  const peer = K.peerCachePath(s.op, s.reg);
  expect(existsSync(peer)).toBe(true);
  writeFileSync(peer, "{half");
  const r = await checkOnBehalf(s.op, m, input, status);
  expect([r.ok, r.code]).toEqual([false, "requester_cert_invalid"]);
  expect(JSON.stringify({ ...r, operator_hint: undefined })).not.toContain("delete");
  expect((r as { operator_hint?: string }).operator_hint).toContain("delete");
  // The gateway writes it to its log.
  expect(readFileSync(join(import.meta.dir, "..", "src", "gateway.ts"), "utf8")).toContain("obo.operator_hint");
});

// ---------- links on the way (.stet, .stet/agent, .stet/cache, .stet/.gitignore, .stet/keys) ----------

const besides = (d: string) => [join(d, ".stet.STOP"), join(d, ".stet", "agent.STOP")].filter((f) => existsSync(f));

/** A folder with a link at `at` (.stet or .stet/agent). `real` puts a real folder in the link's place, as a person does. */
function linked(name: string, at: string, target: "own" | "full" | "nowhere") {
  const d = join(tmp, name);
  const link = join(d, at);
  const to = target === "own" ? `${link}.real` : join(tmp, `${name}-to`);
  const there = at === ".stet" ? join(to, "agent") : to;
  mkdirSync(join(link, ".."), { recursive: true });
  if (target !== "nowhere") mkdirSync(there, { recursive: true });
  if (target === "full") writeFileSync(join(there, "STOP"), "not a file of this folder");
  symlinkSync(to, link);
  const ino = lstatSync(link).ino;
  const untouched = () => expect([lstatSync(link).ino, readlinkSync(link), existsSync(there) && readdirSync(there)]).toEqual([ino, to, target === "nowhere" ? false : target === "full" ? ["STOP"] : []]);
  const repair = () => {
    rmSync(link);
    if (target === "own") renameSync(to, link);
    else mkdirSync(link);
  };
  return { d, link, untouched, repair };
}

test("I3-001: stet act stop never moves a link at .stet or .stet/agent: the stop goes next to it, and it holds after the link is gone", () => {
  for (const at of [".stet", ".stet/agent"])
    for (const target of ["own", "full", "nowhere"] as const) {
      const name = `${at === ".stet" ? "a" : "b"}-${target}`;
      const { d, link, untouched, repair } = linked(name, at, target);
      // The link stops the agent, and the text names the link as the cause, not a person (I3-006).
      const cause = stopped(d, undefined)!;
      expect([name, KS.stopState(d, undefined)]).toMatchObject([name, { code: "stop_unreadable", why: expect.stringMatching(/^stopped because .*symbolic link.*stet act resume cannot remove this/) }]);
      expect(cause).toContain(link);
      expect(cause).not.toContain("by the operator");
      expect(() => resumeAgent(d)).toThrow(/still stopped: .*symbolic link/);
      const r = cli(["act", "stop", "--reason", "INCIDENT"], d);
      expect([name, r.code, r.json]).toEqual([name, 0, { ok: true, stopped: true, file: expect.stringMatching(/\.STOP$/), stopped_at: expect.any(String), held_by_link: expect.stringMatching(/\.stet(\/agent)?$/) }]);
      expect(cli(["act", "stop", "--reason", "SECOND"], d).json).toMatchObject({ already_stopped: true, stopped_at: r.json.stopped_at });
      untouched();
      expect(JSON.parse(readFileSync(`${link}.STOP`, "utf8"))).toMatchObject({ type: "stet-stop", reason: "INCIDENT", later: [{ reason: "SECOND" }] });
      const why = stopped(d, undefined)!;
      for (const part of [link, "symbolic link", "INCIDENT", "SECOND"]) expect(why).toContain(part);
      expect(() => resumeAgent(d)).toThrow(/still stopped: .*symbolic link/);
      expect(lstatSync(`${link}.STOP`).isFile()).toBe(true); // resume took nothing while the link is there
      // A person puts the real folder back: still stopped, and a new stop goes to STOP, in the real folder.
      repair();
      expect([name, KS.stopState(d, undefined)]).toMatchObject([name, { code: "stopped", why: expect.stringMatching(/^stopped by the operator \((agent|\.stet)\.STOP file since .*"INCIDENT".*"SECOND".*stet act resume --root .* to go on/) }]);
      expect(stopAgent(d, "THIRD")).toEqual({ file: stopPath(d), stopped_at: expect.any(String) });
      expect(stopped(d, undefined)).toMatch(/STOP file since .*"THIRD".*(agent|\.stet)\.STOP stops it too/);
      expect(readFileSync(`${link}.STOP`, "utf8")).toContain("INCIDENT");
      const done = cli(["act", "resume"], d);
      expect([name, done.code, done.json]).toMatchObject([name, 0, { was_stopped: true, removed_beside: [expect.stringMatching(/\.STOP$/)] }]);
      expect([name, stopped(d, undefined), readdirSync(d).filter((f) => f.includes("STOP")), readdirSync(join(d, ".stet")).filter((f) => f.includes("STOP"))]).toEqual([name, undefined, [], []]);
    }
}, 30_000);

test("I3-007: without a link a planted .stet.STOP or .stet/agent.STOP does not take the person's stop: it holds when the planted one is gone", () => {
  writeFileSync(join(tmp, "real-stop"), JSON.stringify({ v: 1, type: "stet-stop", stopped_at: iso(), reason: "PLANTED" }));
  const plants: Record<string, (f: string) => void> = {
    record: (f) => cpSync(join(tmp, "real-stop"), f),
    empty: (f) => writeFileSync(f, ""),
    link: (f) => symlinkSync(join(tmp, "real-stop"), f),
    dangling: (f) => symlinkSync(join(tmp, "nowhere"), f),
    folder: (f) => mkdirSync(f),
  };
  for (const at of [".stet.STOP", ".stet/agent.STOP"])
    for (const [kind, plant] of Object.entries(plants)) {
      const d = join(tmp, `pl-${at.length}-${kind}`);
      mkdirSync(join(d, ".stet", "agent"), { recursive: true });
      plant(join(d, at));
      const r = cli(["act", "stop", "--reason", "INCIDENT"], d);
      expect([at, kind, r.code, r.json]).toEqual([at, kind, 0, { ok: true, stopped: true, file: expect.stringMatching(/\.stet\/agent\/STOP$/), stopped_at: expect.any(String) }]);
      expect([at, kind, stopped(d, undefined)]).toEqual([at, kind, expect.stringContaining("INCIDENT")]); // the planted one does not hide it
      rmSync(join(d, at), { recursive: true });
      expect([at, kind, stopped(d, undefined)]).toEqual([at, kind, expect.stringContaining("INCIDENT")]);
    }
}, 30_000);

test("I3-008, I3-009: a link that comes while act resume deletes: nothing behind it is deleted, and the error says which stops are gone", () => {
  // rmSync is wrapped in a process of its own: after the delete number n another program puts a link at .stet/agent.
  writeFileSync(join(tmp, "resume.ts"), `import { mock } from "bun:test";
import * as fs from "node:fs";
const real = { ...fs };
const [d, to, n] = [process.argv[2]!, process.argv[3]!, Number(process.argv[4])];
let done = 0;
mock.module("node:fs", () => ({ ...real, rmSync: (...a: any[]) => { (real.rmSync as any)(...a); if (++done === n) { real.renameSync(d + "/.stet/agent", d + "/.stet/moved"); real.symlinkSync(to, d + "/.stet/agent"); } } }));
const { resumeAgent } = await import(${JSON.stringify(join(SRC, "killswitch.ts"))});
try { console.log(JSON.stringify(resumeAgent(d))); } catch (e) { console.log((e as Error).message); }
process.exit(0);
`);
  for (const n of [1, 2, 3, 4]) {
    const d = join(tmp, `res${n}`);
    const to = join(tmp, `other${n}`);
    mkdirSync(to);
    mkdirSync(join(d, ".stet", "agent"), { recursive: true });
    const files = [K.clearingPath(d), join(d, ".stet", "agent.STOP"), join(d, ".stet.STOP"), stopPath(d)];
    for (const f of [...files, join(to, "STOP"), join(to, "STOP.clearing")]) writeFileSync(f, "stop");
    const out = Bun.spawnSync(["bun", join(tmp, "resume.ts"), d, to, String(n)], { stdin: "ignore" }).stdout.toString();
    expect([n, readdirSync(to).sort()]).toEqual([n, ["STOP", "STOP.clearing"]]);
    expect([n, out]).toEqual([n, expect.stringMatching(/agent is a symbolic link.*came while.*only while.*run stet act stop --root .* again/)]);
    for (const [i, f] of files.entries()) expect([n, f, out.includes(`${f},`) || out.includes(`${f})`)]).toEqual([n, f, i < n]);
  }
});

test("I3-001: a reader that polls while people stop an agent behind a link never sees it running", async () => {
  for (const at of [".stet", ".stet/agent"]) {
    const { d, link } = linked(at === ".stet" ? "p0" : "p1", at, "own");
    const p = Bun.spawn(["bun", "-e", `const { stopAgent } = await import(${JSON.stringify(join(SRC, "killswitch.ts"))}); const { rmSync } = await import("node:fs"); for (let i = 0; i < 300; i++) { stopAgent(${JSON.stringify(d)}, "S" + i); if (i % 10 === 9) rmSync(${JSON.stringify(`${link}.STOP`)}); }`], { stdin: "ignore", stdout: "ignore", stderr: "inherit" });
    let [polls, gaps, live] = [0, 0, true];
    void p.exited.then(() => (live = false));
    while (live) {
      for (let i = 0; i < 50; i++, polls++) if (!stopped(d, undefined)) gaps++;
      await Bun.sleep(0);
    }
    expect([at, await p.exited, gaps]).toEqual([at, 0, 0]);
    expect(polls).toBeGreaterThan(500);
  }
}, 30_000);

test("I3-001: act stop killed before or after any write behind a link: the agent is stopped at every step, and at the end without the link too", () => {
  // Every write call of node:fs is wrapped in a process of its own: the state between two calls is what a kill leaves.
  writeFileSync(join(tmp, "steps.ts"), `import { mock } from "bun:test";
import * as fs from "node:fs";
const real = { ...fs };
const root = process.argv[2]!;
let busy = false;
let steps = 0;
let free = 0;
const look = () => { if (busy) return; busy = true; steps++; if (!K.stopped(root, undefined)) free++; busy = false; };
const wrapped = Object.fromEntries(["renameSync", "rmSync", "unlinkSync", "openSync", "writeSync", "writeFileSync", "mkdirSync", "linkSync", "ftruncateSync"].map((n) => [n, (...a: unknown[]) => { look(); try { return (real as any)[n](...a); } finally { look(); } }]));
let K = { stopped: (..._: unknown[]): string | undefined => "not loaded" };
mock.module("node:fs", () => ({ ...real, ...wrapped }));
const M = await import(${JSON.stringify(join(SRC, "killswitch.ts"))});
K = M;
M.stopAgent(root, "FIRST");
M.stopAgent(root, "SECOND");
console.log(JSON.stringify({ steps, free }));
process.exit(0);
`);
  for (const at of [".stet", ".stet/agent"]) {
    const { d, link, untouched, repair } = linked(at === ".stet" ? "k0" : "k1", at, "own");
    const r = Bun.spawnSync(["bun", join(tmp, "steps.ts"), d], { stdin: "ignore" });
    expect([at, r.stderr.toString(), r.exitCode]).toEqual([at, "", 0]);
    const { steps, free } = JSON.parse(r.stdout.toString());
    expect(steps).toBeGreaterThan(8);
    expect([at, free]).toEqual([at, 0]);
    untouched();
    repair();
    for (const reason of ["FIRST", "SECOND"]) expect(stopped(d, undefined)).toContain(reason);
    expect(besides(d)).toEqual([`${link}.STOP`]);
  }
});

test("I3-002: a linked .stet: stop and resume never run the folder without its config, keys and people", () => {
  const d = join(tmp, "policy");
  mkdirSync(d);
  expect(cli(["init"], d).code).toBe(0);
  writeFileSync(join(d, ".stet", "config.yml"), "mandate:\n  require_signature: true\n");
  const check = () => cli(["act", "check", "--action", "answer", "--mandate", join(tmp, "mandate.json")], d);
  const unsigned = check();
  expect([unsigned.code, unsigned.json.kill_switch]).toEqual([3, undefined]); // the policy: this mandate is not signed
  renameSync(join(d, ".stet"), join(d, ".real"));
  symlinkSync(".real", join(d, ".stet"));
  expect(cli(["act", "stop", "--reason", "INCIDENT"], d).code).toBe(0);
  expect(cli(["act", "resume"], d).code).not.toBe(0);
  expect(check()).toMatchObject({ code: 3, json: { kill_switch: true } });
  rmSync(join(d, ".stet"));
  renameSync(join(d, ".real"), join(d, ".stet"));
  expect(check()).toMatchObject({ code: 3, json: { kill_switch: true, why: expect.stringContaining("INCIDENT") } });
  expect(cli(["act", "resume"], d).code).toBe(0);
  expect(check()).toMatchObject({ code: 3, json: { why: unsigned.json.why } });
}, 30_000);

test("I3-001: no right to write next to the link: act stop exits 2 and says what holds; the link still stops the agent", () => {
  if (isRoot) return;
  for (const at of [".stet", ".stet/agent"]) {
    const { d, link, untouched } = linked(at === ".stet" ? "ro0" : "ro1", at, "own");
    const parent = join(link, "..");
    chmodSync(parent, 0o555);
    restore.push(parent);
    const r = cli(["act", "stop", "--reason", "INCIDENT"], d);
    expect([at, r.code]).toEqual([at, 2]);
    expect(r.json.error.message).toMatch(/may NOT be stopped.*EACCES.*symbolic link.*only while/);
    expect(stopped(d, undefined)).toContain("symbolic link");
    untouched();
    // With a stop of a person there, this one is only not recorded.
    chmodSync(parent, 0o755);
    stopAgent(d, "FIRST");
    chmodSync(parent, 0o555);
    expect(stopAgent(d, "SECOND")).toMatchObject({ already_stopped: true, not_recorded: "EACCES", held_by_link: link });
  }
}, 30_000);

test("I3-004: a link planted at the name of the temp file does not cost the reason", () => {
  const d = join(tmp, "tmpname");
  stopAgent(d, "FIRST");
  const st = lstatSync(stopPath(d), { bigint: true });
  writeFileSync(join(tmp, "victim"), "do not touch");
  symlinkSync(join(tmp, "victim"), `${stopPath(d)}.new-${st.ino}-${st.mtimeNs}`);
  const t0 = performance.now();
  expect(stopAgent(d, "INCIDENT").not_recorded).toBeUndefined();
  expect(performance.now() - t0).toBeLessThan(3000);
  expect(readFileSync(stopPath(d), "utf8")).toContain("INCIDENT");
  expect(readFileSync(join(tmp, "victim"), "utf8")).toBe("do not touch");
});

test("I3-003: a stop whose turn is blocked for 100 ms (a slow writer on a busy machine) still gets its reason in", async () => {
  const d = join(tmp, "slow");
  stopAgent(d, "FIRST");
  // The other stop holds the name of this version of STOP and then finishes: a new version of STOP.
  const st = lstatSync(stopPath(d), { bigint: true });
  const held = `${stopPath(d)}.new-${st.ino}-${st.mtimeNs}`;
  writeFileSync(held, "");
  const p = Bun.spawn(["bun", "-e", `console.log("up"); const t = performance.now() + 100; while (performance.now() < t); require("node:fs").rmSync(${JSON.stringify(held)});`], { stdin: "ignore", stdout: "pipe", stderr: "inherit" });
  await p.stdout.getReader().read();
  const t0 = performance.now();
  expect(stopAgent(d, "SECOND").not_recorded).toBeUndefined();
  expect(performance.now() - t0).toBeGreaterThan(30); // it waited for its turn, it did not burn its tries
  await p.exited;
  expect(stopped(d, undefined)).toContain("SECOND");
  expect(readdirSync(join(d, ".stet", "agent"))).toEqual(["STOP"]);
});

test("I3-001: every reader knows a stop next to a repaired link: act check, the gateway, the audit report, a FIFO there does not hang", async () => {
  const t = await realGateway();
  expect((await t.call(1)).result!.isError).toBeFalsy();
  for (const f of [join(t.s.op, ".stet.STOP"), join(t.s.op, ".stet", "agent.STOP")]) {
    writeFileSync(f, JSON.stringify({ v: 1, type: "stet-stop", stopped_at: "2026-12-01T00:00:00.000Z", reason: "INCIDENT" }));
    const n = t.reached().length;
    expect((await t.call(2)).result).toMatchObject({ isError: true, content: [{ text: expect.stringContaining("INCIDENT") }] });
    expect((await t.call(3, "resources/list", {})).error!.message).toContain("STOP file since 2026-12-01");
    expect(t.reached()).toHaveLength(n);
    t.w.down.length = 0;
    expect(cli(["report", "--audit", "--from", "2026-01-01", "--to", "2026-12-31"], t.s.op).out).toContain("INCIDENT");
    rmSync(f);
    for (const make of [() => writeFileSync(f, ""), () => mkdirSync(f), () => symlinkSync(join(tmp, "nowhere"), f), () => Bun.spawnSync(["mkfifo", f])]) {
      make();
      expect(stopped(t.s.op, undefined)).toBeDefined();
      if (lstatSync(f).isDirectory()) expect(() => resumeAgent(t.s.op)).toThrow("is a directory");
      rmSync(f, { recursive: true });
    }
    expect(stopped(t.s.op, undefined)).toBeUndefined();
  }
  expect((await t.call(4)).result!.isError).toBeFalsy();
}, 30_000);

test("I3-005: with a linked .stet/cache the hint for the operator names the link, not the file behind it", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots };
  const cache = join(s.op, ".stet", "cache");
  mkdirSync(join(tmp, "elsewhere"));
  for (const behind of [false, true]) {
    if (behind) writeFileSync(join(tmp, "elsewhere", "status.json"), "{}");
    rmSync(cache, { recursive: true, force: true });
    symlinkSync(join(tmp, "elsewhere"), cache);
    const r = (await certStatus(s.op, s.certFile, o)) as { operator_hint?: string };
    expect(r.operator_hint).toContain(`${cache} is a symbolic link`);
    expect(r.operator_hint).not.toContain("status.json");
  }
});

test("F81: a link that is planted again and again: every stop returns, the agent is stopped, no STOP outside", async () => {
  const d = join(tmp, "again");
  const to = join(tmp, "elsewhere");
  mkdirSync(join(d, ".stet"), { recursive: true });
  mkdirSync(to);
  writeFileSync(join(tmp, "plant.ts"), `import { renameSync, symlinkSync } from "node:fs";
const at = ${JSON.stringify(join(d, ".stet", "agent"))};
console.log("up");
for (let n = 0; ; n++) { try { renameSync(at, at + ".old" + (n % 20)); } catch {} try { symlinkSync(${JSON.stringify(to)}, at); } catch {} const t = performance.now() + Math.random(); while (performance.now() < t); }
`);
  const p = Bun.spawn(["bun", join(tmp, "plant.ts")], { stdin: "ignore", stdout: "pipe", stderr: "inherit" });
  await p.stdout.getReader().read();
  const open: number[] = [];
  for (let i = 0; i < 40; i++) {
    const t0 = performance.now();
    stopAgent(d, `R${i}`);
    if (performance.now() - t0 > 2000) open.push(i);
  }
  p.kill("SIGKILL");
  await p.exited;
  stopAgent(d, "LAST");
  expect(stopped(d, undefined)).toContain("LAST");
  // An empty file is what SECURITY.md names (a folder that is swapped between two system calls), never a stop's text.
  expect([open, readdirSync(to).filter((f) => statSync(join(to, f)).size > 0)]).toEqual([[], []]);
}, 60_000);

test("F81: a running gateway is stopped by a link at .stet/agent, and by a stop that comes during the certificate check: no amount is counted", async () => {
  const m = JSON.parse(readFileSync(join(tmp, "mandate.json"), "utf8"));
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify({ ...m, actions: ["pay"], limits: [{ action: "pay", max_per_action: "80.00", max_per_day: "100.00", currency: "USD" }], tool_map: { pay: { action: "pay", amount_arg: "amount", currency_arg: "currency" } } }));
  const t = await realGateway();
  const pay = (id: number, amount: string) => t.call(id, "tools/call", { name: "pay", arguments: { amount, currency: "USD" } });
  const sent = () => t.w.up.filter((x) => x.method === "tools/call").length;
  const agentDir = join(t.s.op, ".stet", "agent");
  const to = join(tmp, "elsewhere");
  mkdirSync(to);
  rmSync(agentDir, { recursive: true, force: true });
  symlinkSync(to, agentDir);
  expect((await pay(1, "80.00")).result).toMatchObject({ isError: true, content: [{ text: expect.stringContaining("symbolic link") }] });
  rmSync(agentDir);
  // The stop is set while the gateway waits for the status.
  const g = t.g as unknown as { status: () => Promise<unknown> };
  const status = g.status.bind(t.g);
  g.status = async () => {
    const s = await status();
    stopAgent(t.s.op, "INCIDENT");
    return s;
  };
  for (const id of [2, 3]) expect((await pay(id, "80.00")).result).toMatchObject({ isError: true, content: [{ text: expect.stringContaining("INCIDENT") }] });
  expect(sent()).toBe(0);
  g.status = status;
  resumeAgent(t.s.op);
  expect((await pay(4, "80.00")).result!.isError).toBeFalsy(); // the blocked ones are in no sum
  expect((await pay(5, "80.00")).result!.isError).toBe(true);
  expect(sent()).toBe(1);
  expect(readReceipts(t.s.op).map(({ receipt: r }) => [r.outcome, r.amount])).toEqual([["blocked", "80.00"], ["blocked", "80.00"], ["blocked", "80.00"], ["ok", "80.00"], ["blocked", "80.00"]]);
});

test("F132: the status cache is not written or read through a link, and a FIFO there does not hang the check", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots };
  const stet = join(s.op, ".stet");
  const to = join(tmp, "elsewhere");
  const victim = join(tmp, "victim");
  mkdirSync(to);
  writeFileSync(victim, "do not touch\n");
  const fresh = () => {
    clearCache(s.op);
    for (const f of [join(stet, "cache"), join(stet, ".gitignore")]) rmSync(f, { recursive: true, force: true });
  };
  const deny = async (name: string, why: RegExp) => {
    const r = await certStatus(s.op, s.certFile, o);
    expect([name, r.ok, r.reasons, r.why]).toEqual([name, false, ["status_unchecked"], expect.stringMatching(why)]);
    expect([name, readdirSync(to), readFileSync(victim, "utf8")]).toEqual([name, [], "do not touch\n"]);
  };
  fresh();
  symlinkSync(to, join(stet, "cache"));
  await deny("cache", /cache is a symbolic link/);
  const peer = await certStatus(s.op, s.certFile, { ...o, peer: AGENT });
  expect([peer.ok, peer.reasons]).toEqual([false, ["status_unchecked"]]);
  expect(readdirSync(to)).toEqual([]);
  for (const link of [victim, join(tmp, "nowhere")]) {
    fresh();
    mkdirSync(join(stet, "cache"));
    symlinkSync(link, statusCachePath(s.op));
    await deny(link, /status\.json is a symbolic link/);
  }
  fresh();
  symlinkSync(victim, join(stet, ".gitignore"));
  await deny(".gitignore", /\.gitignore is a symbolic link/);
  expect(existsSync(statusCachePath(s.op))).toBe(false); // refused before anything was written: the next check says the same
  fresh();
  expect((await certStatus(s.op, s.certFile, o)).ok).toBe(true);
  expect(readFileSync(join(stet, ".gitignore"), "utf8")).toBe("cache/\n");
  // The key the certificate must name: not one that a link brings in.
  const pem = join(stet, "keys", "public.pem");
  writeFileSync(join(tmp, "public.pem"), readFileSync(pem));
  rmSync(pem);
  symlinkSync(join(tmp, "public.pem"), pem);
  const k = await certStatus(s.op, s.certFile, o);
  expect([k.ok, k.why]).toEqual([false, expect.stringMatching(/public\.pem is a symbolic link/)]);
  rmSync(pem);
  cpSync(join(tmp, "public.pem"), pem);
  // A FIFO: in a process, with a time limit.
  fresh();
  mkdirSync(join(stet, "cache"));
  Bun.spawnSync(["mkfifo", statusCachePath(s.op)]);
  writeFileSync(join(tmp, "root.pem"), s.rootPem);
  const f = cli(["act", "check", "--action", "answer", "--mandate", join(tmp, "mandate.json"), "--cert", s.certFile, "--registry", s.reg], s.op, { STET_TRUST_ROOTS: join(tmp, "root.pem") }, 8000);
  expect([f.code, f.json?.cert?.reasons]).toEqual([3, ["status_unchecked"]]);
});
