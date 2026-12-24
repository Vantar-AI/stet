// Which keys count (F26, F43, F54, F68, F113): the root's revocation is read from the issuer document and from the log,
// a log line is judged at its place, and a revoked key does not break the lines before its revocation.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { certSha, issueCert, verifyCert } from "./helpers/agentcert";
import { verifyTarget } from "../src/agentverify";
import { appendLog, keepHead, keyRevocationNotes, loadIssuer, logHeadOf, readLogLines, refreshRevocations, revokeCert, signRevocations, verifyLog, verifyRevocations } from "../src/issuer";
import { certStatus } from "../src/killswitch";
import { verifyRegistry } from "../src/registry";
import { sealWith, sha } from "../src/keys";
import { at, day, json, keyPair, PASS, world, type Pair, type World } from "./helpers/registry-world";

let tmp: string;
const keep = { ...process.env };
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-kr-")));
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_CERT", "STET_MANDATE"]) delete process.env[k];
});
afterEach(() => {
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});
const wellKnown = () => "https://domain.test/none"; // the domain step only adds a warning here
const noNet = { wellKnown };

for (const reason of ["license_end", "retired", "key_compromise"] as const) {
  test(`F26: a revoked auditor key (${reason}) stops its own certificates, not the log and not the others`, async () => {
    const w = world(tmp);
    const a = w.op("a");
    const ca = w.issue(a);
    const cb = w.issue(w.op("b"), w.aud);
    w.refresh(at(-1));
    w.build();
    const o = { ...noNet, registry: w.reg, roots: w.roots };
    expect((await verifyTarget(ca.serial, o)).valid).toBe(true);
    expect((await verifyTarget(cb.serial, o)).valid).toBe(true);
    w.stopKey("aud-1", reason);
    w.refresh(at(-0.1));
    w.build();
    expect(verifyLog(w.log(), w.issuer(), w.roots.roots).problems).toEqual([]);
    expect((await verifyTarget(ca.serial, o)).results[0]!.reasons).toEqual([]);
    expect((await certStatus(a.root, w.file(ca), { registry: w.reg, roots: w.roots })).ok).toBe(true);
    // Decision: every certificate of a revoked key fails, for each of the three reasons (AGENT-CERT.md).
    const rb = (await verifyTarget(cb.serial, o)).results[0]!;
    expect(rb.reasons).toEqual(["untrusted_issuer"]);
    expect(rb.details.join()).toContain("aud-1");
    // The issuer can go on.
    expect(w.issue(w.op("c"), w.iss, at(0)).serial).toMatch(/^sac_/);
  });
}

test("F26: a line that a revoked key signs after its revocation breaks the log", () => {
  const w = world(tmp);
  const c = w.issue(w.op("a"));
  w.stopKey("aud-1");
  appendLog(w.state, w.aud.priv, "aud-1", { event: "issue", serial: "sac_2026_000900", cert_sha256: "0".repeat(64) }, at(-80));
  const l = verifyLog(w.log(), loadIssuer(w.state), w.roots.roots);
  expect(l.problems).toHaveLength(1);
  expect(l.problems[0]!.problem).toContain("aud-1");
  expect(c.serial).toBeTruthy();
});

test("F26: a revocation in the issuer document that the log does not show makes every line of the key bad", () => {
  const w = world(tmp);
  w.issue(w.op("a"), w.aud);
  const before = w.log();
  w.stopKey("aud-1");
  const l = verifyLog(before, loadIssuer(w.state), w.roots.roots);
  expect(l.ok).toBe(false);
  expect(l.problems[0]!.problem).toContain("was revoked on");
});

test("F43: an older issuer document does not bring back a key that the log shows as revoked", async () => {
  const w = world(tmp);
  const cb = w.issue(w.op("b"), w.aud);
  const cs = w.issue(w.op("a"));
  w.stopKey("aud-1");
  w.stopKey("stat-1");
  w.refresh(at(0));
  w.build();
  w.putIssuer({ ...w.issuer(), revoked_keys: [] });
  const o = { ...noNet, registry: w.reg, roots: w.roots };
  const r = (await verifyTarget(cb.serial, o)).results[0]!;
  expect(r.reasons).toEqual(["untrusted_issuer"]);
  expect(r.details.join()).toMatch(/aud-1 was revoked .*log line/);
  // The same for a list by the revoked status key.
  const list = signRevocations(w.stat.priv, "stat-1", [], at(0), 48, logHeadOf(w.log()));
  writeFileSync(join(w.reg, "v1/revoked.json"), JSON.stringify(list));
  expect((await verifyTarget(cs.serial, o)).results[0]!.reasons).toEqual(["bad_revocation_list"]);
  const ks = await certStatus(w.op("a").root, w.file(cs), { registry: w.reg, roots: w.roots });
  expect(ks.reasons).toContain("bad_revocation_list");
});

test("a revocation line that the root did not sign stops nobody", () => {
  const w = world(tmp);
  const c = w.issue(w.op("a"));
  const lines = w.log();
  appendLog(w.state, w.aud.priv, "aud-1", { event: "key", key_ref: "iss-1", reason: "revoked: key_compromise" }, at(-1));
  const forged = [...lines, w.log().at(-1)!.replace('"key_id":"aud-1"', '"key_id":"root"')];
  for (const log of [w.log(), forged]) {
    const r = verifyCert(c, { roots: w.roots.roots, issuer: loadIssuer(w.state), log });
    expect(r.reasons).toEqual(["not_in_log"]); // the bad line, not the key
  }
});

test("F43: a key that ended cannot add a line with an earlier day", async () => {
  const w = world(tmp);
  const old = keyPair();
  w.del(old, "issuing", "iss-old", { validUntil: day(-100) });
  w.del(keyPair(), "issuing", "iss-new", { ts: at(-90) }); // the root's line after the end of iss-old
  const late = w.op("late");
  const doc = loadIssuer(w.state).keys.find((k) => k.key_id === "iss-old")!;
  const c = issueCert(late.req(), { level: "verified", checks: PASS, priv: old.priv, keyDoc: doc, issuerName: "x", serial: "sac_2026_000500", issued: at(-120), days: 365 });
  appendLog(w.state, old.priv, "iss-old", { event: "issue", serial: c.serial, cert_sha256: certSha(c) }, at(-120));
  const l = verifyLog(w.log(), loadIssuer(w.state), w.roots.roots);
  expect(l.problems.map((p) => p.problem).join()).toMatch(/iss-old is valid .*, not on/);
  expect(verifyCert(c, { roots: w.roots.roots, issuer: loadIssuer(w.state), log: w.log() }).reasons).toContain("not_in_log");
});

test("an issue with an earlier day by a key that is still valid is a good line; a time in the future counts for no other line", () => {
  const w = world(tmp);
  w.issue(w.op("a"), w.iss, at(-10));
  w.issue(w.op("b"), w.iss, at(-50));
  expect(verifyLog(w.log(), loadIssuer(w.state), w.roots.roots).ok).toBe(true);
});

/** The state as an older stet, or a machine whose clock was wrong, would have written it: the line is not checked. */
const wrongClock = (w: ReturnType<typeof world>, k: Pair, keyId: string, ts: string, e: object = { event: "tester", key_ref: "x.example", reason: "removed" }) => {
  const lines = w.log();
  const line = JSON.stringify(sealWith(k.priv, { v: 1, seq: lines.length, ts, ...e, key_id: keyId, prev: sha(lines.at(-1)!) }));
  writeFileSync(join(w.state, "log.jsonl"), [...lines, line].join("\n") + "\n");
};
const daysLater = (days: number) => {
  const real = Date.now;
  Date.now = () => real() + days * 86_400_000;
  return () => void (Date.now = real);
};

test("G3-003: a clock that was wrong once does not end the keys of others, on no later day", async () => {
  const w = world(tmp);
  const short = keyPair();
  w.del(short, "issuing", "short", { validUntil: day(30) });
  // An auditor and an issuing key with a longer life write 60 days ahead, then the short key goes on.
  wrongClock(w, w.aud, "aud-1", at(60), { event: "issue", serial: "sac_2026_000900", cert_sha256: "0".repeat(64) });
  wrongClock(w, w.iss, "iss-1", at(61), { event: "issue", serial: "sac_2026_000901", cert_sha256: "0".repeat(64) });
  w.issue(w.op("a"), short, at(-0.2));
  const check = () => verifyLog(w.log(), loadIssuer(w.state), w.roots.roots).problems;
  for (const days of [0, 62, 250]) {
    const back = daysLater(days);
    try {
      expect([days, check()]).toEqual([days, []]);
    } finally {
      back();
    }
  }
});

test("G3-003: the root's own wrong clock is put right by its next line, for the lines before that too", () => {
  const w = world(tmp);
  const short = keyPair();
  w.del(short, "issuing", "short", { validUntil: day(30) });
  wrongClock(w, w.root, "root", at(60));
  w.issue(w.op("a"), short, at(-0.2));
  const check = (days: number) => {
    const back = daysLater(days);
    try {
      return verifyLog(w.log(), loadIssuer(w.state), w.roots.roots).problems.length;
    } finally {
      back();
    }
  };
  expect([check(0), check(62)]).toEqual([0, 1]); // what the operator is told by registry verify
  w.del(keyPair(), "issuing", "next", { ts: at(-0.1) });
  w.issue(w.op("b"), short, at(-0.05));
  expect([check(0), check(62), check(250)]).toEqual([0, 0, 0]);
});

test("G3-003: a line that is dated later than now is not written, and registry verify names one that is there", async () => {
  const w = world(tmp);
  const before = w.log();
  expect(() => w.issue(w.op("a"), w.iss, at(1))).toThrow(/later than now/);
  expect(() => w.del(keyPair(), "issuing", "x", { ts: at(0, 6 * 60_000) })).toThrow(/later than now/);
  expect([w.log(), loadIssuer(w.state).keys.length]).toEqual([before, 3]);
  const cert = w.issue(w.op("c"));
  wrongClock(w, w.iss, "iss-1", at(60), { event: "issue", serial: cert.serial, cert_sha256: certSha(cert) });
  w.refresh();
  w.build();
  const n = w.log().length - 1;
  const r = await verifyRegistry(w.reg, { roots: w.roots.roots });
  expect([r.ok, r.problems]).toEqual([false, [expect.stringMatching(new RegExp(`^log line ${n}: dated .*, later than now.*--future-lines ${n}`))]]);
  // The operator decided to go on: only the lines that are named.
  const known = await verifyRegistry(w.reg, { roots: w.roots.roots, futureLines: [n] });
  expect([known.ok, known.warnings.join().includes(`log line ${n}`)]).toEqual([true, true]);
  expect((await verifyRegistry(w.reg, { roots: w.roots.roots, futureLines: [n - 1] })).ok).toBe(false);
  // A line of the root itself is not let through.
  const good = w.log();
  wrongClock(w, w.root, "root", at(60));
  w.refresh();
  w.build();
  const root = await verifyRegistry(w.reg, { roots: w.roots.roots, futureLines: [n, n + 1] });
  expect([root.ok, root.problems]).toEqual([false, [expect.stringContaining("does not cover a line of the root")]]);
  writeFileSync(join(w.state, "log.jsonl"), good.join("\n") + "\n");
  rmSync(join(w.state, "revoked.json"));
  w.refresh();
  // Or the root signs one more line.
  w.del(keyPair(), "issuing", "next", { ts: at(-0.01) });
  w.refresh();
  w.build();
  expect((await verifyRegistry(w.reg, { roots: w.roots.roots })).problems).toEqual([]);
});

test("G3-003, what an attacker holds: a key that ended, any order of days, spaces and escapes in a root line", () => {
  const w = world(tmp);
  const old = keyPair();
  w.del(old, "issuing", "iss-old", { validUntil: day(-100) });
  w.del(keyPair(), "issuing", "iss-new", { ts: at(-50) });
  const good = w.log();
  const bad = () => {
    const p = verifyLog(w.log(), loadIssuer(w.state), w.roots.roots).problems;
    writeFileSync(join(w.state, "log.jsonl"), good.join("\n") + "\n");
    return p.map((x) => x.seq);
  };
  const line = { event: "issue", serial: "sac_2026_000900", cert_sha256: "0".repeat(64) };
  for (const ts of [at(-150), at(-49), at(-1), at(500)]) {
    wrongClock(w, old, "iss-old", ts, line); // after the root's line: bad on any day it names
    expect([ts, bad()]).toEqual([ts, [good.length]]);
  }
  // The same when the last root line has other bytes and the same meaning.
  const last = JSON.parse(good.at(-1)!);
  writeFileSync(join(w.state, "log.jsonl"), [...good.slice(0, -1), JSON.stringify(last, null, 1).replaceAll("\n", " ").replace('"root"', '"\\u0072oot"')].join("\n") + "\n");
  wrongClock(w, old, "iss-old", at(-150), line);
  expect(bad()).toEqual([good.length]);
  // A line that only claims to be the root's moves no day: the log does not verify at all.
  wrongClock(w, w.aud, "root", at(-1));
  expect(bad()).toEqual([good.length]);
});

test("a log line without a time, and a log that the root did not start, do not verify", () => {
  const w = world(tmp);
  appendLog(w.state, w.iss.priv, "iss-1", { event: "issue", serial: "sac_2026_000900", cert_sha256: "0".repeat(64) }, "soon");
  expect(verifyLog(w.log(), loadIssuer(w.state), w.roots.roots).problems.map((p) => p.problem).join()).toContain("bad_time");
  const own = join(tmp, "own-log");
  appendLog(own, w.iss.priv, "iss-1", { event: "issue", serial: "sac_2026_000900", cert_sha256: "0".repeat(64) }, at(-1));
  const lines = readLogLines(own);
  expect(verifyLog(lines, loadIssuer(w.state), w.roots.roots).problems.map((p) => p.problem)).toEqual(["the first line is not signed by the root"]);
});

test("F68: a revoke line counts from an issuing key or from the key that signed the certificate, not from another auditor", async () => {
  const w = world(tmp);
  const a = w.op("a");
  const ca = w.issue(a);
  const cb = w.issue(w.op("b"), w.aud);
  const o = { ...noNet, registry: w.reg, roots: w.roots };
  appendLog(w.state, w.aud.priv, "aud-1", { event: "revoke", serial: ca.serial, reason: "misstatement" }, at(-2));
  w.refresh(at(-1), 168, w.stat); // the line does not count, so it does not stop the refresh either
  w.build();
  expect((await verifyTarget(ca.serial, o)).results[0]!.reasons).toEqual([]);
  expect((await certStatus(a.root, w.file(ca), { registry: w.reg, roots: w.roots })).ok).toBe(true);
  expect((await verifyRegistry(w.reg, { roots: w.roots.roots })).problems).toEqual([]);
  // Its own certificate: the line counts for a verifier, so the list must take it over.
  appendLog(w.state, w.aud.priv, "aud-1", { event: "revoke", serial: cb.serial, reason: "misstatement" }, at(-0.5));
  expect(() => w.refresh(at(-0.4), 168, w.stat)).toThrow(`the log revokes ${cb.serial}`);
  expect(w.revoke(cb.serial, at(-0.3)).entries).toEqual([expect.objectContaining({ serial: cb.serial, reason: "misstatement" })]);
  w.build();
  expect((await verifyTarget(cb.serial, o)).results[0]!.reasons).toEqual(["revoked"]);
  expect((await verifyTarget(ca.serial, o)).valid).toBe(true);
});

test("F113: a key that ended cannot sign a newer revocation list", async () => {
  const w = world(tmp);
  const ended = keyPair();
  w.del(ended, "status", "stat-old", { validUntil: day(-100) });
  const a = w.op("a");
  const c = w.issue(a);
  w.refresh(at(-1));
  w.build();
  const list = (ts: string, hours: number) => signRevocations(ended.priv, "stat-old", [], ts, hours, logHeadOf(w.log()));
  const check = (l: ReturnType<typeof list>) => verifyRevocations(l, w.issuer(), w.roots.roots);
  expect(check(list(at(0), 48)).why).toMatch(/stat-old is valid .*, not on/);
  // Signed on its last day it holds until its own next_update.
  expect(check(list(`${day(-100)}T23:00:00.000Z`, 48)).ok).toBe(true);
  writeFileSync(join(w.reg, "v1/revoked.json"), JSON.stringify(list(at(0), 48)));
  expect((await verifyTarget(c.serial, { ...noNet, registry: w.reg, roots: w.roots })).results[0]!.reasons).toEqual(["bad_revocation_list"]);
  expect((await certStatus(a.root, w.file(c), { registry: w.reg, roots: w.roots })).reasons).toEqual(["bad_revocation_list"]);
});

test("registry verify: certificates of a revoked key are named, and do not stop the status job", async () => {
  const w = world(tmp);
  w.issue(w.op("a"));
  const cb = w.issue(w.op("b"), w.aud);
  w.stopKey("aud-1", "license_end");
  w.refresh(at(0), 48, w.stat);
  w.build();
  const v = await verifyRegistry(w.reg, { roots: w.roots.roots });
  expect(v.problems).toEqual([]);
  expect(v.ok).toBe(true);
  expect(v.warnings).toEqual([expect.stringMatching(new RegExp(`${cb.serial}.*aud-1.*issue it again`))]);
  expect(v.agents.find((x) => x.serial === cb.serial)).toMatchObject({ valid: false, reasons: ["untrusted_issuer"] });
  // Any other reason for the same certificate stays a problem.
  const p = join(w.reg, `v1/agents/${cb.serial}.json`);
  const doc = json(p);
  writeFileSync(p, JSON.stringify({ ...doc, certificate: { ...doc.certificate, expires: day(200) } }));
  expect((await verifyRegistry(w.reg, { roots: w.roots.roots })).problems.join()).toContain(`${cb.serial}: bad_signature`);
  writeFileSync(p, JSON.stringify(doc));
  // A key that the root never delegated is not "revoked".
  w.putIssuer({ ...w.issuer(), keys: w.issuer().keys.filter((k) => k.key_id !== "aud-1") });
  expect((await verifyRegistry(w.reg, { roots: w.roots.roots })).problems.join()).toContain(`${cb.serial}: untrusted_issuer`);
});

test("revoke-key: the owner is told which certificates stop, and what older versions do", () => {
  const w = world(tmp);
  const ca = w.issue(w.op("a"));
  const cb = w.issue(w.op("b"), w.aud);
  w.refresh(at(-1), 48, w.stat);
  w.stopKey("aud-1", "license_end");
  const notes = keyRevocationNotes(w.state, "aud-1").join("\n");
  expect(notes).toContain(cb.serial);
  expect(notes).not.toContain(ca.serial);
  expect(notes).toContain("before 0.24");
  w.stopKey("stat-1", "retired");
  const s = keyRevocationNotes(w.state, "stat-1");
  expect(s).toEqual([expect.stringContaining("stet issuer refresh-status")]);
  const cli = Bun.spawnSync(["bun", join(import.meta.dir, "..", "src", "cli.ts"), "issuer", "revoke-key", "iss-1", "--reason", "key_compromise", "--root-key", "-", "--state", w.state], { stdin: Buffer.from(w.root.priv.export({ type: "pkcs8", format: "pem" })) });
  expect(cli.exitCode).toBe(0);
  expect(cli.stdout.toString()).toContain(`these certificates of iss-1 are not valid now: ${ca.serial}`);
});

test("G3-007: the command that revoke-key prints for the list is the one that works", async () => {
  const pem = (k: Pair) => Buffer.from(k.priv.export({ type: "pkcs8", format: "pem" }) as string);
  const cli = (args: string[], stdin: Buffer) => Bun.spawnSync(["bun", join(import.meta.dir, "..", "src", "cli.ts"), ...args], { stdin });
  let n = 0;
  for (const signer of ["iss", "stat"] as const) for (const reason of ["key_compromise", "retired"] as const) for (const revoked of [false, true]) {
    const w = world(tmp, `it's ${n++}`); // a path that needs quotes
    const two = keyPair();
    w.del(two, "issuing", "iss-2");
    w.issue(w.op("a"));
    const cb = w.issue(w.op("b"), two);
    if (revoked) w.revoke(cb.serial);
    w.refresh(at(-0.4), 48, w[signer]);
    const id = signer === "iss" ? "iss-1" : "stat-1";
    const said = cli(["issuer", "revoke-key", id, "--reason", reason, "--root-key", "-", "--state", w.state, "--json"], pem(w.root));
    const note = (JSON.parse(said.stdout.toString()).warnings as string[]).find((x) => x.startsWith("the revocation list is signed by"))!;
    const command = /stet (issuer refresh-status .*)$/.exec(note)![1]!;
    const shell = Bun.spawnSync(["sh", "-c", `bun '${join(import.meta.dir, "..", "src", "cli.ts")}' ${command}`], { stdin: pem(two) });
    expect([signer, reason, revoked, shell.exitCode, shell.stderr.toString().replace(/^warning: .*/, "").trim()]).toEqual([signer, reason, revoked, 0, ""]);
    w.build();
    expect((await verifyRegistry(w.reg, { roots: w.roots.roots })).problems).toEqual([]);
    expect(json(join(w.state, "revoked.json")).entries.map((e: { serial: string }) => e.serial)).toEqual(revoked ? [cb.serial] : []);
    if (reason === "key_compromise") {
      // Without the flag, and with a status key, it stays refused.
      writeFileSync(join(w.state, "revoked.json"), JSON.stringify(signRevocations(w[signer].priv, id, [], at(-0.3), 48, logHeadOf(w.log()))));
      expect(() => refreshRevocations(w.state, two.priv)).toThrow(/--rebuild-from-log/);
      if (signer === "iss") expect(() => refreshRevocations(w.state, w.stat.priv, undefined, undefined, { rebuildFromLog: true })).toThrow(/role status/);
    }
  }
}, 60_000);

/** iss-old ended 10 days ago, nobody revoked it. `line`: what its holder adds to the log of the state folder. */
function endedKey(name = "w", end = -10) {
  const w = world(tmp, name);
  const old = keyPair();
  w.del(old, "issuing", "iss-old", { validUntil: day(end), ts: at(-199) });
  w.issue(w.op("a"), w.iss, at(-60));
  w.refresh(at(-0.4), 48, w.stat);
  const put = (log: string[]) => writeFileSync(join(w.state, "log.jsonl"), log.join("\n") + "\n");
  const line = (k: Pair = old, id = "iss-old", ts = at(end - 10), log = w.log()) => put([...log, JSON.stringify(sealWith(k.priv, { v: 1, seq: log.length, ts, event: "issue", serial: "sac_2026_000900", cert_sha256: "0".repeat(64), key_id: id, prev: sha(log.at(-1)!) }))]);
  const store = (l: unknown) => writeFileSync(join(w.state, "revoked.json"), JSON.stringify(l));
  const job = () => {
    const before = existsSync(join(w.state, "revoked.json")) ? readFileSync(join(w.state, "revoked.json"), "utf8") : "";
    try {
      w.refresh(at(0), 48, w.stat);
      return "signed";
    } catch (e) {
      expect(existsSync(join(w.state, "revoked.json")) ? readFileSync(join(w.state, "revoked.json"), "utf8") : "").toBe(before); // a refusal writes nothing
      return (e as Error).message;
    }
  };
  return { w, old, line, store, put, job };
}

test("G3-020: a status key vouches for no line that a key without a valid day added after the stored list", () => {
  const says = /^If you did not write this, restore the state from your own copy and do not sign: log line \d+ \(issue sac_2026_000900, dated .*\): no revocation list by a valid key covers it, and its key is not valid today \(key iss-old is valid .* not on .*\).*compare the log with your own copy.*stet issuer refresh-status --key - --state /s;
  const s = endedKey();
  s.line();
  expect(s.job()).toMatch(says);
  // The stored list swapped: for a real one from before the key's end, for one by the ended key, or taken away.
  const real = signRevocations(s.w.stat.priv, "stat-1", [], at(-15), 48, logHeadOf(s.w.log().slice(0, -1)));
  s.store(real);
  expect(s.job()).toMatch(says);
  const { log_head: _h, sig: _s, ...headless } = real;
  s.store(sealWith(s.w.iss.priv, { ...headless, key_id: "iss-1" })); // a list from before 0.20 covers no line
  expect(s.job()).toMatch(says);
  s.store(signRevocations(s.old.priv, "iss-old", [], `${day(-10)}T10:00:00.000Z`, 48, logHeadOf(s.w.log())));
  expect(s.job()).toMatch(/the stored revocation list is by a key that is not valid today \(key iss-old is valid/);
  rmSync(join(s.w.state, "revoked.json"));
  expect(s.job()).toMatch(/no revocation list in .* restore it/);
  // The way back: a person looks, and an issuing key signs once. Then the job goes on.
  s.store(real);
  s.w.refresh(at(-0.01), 48, s.w.iss, vouch(s.w, s.w.log().length - 1));
  expect(s.job()).toBe("signed");
});

test("G3-020: the same for an ended auditor key and for a line of a revoked key after its stop; a line before the stop is fine", () => {
  const s = endedKey();
  const aud = keyPair();
  s.w.del(aud, "auditor", "aud-old", { auditor: "auditor:old", validUntil: day(-3), ts: at(-199) });
  s.w.refresh(at(-0.3), 48, s.w.stat);
  s.line(aud, "aud-old", at(-4));
  expect(s.job()).toMatch(/key aud-old is valid/);
  const two = endedKey("two");
  two.w.issue(two.w.op("b"), two.w.iss, at(-0.1));
  two.w.stopKey("iss-1", "retired", at(-0.05));
  expect(two.job()).toBe("signed");
  two.line(two.w.iss, "iss-1", at(-0.2));
  expect(two.job()).toMatch(/key is not valid today \(key iss-1 was revoked/);
  // Nor does a list of the revoked key that covers more than the log had at its stop.
  two.store(signRevocations(two.w.iss.priv, "iss-1", [], at(-0.2), 48, logHeadOf(two.w.log())));
  expect(two.job()).toMatch(/the stored revocation list is by a key that is not valid today \(key iss-1 was revoked/);
});

test("G3-020: a planned change of the issuing key and of the status key never stops the job", () => {
  const { w, job } = endedKey("w", -10); // iss-old has ended, inside the stored list or before it
  const [nu, stat2] = [keyPair(), keyPair()];
  w.del(nu, "issuing", "iss-new", { ts: at(-0.3) });
  w.issue(w.op("n"), nu, at(-0.2)); // the new key's first certificate, not in the stored list
  expect(job()).toBe("signed");
  w.revoke(json(join(w.state, "certs", readdirSync(join(w.state, "certs"))[0]!)).serial, at(-0.05)); // a list by the issuing key
  expect(job()).toBe("signed");
  w.del(stat2, "status", "stat-2", { ts: at(-0.04) }); // the old status key is still valid
  w.refresh(at(0), 48, stat2);
  expect(job()).toBe("signed");
  // A state that has no certificate yet: only the root has written, so there is nothing to vouch for.
  const e = world(tmp, "empty");
  expect(e.refresh(at(0), 48, e.stat).log_head?.count).toBe(3);
});

/** What a person repeats for a log line: its number and the start of the line's sha256. */
const vouch = (w: World, n: number) => `${n}:${sha(w.log()[n]!).slice(0, 16)}`;
const refreshCli = (state: string, k: Pair, ...more: string[]) => {
  const p = Bun.spawnSync(["bun", join(import.meta.dir, "..", "src", "cli.ts"), "issuer", "refresh-status", "--key", "-", "--state", state, "--json", ...more], { stdin: Buffer.from(k.priv.export({ type: "pkcs8", format: "pem" }) as string) });
  return { code: p.exitCode, out: JSON.parse(p.stdout.toString()), err: p.stderr.toString() };
};

test("G3-025: the issuing key signs nothing until a person repeats the numbers of all lines that no good list covers", () => {
  const s = endedKey();
  const good = readFileSync(join(s.w.state, "revoked.json"), "utf8");
  const n = s.w.log().length;
  s.line();
  s.line(s.old, "iss-old", at(-11));
  const list = () => (existsSync(join(s.w.state, "revoked.json")) ? readFileSync(join(s.w.state, "revoked.json"), "utf8") : "");
  const byEnded = JSON.stringify(signRevocations(s.old.priv, "iss-old", [], `${day(-10)}T10:00:00.000Z`, 48, logHeadOf(s.w.log())));
  // The stored list does not cover them; or it is by the ended key itself; or it is gone.
  for (const stored of [good, byEnded, undefined]) {
    if (stored === undefined) rmSync(join(s.w.state, "revoked.json"));
    else writeFileSync(join(s.w.state, "revoked.json"), stored);
    const [a, b] = [vouch(s.w, n), vouch(s.w, n + 1)];
    for (const more of [[], [a], [`${a},${b},${vouch(s.w, 2)}`], [`${n}-${n + 1}`], [`${n},${n + 1}`], ["all"], [`${a},${b.slice(0, -5)}`], [`${a},${n + 1}:${a.split(":")[1]}`]].map((v) => v.flatMap((x) => ["--vouch-lines", x]))) {
      const r = refreshCli(s.w.state, s.w.iss, ...more);
      expect([more, r.code, r.out.error.code, r.out.error.lines.map((l: any) => [l.line, l.serial, l.key_id])]).toEqual([more, 2, "LINES_NOT_COVERED", [n, n + 1].map((x) => [x, "sac_2026_000900", "iss-old"])]);
      expect(r.err).toMatch(new RegExp(`^stet: If you did not write this, restore the state from your own copy and do not sign:\\n  log line ${n} .*\\n  log line ${n + 1} .*\\nNothing was signed`));
      expect(list()).toBe(stored ?? "");
    }
  }
  expect(refreshCli(s.w.state, s.w.stat, "--vouch-lines", vouch(s.w, n)).code).toBe(2); // never the job's key
  const r = refreshCli(s.w.state, s.w.iss, "--vouch-lines", `${vouch(s.w, n)},${vouch(s.w, n + 1)}`);
  expect([r.code, r.out.ok, r.out.vouched_lines.map((l: any) => [l.line, l.line_sha256]), r.err]).toEqual([0, true, [n, n + 1].map((x) => [x, sha(s.w.log()[x]!)]), ""]);
  expect(s.job()).toBe("signed");
  // Nothing to confirm: no flag, and a flag is a mistake.
  expect(refreshCli(s.w.state, s.w.iss).code).toBe(0);
  expect(refreshCli(s.w.state, s.w.iss, "--vouch-lines", vouch(s.w, n)).out.error.message).toContain("no log line needs --vouch-lines");
}, 60_000);

test("I4-001: a line with the same number, serial and date but another certificate looks different, and the old hash does not sign it", () => {
  const s = endedKey();
  const n = s.w.log().length;
  s.line();
  const file = join(s.w.state, "log.jsonl");
  const seen = refreshCli(s.w.state, s.w.iss);
  const mine = JSON.parse(s.w.log()[n]!);
  expect(seen.out.error.lines).toEqual([expect.objectContaining({ line: n, cert_sha256: mine.cert_sha256, line_sha256: sha(s.w.log()[n]!) })]);
  expect(seen.err).toContain(`certificate sha256 ${mine.cert_sha256}`);
  const token = vouch(s.w, n);
  expect(seen.err).toContain(token);
  // Another line takes its place after the person looked.
  const other = JSON.stringify(sealWith(s.old.priv, { ...mine, sig: undefined, cert_sha256: "f".repeat(64) }));
  writeFileSync(file, `${[...s.w.log().slice(0, n), other].join("\n")}\n`);
  const list = readFileSync(join(s.w.state, "revoked.json"), "utf8");
  const r = refreshCli(s.w.state, s.w.iss, "--vouch-lines", token);
  expect([r.code, r.out.error.code, r.out.error.lines[0].cert_sha256]).toEqual([2, "LINES_NOT_COVERED", "f".repeat(64)]);
  expect(r.out.error.message).toContain(`line ${n} has another hash`);
  expect(readFileSync(join(s.w.state, "revoked.json"), "utf8")).toBe(list);
}, 60_000);

test("I4-002: a list is signed only over a log that verifies, and the head is kept only after the registry is good", () => {
  const { w } = endedKey();
  const head = join(w.base, "head.json");
  const file = join(w.state, "log.jsonl");
  const good = readFileSync(file, "utf8");
  const job = () => refreshCli(w.state, w.stat, "--head-file", head);
  const verify = (dir = w.reg) => {
    const p = Bun.spawnSync(["bun", join(import.meta.dir, "..", "src", "cli.ts"), "issuer", "registry", "verify", dir, "--head-file", head, "--json"], { env: { ...process.env, STET_TEST: "1", STET_TRUST_ROOTS: w.file(w.root.pem, "root.pem") } });
    return { code: p.exitCode, out: JSON.parse(p.stdout.toString()) };
  };
  expect(job().code).toBe(0);
  expect(existsSync(head)).toBe(false);
  w.build();
  expect([verify().code, json(head)]).toEqual([0, expect.objectContaining(logHeadOf(w.log())!)]);
  const kept = readFileSync(head, "utf8");
  // A line that names a good key, with a signature that is none. The chain holds.
  const list = readFileSync(join(w.state, "revoked.json"), "utf8");
  const last = JSON.parse(w.log().at(-1)!);
  writeFileSync(file, `${good}${JSON.stringify({ ...last, seq: last.seq + 1, prev: sha(w.log().at(-1)!), key_id: "iss-1", sig: "AAAA" })}\n`);
  for (const k of [w.stat, w.iss]) {
    const r = refreshCli(w.state, k, "--head-file", head);
    expect([r.code, r.out.error.message]).toEqual([2, expect.stringMatching(/line \d+ bad_signature.*Nothing was signed/)]);
  }
  expect([readFileSync(join(w.state, "revoked.json"), "utf8"), readFileSync(head, "utf8")]).toEqual([list, kept]);
  // A registry that does not verify leaves the head as it is.
  const bad = join(w.base, "bad");
  w.build(bad);
  expect([verify(bad).code, readFileSync(head, "utf8")]).toEqual([1, kept]);
  // After the honest repair the job goes on at once.
  writeFileSync(file, good);
  expect(job().code).toBe(0);
  w.build();
  expect(verify().code).toBe(0);
  // registry verify refuses an older registry too, and never writes the head into the registry.
  writeFileSync(head, JSON.stringify({ count: w.log().length + 1, sha256: "0".repeat(64) }));
  const older = verify();
  expect([older.code, older.out.problems.join(" ")]).toEqual([1, expect.stringContaining("were there before")]);
}, 60_000);

test("I4-003: text of a log line is shown without control characters; a damaged or linked head file gets its own advice", () => {
  const s = endedKey();
  const n = s.w.log().length;
  s.line();
  const mine = JSON.parse(s.w.log()[n]!);
  const evil = JSON.stringify(sealWith(s.old.priv, { ...mine, sig: undefined, event: "issue\u001b[2K\n\u202e", serial: "x\u001b[1A", reason: "\u0007" }));
  writeFileSync(join(s.w.state, "log.jsonl"), `${[...s.w.log().slice(0, n), evil].join("\n")}\n`);
  const r = refreshCli(s.w.state, s.w.iss);
  expect(r.code).toBe(2);
  expect(r.err + JSON.stringify(r.out).replaceAll("\\n", "")).not.toMatch(/[\u001b\u202e]|\\u001b|\\u202e/);
  expect(r.err.split("\n").length).toBe(4);
  const { w } = endedKey("two");
  const head = join(w.base, "head.json");
  const run = () => refreshCli(w.state, w.stat, "--head-file", head);
  for (const cut of ["{ cut", "", "[]", '{"count":0,"sha256":"x"}', '{"count":3}']) {
    writeFileSync(head, cut);
    const m = run().out.error.message;
    expect([cut, m]).toEqual([cut, expect.stringMatching(/head\.json is damaged.*state folder is not the problem.*delete/)]);
    expect(m).not.toContain("restore this file");
  }
  rmSync(head);
  for (const to of [join(w.state, "h.json"), join(w.base, "else.json")]) {
    symlinkSync(to, head);
    expect(run().out.error.message).toContain("is a symbolic link");
    rmSync(head);
  }
  expect(run().code).toBe(0);
}, 60_000);

test("G3-025: a rebuild after a stolen status key names the lines too; an emergency revocation is a warning only", () => {
  const s = endedKey();
  s.line();
  const n = s.w.log().length - 1;
  const serial = (JSON.parse(s.w.log().find((l) => l.includes('"issue"'))!) as { serial: string }).serial;
  const warned: string[] = [];
  const copy = readFileSync(join(s.w.state, "log.jsonl"), "utf8");
  const list = readFileSync(join(s.w.state, "revoked.json"), "utf8");
  expect(revokeCert(s.w.state, s.w.iss.priv, serial, "operator_request", at(0), 48, { warn: (w) => warned.push(w) }).entries).toHaveLength(1);
  expect(warned).toEqual([expect.stringMatching(new RegExp(`^If you did not write one of these lines, restore .*\\n  log line ${n} \\(issue sac_2026_000900`))]);
  writeFileSync(join(s.w.state, "log.jsonl"), copy);
  writeFileSync(join(s.w.state, "revoked.json"), list);
  s.w.stopKey("stat-1", "key_compromise", at(-0.1));
  const r = refreshCli(s.w.state, s.w.iss, "--rebuild-from-log");
  expect([r.code, r.out.error.lines.map((l: any) => l.line)]).toEqual([2, [n]]);
  expect(refreshCli(s.w.state, s.w.iss, "--rebuild-from-log", "--vouch-lines", vouch(s.w, n)).code).toBe(0);
}, 30_000);

test("G3-026: a job with --head-file refuses an older or another log, and a cut state file is named with the way out", () => {
  const { w } = endedKey();
  const head = join(w.base, "head.json");
  // As the job does: the head is kept when the registry is good.
  const run = (...more: string[]) => {
    const r = refreshCli(w.state, w.stat, "--head-file", head, ...more);
    if (r.code === 0) keepHead(head, logHeadOf(w.log())!);
    return r;
  };
  const save = () => ["log.jsonl", "revoked.json"].map((f) => [join(w.state, f), readFileSync(join(w.state, f), "utf8")] as const);
  const put = (x: ReturnType<typeof save>) => x.forEach(([f, t]) => writeFileSync(f, t));
  expect(run().code).toBe(0);
  const old = save();
  w.revoke((JSON.parse(w.log().find((l) => l.includes('"issue"'))!) as { serial: string }).serial, at(-0.01));
  expect(run().code).toBe(0);
  expect(json(head)).toMatchObject(logHeadOf(w.log())!);
  const now = save();
  put(old); // every signature in it is good
  const r = run();
  expect([r.code, r.out.error.message]).toEqual([2, expect.stringMatching(/not the one that this machine published last time \(it has \d+ lines, and \d+ were there before, .*head\.json\).*push the newest state .*delete .*head\.json/)]);
  expect(save()).toEqual(old);
  w.issue(w.op("z"), w.iss, at(-0.02)); // as long as before, another line
  expect(run().out.error.message).toContain("is another one than before");
  put(now);
  expect(run().code).toBe(0);
  expect(refreshCli(w.state, w.stat, "--head-file", join(w.state, "head.json")).out.error.message).toContain("is inside the");
  expect(["", undefined].map((v) => refreshCli(w.state, w.stat, "--head-file", ...(v === undefined ? [] : [v])).out.error.message)).toEqual(["--head-file needs a value", "--head-file needs a value"]);
  for (const [f, says] of [["revoked.json", /revoked\.json is not JSON \(cut off or damaged\): restore this file from your own copy/], ["issuer.json", /issuer\.json is not JSON.*restore/], ["log.jsonl", /log in .* is broken: .*Restore log\.jsonl from your own copy/]] as const) {
    const t = readFileSync(join(w.state, f), "utf8");
    writeFileSync(join(w.state, f), t.slice(0, -20));
    expect([f, run().out.error.message]).toEqual([f, expect.stringMatching(says)]);
    writeFileSync(join(w.state, f), t);
  }
  expect(run().code).toBe(0);
}, 60_000);

test("G3-022: a list that a key's last lines came after is seen before it is published", async () => {
  const { w, line, store, job } = endedKey();
  const covers = logHeadOf(w.log());
  line(); // honest or not: iss-old's last line, which the older copy of the log did not have
  store(signRevocations(w.stat.priv, "stat-1", [], at(-0.1), 48, covers));
  w.build();
  const v = await verifyRegistry(w.reg, { roots: w.roots.roots });
  expect([v.ok, v.problems.join()]).toEqual([false, expect.stringMatching(/log line 5: bad_signature: key iss-old is valid .*, not on/)]);
  expect(job()).toMatch(/its key is not valid today/); // and the job stops one step earlier
});
