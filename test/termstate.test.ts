import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { attest, sign } from "../src/attest";
import { writeDefaultConfig } from "../src/config";
import { ensureKeys } from "../src/receipts";
import { buildSequence, looksLikeRex, MAX_SEQUENCE_BYTES, TermStateReporter, termStateEnabled } from "../src/termstate";
import { checkRound, renewState, watchUntilValid } from "../src/watch";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "stet-termstate-"));
  writeDefaultConfig(root);
  ensureKeys(root);
  mkdirSync(join(root, "pricing"));
  mkdirSync(join(root, "faq"));
  writeFileSync(join(root, "price-list.txt"), "Pro plan: 49 EUR per month.\n");
  writeFileSync(join(root, "pricing", "pro-plan.md"), "---\ntitle: Pro plan price\n---\nThe Pro plan costs 49 EUR per month.\n");
  writeFileSync(join(root, "faq", "hours.md"), "---\ntitle: Office hours\n---\nSupport answers 9-17 CET.\n");
  attest(root, join(root, "faq", "hours.md"), { by: "agent:test", result: "confirmed", evidence: "read it", source: "price-list.txt" });
  attest(root, join(root, "pricing", "pro-plan.md"), { by: "agent:test", result: "confirmed", evidence: "read it", source: "price-list.txt", risk: "high", owner: "anna@acme.com" });
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

// Parse "ESC ] 7501 ; k=v:k=v ESC \" back into fields.
function fields(seq: string): Record<string, string> {
  expect(seq.startsWith("\x1b]7501;")).toBe(true);
  expect(seq.endsWith("\x1b\\")).toBe(true);
  const body = seq.slice(7, -2);
  return Object.fromEntries(body.split(":").map((kv) => [kv.slice(0, kv.indexOf("=")), kv.slice(kv.indexOf("=") + 1)]));
}
const unb64 = (s: string) => Buffer.from(s, "base64").toString("utf8");

test("sequence: fields, base64 msg and title, ST terminator", () => {
  const s = buildSequence({ state: "blocked", kind: "auth", msg: "pricing/pro-plan.md: anna@acme.com must sign", id: "check/facts", title: "Stet" });
  const f = fields(s);
  expect(f).toMatchObject({ state: "blocked", kind: "auth", app: "stet", id: "check/facts" });
  expect(unb64(f.msg!)).toBe("pricing/pro-plan.md: anna@acme.com must sign");
  expect(unb64(f.title!)).toBe("Stet");
  expect(buildSequence({ state: "done" })).toBe("\x1b]7501;state=done:app=stet\x1b\\");
});

test("sequence: kind only with blocked, progress only with working and clamped, bad id dropped", () => {
  expect(fields(buildSequence({ state: "done", kind: "auth", progress: 50 }))).toEqual({ state: "done", app: "stet" });
  expect(fields(buildSequence({ state: "working", progress: 250 })).progress).toBe("100");
  expect(fields(buildSequence({ state: "working", progress: -3 })).progress).toBe("0");
  expect(fields(buildSequence({ state: "working", progress: 41.6 })).progress).toBe("42");
  expect(fields(buildSequence({ state: "working", id: "a:b" })).id).toBeUndefined();
  expect(fields(buildSequence({ state: "working", id: "../x;y" })).id).toBeUndefined();
  expect(() => buildSequence({ state: "nope" as never })).toThrow();
});

test("sequence: no control characters anywhere, also not inside msg or title", () => {
  const s = buildSequence({ state: "error", msg: "bad\x07bell\x1b]0;evil\x1b\\ \u009b end\n", title: "t\x00i\ttle" });
  const inner = s.slice(1, -2); // only the leading ESC and the ST may be controls
  // eslint-disable-next-line no-control-regex
  expect(/[\u0000-\u001f\u007f-\u009f]/.test(inner)).toBe(false);
  const f = fields(s);
  // eslint-disable-next-line no-control-regex
  expect(/[\u0000-\u001f\u007f-\u009f]/.test(unb64(f.msg!))).toBe(false);
  expect(unb64(f.msg!)).toContain("bell");
  expect(unb64(f.title!)).toBe("t i tle");
});

test("sequence: a long msg is cut so the whole sequence stays under 4096 bytes", () => {
  for (const ch of ["a", "é", "日", "😀"]) {
    const s = buildSequence({ state: "blocked", kind: "question", msg: ch.repeat(10_000), title: "x".repeat(500) });
    expect(Buffer.byteLength(s)).toBeLessThan(MAX_SEQUENCE_BYTES);
    const msg = unb64(fields(s).msg!);
    expect(msg.endsWith("…")).toBe(true);
    expect(msg.length).toBeGreaterThan(100);
    expect(msg).not.toContain("�"); // never cut inside a character
  }
});

test("gating: off unless both streams are a TTY, never with --json, STET_TERM_STATE=0 wins", () => {
  const tty = { stdoutIsTTY: true, stderrIsTTY: true };
  expect(termStateEnabled({ ...tty, flag: true })).toBe(true);
  expect(termStateEnabled({ ...tty, env: { STET_TERM_STATE: "1" } })).toBe(true);
  expect(termStateEnabled({ ...tty, env: {} })).toBe(false); // opt-in outside Rex
  expect(termStateEnabled({ stdoutIsTTY: false, stderrIsTTY: true, flag: true })).toBe(false); // piped stdout
  expect(termStateEnabled({ stdoutIsTTY: true, stderrIsTTY: false, flag: true })).toBe(false); // stderr redirected
  expect(termStateEnabled({ ...tty, flag: true, json: true })).toBe(false);
  expect(termStateEnabled({ ...tty, flag: true, env: { STET_TERM_STATE: "0" } })).toBe(false);
  expect(termStateEnabled({ ...tty, env: { TERM: "xterm-rex" } })).toBe(true);
  expect(termStateEnabled({ ...tty, env: { REX_SERVER: "/tmp/rex.sock" } })).toBe(true);
  expect(termStateEnabled({ ...tty, env: { REX_SERVER: "x", STET_TERM_STATE: "0" } })).toBe(false);
  expect(looksLikeRex({ TERM: "xterm-256color", TERM_PROGRAM: "ghostty" })).toBe(false);
});

test("reporter: writes to a fake TTY sink, clears an open state, never throws", () => {
  const got: string[] = [];
  const r = new TermStateReporter({ write: (s) => void got.push(s) });
  r.emit({ state: "working" });
  r.clearIfOpen();
  expect(got.map((s) => fields(s).state)).toEqual(["working", "clear"]);
  got.length = 0;
  r.emit({ state: "done" });
  r.clearIfOpen(); // a final state stays
  expect(got.map((s) => fields(s).state)).toEqual(["done"]);
  const broken = new TermStateReporter({ write: () => { throw new Error("EPIPE"); } });
  expect(() => broken.emit({ state: "working" })).not.toThrow();
  const off = new TermStateReporter(null);
  expect(off.enabled).toBe(false);
  off.emit({ state: "working" }); // no sink: nothing happens
});

test("check state: blocked (auth) while only a signature is missing, then done", () => {
  const r = checkRound(root);
  expect(r.ok).toBe(false);
  expect(r.state).toEqual({ state: "blocked", kind: "auth", msg: "pricing/pro-plan.md: anna@acme.com must sign" });
  sign(root, join(root, "pricing", "pro-plan.md"), "person:anna@acme.com");
  expect(checkRound(root)).toMatchObject({ ok: true, state: { state: "done" } });
});

test("check state: error when a fact is expired or has no source", () => {
  writeFileSync(join(root, "faq", "old.md"), "---\ntitle: Old\nstet:\n  status: checked\n  checked_by: agent:x\n  checked_on: 2020-01-01\n  expires: 2020-02-01\n  source: price-list.txt\n---\nOld.\n");
  const r = checkRound(root);
  expect(r.state.state).toBe("error");
  expect(r.state.msg).toContain("EXPIRED faq/old.md");
});

test("renew state: blocked when only signatures are missing, done otherwise", () => {
  expect(renewState([])).toMatchObject({ state: "done" });
  expect(renewState([{ file: "a.md", why: "needs_sign", risk: "high", owner: "anna@acme.com", excerpt: "", next: "" }])).toEqual({ state: "blocked", kind: "auth", msg: "a.md: anna@acme.com must sign" });
  expect(renewState([{ file: "a.md", why: "expired", risk: "low", excerpt: "", next: "" }]).state).toBe("done");
});

test("watch: returns once the pending fact is signed, reports only changes", async () => {
  const seen: { state: string; changed: boolean }[] = [];
  let rounds = 0;
  const ok = await watchUntilValid(root, {
    intervalMs: 1,
    sleep: async () => {
      if (++rounds === 3) sign(root, join(root, "pricing", "pro-plan.md"), "person:anna@acme.com");
    },
    onRound: (r, changed) => seen.push({ state: r.state.state, changed }),
    maxRounds: 20,
  });
  expect(ok).toBe(true);
  expect(seen).toEqual([
    { state: "blocked", changed: true },
    { state: "blocked", changed: false },
    { state: "blocked", changed: false },
    { state: "done", changed: true },
  ]);
});

test("watch: gives up after maxRounds without a signature", async () => {
  expect(await watchUntilValid(root, { intervalMs: 1, sleep: async () => {}, onRound: () => {}, maxRounds: 3 })).toBe(false);
});

function run(args: string[], env: Record<string, string> = {}) {
  const p = Bun.spawnSync(["bun", CLI, ...args, "--root", root], { env: { ...process.env, ...env }, stdout: "pipe", stderr: "pipe" });
  return { code: p.exitCode, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
}

test("cli: piped stdout stays byte-identical with the feature on, and nothing is written to stderr", () => {
  const base = run(["check"], { STET_TERM_STATE: "" });
  for (const env of [{ STET_TERM_STATE: "1" }, { TERM: "xterm-rex", REX_SERVER: "x" }] as Record<string, string>[]) {
    const on = run(["check", "--term-state"], env);
    expect(on.stdout).toBe(base.stdout);
    expect(on.code).toBe(base.code);
    expect(on.stderr).not.toContain("\x1b]7501");
    expect(on.stdout).not.toContain("\x1b");
  }
  const renewBase = run(["renew"]);
  const renewOn = run(["renew", "--term-state"], { STET_TERM_STATE: "1" });
  expect(renewOn.stdout).toBe(renewBase.stdout);
  expect(renewOn.stderr).not.toContain("\x1b]7501");
}, 30_000);

test("cli: --watch refuses piped output and --json", () => {
  for (const args of [["check", "--watch"], ["check", "--watch", "--json"]]) {
    const r = run(args);
    expect(r.code).toBe(2);
    expect(JSON.parse(r.stdout).error.code).toBe("BAD_ARGS");
  }
}, 30_000);
