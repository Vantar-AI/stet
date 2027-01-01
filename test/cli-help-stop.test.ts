// Group 4, part H: --help and --version never stand in for a decision, and a stop never waits for good spelling.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DECISION_COMMANDS, KNOWN_FLAGS, NO_VALUE_FLAGS } from "../src/flags";
import { writeReceipt } from "../src/receipts";
import { COMMANDS, stopRequest } from "../src/stopargs";
import { few } from "./helpers/few";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
let tmp: string;
const keep = process.env.STET_STATE_DIR;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-help-"));
  process.env.STET_STATE_DIR = join(tmp, "state"); // the test and its commands know the same log heads
});
afterEach(() => {
  if (keep === undefined) delete process.env.STET_STATE_DIR;
  else process.env.STET_STATE_DIR = keep;
  rmSync(tmp, { recursive: true, force: true });
});

function cli(args: string[], cwd = tmp) {
  const r = Bun.spawnSync(["bun", CLI, ...args], { cwd, stdin: "ignore", env: { ...process.env, STET_STOP: "" } });
  return { code: r.exitCode, out: r.stdout.toString(), err: r.stderr.toString() };
}
const stopped = (dir = tmp) => existsSync(join(dir, ".stet", "agent", "STOP"));
const reason = (dir = tmp) => JSON.parse(readFileSync(join(dir, ".stet", "agent", "STOP"), "utf8")).reason;

test("help and version alone still print with exit 0", () => {
  for (const a of [[], ["help"], ["--help"], ["act", "--help"], ["act", "approve", "--help"], ["agent", "init", "--help"], ["--help", "act", "check"]]) {
    const r = cli(a);
    expect([a, r.code]).toEqual([a, 0]);
    expect(r.out).toContain("act stop");
  }
  for (const a of [["version"], ["--version"], ["act", "--version"]]) expect(cli(a).out.trim()).toMatch(/^\d+\.\d+\.\d+$/);
  const r = cli(["act", "stop", "--help"]);
  expect(r.code).toBe(0);
  expect(r.err).toContain("Nothing was stopped");
  expect(stopped()).toBe(false);
}, 30_000);

test("--help or --version between other arguments is exit 2 on every command, never a pass", () => {
  const m = join(tmp, "m.json");
  writeFileSync(m, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.com/bot", actions: ["refund"], limits: [{ action: "refund", max_per_action: "100", currency: "USD" }], signed_by: "person:jane@acme.com" }));
  const check = ["act", "check", "--action", "refund", "--amount", "9000", "--mandate", m];
  expect(cli([...check, "--currency", "USD"]).code).toBe(3);
  for (const a of [
    [...check, "--currency", "--help"],
    [...check, "--currency", "--version"],
    [...check, "--currency", "USD", "--help"],
    ["act", "record", "--outcome", "ok", "--version"],
    ["agent", "verify", "cert.json", "--help"],
    ["receipts", "verify", "--root", tmp, "--help"],
    ["check", "--strict", "--help"],
    ["check", "--help", "--json"],
    ["agent", "verify", "cert.json", "--version"],
    ["gateway", "--mandate", m, "--help"],
  ]) {
    const r = cli(a);
    expect([a, r.code]).toEqual([a, 2]);
    expect(r.out).not.toContain("allow");
    expect(r.err).toContain("--help");
  }
}, 30_000);

// Every other command of the help: its exit code only says whether it worked.
const NO_DECISION = [
  "init", "brief", "renew", "attest", "sign", "person keygen", "person add", "person lock", "person replace", "person leave", "person revoke", "person list", "mandate sign", "mandate new", "payee show", "payee add", "payee remove", "payee sign", "payee block", "answers questions", "answers draft", "answers sign", "page domain", "page publish", "page withdraw", "page search", "page share", "page links", "page unshare", "pin", "get", "search", "receipts", "receipts query", "receipts checkpoint", "receipts prove", "receipts export", "receipts accept-head", "receipts anchor",
  "witness keygen", "keys", "keys new", "keys hardware", "publish", "mcp", "behave cases", "behave map", "behave card", "behave evidence", "act approve", "act request", "act stop", "act resume", "gateway", "gateway keygen",
  "deal offer", "deal accept", "deal cancel", "deal accept-cancel", "deal bundle", "agent forget-registry", "agent start", "agent bulk", "agent init", "agent build", "agent attest", "agent attest-inference", "agent wba", "agent self-declare", "agent present", "evidence keygen", "evidence sign", "evidence add",
  "issuer keygen", "issuer delegate", "issuer issue", "issuer attest-nonce", "issuer renew", "issuer revoke", "issuer refresh-status", "issuer tester", "issuer revoke-key",
];

test("G4-002: every command of the help and every case of cli.ts is a decision command or listed here as none", () => {
  const src = readFileSync(CLI, "utf8");
  const help = src.slice(src.indexOf("const HELP = `"), src.indexOf("Exit codes: 0 ok"));
  const named = new Set<string>();
  const groups = ["person", "mandate", "payee", "receipts", "witness", "keys", "behave", "act", "gateway", "deal", "agent", "evidence", "issuer", "answers", "page"];
  for (const m of help.matchAll(/^  ([a-z]+)(?: ([a-z][a-z-]*))?/gm)) named.add(groups.includes(m[1]!) && m[2] ? `${m[1]} ${m[2]}` : m[1]!);
  for (const m of src.matchAll(/^      case "([a-z-]+)"/gm)) if (!groups.includes(m[1]!) && !["offer", "accept", "cancel", "accept-cancel", "bundle", "verify"].includes(m[1]!)) named.add(m[1]!);
  for (const m of src.matchAll(/^async function (behave|agent|issuer|evidence)Command[\s\S]*?^}/gm)) for (const c of m[0].matchAll(/^    case "([a-z-]+)"/gm)) named.add(`${m[1]} ${c[1]}`);
  const listed = [...DECISION_COMMANDS, ...NO_DECISION];
  expect([...named].filter((c) => !listed.includes(c)).sort()).toEqual([]);
  expect(listed.filter((c) => !named.has(c)).sort()).toEqual([]);
  expect(DECISION_COMMANDS.filter((c) => NO_DECISION.includes(c))).toEqual([]);
});

test("G4-002: help, version or an empty argument in place of the operand is exit 2 on every decision command", async () => {
  await few(
    DECISION_COMMANDS.flatMap((c) => [["--help"], ["--version"], [""], ["--key", ""], ["--root="]].map((x) => [...c.split(" "), ...x])),
    async (a) => {
      const p = Bun.spawn(["bun", CLI, ...a], { cwd: tmp, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
      const [out, err] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text()]);
      expect([a, await p.exited]).toEqual([a, 2]);
      expect([a, out + err]).toEqual([a, expect.stringMatching(/exit 2 here|is empty/)]);
    },
  );
}, 60_000);

test("G4-002: receipts verify and check say so when an argument is not what they check", () => {
  for (const a of [["receipts", "verify", "theirs.jsonl"], ["check", "docs"]]) expect(cli(a).err).toContain("is not used: this checks the folder");
  expect(cli(["check"]).err).not.toContain("is not used");
}, 30_000);

test("act stop stops first and complains after: help, version, unknown flag, no value, second word", () => {
  const cases: [string[], RegExp][] = [
    [["act", "stop", "--reason", "leak", "--help"], /--help/],
    [["act", "stop", "--reason", "--help"], /--reason/],
    [["act", "stop", "--version"], /--version/],
    [["act", "stop", "--raeson", "leak"], /--raeson.*--reason/],
    [["act", "stop", "--reason"], /--reason needs a value/],
    [["act", "stop", "--root"], /--root needs a value/],
    [["act", "stop", "--reason", "key", "leaked"], /leaked/],
    [["act", "stop", "now"], /now/],
    [["act", "stop", "--reason", "a", "--reason", "b"], /twice/],
    [["act", "stop", "--mode", "odd", "--since", "x"], /--mode/],
    [["act", "stop", "--nonce-dir"], /--nonce-dir/],
    [["act", "--json", "stop"], /--json/],
    [["--json", "act", "stop"], /--json/],
    [["act", "--reason", "stop"], /--reason/],
    [["act", "stop", "-h"], /-h/],
    [["--allow-self-declared", "act", "stop"], /--allow-self-declared belongs after/],
    [["--rebuild-from-log", "act", "stop"], /--rebuild-from-log belongs after/],
    [["act", "--action", "stop"], /--action needs a value/],
    [["act", "--root", "stop"], /--root needs a value/],
    [["act", "now", "stop"], /now/],
  ];
  cases.forEach(([args, why], i) => {
    const dir = join(tmp, `d${i}`);
    mkdirSync(dir);
    const r = cli(args, dir);
    expect([args, stopped(dir)]).toEqual([args, true]);
    expect([args, r.code]).toEqual([args, 2]);
    expect(r.err).toMatch(why);
    expect(r.err).toContain("The agent is stopped");
    expect(JSON.parse(r.out)).toMatchObject({ ok: true, stopped: true });
  });
  expect(reason(join(tmp, "d0"))).toBe("leak");
  expect(reason(join(tmp, "d6"))).toBe("key");
}, 30_000);

test("act stop: a misspelled or repeated --root stops every folder that may be meant", () => {
  const [a, b, c] = ["a", "b", "c"].map((x) => {
    mkdirSync(join(tmp, x));
    return join(tmp, x);
  }) as [string, string, string];
  expect(cli(["act", "stop", "--rooot", a], c).code).toBe(2);
  expect([stopped(a), stopped(c)]).toEqual([true, true]);
  mkdirSync(join(tmp, "e"));
  expect(cli(["act", "stop", "--root", b, "--root", join(tmp, "e")], c).code).toBe(2);
  expect([stopped(b), stopped(join(tmp, "e"))]).toEqual([true, true]);
});

test("what looks like a stop but is none says NOT stopped, with the right command", () => {
  for (const a of [["act", "stop=now"], ["act", "STOP"], ["act", "--tool", "check", "--x", "stop"], ["stop"], ["--json", "act", "Stop"]]) {
    const r = cli(a);
    expect([a, r.code, stopped()]).toEqual([a, 2, false]);
    expect(r.out + r.err).toContain("NOT stopped");
    expect(r.out + r.err).toContain("stet act stop [--root");
  }
}, 30_000);

test("a clean act stop is exit 0, and a folder that does not exist is never reported as stopped", () => {
  const r = cli(["act", "stop", "--root", tmp, "--reason", "leak", "--json"]);
  expect(r.code).toBe(0);
  expect(JSON.parse(r.out)).toMatchObject({ ok: true, stopped: true });
  const no = cli(["act", "stop", "--root", join(tmp, "missing")]);
  expect(no.code).toBe(2);
  expect(no.out).toContain("root does not exist");
  expect(no.out).not.toContain('"stopped": true');
}, 30_000);

test("other act commands do not stop: only the word stop in the place of the subcommand does", () => {
  for (const a of [["act", "check", "--action", "stop"], ["act", "record", "--reason", "stop"], ["act", "--action", "stop", "check"], ["act", "check", "stop"], ["search", "act", "stop"]]) cli(a);
  expect(stopped()).toBe(false);
}, 30_000);

test("G4-008: receipts verify warns about a receipt with no readable time; --strict fails on it", () => {
  writeReceipt(tmp, { kind: "read", agent: "agent:acme.com/bot", tool: "get", facts: [] });
  expect(cli(["receipts", "verify", "--strict"]).code).toBe(0);
  writeReceipt(tmp, { kind: "read", agent: "agent:acme.com/bot", tool: "get", facts: [], ts: "2026-12-23T22:00:00+01:00" } as never);
  const r = cli(["receipts", "verify"]);
  expect([r.code, JSON.parse(r.out).warnings]).toEqual([0, [expect.stringContaining("bad_ts: 1 receipt(s)")]]);
  expect(cli(["receipts", "verify", "--strict"]).code).toBe(1);
}, 30_000);

test("I4-005: an act followed by stop is a stop, whatever flags stand around the two words", () => {
  const is = (...a: string[]) => stopRequest(a) !== undefined;
  for (const k of [...KNOWN_FLAGS, "a-flag-of-tomorrow"]) {
    const f = `--${k}`;
    const forms = [["act", f, "stop"], ["act", "stop", f], ["act", f, "x", "stop"], ["act", f, "stop", "stop"], ["act", `${f}=x`, "stop"], [`${f}=x`, "act", "stop"], ["act", f, "check", "stop"]];
    if (k !== "help" && k !== "version") forms.push([f, "act", "stop"], [f, "x", "act", "stop"], [f, "act", "act", "stop"], [f, "act", f, "stop"]); // first: the help or the version, as for every command
    // A flag without a value does not take the word check: that is the subcommand.
    for (const a of forms) expect([a, is(...a)]).toEqual([a, !(NO_VALUE_FLAGS.has(k) && a.includes("check"))]);
    expect([k, is("act", f, "stop", "check")]).toEqual([k, NO_VALUE_FLAGS.has(k)]); // act stop with a word too many, or a check of the action stop
    for (const a of [["act", "check", f, "stop"], ["act", "record", f, "x", "stop"], ["search", f, "act", "stop"], ["search", "act", "stop", f]]) expect([a, is(...a)]).toEqual([a, false]);
    if (NO_VALUE_FLAGS.has(k)) expect([k, is(f, "search", "act", "stop")]).toEqual([k, false]);
  }
  // The folder and the reason are not lost.
  expect(stopRequest(["--root", "act", "act", "stop"])).toMatchObject({ roots: ["act"], problems: [] });
  expect(stopRequest(["act", "--reason", "act", "stop"])).toMatchObject({ reason: "act", problems: [] });
  expect(stopRequest(["--allow-self-declared", "act", "--root", "/x", "stop", "--reason", "stop"])).toMatchObject({ roots: ["/x"], reason: "stop", problems: [expect.stringContaining("belongs after the command")] });
  expect(stopRequest(["--vouch-lines", "x", "act", "stop"])!.problems).toEqual([]);
});

test("I4-005: the commands that stopargs.ts knows are the commands of the CLI", () => {
  const src = readFileSync(CLI, "utf8");
  const main = src.slice(src.indexOf("async function main()"), src.indexOf("unknown command:"));
  expect([...main.matchAll(/^      case "([a-z-]+)"/gm)].map((m) => m[1]!).sort()).toEqual([...COMMANDS].filter((c) => c !== "help" && c !== "version").sort());
});
