// G4-012: in a command whose exit code is a decision, a flag never loses its value in silence.
// G4-013: the receipt of a call that ran is never lost because of one odd flag of stet act record.
import { afterEach, beforeEach, expect, setDefaultTimeout, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DECISION_COMMANDS, flagValueProblems, KNOWN_FLAGS, NO_VALUE_FLAGS, OPTIONAL_VALUE_FLAGS } from "../src/flags";
import { readReceipts, type Receipt } from "../src/receipts";
import { today } from "../src/spec";
import { few } from "./helpers/few";

setDefaultTimeout(60_000); // many starts of the CLI on a busy computer

const JANE = "person:jane@acme.com";
const CLI = join(import.meta.dir, "..", "src", "cli.ts");
let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-flags-"));
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

async function cli(args: string[], cwd = tmp) {
  const p = Bun.spawn(["bun", CLI, ...args], { cwd, stdin: "ignore", stdout: "pipe", stderr: "pipe", env: { ...process.env, STET_STOP: "", STET_MANDATE: "", STET_AGENT: "", STET_TODAY: "" } });
  const [out, err] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text()]);
  return { code: await p.exited, out, err };
}

test("G4-012: the lists of flags without a value, and with an optional one, are those of cli.ts", () => {
  const src = readFileSync(CLI, "utf8");
  const read = (re: RegExp) => new Set([...src.matchAll(re)].map((m) => (m[1] ?? m[2])!));
  const asSwitch = read(/flags(?:\.([a-z]+)|\["([a-z-]+)"\]) (?:===|!==) true/g);
  // These two are a switch in one command and a value elsewhere, or their `=== true` is the message "needs a value".
  const both = ["root", "auditor", "enforce", "principal", "out", "nonce-dir", "root-sign-cmd", "reason"];
  expect([...asSwitch].filter((k) => !NO_VALUE_FLAGS.has(k) && !both.includes(k))).toEqual([]);
  const withValue = read(/\b(?:str|num|list|need|int)\((?:flags, )?"([a-z-]+)"/g);
  expect([...NO_VALUE_FLAGS].filter((k) => withValue.has(k))).toEqual([]);
  expect([...NO_VALUE_FLAGS, ...OPTIONAL_VALUE_FLAGS].filter((k) => !KNOWN_FLAGS.has(k))).toEqual([]);
  expect([...OPTIONAL_VALUE_FLAGS]).toEqual(["enforce"]);
  for (const k of KNOWN_FLAGS) {
    const none = NO_VALUE_FLAGS.has(k);
    expect([k, flagValueProblems({ [k]: true }).length]).toEqual([k, none || k === "enforce" ? 0 : 1]);
    expect([k, flagValueProblems({ [k]: "x" }).length]).toEqual([k, none ? 1 : 0]);
    expect([k, flagValueProblems({ [k]: "" }).length]).toEqual([k, 1]);
  }
});

test("G4-012: a value flag without a value, or a switch with one, is exit 2 on every decision command", async () => {
  const forms = [["--registry", "--json"], ["--key"], ["--root", "--json"], ["--strict", "x"], ["--json=on"]];
  await few(
    DECISION_COMMANDS.flatMap((c) => forms.map((f) => [...c.split(" "), ...f])),
    async (a) => {
      const r = await cli(a);
      expect([a, r.code]).toEqual([a, 2]);
      expect([a, r.out + r.err]).toEqual([a, expect.stringMatching(/needs a value|takes no value|--action is required/)]);
    },
  );
}, 120_000);

test("G4-012: an unset variable without quotes never checks something else", async () => {
  await cli(["init"]);
  await cli(["act", "record", "--action", "refund", "--agent", "agent:acme.com/bot", "--decision", "allow"]);
  expect((await cli(["receipts", "verify"])).code).toBe(0);
  const r = await cli(["receipts", "verify", "--file", "--key", ".stet/keys/public.pem"]);
  expect([r.code, r.out]).toEqual([2, expect.stringContaining("--file needs a value")]);
}, 30_000);

const ACT = (root = tmp) => readReceipts(root).map((x) => x.receipt).filter((r): r is Receipt => r.kind === "act");
const BASE: Record<string, string> = { action: "refund", agent: "agent:acme.com/bot", decision: "allow", outcome: "ok", amount: "80.00", currency: "USD" };
const args = (o: Record<string, string | true | undefined>) => ["act", "record", ...Object.entries({ ...BASE, ...o }).flatMap(([k, v]) => (v === undefined ? [] : v === true ? [`--${k}`] : [`--${k}=${v}`]))];

test("G4-013: act record writes the receipt with what is known and exits 1, for every flag that is empty, has no value or a wrong form", async () => {
  const missing = join(tmp, "missing.json");
  const wrong: Record<string, string[]> = {
    outcome: ["done"],
    decision: ["yes"],
    amount: ["80,00", "1e3", "-5", "٥"],
    currency: ["usd", "EURO"],
    "args-sha256": ["abc"],
    "result-sha256": ["abc"],
    "args-file": [missing, tmp],
    "result-file": [missing],
    "approved-by": ["jane"],
    approval: [missing],
    "started-at": ["yesterday", "2026-01-01T00:00:00+01:00"],
    for: ["peer", BASE.agent!],
    "for-request": [missing],
    reservation: ["abc", "../../x"],
    mode: ["odd"],
    since: ["2026-01-01"],
    json: ["yes"],
    observe: ["on"],
  };
  const flags = [...KNOWN_FLAGS].filter((k) => !["root", "help", "version"].includes(k));
  const cases: [string, string | true][] = flags.flatMap((k) => [
    [k, ""] as [string, string],
    ...(NO_VALUE_FLAGS.has(k) || k === "enforce" ? [] : [[k, true] as [string, true]]),
    ...(wrong[k] ?? []).map((v) => [k, v] as [string, string]),
  ]);
  cases.push(["raeson", "x"], ["a-flag-of-tomorrow", true], ["help", true], ["version", true], ["help", "x"]);
  let i = 0;
  const work = async () => {
    for (let c = cases[i++]; c; c = cases[i++]) {
      const [k, v] = c;
      const root = mkdtempSync(join(tmp, "r-"));
      const r = await cli([...args({ [k]: v }), `--root=${root}`]);
      const got = ACT(root);
      const text = `--${k}=${v}: ${r.out}${r.err}`;
      expect([text, r.code, got.length]).toEqual([text, 1, 1]);
      expect(JSON.parse(r.out)).toMatchObject({ ok: false, written: true, id: got[0]!.id });
      expect(text).toContain(k === "approval" && v ? "approval" : `--${k}`);
      const g = got[0]!;
      // What is known is there. A decision or an outcome that cannot be read never looks like an allowed, finished call.
      expect(g).toMatchObject({ action: k === "action" ? "unknown_action" : "refund", decision: k === "decision" ? "ask" : "allow", outcome: k === "outcome" ? "unknown" : "ok", agent: k === "agent" ? "unknown" : BASE.agent });
      const money = k !== "amount" && k !== "currency";
      expect([text, g.amount, g.currency]).toEqual([text, money ? "80.00" : undefined, money ? "USD" : undefined]);
      expect(g.approved_by).toBeUndefined();
    }
  };
  await Promise.all(Array.from({ length: 6 }, work));
}, 300_000);

test("G4-016: a flag given twice with two values is not known: no value wins, and the reservation stays", async () => {
  const id = `${today()}.00000000-0000-4000-8000-000000000001`;
  const held = join(tmp, ".stet", "spend", `${id}.json`);
  mkdirSync(join(tmp, ".stet", "spend"), { recursive: true });
  const reserve = () => writeFileSync(held, JSON.stringify({ v: 1, type: "stet-reservation", agent: BASE.agent, action: "refund", amount: "80.00", currency: "USD", started_at: new Date().toISOString(), by: "act check" }));
  const cases: [string, string, object, boolean][] = [
    ["outcome", "blocked", { outcome: "unknown", amount: "80.00" }, false],
    ["amount", "1", { amount: undefined, currency: undefined }, true],
    ["currency", "EUR", { amount: undefined, currency: undefined }, true],
    ["decision", "deny", { decision: "ask" }, false],
    ["action", "answer", { action: "unknown_action" }, true],
    ["agent", "agent:acme.com/other", { agent: "unknown" }, true],
    ["tool", "b", { tool: "refund" }, false],
    ["args-sha256", "b".repeat(64), { args_sha256: undefined }, false],
    ["result-sha256", "b".repeat(64), { result_sha256: undefined }, false],
    ["approved-by", "person:bob@acme.com", { approved_by: undefined }, false],
    ["for", "agent:peer.com/b", { on_behalf_of: undefined }, false],
    ["started-at", "2026-01-01T00:00:00Z", { started_at: undefined }, false],
    ["reservation", `${today()}.00000000-0000-4000-8000-000000000002`, {}, true],
  ];
  const other: Record<string, string> = { tool: "a", "args-sha256": "a".repeat(64), "result-sha256": "a".repeat(64), "approved-by": JANE, for: "agent:peer.com/a", "started-at": new Date().toISOString(), reservation: id };
  for (const [k, v, want, stays] of cases) {
    for (const flip of [false, true]) {
      reserve();
      const one = BASE[k] ?? other[k]!;
      const r = await cli([...args({ reservation: id, ...(k in BASE ? {} : { [k]: undefined }), [k]: undefined }), ...(flip ? [v, one] : [one, v]).map((x) => `--${k}=${x}`)]);
      const got = ACT().at(-1)!;
      expect([k, r.code, r.out]).toEqual([k, 1, expect.stringContaining(`--${k} is given twice with different values`)]);
      for (const [f, x] of Object.entries(want)) expect([k, f, (got as unknown as Record<string, unknown>)[f]]).toEqual([k, f, x]);
      expect([k, existsSync(held)]).toEqual([k, stays]);
      rmSync(held, { force: true });
    }
    // The same value twice is no question.
    const n = ACT().length;
    const same = BASE[k] ?? other[k]!;
    if (k !== "reservation") expect([k, (await cli([...args({ [k]: same }), `--${k}=${same}`])).code, ACT().length]).toEqual([k, 0, n + 1]);
  }
  // The folder of the log is not known: nothing is written anywhere, and the command says so.
  const n = ACT().length;
  const r = await cli([...args({}), `--root=${tmp}`, "--root=/tmp"]);
  expect([r.code, r.out, ACT().length]).toEqual([2, expect.stringContaining("NO RECEIPT"), n]);
  // Every other command refuses a flag that is given twice, also with one value.
  for (const v of ["80.00", "1"]) expect((await cli(["act", "check", "--action", "refund", "--amount", "80.00", "--currency", "USD", "--amount", v])).code).toBe(2);
}, 60_000);

test("G4-016: with a daily limit, a call that ran and has no amount, or no action, makes the sum of the day unusable until a person repairs it", async () => {
  const m = join(tmp, "m.json");
  writeFileSync(m, JSON.stringify({ v: 1, type: "stet-mandate", agent: BASE.agent, actions: ["refund", "answer"], limits: [{ action: "refund", max_per_day: "200", currency: "USD" }], signed_by: JANE }));
  const check = async (action = "refund") => {
    const r = await cli(["act", "check", "--action", action, ...(action === "refund" ? ["--amount", "10.00", "--currency", "USD"] : []), "--mandate", m, "--agent", BASE.agent!]);
    return { code: r.code, why: JSON.parse(r.out).why as string };
  };
  const record = (o: Record<string, string | true | undefined>) => cli(args(o));
  // These say nothing about money that moved, or were seen in observe mode (the check said deny, the call ran).
  await record({ outcome: "blocked", decision: "deny", amount: undefined, currency: undefined });
  await record({ outcome: "error", amount: undefined, currency: undefined });
  await record({ action: "answer", amount: undefined, currency: undefined });
  await record({ decision: "deny", amount: undefined, currency: undefined });
  expect((await check()).code).toBe(0);
  for (const odd of [{ amount: "80,00" }, { action: "" }]) {
    await record({ ...odd, "started-at": odd.action === "" ? undefined : new Date().toISOString() });
    const r = ACT().at(-1)!;
    const no = await check();
    expect([no.code, no.why]).toEqual([3, expect.stringContaining(r.id)]);
    expect(no.why).toContain("cannot be trusted");
    expect(no.why).toContain("for a person");
    expect((await check("answer")).code).toBe(0); // only the daily limit
    // The way out is the command in the message: it names the receipt.
    const at = /--started-at (\S+)/.exec(no.why)![1]!;
    expect(at).toBe(r.started_at ?? r.ts);
    expect(no.why).toContain(`--tool repair:${r.id} `);
    expect((await record({ "started-at": at, amount: "30.00", tool: `repair:${r.id}` })).code).toBe(0);
    expect((await check()).code).toBe(0);
  }
  // 60 of 200 are counted now.
  expect((await cli(["act", "check", "--action", "refund", "--amount", "141", "--currency", "USD", "--mandate", m, "--agent", BASE.agent!])).code).toBe(3);
  expect((await cli(["act", "check", "--action", "refund", "--amount", "140", "--currency", "USD", "--mandate", m, "--agent", BASE.agent!])).code).toBe(0);
}, 30_000);

test("G4-017: a switch takes =true and =1 as on, =false and =0 as off, nothing else", async () => {
  await cli(["init"]);
  await cli(args({}));
  for (const v of ["true", "1", "false", "0"]) expect([v, (await cli(["receipts", "verify", `--strict=${v}`, `--json=${v}`])).code]).toEqual([v, 0]);
  for (const v of ["yes", "TRUE", "2", ""]) expect([v, (await cli(["receipts", "verify", `--strict=${v}`])).code]).toEqual([v, 2]);
  // On is on, off is off: a denied call in observe mode.
  writeFileSync(join(tmp, "m.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: BASE.agent, actions: ["answer"], signed_by: JANE }));
  const check = ["act", "check", "--action", "refund", "--mandate", join(tmp, "m.json")];
  const codes = [];
  for (const v of ["--observe", "--observe=true", "--observe=1", "--observe=false", "--observe=0"]) codes.push((await cli([...check, v])).code);
  expect(codes).toEqual([codes[0]!, codes[0]!, codes[0]!, codes[3]!, codes[3]!]);
  expect(codes[0]).not.toBe(codes[3]!);
  expect((await cli(["check", "--strict", "--strict=false"])).code).toBe(2);
}, 30_000);

test("G4-013: a misspelled --action, --agent or --decision is no lost receipt", async () => {
  for (const [k, typo] of [["action", "acton"], ["agent", "agnet"], ["decision", "decison"]] as const) {
    const n = ACT().length;
    const r = await cli(args({ [k]: undefined, [typo]: BASE[k]! }));
    expect([k, r.code, ACT().length]).toEqual([k, 1, n + 1]);
  }
  // The tool name stays, but it is not taken for the action.
  await cli(args({ action: "", tool: "issue_refund" }));
  expect(ACT().at(-1)).toMatchObject({ action: "unknown_action", tool: "issue_refund" });
  // The folder's own agent id is the next best agent.
  mkdirSync(join(tmp, ".stet", "agent"), { recursive: true });
  writeFileSync(join(tmp, ".stet", "agent", "request.json"), JSON.stringify({ agent: { id: "agent:acme.com/own" } }));
  await cli(args({ agent: "" }));
  expect(ACT().at(-1)!.agent).toBe("agent:acme.com/own");
}, 30_000);

test("G4-013: an empty --root writes into the current folder; a folder that is not there is exit 2", async () => {
  const r = await cli([...args({}), "--root", "", "--json"]);
  expect([r.code, ACT().length]).toEqual([1, 1]);
  expect((await cli([...args({}), "--root", join(tmp, "nope")])).code).toBe(2);
});

test("G4-013: without --action, --agent or --decision nothing is recorded, as before: the command itself is wrong", async () => {
  for (const k of ["action", "agent", "decision"]) {
    const r = await cli(args({ [k]: undefined }));
    expect([k, r.code, r.out]).toEqual([k, 2, expect.stringContaining(`--${k}`)]);
  }
  expect(existsSync(join(tmp, ".stet", "receipts"))).toBe(false);
});

test("G4-013: the amount of a loop with one odd flag stays in the sum of the day", async () => {
  const m = join(tmp, "m.json");
  writeFileSync(m, JSON.stringify({ v: 1, type: "stet-mandate", agent: BASE.agent, actions: ["refund"], limits: [{ action: "refund", max_per_day: "200", currency: "USD" }], signed_by: "person:jane@acme.com" }));
  let ran = 0;
  for (let i = 0; i < 4; i++) {
    const c = await cli(["act", "check", "--action", "refund", "--amount", "80.00", "--currency", "USD", "--mandate", m, "--agent", BASE.agent!]);
    if (c.code !== 0) break;
    ran++;
    await cli([...args({}), "--reservation", "", "--approval", "", "--tool", ""]);
  }
  expect(ran).toBe(2);
}, 30_000);

test("G4-020: a misspelled flag beside the right one is a second value: neither wins", async () => {
  const run = async (o: Record<string, string>, ...more: string[]) => {
    const r = await cli([...args(o), ...more]);
    expect([more, r.code]).toEqual([more, 1]);
    return ACT().at(-1)!;
  };
  expect((await run({ outcome: "blocked" }, "--outcom", "ok")).outcome).toBe("unknown");
  expect((await run({ outcome: "error" }, "--outcme=ok")).outcome).toBe("unknown");
  expect((await run({ decision: "allow" }, "--decison", "deny")).decision).toBe("ask");
  expect((await run({ amount: "5.00" }, "--amout", "500.00")).amount).toBeUndefined();
  expect((await run({ currency: "USD" }, "--curency", "JPY")).amount).toBeUndefined();
  expect((await run({ action: "answer" }, "--acton", "refund")).action).toBe("unknown_action");
  expect((await run({}, "--agnet", "agent:other.com/a")).agent).not.toBe(BASE.agent);
  expect((await run({ for: "agent:peer.com/a" }, "--fo", "agent:other.com/b")).on_behalf_of).toBeUndefined();
  // The same value twice says one thing. A misspelled flag of another kind says nothing about these.
  expect((await run({ outcome: "blocked" }, "--outcom", "blocked")).outcome).toBe("blocked");
  expect((await run({ outcome: "blocked" }, "--toool", "ok")).outcome).toBe("blocked");
}, 30_000);
