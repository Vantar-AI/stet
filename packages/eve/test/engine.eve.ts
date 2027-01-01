import { afterEach, expect, setSystemTime, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { approveCall, checkCall, endCall, folderStore, pauseCalls, prepareFolder, readMandate, startCall } from "../engine";
import { resumeAgent, stopAgent } from "../../../src/killswitch";

process.env.STET_STATE_DIR = mkdtempSync(join(tmpdir(), "stet-state-"));
const key = () => generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const base = {
  v: 1, type: "stet-mandate", agent: "agent:example.com/support", signed_by: "person:owner@example.com",
  actions: ["refund", "read_order"],
  limits: [{ action: "refund", max_per_action: "50.00", max_per_day: "100.00", currency: "USD" }],
  tool_map: { refund_charge: { action: "refund", amount_arg: "amount", currency_arg: "currency" } },
  human_approval_over: "30.00 USD", expires: "2099-12-31",
};
const mandate = (over: object = {}) => readMandate({ ...base, ...over });
const folder = () => { const r = mkdtempSync(join(tmpdir(), "stet-eve-t-")); prepareFolder(r, key()); return r; };
const pay = (n: string, amount: unknown, more: object = {}) => ({ callKey: n, tool: "refund_charge", args: { amount, currency: "USD", order: n, ...more } });
const log = (r: string) => readdirSync(join(r, ".stet/receipts")).filter((f) => f.endsWith(".jsonl")).sort().flatMap((f) => readFileSync(join(r, ".stet/receipts", f), "utf8").trim().split("\n").map((l) => JSON.parse(l)));
const verify = (r: string) => { const p = Bun.spawnSync(["bun", join(import.meta.dir, "../../../src/main.ts"), "receipts", "verify", "--json", "--root", r]); return { code: p.exitCode, out: JSON.parse(p.stdout.toString()) }; };

test("allow, one receipt, and the normal command line accepts the log", () => {
  const r = folder(), m = mandate();
  expect(checkCall(r, m, pay("a", "20.00")).decision).toBe("allow");
  expect(endCall(r, m.agent, "a", "ok", "{}")).toBe(true);
  expect(endCall(r, m.agent, "a", "ok", "{}")).toBe(false); // the event came twice
  expect(log(r).length).toBe(1);
  const v = verify(r);
  expect(v.code).toBe(0);
  expect(v.out.count).toBe(1);
});

test("the daily limit counts calls that still run", () => {
  const r = folder(), m = mandate({ human_approval_over: undefined });
  expect(checkCall(r, m, pay("a", "50.00")).decision).toBe("allow");
  expect(checkCall(r, m, pay("b", "50.00")).decision).toBe("allow");
  const c = checkCall(r, m, pay("c", "0.01"));
  expect(c.decision).toBe("deny");
  expect(c.why).toContain("daily limit");
});

test("a call that waits for a person does not count twice when it is checked again", () => {
  const r = folder(), m = mandate();
  for (let i = 0; i < 4; i++) expect(checkCall(r, m, pay("a", "50.00")).decision).toBe("ask");
  expect(checkCall(r, m, pay("b", "50.00")).decision).toBe("ask");
});

test("F1: a call that was free to run is checked again after a crash: its money stays counted, a person must look", () => {
  const r = folder(), m = mandate({ human_approval_over: undefined });
  expect(checkCall(r, m, pay("a", "50.00")).decision).toBe("allow");
  expect(checkCall(r, m, pay("a", "50.00")).decision).toBe("ask");
  expect(log(r).map((x) => x.outcome)).toEqual(["unknown"]);
  expect(checkCall(r, m, pay("c", "1.00")).decision).toBe("deny"); // 50 unknown + 50 that waits
});

test("F1: the same with a stop, or with other arguments, in between", () => {
  for (const second of ["stop", "args"]) {
    const r = folder(), m = mandate({ human_approval_over: undefined });
    checkCall(r, m, pay("a", "50.00"));
    if (second === "stop") stopAgent(r, "test");
    expect(checkCall(r, m, pay("a", second === "args" ? "1.00" : "50.00")).decision).toBe("deny");
    if (second === "stop") resumeAgent(r);
    expect(checkCall(r, m, pay("b", "50.00")).decision).toBe("allow");
    expect(checkCall(r, m, pay("c", "50.00")).decision).toBe("deny");
  }
});

test("F1: an approved call that started already does not start again with the old approval", () => {
  const r = folder(), m = mandate();
  checkCall(r, m, pay("a", "40.00")); approveCall(r, "a", "person:anna@example.com");
  expect(checkCall(r, m, pay("a", "40.00")).decision).toBe("ask"); // runs
  expect(checkCall(r, m, pay("a", "40.00")).decision).toBe("deny"); // crash, second run
  expect(log(r).map((x) => x.outcome)).toEqual(["unknown", "blocked"]);
});

test("F1: a tool with its own approval: the check after the answer is not a second run", () => {
  const r = folder(), m = mandate();
  expect(checkCall(r, m, pay("a", "20.00")).decision).toBe("allow");
  approveCall(r, "a", "person:anna@example.com");
  expect(checkCall(r, m, pay("a", "20.00")).decision).toBe("allow");
  endCall(r, m.agent, "a", "ok");
  expect(log(r).map((x) => x.outcome)).toEqual(["ok"]);
});

test("F7: the same call went out while the person was asked: the approval does not cover it", () => {
  const r = folder(), m = mandate(), same = { args: { amount: "40.00", currency: "USD", order: "x" }, tool: "refund_charge" };
  expect(checkCall(r, m, { callKey: "a", ...same }).decision).toBe("ask");
  Bun.sleepSync(5);
  expect(checkCall(r, m, { callKey: "b", ...same }).decision).toBe("ask");
  approveCall(r, "a", "person:anna@example.com");
  expect(checkCall(r, m, { callKey: "a", ...same }).decision).toBe("deny");
});

test("over the limit, unknown tool, no amount, money in an unmapped tool: no call", () => {
  const r = folder(), m = mandate();
  expect(checkCall(r, m, pay("a", "80.00")).decision).toBe("deny");
  expect(checkCall(r, m, { callKey: "b", tool: "delete_account", args: {} }).decision).toBe("deny");
  expect(checkCall(r, m, { callKey: "c", tool: "refund_charge", args: { currency: "USD" } }).decision).toBe("deny");
  expect(checkCall(r, m, { callKey: "d", tool: "refund", args: { amount: "1.00", currency: "USD" } }).decision).toBe("deny");
  expect(checkCall(r, m, { callKey: "e", tool: "read_order", args: { price: 4 } }).decision).toBe("deny");
  expect(checkCall(r, m, { callKey: "f", tool: "read_order", args: { id: "1" } }).decision).toBe("allow");
  expect(log(r).filter((x) => x.outcome === "blocked").length).toBe(5);
});

test("ask, approve, check again, run", () => {
  const r = folder(), m = mandate();
  expect(checkCall(r, m, pay("a", "40.00")).decision).toBe("ask");
  approveCall(r, "a", "person:anna@example.com");
  expect(checkCall(r, m, pay("a", "40.00")).decision).toBe("ask"); // eve lets it run: a person approved
  endCall(r, m.agent, "a", "ok", "{}");
  expect(log(r)[0]).toMatchObject({ decision: "ask", outcome: "ok", approved_by: "person:anna@example.com" });
  expect(verify(r).code).toBe(0);
});

test("ask, the person says no: the amount is free again", () => {
  const r = folder(), m = mandate();
  for (const n of ["a", "b", "c", "d"]) {
    expect(checkCall(r, m, pay(n, "40.00")).decision).toBe("ask");
    endCall(r, m.agent, n, "blocked");
  }
  expect(log(r).every((x) => x.outcome === "blocked" && x.decision === "ask")).toBe(true);
});

test("the turn is cancelled while a person is asked: blocked. After the approval: unknown", () => {
  const r = folder(), m = mandate();
  checkCall(r, m, pay("a", "40.00")); endCall(r, m.agent, "a", "unknown");
  checkCall(r, m, pay("b", "40.00")); approveCall(r, "b", "person:anna@example.com"); checkCall(r, m, pay("b", "40.00")); endCall(r, m.agent, "b", "unknown");
  expect(log(r).map((x) => x.outcome)).toEqual(["blocked", "unknown"]);
});

test("the day is full when the approval comes: the call does not run", () => {
  const r = folder(), m = mandate();
  expect(checkCall(r, m, pay("a", "40.00")).decision).toBe("ask");
  approveCall(r, "a", "person:anna@example.com");
  const less = mandate({ limits: [{ ...base.limits[0], max_per_day: "39.00" }] });
  expect(checkCall(r, less, pay("a", "40.00")).decision).toBe("deny");
});

test("other arguments after the approval: the call does not run", () => {
  const r = folder(), m = mandate();
  expect(checkCall(r, m, pay("a", "40.00")).decision).toBe("ask");
  approveCall(r, "a", "person:anna@example.com");
  expect(checkCall(r, m, pay("a", "41.00")).decision).toBe("deny");
});

test("a call with an unknown end counts for the day", () => {
  const r = folder(), m = mandate({ human_approval_over: undefined });
  for (const n of ["a", "b"]) { checkCall(r, m, pay(n, "50.00")); endCall(r, m.agent, n, "unknown"); }
  expect(checkCall(r, m, pay("c", "1.00")).decision).toBe("deny");
});

test("once_by: the second payment of one invoice waits for a person", () => {
  const r = folder(), m = mandate({ limits: [{ ...base.limits[0], once_by: ["invoice"] }] });
  expect(checkCall(r, m, pay("a", "10.00", { invoice: "R-1" })).decision).toBe("allow");
  endCall(r, m.agent, "a", "ok");
  const b = checkCall(r, m, pay("b", "10.00", { invoice: "R-1" }));
  expect(b.decision).toBe("ask");
  expect(checkCall(r, m, pay("c", "10.00", { invoice: "R-2" })).decision).toBe("allow");
  approveCall(r, "b", "person:anna@example.com");
  expect(checkCall(r, m, pay("b", "10.00", { invoice: "R-1" })).decision).toBe("ask");
  endCall(r, m.agent, "b", "ok");
  endCall(r, m.agent, "c", "ok");
  expect(verify(r).code).toBe(0);
});

test("once_by: a payment that the person did not know of stops the approved one", () => {
  const r = folder(), m = mandate({ limits: [{ ...base.limits[0], once_by: ["invoice"] }] });
  checkCall(r, m, pay("a", "10.00", { invoice: "R-1" })); endCall(r, m.agent, "a", "ok");
  Bun.sleepSync(5);
  const c = pay("c", "10.00", { invoice: "R-1", x: 1 });
  expect(checkCall(r, m, c).decision).toBe("ask"); // the person sees payment a
  Bun.sleepSync(5);
  expect(checkCall(r, m, pay("b", "10.00", { invoice: "R-1" })).decision).toBe("ask"); // later: the person who looks at c does not see it
  approveCall(r, "c", "person:anna@example.com");
  expect(checkCall(r, m, c).decision).toBe("deny");
});

test("stop and resume", () => {
  const r = folder(), m = mandate();
  stopAgent(r, "test");
  expect(checkCall(r, m, pay("a", "1.00")).decision).toBe("deny");
  resumeAgent(r);
  expect(checkCall(r, m, pay("b", "1.00")).decision).toBe("allow");
});

test("a changed log stops everything", () => {
  const r = folder(), m = mandate();
  checkCall(r, m, pay("a", "20.00")); endCall(r, m.agent, "a", "ok");
  const f = join(r, ".stet/receipts", readdirSync(join(r, ".stet/receipts")).find((x) => x.endsWith(".jsonl"))!);
  writeFileSync(f, readFileSync(f, "utf8").replace('"20.00"', '"0.01"'));
  let d = "deny";
  try { d = checkCall(r, m, pay("b", "20.00")).decision; } catch {}
  expect(d).toBe("deny");
});

test("what version 1 does not do is refused at the start", () => {
  expect(() => mandate({ approvers: [{ id: "person:a@b.co", key: "x" }] })).toThrow();
  expect(() => mandate({ limit: [] })).toThrow();
  expect(() => mandate({ arg_rules: { read_order: { seller: { certified_agent: "verified" } } } })).toThrow("certified_agent");
  expect(() => mandate({ arg_rules: { read_order: { iban: { payee_list: "suppliers" } } } })).toThrow("payee_list");
  expect(() => mandate({ history: [{ action: "read_order", max_calls: 5, per_minutes: 60 }] })).toThrow("history");
});

test("a call that never told its end gets a receipt after a day, and old marks go", () => {
  const r = folder(), m = mandate();
  checkCall(r, m, pay("a", "20.00"));
  const dir = join(r, ".stet/eve/open"), f = join(dir, readdirSync(dir)[0]!);
  const s = JSON.parse(readFileSync(f, "utf8"));
  writeFileSync(f, JSON.stringify({ ...s, started_at: new Date(Date.now() - 23.5 * 3_600_000).toISOString() }));
  mkdirSync(join(r, ".stet/eve/ended/2020-01-01"), { recursive: true });
  checkCall(r, m, { callKey: "b", tool: "read_order", args: {} });
  expect(log(r).map((x) => x.outcome)).toEqual(["unknown"]);
  expect(readdirSync(dir).length).toBe(1);
  expect(existsSync(join(r, ".stet/eve/ended/2020-01-01"))).toBe(false);
});

test("the local folder: another module or process finds the agent of a call, two agents share one key", async () => {
  const dir = mkdtempSync(join(tmpdir(), "stet-eve-d-")), k = key();
  const [a, b] = [folderStore(dir, k), folderStore(dir, k)];
  for (const agent of ["agent:example.com/support", "agent:example.com/other"]) {
    const m = mandate({ agent });
    for (const n of ["1", "2"]) {
      expect((await a.run(agent, (r) => checkCall(r, m, pay(agent + n, "20.00")))).decision).toBe("allow");
      expect(await b.agentOf(agent + n)).toBe(agent);
      expect(await b.run(agent, (r) => endCall(r, agent, agent + n, "ok"))).toBe(true);
    }
  }
  expect(await b.agentOf("nobody")).toBeUndefined();
});

afterEach(() => { setSystemTime(); });
const signIn = (r: string, keys: string[], at = new Date()) => pauseCalls(r, at, { notStarted: [], signIn: keys });
const hold = (r: string, keys: string[], at = new Date()) => pauseCalls(r, at, { notStarted: keys, signIn: [] });
const hours = (n: number) => setSystemTime(new Date(Date.now() + n * 3600_000));

test("N1: a sign-in in the middle: the call goes on, with one amount and one receipt", () => {
  for (const amount of ["20.00", "40.00", "50.00"]) {
    const r = folder(), m = mandate({ limits: [{ action: "refund", max_per_action: "50.00", max_per_day: "50.00", currency: "USD" }] });
    const person = amount !== "20.00";
    checkCall(r, m, pay("a", amount));
    if (person) { approveCall(r, "a", "person:anna@example.com"); expect(checkCall(r, m, pay("a", amount)).free).toBe(true); }
    signIn(r, ["a", "unknown-call"]);
    expect(checkCall(r, m, pay("a", amount))).toMatchObject({ decision: person ? "ask" : "allow", free: true });
    endCall(r, m.agent, "a", "ok");
    expect(log(r).map((x) => [x.outcome, x.amount])).toEqual([["ok", amount]]);
  }
});

test("N1: after the sign-in a crash is a crash again, and a sign-in that nobody finishes counts", () => {
  const r = folder(), m = mandate();
  checkCall(r, m, pay("a", "20.00")); signIn(r, ["a"]);
  checkCall(r, m, pay("a", "20.00"));
  expect(checkCall(r, m, pay("a", "20.00")).free).toBe(false);
  expect(log(r).map((x) => x.outcome)).toEqual(["unknown"]);
  const r2 = folder();
  checkCall(r2, m, pay("a", "20.00")); signIn(r2, ["a"]); endCall(r2, m.agent, "a", "unknown");
  expect(log(r2).map((x) => x.outcome)).toEqual(["unknown"]);
});

test("N1: a call that still waits for a person is not free after a sign-in", () => {
  const r = folder(), m = mandate();
  checkCall(r, m, pay("a", "40.00")); signIn(r, ["a"]);
  expect(checkCall(r, m, pay("a", "40.00"))).toMatchObject({ decision: "ask", free: false });
});

test("N2: the approval of the tool itself can take days", () => {
  const r = folder(), m = mandate();
  checkCall(r, m, pay("a", "20.00")); hold(r, ["a"]);
  hours(48);
  checkCall(r, m, pay("b", "1.00")); endCall(r, m.agent, "b", "ok");
  approveCall(r, "a", "person:anna@example.com");
  expect(checkCall(r, m, pay("a", "20.00")).free).toBe(true);
  endCall(r, m.agent, "a", "ok");
  expect(log(r).map((x) => [x.outcome, x.amount])).toEqual([["ok", "1.00"], ["ok", "20.00"]]);
});

test("N2: the tool asked and the person said no: blocked", () => {
  const r = folder(), m = mandate();
  checkCall(r, m, pay("a", "20.00")); hold(r, ["a"]); endCall(r, m.agent, "a", "blocked");
  expect(log(r).map((x) => x.outcome)).toEqual(["blocked"]);
});

test("N3: the same answer twice does not make the call free twice", () => {
  for (const own of [false, true]) {
    const r = folder(), m = mandate(), amount = own ? "20.00" : "40.00";
    checkCall(r, m, pay("a", amount)); if (own) hold(r, ["a"]);
    approveCall(r, "a", "person:anna@example.com");
    expect(checkCall(r, m, pay("a", amount)).free).toBe(true);
    approveCall(r, "a", "person:anna@example.com");
    hold(r, ["a"], new Date(Date.now() - 1000)); // a late message of the first pause
    expect(checkCall(r, m, pay("a", amount)).decision).toBe("deny");
    expect(log(r)[0]).toMatchObject({ outcome: "unknown", amount });
  }
});

test("N4: two checks before the start: no receipt of a first run", () => {
  const r = folder(), m = mandate();
  const prog = { callKey: "a", tool: "read_order", args: { js: "1" }, notStarted: true };
  checkCall(r, m, prog);
  expect(checkCall(r, m, prog).free).toBe(true);
  endCall(r, m.agent, "a", "ok");
  expect(log(r).map((x) => x.outcome)).toEqual(["ok"]);
});

test("R3, S1: the note does not count for a call with an amount. An approved program is checked twice and runs", () => {
  const r = folder(), m = mandate();
  checkCall(r, m, pay("a", "20.00"));
  expect(checkCall(r, m, { ...pay("a", "20.00"), notStarted: true }).free).toBe(false);
  expect(log(r).map((x) => [x.outcome, x.amount])).toEqual([["unknown", "20.00"]]);
  const read = { callKey: "b", tool: "read_order", args: {}, notStarted: true };
  checkCall(r, m, read); approveCall(r, "b", "person:anna@example.com"); checkCall(r, m, read);
  expect(checkCall(r, m, read)).toMatchObject({ free: true });
  endCall(r, m.agent, "b", "ok");
  expect(log(r).slice(1).map((x) => [x.outcome, x.approved_by])).toEqual([["ok", "person:anna@example.com"]]);
  expect(checkCall(r, m, read).decision).toBe("deny"); // it ended
});

test("R1: a sign-in after a day, with other calls in between: the same approval, one receipt", () => {
  for (const amount of ["20.00", "40.00"]) {
    const r = folder(), m = mandate();
    checkCall(r, m, pay("a", amount));
    if (amount === "40.00") { approveCall(r, "a", "person:anna@example.com"); checkCall(r, m, pay("a", amount)); }
    signIn(r, ["a"]); hours(25);
    checkCall(r, m, pay("b", "1.00")); endCall(r, m.agent, "b", "ok");
    expect(checkCall(r, m, pay("a", amount)).free).toBe(true);
    endCall(r, m.agent, "a", "unknown");
    expect(log(r).map((x) => [x.outcome, x.amount])).toEqual([["ok", "1.00"], ["unknown", amount]]);
    setSystemTime();
  }
});

test("R1: a sign-in after 31 days: the first start is unknown, and the old approval does not start the call again", () => {
  const r = folder(), m = mandate();
  checkCall(r, m, pay("a", "40.00")); approveCall(r, "a", "person:anna@example.com"); checkCall(r, m, pay("a", "40.00"));
  signIn(r, ["a"]); hours(31 * 24);
  checkCall(r, m, pay("b", "1.00")); endCall(r, m.agent, "b", "ok");
  hours(20 * 24);
  checkCall(r, m, pay("c", "1.00"));
  expect(checkCall(r, m, pay("a", "40.00")).decision).toBe("deny");
  expect(log(r).map((x) => x.outcome)).toEqual(["unknown", "ok"]);
});

test("R1: eve starts a call after an ask: what happens then counts", () => {
  const r = folder(), m = mandate();
  checkCall(r, m, pay("a", "40.00")); startCall(r, "a"); endCall(r, m.agent, "a", "unknown");
  expect(log(r)[0]).toMatchObject({ outcome: "unknown", amount: "40.00" });
});

test("R2: a call that eve held back during a pause did not run, with and without an approval", () => {
  for (const amount of ["20.00", "40.00"]) {
    const r = folder(), m = mandate();
    checkCall(r, m, pay("a", amount));
    if (amount === "40.00") { approveCall(r, "a", "person:anna@example.com"); checkCall(r, m, pay("a", amount)); }
    hold(r, ["a"]); hours(0.1);
    expect(checkCall(r, m, pay("a", amount)).free).toBe(true);
    expect(checkCall(r, m, pay("b", "1.00")).decision).toBe("allow");
    endCall(r, m.agent, "a", "ok");
    expect(log(r).map((x) => x.outcome)).toEqual(["ok"]);
    setSystemTime();
  }
});

test("R4: after the sign-in the call may not go on: the first start stays counted", () => {
  const r = folder(), m = mandate({ human_approval_over: undefined });
  checkCall(r, m, pay("a", "50.00")); signIn(r, ["a"]); stopAgent(r, "test");
  expect(checkCall(r, m, pay("a", "50.00")).decision).toBe("deny");
  resumeAgent(r);
  expect(log(r).map((x) => x.outcome)).toEqual(["unknown", "blocked"]);
  expect(checkCall(r, m, pay("b", "50.00")).decision).toBe("allow");
  expect(checkCall(r, m, pay("c", "50.00")).decision).toBe("deny");
});

test("R4: after the sign-in the mandate asks a person: a new call, and the first start counts", () => {
  const r = folder();
  checkCall(r, mandate(), pay("a", "20.00")); signIn(r, ["a"]);
  const strict = mandate({ human_approval_over: "10.00 USD" });
  expect(checkCall(r, strict, pay("a", "20.00"))).toMatchObject({ decision: "ask", free: false });
  expect(log(r).map((x) => x.outcome)).toEqual(["unknown"]);
  endCall(r, strict.agent, "a", "blocked"); // the person said no
  expect(log(r).map((x) => x.outcome)).toEqual(["unknown", "blocked"]);
});

test("R6: a late message about a sign-in does not excuse a crash of the second start", () => {
  const r = folder(), m = mandate();
  checkCall(r, m, pay("a", "20.00"));
  signIn(r, ["a"], new Date(Date.now() - 1000));
  expect(checkCall(r, m, pay("a", "20.00")).free).toBe(false);
});

test("N10: a person answers after 40 days: one receipt. Another call before that ends the wait after 30 days, not after one", () => {
  const r = folder(), m = mandate();
  checkCall(r, m, pay("a", "40.00")); hours(40 * 24);
  approveCall(r, "a", "person:anna@example.com");
  expect(checkCall(r, m, pay("a", "40.00")).free).toBe(true);
  endCall(r, m.agent, "a", "ok");
  expect(log(r).map((x) => x.outcome)).toEqual(["ok"]);
  setSystemTime();
  const r2 = folder();
  checkCall(r2, m, pay("a", "40.00")); hours(29 * 24);
  checkCall(r2, m, pay("b", "1.00")); endCall(r2, m.agent, "b", "ok");
  expect(log(r2).map((x) => x.outcome)).toEqual(["ok"]);
  hours(2 * 24); checkCall(r2, m, pay("c", "1.00"));
  expect(log(r2).map((x) => x.outcome)).toEqual(["ok", "blocked"]);
});
