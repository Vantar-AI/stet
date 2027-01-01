// The history rules on real folders (0.32): the decision, the reservation under the lock, the receipt, and the check of the log later.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, setSystemTime, test } from "bun:test";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Ajv2020 from "ajv/dist/2020";
import { actProblemsAll, checkAction, loadMandateBytes, recordAction, reserveSpend, type Decided } from "../src/act";
import { mandateFileSummary } from "../src/agentcert";
import { writePin } from "../src/anchor";
import { grantSubset } from "../src/delegation";
import { generateEd25519, privateKeyFromPem, sha } from "../src/keys";
import { planPayeeList, signPayeeList } from "../src/payeelist";
import { addPerson } from "../src/people";
import { ensureKeys, readReceipts, verifyLines, type Receipt } from "../src/receipts";
import { spendDir } from "../src/spend";

const ANNA = "person:anna@example.com";
const BOT = "agent:acme.example/bot";
const A = "DE89 3704 0044 0532 0130 00";
const B = "GB82 WEST 1234 5698 7654 32";
let root: string;
beforeEach(() => {
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-history-live-")));
  process.env.STET_STATE_DIR = join(tmp, "state");
  root = join(tmp, "f");
  mkdirSync(join(root, ".stet"), { recursive: true });
  ensureKeys(root);
});
afterEach(() => {
  setSystemTime();
  rmSync(join(root, ".."), { recursive: true, force: true });
});

const file = (history: unknown, more: object = {}) => {
  const f = join(root, "mandate.json");
  writeFileSync(f, JSON.stringify({ v: 1, type: "stet-mandate", agent: BOT, actions: ["payout", "send_email"], limits: [{ action: "payout", currency: "EUR", max_per_action: "500.00" }], history, signed_by: "person:cfo@acme.example", ...more }));
  return f;
};
const FIRST = [{ action: "payout", first_time_by: ["iban"] }];
const money = (iban: string, amount = "10.00") => ({ action: "payout", amount, currency: "EUR", args: { iban } });
type Call = { action: string; amount?: string; currency?: string; args?: Record<string, unknown> };
/** One whole call: check, reserve, run, record. */
function call(f: string, a: Call, o: { approve?: boolean; outcome?: "ok" | "error" | "unknown"; keep?: boolean } = {}): string {
  const args_sha256 = sha(JSON.stringify(a.args ?? {}));
  const d: Decided & { sum_keys?: Record<string, string> } = checkAction(root, { ...a, args_sha256 }, f);
  if (d.decision === "deny" || (d.decision === "ask" && !o.approve)) return `${d.decision} ${d.rule}`;
  const started_at = new Date().toISOString();
  const held = reserveSpend(root, [{ m: loadMandateBytes(f).doc }], { agent: BOT, action: a.action, amount: a.amount, currency: a.currency, decision: d.decision, started_at, by: "act check", args_sha256, sum_keys: d.sum_keys });
  if (held.why !== undefined) return `late ${held.rule}`;
  if (!o.keep) recordAction(root, { agent: BOT, action: a.action, amount: a.amount, currency: a.currency, args: JSON.stringify(a.args ?? {}), outcome: o.outcome ?? "ok", decision: d.decision, approvedBy: d.decision === "ask" ? ANNA : undefined, startedAt: started_at, mandateFile: f, reservation: held.id });
  return d.decision;
}
const log = () => readReceipts(root).map((x) => x.receipt);
const later = (f: string) => actProblemsAll(mandateFileSummary(readFileSync(f)), log()).map((p) => p.problem);
const open = () => readdirSync(spendDir(root)).filter((x) => x.endsWith(".json")).length;

test("the first payment to a payee waits for a person, each other one does not, also in another form of the number", () => {
  const f = file(FIRST);
  expect(call(f, money(A))).toBe("ask first_payment");
  expect(call(f, money(A, "0.01"))).toBe("ask first_payment"); // whatever the amount is
  expect(call(f, money(A), { approve: true, outcome: "error" })).toBe("ask");
  expect(call(f, money(A))).toBe("ask first_payment"); // it did not work, so nobody saw that the account is right
  expect(call(f, money(A), { approve: true })).toBe("ask");
  expect(call(f, money(A))).toBe("allow");
  expect(call(f, money("de89370400440532013000"))).toBe("allow");
  expect(call(f, money(B))).toBe("ask first_payment");
  expect(call(f, { ...money(A), args: {} })).toBe("deny no_arguments");
  expect(call(f, { ...money(A), args: undefined })).toBe("deny no_arguments");
  expect(call(f, { action: "send_email" })).toBe("allow"); // the rule is for payout only
  expect(later(f)).toEqual([]);
  expect(readFileSync(join(root, ".stet", "receipts", readdirSync(join(root, ".stet", "receipts"))[0]!), "utf8")).not.toMatch(/3704 ?0044/);
});

test("approval_days: an old approval does not count, a payment without a person does not make it longer, and the later check agrees", () => {
  const T = Date.parse("2027-03-01T10:00:00Z");
  const on = (day: number, minutes = 0) => setSystemTime(T + day * 86_400_000 + minutes * 60_000);
  const f = file([{ ...FIRST[0], approval_days: 30 }]);
  on(0);
  expect(call(f, money(A), { approve: true })).toBe("ask");
  on(29);
  expect(call(f, money(A))).toBe("allow");
  on(30, 1);
  const d = checkAction(root, { ...money(A), args_sha256: sha("x") }, f);
  expect([d.decision, d.rule, d.why]).toEqual(["ask", "first_payment", expect.stringContaining("older than 30 days")]);
  expect(call(f, money(A), { approve: true })).toBe("ask");
  on(60);
  expect(call(f, money(A))).toBe("allow");
  expect(later(f)).toEqual([]);
  // The same log under a shorter time: the payments on day 29 and 60 had no fresh approval.
  const short = actProblemsAll(mandateFileSummary(readFileSync(file([{ ...FIRST[0], approval_days: 28 }]))), log());
  expect(short.map((p) => [p.problem, p.detail])).toEqual([["unapproved", expect.stringContaining("more than 28 days before")], ["unapproved", expect.stringContaining("more than 28 days before")]]);
});

test("a payee on a signed list was approved already; a list for one of two names is not enough", () => {
  const k = generateEd25519();
  addPerson(root, ANNA, k.publicPem);
  writePin(root);
  signPayeeList(root, planPayeeList(root, "suppliers", { add: [{ value: A, state: "allow" }], expires: "2099-12-31" }), ANNA, privateKeyFromPem(k.privatePem));
  const rules = { payout: { iban: { payee_list: "suppliers", on_fail: "ask" }, name: { any: true, optional: true } } };
  const f = file(FIRST, { arg_rules: rules });
  expect(call(f, money(A))).toBe("allow");
  expect(call(f, money(B))).toBe("ask payee_not_listed");
  expect(later(f)).toEqual([]);
  // No payee, or several in one call: no answer to "the first payment to whom?", also when each is on the list.
  const opt = file(FIRST, { arg_rules: { payout: { iban: { payee_list: "suppliers", optional: true } } } });
  expect([call(opt, { ...money(A), args: {} }), call(opt, { ...money(A), args: { iban: [A, A] } })]).toEqual(["deny no_arguments", "deny no_arguments"]);
  const two = file([{ action: "payout", first_time_by: ["iban", "name"] }], { arg_rules: rules });
  expect(call(two, { ...money(A), args: { iban: A, name: "Supplier" } })).toBe("ask first_payment");
});

test("max_calls counts each call that went out, also failed and open ones, with and without an amount", () => {
  const f = file([{ action: "send_email", max_calls: 3, per_minutes: 60 }, { action: "payout", max_calls: 2, per_minutes: 60, on_over: "ask" }]);
  expect(call(f, { action: "send_email" })).toBe("allow");
  expect(call(f, { action: "send_email" }, { outcome: "error" })).toBe("allow");
  expect(open()).toBe(0);
  expect(call(f, { action: "send_email" }, { keep: true })).toBe("allow"); // no receipt: its process died
  expect(open()).toBe(1);
  expect(call(f, { action: "send_email" })).toBe("deny too_many_calls");
  expect([call(f, money(A)), call(f, money(B)), call(f, money(A))]).toEqual(["allow", "allow", "ask too_many_calls"]);
  expect(call(f, money(A), { approve: true })).toBe("ask");
  expect(later(f)).toEqual([]);
});

test("two calls that were checked at the same moment: the second one does not go out", () => {
  const f = file([{ action: "send_email", max_calls: 1, per_minutes: 1 }]);
  const m = loadMandateBytes(f).doc;
  const r = () => reserveSpend(root, [{ m }], { agent: BOT, action: "send_email", decision: "allow", started_at: new Date().toISOString(), by: "act check" });
  expect([checkAction(root, { action: "send_email" }, f).decision, checkAction(root, { action: "send_email" }, f).decision]).toEqual(["allow", "allow"]);
  expect([r().rule, r().rule]).toEqual([undefined, "too_many_calls"]);
});

test("a log that lost a line, or a file that cannot be read: deny", () => {
  const f = file([{ action: "send_email", max_calls: 9, per_minutes: 60 }]);
  for (let i = 0; i < 3; i++) call(f, { action: "send_email" });
  writeFileSync(join(spendDir(root), `${new Date().toISOString().slice(0, 10)}.00000000-0000-0000-0000-000000000000.json`), "{");
  expect(call(f, { action: "send_email" })).toBe("deny log_incomplete");
  rmSync(spendDir(root), { recursive: true });
  const day = join(root, ".stet", "receipts", readdirSync(join(root, ".stet", "receipts"))[0]!);
  writeFileSync(day, readFileSync(day, "utf8").split("\n").slice(1).join("\n"));
  expect(call(f, { action: "send_email" })).toBe("deny log_incomplete");
});

test("the check of the log later finds a first payment and a loop that nobody stopped", () => {
  const free = file(undefined);
  for (const iban of [A, A, B]) call(free, money(iban));
  // The calls ran under a mandate without the rules, so their receipts do not name the payee.
  const rule = file(FIRST);
  expect(later(rule)).toEqual(["args_unchecked", "args_unchecked", "args_unchecked"]);
  recordAction(root, { agent: BOT, ...money(A), args: JSON.stringify({ iban: A }), outcome: "ok", decision: "allow", mandateFile: rule });
  expect(later(rule).slice(3)).toEqual(["unapproved"]);
  expect(later(file([{ action: "payout", max_calls: 2, per_minutes: 60 }]))).toEqual(["over_limit", "over_limit"]);
  expect(later(file([{ action: "payout", max_calls: 3, per_minutes: 60, on_over: "ask" }]))).toEqual(["unapproved"]);
  // A part of the log does not say who was paid before it: a warning, not a problem.
  const warnings: string[] = [];
  expect(actProblemsAll(mandateFileSummary(readFileSync(file(FIRST))), log().slice(3), warnings)).toEqual([]);
  expect(warnings.join()).toContain("history_unchecked: 1 receipt pays");
  expect(actProblemsAll(mandateFileSummary(readFileSync(file([{ action: "payout", max_calls: 3, per_minutes: 60 }]))), log().slice(1), warnings)).toEqual([]);
  expect(warnings.join()).toContain("can be over max_calls");
});

test("a link may only tighten the rules, and the schema knows them", () => {
  const base = { actions: ["payout"] };
  const rate = (max_calls: number, more = {}) => ({ action: "payout", max_calls, per_minutes: 60, ...more });
  const sub = (child: unknown[] | undefined, parent: unknown[]) => grantSubset({ ...base, ...(child ? { history: child } : {}) }, { ...base, history: parent });
  expect([sub(FIRST, FIRST), sub([rate(5)], [rate(5)]), sub([rate(4)], [rate(5)]), sub([...FIRST, rate(5)], [rate(5, { on_over: "ask" })]), sub([{ action: "payout", first_time_by: ["iban", "name"] }], FIRST), sub([{ ...FIRST[0], approval_days: 30 }], FIRST), sub([{ ...FIRST[0], approval_days: 30 }], [{ ...FIRST[0], approval_days: 30 }])].map((r) => r.result === "ok" && r.narrowed)).toEqual([false, false, true, true, true, true, false]);
  for (const [c, p] of [[undefined, FIRST], [[rate(5)], FIRST], [[{ action: "payout", first_time_by: ["name"] }], FIRST], [FIRST, [{ ...FIRST[0], approval_days: 30 }]], [[{ ...FIRST[0], approval_days: 31 }], [{ ...FIRST[0], approval_days: 30 }]], [undefined, [rate(5)]], [[rate(6)], [rate(5)]], [[rate(5, { per_minutes: 59 })], [rate(5)]], [[rate(5, { on_over: "ask" })], [rate(5)]]] as const) expect([c, sub(c as unknown[] | undefined, p as unknown[]).result]).toEqual([c, "widened"]);
  // A list of payees takes the question away: only when the parent has the same list.
  const list = (l: string) => ({ arg_rules: { payout: { iban: { payee_list: l } } } });
  const g = (c: object, p: object) => grantSubset({ ...base, history: FIRST, ...c }, { ...base, history: FIRST, ...p }).result;
  expect([g(list("s"), {}), g(list("s"), { arg_rules: { payout: { iban: { any: true } } } }), g(list("s"), list("s"))]).toEqual(["widened", "widened", "ok"]);
  const ajv = new Ajv2020({ strict: false, logger: false }).compile(JSON.parse(readFileSync(join(import.meta.dir, "..", "schema", "mandate.v1.schema.json"), "utf8")));
  for (const [h, ok] of [[[...FIRST, rate(5)], true], [[], false], [[{ ...FIRST[0], max_calls: 3 }], false], [[rate(0)], false]] as const) {
    const f = file(h);
    expect([h, ajv(JSON.parse(readFileSync(f, "utf8")))]).toEqual([h, ok]);
    expect([h, (() => { try { loadMandateBytes(f); return true; } catch { return false; } })()]).toEqual([h, ok]);
  }
});

test("vectors: each log has the problems of the manifest", () => {
  const dir = join(import.meta.dir, "vectors", "receipts", "history");
  const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as { mandate: string; cases: { log: string; public_key: string; problems: Record<string, string> }[] };
  const sum = mandateFileSummary(readFileSync(join(dir, m.mandate)));
  expect(m.cases.length).toBe(readdirSync(dir).filter((f) => f.endsWith(".jsonl")).length);
  for (const c of m.cases) {
    const lines = readFileSync(join(dir, c.log), "utf8").split("\n").filter(Boolean);
    expect(verifyLines(lines, readFileSync(join(dir, c.public_key), "utf8")).ok).toBe(true);
    const rs = lines.map((l) => JSON.parse(l) as Receipt);
    expect([c.log, Object.fromEntries(actProblemsAll(sum, rs).map((p) => [rs.findIndex((r) => r.id === p.id) + 1, p.problem]))]).toEqual([c.log, c.problems]);
  }
});

test("mandate new writes both rules, and says when nobody can approve", () => {
  const run = (...a: string[]) => {
    const p = Bun.spawnSync(["bun", join(import.meta.dir, "..", "src", "main.ts"), "mandate", "new", join(root, a[0]!), "--agent", BOT, "--by", "person:cfo@acme.example", "--action", "payout,search", ...a.slice(1), "--json"], { cwd: root, env: { ...process.env, STET_DIR: root } });
    return JSON.parse(p.stdout.toString()) as { ok: boolean; warnings?: string[] };
  };
  const money = ["--amount-actions", "payout", "--max-per-action", "500.00", "--max-per-day", "900.00", "--currency", "EUR"];
  expect(run("a.json", ...money, "--first-time-by", "iban", "--max-calls", "20/60").warnings!.join()).toContain("first_time_by");
  expect(loadMandateBytes(join(root, "a.json")).doc.history).toEqual([{ action: "payout", first_time_by: ["iban"] }, { action: "payout", max_calls: 20, per_minutes: 60 }, { action: "search", max_calls: 20, per_minutes: 60 }]);
  for (const bad of [["--first-time-by", "iban"], ["--max-calls", "20"], ["--max-calls", "0/60"], ["--max-calls", "5/1441"], ["--approval-days", "30"], [...money, "--first-time-by", "iban", "--approval-days", "0"], [...money, "--first-time-by", "iban", "--approval-days", "4000"]]) expect([bad, run("b.json", ...bad).ok === true]).toEqual([bad, false]);
});

test("the later check counts the rules of a requester, when its certificate is there", () => {
  const PEER = "agent:peer.example/asker";
  const f = file(undefined, { on_behalf: "both", limits: undefined });
  for (let i = 0; i < 3; i++) recordAction(root, { agent: BOT, action: "payout", args: "{}", outcome: "ok", decision: "allow", onBehalfOf: PEER, mandateFile: f });
  const check = (history: unknown[], more: object = {}) => {
    const warnings: string[] = [];
    const summary = mandateFileSummary(readFileSync(file(history, { limits: undefined, ...more })))!;
    const p = actProblemsAll(mandateFileSummary(readFileSync(file(undefined, { on_behalf: "both", limits: undefined }))), log(), warnings, new Map([[PEER, { summary, receipt_key: "" }]]));
    return [p.map((x) => x.problem), warnings.join().includes("first payout was checked at call time only")];
  };
  expect(check([{ action: "payout", max_calls: 1, per_minutes: 60 }])).toEqual([["requester_not_allowed", "requester_not_allowed"], false]);
  expect(check([{ action: "payout", max_calls: 3, per_minutes: 60 }])).toEqual([[], false]);
  expect(check(FIRST)[0]).toHaveLength(3);
  expect(check(FIRST, { arg_rules: { payout: { iban: { payee_list: "suppliers" } } } })).toEqual([[], true]);
});

test("a requester renews its certificate: each call counts under the rules of its time", () => {
  const PEER = "agent:peer.example/asker";
  const own = mandateFileSummary(readFileSync(file(undefined, { on_behalf: "both", limits: undefined })));
  const at = (min: number) => new Date(Date.parse("2027-01-10T10:00:00Z") + min * 60_000).toISOString();
  const calls = (mins: number[]) => mins.map((m, i) => ({ v: 1, id: `r${i}`, ts: at(m), started_at: at(m), kind: "act", agent: BOT, action: "payout", decision: "allow", outcome: "ok", on_behalf_of: PEER, prev: i ? "x" : null, sig: "" })) as never as Parameters<typeof actProblemsAll>[1];
  const view = (max_calls: number, from: string) => ({ summary: mandateFileSummary(readFileSync(file([{ action: "payout", max_calls, per_minutes: 60 }], { limits: undefined })))!, receipt_key: "", from });
  const check = (was: number, then: number, mins: number[]) => actProblemsAll(own, calls(mins), [], new Map([[PEER, { ...view(then, at(0)), earlier: [view(was, at(-9999))] }]])).map((p) => `${p.id} ${p.problem}`);
  // One call under the old certificate, five under the new one.
  expect(check(2, 10, [-5, 1, 2, 3, 4, 5])).toEqual([]);
  expect(check(10, 2, [-5, 1, 2, 3, 4, 5])).toEqual(["r2", "r3", "r4", "r5"].map((x) => `${x} requester_not_allowed`));
});

test("max_calls with on_over ask: an approved call that ran at the same time takes no place of an allowed one", () => {
  const own = mandateFileSummary(readFileSync(file([{ action: "payout", max_calls: 1, per_minutes: 60, on_over: "ask" }], { limits: undefined })));
  const at = (s: number) => new Date(Date.parse("2027-01-10T10:00:00Z") + s * 1000).toISOString();
  const r = (id: string, from: number, to: number, decision: string) => ({ v: 1, id, ts: at(to), started_at: at(from), kind: "act", agent: BOT, action: "payout", decision, outcome: "ok", prev: null, sig: "", ...(decision === "ask" ? { approved_by: ANNA } : {}) });
  const check = (...rs: object[]) => actProblemsAll(own, rs as never).map((p) => `${p.id} ${p.problem}`);
  expect(check(r("a", 0, 5, "ask"), r("b", 1, 9, "allow"))).toEqual([]);
  // One that had ended, one that began long before, or a second allowed one, does take the place.
  expect(check(r("a", 0, 3000, "ask"), r("b", 1800, 3100, "allow"))).toEqual(["b unapproved"]);
  expect(check(r("a", 0, 1, "ask"), r("b", 2, 9, "allow"))).toEqual(["b unapproved"]);
  expect(check(r("a", 0, 5, "allow"), r("b", 1, 9, "allow"))).toEqual(["b unapproved"]);
});

test("a record that does not name the payee says so", () => {
  const f = file(FIRST);
  const r = Bun.spawnSync(["bun", join(import.meta.dir, "..", "src", "main.ts"), "act", "record", "--action", "payout", "--agent", BOT, "--amount", "1.00", "--currency", "EUR", "--decision", "ask", "--approved-by", ANNA, "--outcome", "ok", "--args-sha256", "a".repeat(64), "--mandate", f, "--root", root, "--json"], { cwd: root, env: { ...process.env } });
  expect(r.stdout.toString() + r.stderr.toString()).toContain('its "iban" (first_time_by), so the next payout to this payee waits for a person again');
});

test("once_by: two calls without money at the same time did not know of each other", () => {
  const own = mandateFileSummary(readFileSync(file(undefined, { limits: [{ action: "payout", currency: "EUR", max_per_action: "500.00", once_by: ["iban"] }] })));
  const at = (s: number) => new Date(Date.parse("2027-01-10T10:00:00Z") + s * 1000).toISOString();
  const r = (id: string, from: number, to: number, amount: string) => ({ v: 1, id, ts: at(to), started_at: at(from), kind: "act", agent: BOT, action: "payout", amount, currency: "EUR", decision: "allow", outcome: "ok", prev: null, sig: "", sum_keys: { '["iban"]': `hmac-sha256:${"a".repeat(64)}` } });
  const check = (...rs: object[]) => actProblemsAll(own, rs as never).map((p) => `${p.id} ${p.problem}`);
  expect(check(r("a", 0, 5, "0.00"), r("b", 1, 9, "0.00"))).toEqual([]);
  expect(check(r("a", 0, 5, "0.00"), r("b", 6, 9, "0.00"))).toEqual(["b unapproved"]);
  expect(check(r("a", 0, 5, "1.00"), r("b", 1, 9, "1.00"))).toEqual(["b unapproved"]);
  // Under max_calls each call is reserved, also one without money: then the second one knew of it.
  const rated = mandateFileSummary(readFileSync(file([{ action: "payout", max_calls: 9, per_minutes: 60 }], { limits: [{ action: "payout", currency: "EUR", max_per_action: "500.00", once_by: ["iban"] }] })));
  expect(actProblemsAll(rated, [r("a", 0, 5, "0.00"), r("b", 1, 9, "10.00")] as never).map((p) => `${p.id} ${p.problem}`)).toEqual(["b unapproved"]);
});
