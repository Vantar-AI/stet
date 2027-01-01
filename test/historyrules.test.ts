// The mandate's history rules (0.32): the strict reader, and what the log says. No file, no clock.
import { expect, test } from "bun:test";
import { callsInWindow, firstName, firstTimeRule, historyProblems, knownPayee, rateRules, type HistoryRule } from "../src/historyrules";
import type { Receipt } from "../src/receipts";

const key = (c: string) => `hmac-sha256:${c.repeat(64)}`;
const FIRST = { action: "payout", first_time_by: ["iban"] };
const RATE = { action: "payout", max_calls: 3, per_minutes: 60 };
const NOW = Date.parse("2027-01-10T12:00:00Z");
const at = (minutes: number) => new Date(NOW - minutes * 60_000).toISOString();
const r = (x: Partial<Receipt>): Receipt => ({ v: 1, kind: "act", action: "payout", outcome: "ok", decision: "ask", approved_by: "person:anna@example.com", ts: at(5), sum_keys: { [PAYEE]: key("a") }, ...x }) as Receipt;

test("the reader takes both kinds and refuses every doubt", () => {
  expect(historyProblems([FIRST, RATE, { ...RATE, per_minutes: 1440, on_over: "ask" }], "history", ["payout"])).toEqual([]);
  const bad: [unknown, string][] = [
    [{}, "must be a list"], [[], "must be a list"], [[null], "must be an object"], [[{ first_time_by: ["iban"] }], "action must be"],
    [[{ action: "payout" }], "needs first_time_by or max_calls"], [[{ ...FIRST, ...RATE }], "not both"],
    [[{ ...FIRST, on_over: "ask" }], "unknown field"], [[{ ...RATE, max_call: 1 }], "unknown field"],
    [[FIRST, { ...FIRST, first_time_by: ["bic"] }], "a second rule"], [[RATE, { ...RATE, max_calls: 9 }], "a second rule"],
    [[{ ...FIRST, action: "pay" }], "is not in actions"],
    ...[[], "iban", ["iban", "iban"], [""], ["[x"], [1], Array(9).fill(0).map((_, i) => `a${i}`), ["x".repeat(129)]].map((v): [unknown, string] => [[{ ...FIRST, first_time_by: v }], "first_time_by must be"]),
    ...[0, -1, 1.5, "3", 100_001, null].map((v): [unknown, string] => [[{ ...RATE, max_calls: v }], "max_calls must be"]),
    ...[0, 1441, 0.5, "60", undefined].map((v): [unknown, string] => [[{ ...RATE, per_minutes: v }], "per_minutes must be"]),
    [[{ ...RATE, on_over: "allow" }], "on_over must be"],
  ];
  for (const [v, why] of bad) expect([JSON.stringify(v), historyProblems(v, "history", ["payout"]).some((p) => p.includes(why))]).toEqual([JSON.stringify(v), true]);
  const rules = [FIRST, RATE, { ...RATE, action: "other" }] as HistoryRule[];
  expect([firstTimeRule(rules, "payout"), firstTimeRule(rules, "other"), rateRules(rules, "payout").length]).toEqual([FIRST, undefined, 1]);
});

const PAYEE = firstName(["iban"]);
const AT = { began: NOW, now: NOW };
test("a payee is known only after an ok call that a person approved", () => {
  const call = { sum_keys: { [PAYEE]: key("a") } };
  const known = (x: Partial<Receipt>, requester?: string) => knownPayee([r(x)], FIRST, call, { counts: () => true, requester, at: AT });
  expect(known({})).toBe(true);
  for (const x of [{ outcome: "unknown" }, { outcome: "error" }, { outcome: "blocked" }, { decision: "allow" }, { approved_by: undefined }, { action: "other" }, { kind: "read" }, { sum_keys: { [PAYEE]: key("b") } }, { sum_keys: undefined }] as Partial<Receipt>[]) expect([x, known(x)]).toEqual([x, false]);
  // The person here is not one of the requester's.
  expect([known({}, "agent:b.example/x"), known({ on_behalf_of: "agent:b.example/x" }, "agent:b.example/x")]).toEqual([false, false]);
  expect(knownPayee([r({})], FIRST, {}, { counts: () => true, at: AT })).toBeUndefined();
  // Who signed it, and who approved: only the caller can say (act.ts approvedHere).
  expect(knownPayee([r({})], FIRST, call, { counts: () => false, at: AT })).toBe(false);
});

test("an approval counts for approval_days, from the payment to the start of the next call", () => {
  const call = { sum_keys: { [PAYEE]: key("a") } };
  const DAY = 86_400_000;
  const old = (ms: number, x: Partial<Receipt> = {}, began = NOW) => knownPayee([r({ ts: new Date(NOW - ms).toISOString(), ...x })], { ...FIRST, approval_days: 30 }, call, { counts: () => true, at: { began, now: NOW } });
  expect([old(0), old(30 * DAY), old(30 * DAY + 1), old(31 * DAY, {}, NOW - DAY)]).toEqual([true, true, false, true]);
  expect([old(-1), old(0, { ts: "yesterday" })]).toEqual([false, false]); // later than the clock, or no time at all
  expect(historyProblems([{ ...FIRST, approval_days: 3650 }], "history")).toEqual([]);
  for (const v of [0, 3651, 1.5, "30", null, -1]) expect([v, historyProblems([{ ...FIRST, approval_days: v }], "history").length]).toEqual([v, 1]);
  expect(historyProblems([{ ...RATE, approval_days: 30 }], "history").join()).toContain("unknown field");
});

test("the window slides, a failed call counts, a stopped one does not, and an odd time is now", () => {
  const n = (log: Partial<Receipt>[], open: string[] = [], requester?: string) => callsInWindow(log.map(r), open.map((started_at) => ({ r: { action: "payout", started_at } })), RATE, NOW, requester);
  expect(n([{ ts: at(0) }, { ts: at(59) }, { ts: at(60) }, { ts: at(61) }])).toBe(2);
  expect(n([{ outcome: "ok" }, { outcome: "error" }, { outcome: "unknown" }, { outcome: "blocked" }, { action: "other" }, { kind: "read" }])).toBe(3);
  expect(n([{ ts: "yesterday" }, { ts: at(-10) }, { started_at: at(90) }])).toBe(2); // it went out 90 minutes ago
  expect(n([{}], [at(1), at(70), "odd"])).toBe(3);
  expect(n([{}, { on_behalf_of: "agent:b.example/x" }], [at(1)], "agent:b.example/x")).toBe(1);
});
