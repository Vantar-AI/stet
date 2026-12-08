import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkAction, decide, recordAction } from "../src/act";
import { buildRequest, checkReceipts, selfDeclare } from "../src/agentcert";
import { readReceipts } from "../src/receipts";

const M = { actions: ["answer", "issue_refund"], limits: [{ action: "issue_refund", max_per_action: "250.00", max_per_day: "400.00", currency: "USD" }], human_approval_over: "100.00 USD", expires: "2027-12-01" };
let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-act-"));
  process.env.STET_TEST = "1";
  process.env.STET_TODAY = "2026-12-07";
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.com/bot", signed_by: "person:a@acme.com", ...M }));
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_TODAY;
});

test("decide: the six rules", () => {
  const d = (a: Parameters<typeof decide>[1], spent = "0", on = "2026-12-07") => decide(M, a, on, spent).decision;
  expect(d({ action: "answer" })).toBe("allow");
  expect(d({ action: "delete_account" })).toBe("deny");
  expect(d({ action: "answer" }, "0", "2028-01-01")).toBe("deny");
  expect(d({ action: "issue_refund" })).toBe("deny"); // no amount under a limit
  expect(d({ action: "issue_refund", amount: "50.00", currency: "EUR" })).toBe("deny");
  expect(d({ action: "issue_refund", amount: "250.01", currency: "USD" })).toBe("deny");
  expect(d({ action: "issue_refund", amount: "50.00", currency: "USD" })).toBe("allow");
  expect(d({ action: "issue_refund", amount: "150.00", currency: "USD" })).toBe("ask");
  expect(d({ action: "issue_refund", amount: "50.00", currency: "USD" }, "360.00")).toBe("deny"); // daily
  expect(d({ action: "issue_refund", amount: "1e3", currency: "USD" })).toBe("deny");
});

test("check sums today's ok and error receipts for the daily limit (blocked does not count); record hashes args", () => {
  const mandate = join(tmp, "mandate.json");
  const rec = (amount: string, outcome: "ok" | "error" = "ok") => recordAction(tmp, { action: "issue_refund", agent: "agent:acme.com/bot", amount, currency: "USD", outcome, decision: "allow", args: `{"order":"A-1","amount":${amount}}` });
  // receipts are dated now: pin today to the real date for the sum
  process.env.STET_TODAY = new Date().toISOString().slice(0, 10);
  rec("90.00");
  rec("90.00");
  rec("50.00", "blocked" as "ok"); // a blocked call did not run: not counted
  expect(checkAction(tmp, { action: "issue_refund", amount: "90.00", currency: "USD" }, mandate)).toMatchObject({ decision: "allow", spent_today: "180.00" });
  rec("90.00", "error"); // a failed call may have run: counted (fail safe, 0.13)
  expect(checkAction(tmp, { action: "issue_refund", amount: "90.00", currency: "USD" }, mandate)).toMatchObject({ decision: "allow", spent_today: "270.00" });
  rec("90.00");
  expect(checkAction(tmp, { action: "issue_refund", amount: "90.00", currency: "USD" }, mandate).decision).toBe("deny");
  const line = readReceipts(tmp)[0]!.line;
  expect(line).toContain('"args_sha256"');
  expect(line).not.toContain("A-1");
  expect(() => recordAction(tmp, { action: "x", agent: "agent:x", amount: "1.00", outcome: "ok", decision: "allow" })).toThrow("go together");
});

test("verify flags act receipts outside the mandate, over the limit, or unapproved", () => {
  const req = buildRequest(tmp, { id: "agent:acme.com/bot", operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  const cert = selfDeclare(tmp, req, { issued: "2026-12-01T00:00:00Z" });
  const base = { agent: "agent:acme.com/bot", outcome: "ok" as const };
  const ids: Record<string, string> = {};
  const r = (name: string, x: Omit<Parameters<typeof recordAction>[1], "agent" | "outcome"> & { outcome?: "ok" | "error" | "blocked" }) => (ids[name] = recordAction(tmp, { ...base, ...x }).id);
  r("answer", { action: "answer", decision: "allow" });
  r("outside", { action: "delete_account", decision: "allow" });
  r("small", { action: "issue_refund", amount: "50.00", currency: "USD", decision: "allow" });
  r("approved", { action: "issue_refund", amount: "150.00", currency: "USD", decision: "ask", approvedBy: "person:jane@acme.com" });
  r("over_approval", { action: "issue_refund", amount: "120.00", currency: "USD", decision: "allow" });
  r("ran_after_deny", { action: "issue_refund", amount: "10.00", currency: "USD", decision: "deny", outcome: "error" });
  r("blocked", { action: "issue_refund", amount: "900.00", currency: "USD", decision: "deny", outcome: "blocked" });
  r("blocked_outside", { action: "delete_account", decision: "deny", outcome: "blocked" });
  r("daily", { action: "issue_refund", amount: "90.00", currency: "USD", decision: "allow" }); // 50+150+120+90 = 410 > 400
  const got = checkReceipts(cert, readReceipts(tmp).map((x) => x.line)).problems;
  const by = (name: string) => got.filter((p) => p.id === ids[name]).map((p) => p.problem).sort();
  expect(by("answer")).toEqual([]);
  expect(by("outside")).toEqual(["action_outside_mandate"]);
  expect(by("small")).toEqual([]);
  expect(by("approved")).toEqual([]);
  expect(by("over_approval")).toEqual(["unapproved"]);
  expect(by("ran_after_deny")).toEqual(["unapproved"]);
  expect(by("blocked")).toEqual([]);
  expect(by("blocked_outside")).toEqual([]);
  expect(by("daily")).toEqual(["over_limit"]);
});

test("G-005: human_approval_over that cannot be compared asks; one that does not parse denies", () => {
  const m = { actions: ["pay"], limits: [{ action: "pay", max_per_action: "10000.00", currency: "EUR" }], human_approval_over: "500.00 USD" };
  expect(decide(m, { action: "pay", amount: "9000.00", currency: "EUR" }).decision).toBe("ask");
  expect(decide({ actions: ["pay"], human_approval_over: "500.00 USD" }, { action: "pay", amount: "10.00" }).decision).toBe("ask");
  expect(decide({ actions: ["pay"], human_approval_over: "1,000 USD" }, { action: "pay", amount: "10.00", currency: "USD" }).decision).toBe("deny");
  expect(decide({ actions: ["pay"], human_approval_over: "500.00 USD" }, { action: "pay", amount: "10.00", currency: "USD" }).decision).toBe("allow");
});

test("G-006: malformed act receipts are bad_act", () => {
  const req = buildRequest(tmp, { id: "agent:acme.com/bot", operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  const cert = selfDeclare(tmp, req, { issued: "2026-12-01T00:00:00Z" });
  const { writeReceipt } = require("../src/receipts");
  writeReceipt(tmp, { kind: "act", agent: "agent:acme.com/bot", tool: "x", facts: [], action: "answer", outcome: "ok" });
  writeReceipt(tmp, { kind: "act", agent: "agent:acme.com/bot", tool: "x", facts: [], action: "issue_refund", outcome: "ok", decision: "allow", amount: "1e9", currency: "USD" });
  const p = checkReceipts(cert, readReceipts(tmp).map((x) => x.line)).problems.map((x) => x.problem).sort();
  expect(p).toEqual(["bad_act", "bad_act", "over_limit"]);
});
