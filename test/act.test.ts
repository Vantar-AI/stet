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

test("check sums today's ok receipts for the daily limit; record hashes args and never stores them", () => {
  const mandate = join(tmp, "mandate.json");
  const rec = (amount: string, outcome: "ok" | "error" = "ok") => recordAction(tmp, { action: "issue_refund", agent: "agent:acme.com/bot", amount, currency: "USD", outcome, decision: "allow", args: `{"order":"A-1","amount":${amount}}` });
  // receipts are dated now: pin today to the real date for the sum
  process.env.STET_TODAY = new Date().toISOString().slice(0, 10);
  rec("90.00");
  rec("90.00");
  rec("200.00", "error"); // failed calls do not count
  expect(checkAction(tmp, { action: "issue_refund", amount: "90.00", currency: "USD" }, mandate)).toMatchObject({ decision: "allow", spent_today: "180.00" });
  rec("90.00");
  rec("90.00");
  expect(checkAction(tmp, { action: "issue_refund", amount: "90.00", currency: "USD" }, mandate).decision).toBe("deny");
  const line = readReceipts(tmp)[0]!.line;
  expect(line).toContain('"args_sha256"');
  expect(line).not.toContain("A-1");
  expect(() => recordAction(tmp, { action: "issue_refund", agent: "agent:x", amount: "150.00", currency: "USD", outcome: "ok", decision: "ask" })).toThrow("approved-by");
  expect(() => recordAction(tmp, { action: "x", agent: "agent:x", amount: "1.00", outcome: "ok", decision: "allow" })).toThrow("go together");
});

test("verify flags act receipts outside the mandate, over the limit, or unapproved", () => {
  const req = buildRequest(tmp, { id: "agent:acme.com/bot", operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  const cert = selfDeclare(tmp, req, { issued: "2026-12-01T00:00:00Z" });
  const base = { agent: "agent:acme.com/bot", outcome: "ok" as const };
  recordAction(tmp, { ...base, action: "answer", decision: "allow" });
  recordAction(tmp, { ...base, action: "delete_account", decision: "allow" });
  recordAction(tmp, { ...base, action: "issue_refund", amount: "900.00", currency: "USD", decision: "allow" });
  recordAction(tmp, { ...base, action: "issue_refund", amount: "50.00", currency: "USD", decision: "deny" });
  recordAction(tmp, { ...base, action: "issue_refund", amount: "150.00", currency: "USD", decision: "ask", approvedBy: "person:jane@acme.com" });
  recordAction(tmp, { ...base, action: "issue_refund", amount: "50.00", currency: "USD", decision: "deny", outcome: "blocked" });
  recordAction(tmp, { ...base, action: "delete_account", decision: "deny", outcome: "blocked" });
  const r = checkReceipts(cert, readReceipts(tmp).map((x) => x.line));
  expect(r.problems.map((p) => p.problem).sort()).toEqual(["action_outside_mandate", "over_limit", "unapproved"]);
});
