// Group 4, part F: an amount that is left out (F106), amount_actions (opt-in), and a threshold that cannot be read (F71).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Ajv2020 from "ajv/dist/2020";
import { actProblemsAll, decide, loadMandate } from "../src/act";
import { buildRequest, selfDeclare, type MandateSummary } from "../src/agentcert";
import { grantProblems } from "../src/delegation";
import { Gateway } from "../src/gateway";
import { mandatePartProblems } from "../src/mandate";
import type { Receipt } from "../src/receipts";
import { summaryAsMandate } from "../src/act";

const AGENT = "agent:acme.com/bot";
const mandate = (o: object = {}) => ({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer", "refund"], human_approval_over: "100 USD", signed_by: "person:jane@acme.com", ...o });
let tmp: string;
beforeEach(() => {
  process.env.STET_TEST = "1";
  tmp = mkdtempSync(join(tmpdir(), "stet-amount-"));
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));
const file = (o: object = {}) => {
  writeFileSync(join(tmp, "m.json"), JSON.stringify(mandate(o)));
  return join(tmp, "m.json");
};
const load = (o: object = {}) => loadMandate(file(o)).doc;
const request = (o: object = {}, warnings: string[] = []) => buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: file(o), warnings });
const usd = (amount: string) => ({ amount, currency: "USD" });

test("F106: without an amount the check says that the threshold was not compared", () => {
  const d = decide(load(), { action: "refund" });
  expect(d.decision).toBe("allow"); // an honest answer has no amount either
  expect(d.why).toContain("no amount was given, so human_approval_over (100 USD) was not compared");
  expect(decide(load(), { action: "refund", ...usd("5") }).why).toBe("inside the mandate");
  expect(decide(load({ human_approval_over: undefined }), { action: "refund" }).why).toBe("inside the mandate");
});

test("F106: agent init and the gateway name the actions that nobody declared", async () => {
  const at = async (o: object) => {
    const w: string[] = [];
    const cert = selfDeclare(tmp, request(o, w));
    writeFileSync(join(tmp, "cert.json"), JSON.stringify(cert));
    const lines: string[] = [];
    await Gateway.open({ root: tmp, mandateFile: join(tmp, "m.json"), cert: join(tmp, "cert.json"), log: (l) => lines.push(l) });
    return [w, lines].map((x) => x.filter((l) => l.includes("amount_actions")));
  };
  for (const x of await at({})) expect(x).toEqual([expect.stringContaining("answer, refund")]);
  for (const x of await at({ limits: [{ action: "refund", max_per_day: "5", currency: "USD" }] })) expect(x).toEqual([expect.not.stringContaining("refund")]);
  for (const x of await at({ amount_actions: ["refund"] })) expect(x).toEqual([]);
  for (const x of await at({ human_approval_over: undefined })) expect(x).toEqual([]);
});

test("amount_actions: no amount, no call; also for a requester and in verify", () => {
  const m = load({ amount_actions: ["refund"] });
  expect(decide(m, { action: "refund" })).toMatchObject({ decision: "deny", why: expect.stringContaining("moves money") });
  expect(decide(m, { action: "refund", ...usd("5") }).decision).toBe("allow");
  expect(decide(m, { action: "refund", ...usd("500") }).decision).toBe("ask");
  expect(decide(m, { action: "answer" }).decision).toBe("allow");
  const summary = request({ amount_actions: ["refund"] }).mandate.summary!;
  expect(summary.amount_actions).toEqual(["refund"]);
  expect(decide(summaryAsMandate(summary), { action: "refund" }, undefined, "0", true).decision).toBe("deny");
  const r = (o: object) => ({ id: "00000000-0000-4000-8000-000000000001", ts: "2026-12-01T10:00:00.000Z", kind: "act", agent: AGENT, tool: "refund", action: "refund", facts: [], outcome: "ok", decision: "allow", ...o }) as unknown as Receipt;
  expect(actProblemsAll(summary, [r({})])).toMatchObject([{ problem: "over_limit", detail: expect.stringContaining("amount_actions") }]);
  expect(actProblemsAll(summary, [r(usd("5"))])).toEqual([]);
  expect(actProblemsAll(summary, [r({ outcome: "blocked", decision: "deny" })])).toEqual([]);
});

test("amount_actions: strict form, not in a mandate that does not set it, schemas, no sub-mandate can name it", () => {
  for (const bad of ["refund", [], ["refund", "refund"], [1], [""], null]) expect(() => load({ amount_actions: bad })).toThrow("amount_actions");
  expect(() => load({ amount_actions: ["reufnd"] })).toThrow("is not in actions");
  expect(() => load({ amount_actions: ["refund"], tool_map: { rf: { action: "refund" } } })).toThrow("amount_arg");
  const plain = request().mandate;
  expect(Object.keys(plain.summary!)).not.toContain("amount_actions");
  expect(request({ tool_map: { rf: { action: "refund", amount_arg: "a", currency_arg: "c" } } }).mandate.summary).toEqual(plain.summary); // derived from tool_map: not written
  const part = (amount_actions: unknown) => mandatePartProblems({ summary: { actions: ["refund"], amount_actions } }, { hidden: false, mode: "verify" });
  expect(part(["refund"])).toEqual([]);
  expect(part("refund")).toEqual([expect.stringContaining("mandate.summary.amount_actions")]);
  const ok = (n: string, doc: unknown) => new Ajv2020({ strict: false }).compile(JSON.parse(readFileSync(join(import.meta.dir, "..", "schema", n), "utf8")))(doc);
  expect(ok("mandate.v1.schema.json", mandate({ amount_actions: ["refund"] }))).toBe(true);
  expect(ok("mandate.v1.schema.json", mandate({ amount_actions: [] }))).toBe(false);
  expect(ok("agent-cert.v1.schema.json", selfDeclare(tmp, request({ amount_actions: ["refund"] })))).toBe(true);
  expect(grantProblems({ actions: ["refund"], amount_actions: ["refund"] }).join()).toContain("stays with the root mandate");
});

test("F71: a threshold that cannot be read is a problem of each allow, not a rule that is off", () => {
  const r = { id: "00000000-0000-4000-8000-000000000001", ts: "2026-12-01T10:00:00.000Z", kind: "act", agent: AGENT, tool: "refund", action: "refund", facts: [], outcome: "ok", decision: "allow", ...usd("5") } as unknown as Receipt;
  const s = (human_approval_over: unknown) => ({ actions: ["refund"], human_approval_over }) as MandateSummary;
  expect(actProblemsAll(s("100 USD"), [r])).toEqual([]);
  for (const bad of ["100", "", 100, null]) expect(actProblemsAll(s(bad), [r])).toMatchObject([{ problem: "unapproved", detail: expect.stringContaining("human_approval_over") }]);
});
