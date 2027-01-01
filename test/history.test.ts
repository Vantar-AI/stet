// history.ts counts what is given to it: no file, no clock. The sums themselves are tested with a folder in spend.test.ts,
// payments-together.test.ts and pay-once.test.ts.
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { historyFacts, historyNeeds, onceName, type History } from "../src/history";
import type { MandateDoc } from "../src/act";
import type { Receipt } from "../src/receipts";

const NOW = Date.parse("2026-12-01T12:00:00Z");
const key = (c: string) => `hmac-sha256:${c.repeat(64)}`;
const pay = (amount: string, more: Partial<Receipt> = {}): Receipt => ({ v: 1, id: "rcp_1", ts: "2026-12-01T10:00:00.000Z", kind: "act", agent: "agent:a.example/b", facts: [], prev: null, sig: "", action: "payout", amount, currency: "EUR", outcome: "ok", decision: "allow", ...more }) as Receipt;
const h = (receipts: Receipt[], more: Partial<History> = {}): History => ({ receipts, day: "2026-12-01", now: NOW, open: { open: [] }, ended: { open: [] }, ...more });
const mandate = (limit: object) => ({ limits: [{ action: "payout", currency: "EUR", ...limit }] }) as unknown as MandateDoc;
const call = { action: "payout", amount: "1", currency: "EUR" };

test("the same log gives another sum for another day, without a change of the clock", () => {
  const log = [pay("10"), pay("5", { ts: "2026-11-30T10:00:00.000Z" })];
  const m = mandate({ max_per_day: "100" });
  expect(historyFacts(h(log), m, call).spent).toBe("10");
  expect(historyFacts(h(log, { day: "2026-11-30" }), m, call).spent).toBe("5");
});

test("a caller that did not load the open calls gets no sum it could trust", () => {
  const day = mandate({ max_per_day: "100" });
  expect(historyNeeds(day, call)).toEqual({ open: true, ended: false, args: false, money: true });
  expect(historyFacts(h([pay("10")], { open: undefined }), day, call).unread).toBe("the calls with no receipt were not read");
  const once = mandate({ once_by: ["invoice"] });
  expect(historyNeeds(once, call)).toEqual({ open: true, ended: true, args: true, money: true });
  expect(historyFacts(h([], { ended: undefined }), once, call).unread).toBe("the calls with no receipt were not read");
  expect(historyNeeds(mandate({ max_per_action: "5" }), call).open).toBe(false);
  expect(historyFacts(h([pay("10")], { open: undefined }), mandate({ max_per_action: "5" }), call)).toEqual({ spent: "10" });
});

test("once_by uses the given time: a payment that does not say its invoice asks for 24 hours", () => {
  const m = mandate({ once_by: ["invoice"] });
  const c = { ...call, sum_keys: { [onceName(["invoice"])]: key("a") } };
  const log = [pay("10")];
  expect(historyFacts(h(log), m, c).once?.why).toContain("does not say its");
  expect(historyFacts(h(log, { now: NOW + 24 * 3600_000 }), m, c).once).toEqual({});
  const same = [pay("10", { sum_keys: { [onceName(["invoice"])]: key("a") } })];
  expect(historyFacts(h(same, { now: NOW + 90 * 24 * 3600_000 }), m, c).once?.why).toContain("was made already");
});

test("the file reads no file and no clock", () => {
  const src = readFileSync(join(import.meta.dir, "../src/history.ts"), "utf8").replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
  expect(src).not.toMatch(/node:fs|Date\.now|new Date\(\)|\btoday\(|process\./);
});
