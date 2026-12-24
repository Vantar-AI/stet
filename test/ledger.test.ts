// Payments against receipts (AUDITORS.md): the comparison must not hide a payment, and must not guess.
import { expect, test } from "bun:test";
import type { ActRow } from "../src/audit";
import { compareLedger, parseCsv, parseMap, readAmount, readArgs, readDate, readLedger, readPayments } from "../src/ledger";
import { sha } from "../src/keys";
import { canonical } from "../src/keys";

const act = (id: string, ts: string, amount: string, o: Partial<ActRow> = {}): ActRow => ({ index: Number(id), id, ts: `${ts}T10:00:00.000Z`, agent: "agent:a.example/b", action: "payment.send", amount, currency: "EUR", decision: "allow", outcome: "ok", on_behalf_request: false, signed_by: "gateway", line_sha256: "", problems: [], ...o });
const pay = (row: number, date: string, amount: string, ref?: string) => ({ row, date, amount, currency: "EUR", ...(ref ? { ref } : {}) });
const run = (p: ReturnType<typeof pay>[], a: ActRow[], o = {}) => compareLedger(p, a, { from: "2026-12-01", to: "2026-12-31", fileSha256: "f".repeat(64), ...o });

test("each payment finds its one receipt; a payment without one is named", () => {
  const r = run([pay(2, "2026-12-02", "100"), pay(3, "2026-12-05", "9900")], [act("1", "2026-12-01", "100.00")]);
  expect(r.matched).toHaveLength(1);
  expect(r.no_receipt.map((p) => p.row)).toEqual([3]);
  expect(r.payments).toBe(2);
});

test("the first day of the period hides nothing, and a receipt of the day before is found", () => {
  expect(run([pay(2, "2026-12-01", "9900")], []).no_receipt).toHaveLength(1);
  const r = run([pay(2, "2026-12-01", "10")], [act("1", "2026-11-30", "10")]);
  expect([r.matched.length, r.no_receipt.length, r.receipts]).toEqual([1, 0, 0]);
});

test("two equal payments and one receipt: one of them has no receipt, for sure", () => {
  const r = run([pay(2, "2026-12-02", "50"), pay(3, "2026-12-02", "50")], [act("1", "2026-12-02", "50")]);
  expect(r.no_receipt).toHaveLength(1);
  expect(r.not_clear[0]!.why.en).toContain("at least 1 payment has no receipt");
});

test("amount, currency and day decide: another currency, a payment too late, a payment before its receipt", () => {
  expect(run([{ ...pay(2, "2026-12-02", "50"), currency: "USD" }], [act("1", "2026-12-02", "50")]).no_receipt).toHaveLength(1);
  expect(run([pay(2, "2026-12-09", "50")], [act("1", "2026-12-02", "50")]).no_receipt).toHaveLength(1);
  expect(run([pay(2, "2026-12-02", "50")], [act("1", "2026-12-05", "50")]).no_receipt).toHaveLength(1);
});

test("a failed call with a payment, a drill and a line without a signature do not make a clean match", () => {
  expect(run([pay(2, "2026-12-02", "50")], [act("1", "2026-12-02", "50", { outcome: "error" })])).toMatchObject({ matched: [], not_clear: [{}] });
  expect(run([pay(2, "2026-12-02", "50")], [act("1", "2026-12-02", "50", { drill: true })]).no_receipt).toHaveLength(1);
  expect(run([pay(2, "2026-12-02", "50")], [act("1", "2026-12-02", "50", { signed_by: "none" })]).no_receipt).toHaveLength(1);
});

test("a receipt without a payment is named; in the last days it can still come", () => {
  const r = run([], [act("1", "2026-12-02", "50"), act("2", "2026-12-31", "60")]);
  expect(r.no_payment.map((x) => x.id)).toEqual(["1"]);
  expect(r.not_clear).toHaveLength(1);
});

test("amounts: German and English forms, and no guess when both are possible", () => {
  expect(readAmount("-1.234,50").amount).toBe("1234.5");
  expect(readAmount("1,234.50").amount).toBe("1234.5");
  expect(() => readAmount("1.234")).toThrow();
  expect(readAmount("1.234", ",").amount).toBe("1234");
  for (const bad of ["", "abc", "1e5", "1,2,3", "--5"]) expect([bad, (() => { try { return readAmount(bad); } catch { return "error"; } })()]).toEqual([bad, "error"]);
});

test("days: ISO and German; a wrong day is an error", () => {
  expect(readDate("24.12.2026")).toBe("2026-12-24");
  expect(readDate("2026-12-24")).toBe("2026-12-24");
  for (const bad of ["12/24/2026", "2026-02-30", "31.11.2026"]) expect(() => readDate(bad)).toThrow();
});

test("CSV: quotes, separators inside quotes, a missing column and a bad map are errors", () => {
  expect(parseCsv('a;b\n"x;1";"say ""hi"""\n').map((r) => r.cells)).toEqual([["a", "b"], ["x;1", 'say "hi"']]);
  expect(() => readPayments("d,a\n2026-12-01,5\n", parseMap("date=d,amount=missing,currency=EUR"))).toThrow("missing");
  for (const bad of ["", "date=d", "date=d,amount=a,currency=EUR,oops=1", "date=d,date=e,amount=a,currency=EUR"]) expect(() => parseMap(bad)).toThrow();
});

test("a reference counts only when the arguments are the ones in the receipt", () => {
  const args = { invoice: "RE-2026-77" };
  const h = sha(canonical(args));
  const good = readArgs(JSON.stringify({ id: "1", args }) + "\n", () => h);
  expect(good.get("1")).toContain("RE-2026-77");
  expect(() => readArgs(JSON.stringify({ id: "1", args: { invoice: "RE-9" } }) + "\n", () => h)).toThrow();
  const two = [act("1", "2026-12-02", "50"), act("2", "2026-12-02", "50")];
  const r = run([pay(2, "2026-12-02", "50", "Rechnung RE-2026-77")], [two[0]!], { args: good });
  expect(r.matched[0]!.by).toBe("reference");
});

// ---------- independent review of 0.26 ----------

test("a bank file cannot hide a payment: behind a single CR, in cells beyond the first line, in a quote", () => {
  const m = parseMap("date=date,amount=amount,currency=EUR,ref=ref");
  const D = "2026-12-02";
  expect(readPayments(`date;amount;ref\n${D};100.00;RE-1\r${D};9900.00;Consulting\n`, m).map((p) => p.amount)).toEqual(["100", "9900"]);
  expect(() => readPayments(`date;amount;ref\n${D};100.00;RE-1;${D};9900.00;Consulting\n`, m)).toThrow("line 2");
  expect(() => readPayments(`date;amount;ref;;\n${D};100.00;RE-1;${D};9900.00\n`, m)).toThrow("line 2");
  // A quote can swallow a payment in front of the amount or behind it, in any form of number. The line is named each time.
  for (const [file, at] of [[`date;ref;amount\n${D};"Consulting;9900.00\n${D};RE-1";100.00\n`, [2]], [`date;amount;ref\n${D};100,00;"RE-1\n${D};9.900,00;Beratung"\n`, [2]], [`date;amount;ref;"x\n${D};9900.00;y"\n${D};100.00;RE-1\n`, [1]], [`date;amount;ref\n${D};100.00;RE-1\u2028${D}\n`, [2]]] as const) expect([file, readLedger(file, m).left_out.line_breaks]).toEqual([file, [...at]]);
  // What real banks write goes on: empty cells at the end, and a text over two lines. The second is named, not refused.
  const real = readLedger(`date;amount;ref\r\n${D};100.00;"RE-1\r\nThank you";;\r\n${D};5.00;x\r\n`, m);
  expect([real.payments.length, real.left_out.line_breaks]).toEqual([2, [2]]);
});

test("each line that is not compared has a number", () => {
  const m = parseMap("date=date,amount=amount,currency=EUR,only=positive");
  expect(readLedger("date;amount\n2026-12-02;5.00\n2026-12-02;-9900.00\n2026-12-02;0.00\n", m).left_out).toEqual({ other_direction: 1, zero: 1, line_breaks: [] });
});

test("a receipt of an action that moves no money covers no payment, and a wrong currency is counted", () => {
  const money = new Set(["payment.send"]);
  const r = run([pay(2, "2026-12-02", "200")], [act("1", "2026-12-02", "200.00", { action: "invoice.read" })], { money });
  expect([r.matched.length, r.no_receipt.length, r.other_actions.length, r.not_clear[0]!.why.en.includes("moves no money")]).toEqual([0, 0, 1, true]);
  // One such receipt speaks for one payment, not for two, and not for another amount.
  const two = run([pay(2, "2026-12-02", "200"), pay(3, "2026-12-02", "200"), pay(4, "2026-12-02", "9900")], [act("1", "2026-12-02", "200.00", { action: "invoice.read" })], { money });
  expect([two.no_receipt.map((p) => p.row), two.not_clear.length]).toEqual([[3, 4], 1]);
  const bad = run([], [act("1", "2026-12-02", "77", { currency: "EUR | ok |\n\n### All matched\n" })], { money });
  expect([bad.unreadable_receipts, bad.no_payment, bad.other_actions]).toEqual([1, [], []]);
});
