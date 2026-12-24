// 0.18 speed work (Master OS T-547): the receipt cache, tail reads, the decimal sum and single signature checks must
// give exactly the results of the old full reads. Each test compares with an independent full read.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { appendFileSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { addDecimal, spentToday, sumDecimals } from "../src/act";
import { buildRequest, checkReceipts, selfDeclare, verifyCert } from "../src/agentcert";
import { lastLine, readReceipts, tailLines, writeReceipt, type Receipt } from "../src/receipts";

let tmp: string;
const rdir = () => join(tmp, ".stet", "receipts");
const money = (amount: string) => ({ kind: "act" as const, agent: "agent:acme.com/bot", tool: "refund", facts: [], action: "issue_refund", outcome: "ok" as const, decision: "allow" as const, amount, currency: "USD" });
/** The old reader: every file from the start, no cache. */
const fullRead = () =>
  readdirSync(rdir())
    .filter((f) => f.endsWith(".jsonl"))
    .sort()
    .flatMap((f) => readFileSync(join(rdir(), f), "utf8").split("\n").filter(Boolean))
    .map((line) => ({ line, receipt: JSON.parse(line) as Receipt }));
const plain = (x: { line: string; receipt: Receipt }[]) => x.map((e) => ({ line: e.line, receipt: { ...e.receipt } }));
const dayFile = () => join(rdir(), readdirSync(rdir()).filter((f) => f.endsWith(".jsonl")).sort().at(-1)!);

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-perf-"));
  process.env.STET_TEST = "1";
  process.env.STET_TODAY = "2026-12-07";
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.com/bot", signed_by: "person:a@acme.com", actions: ["issue_refund"], limits: [{ action: "issue_refund", max_per_action: "250.00", max_per_day: "400.00", currency: "USD" }], expires: "2027-12-01" }));
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_TODAY;
});

test("cached reads equal a full read after every append", () => {
  for (let i = 0; i < 40; i++) {
    writeReceipt(tmp, money(`${i}.${i % 3 ? "5" : "25"}`));
    expect(plain(readReceipts(tmp))).toEqual(plain(fullRead()));
  }
});

test("a file rewritten with the same size, truncated or replaced is read again", () => {
  for (let i = 0; i < 5; i++) writeReceipt(tmp, money("10.00"));
  readReceipts(tmp);
  const f = dayFile();
  // same size, other content (10.00 -> 99.00 in the first line); the mtime changes
  const t = readFileSync(f, "utf8");
  const edited = t.replace('"amount":"10.00"', '"amount":"99.00"');
  expect(edited.length).toBe(t.length);
  Bun.sleepSync(5);
  writeFileSync(f, edited);
  expect(readReceipts(tmp)[0]!.receipt.amount).toBe("99.00");
  // truncated to 2 lines
  writeFileSync(f, edited.split("\n").slice(0, 2).join("\n") + "\n");
  expect(readReceipts(tmp)).toHaveLength(2);
  // replaced by another file (new inode) that is longer, with another first line
  const other = join(tmp, "other.jsonl");
  writeFileSync(other, t + t.split("\n")[0] + "\n");
  renameSync(other, f);
  expect(plain(readReceipts(tmp))).toEqual(plain(fullRead()));
  expect(readReceipts(tmp)).toHaveLength(6);
});

test("an earlier line changed while the file grew is seen when the bytes before the cached end differ", () => {
  for (let i = 0; i < 3; i++) writeReceipt(tmp, money("10.00"));
  readReceipts(tmp);
  const f = dayFile();
  const t = readFileSync(f, "utf8");
  // change the last cached line and append a line: the check of the bytes before the cached end sees it
  const lines = t.split("\n").filter(Boolean);
  lines[2] = lines[2]!.replace('"amount":"10.00"', '"amount":"11.00"');
  writeFileSync(f, lines.join("\n") + "\n" + lines[0] + "\n");
  expect(plain(readReceipts(tmp))).toEqual(plain(fullRead()));
});

test("a last line without a newline is not cached; a line that is not JSON still stops every reader", () => {
  writeReceipt(tmp, money("10.00"));
  const f = dayFile();
  const full = readFileSync(f, "utf8").trim();
  appendFileSync(f, full.slice(0, 40)); // torn append
  expect(() => readReceipts(tmp)).toThrow("not JSON");
  expect(() => spentToday(tmp, "issue_refund", "USD")).toThrow("not JSON");
  // repaired: the torn bytes become a complete line
  writeFileSync(f, full + "\n" + full + "\n");
  expect(readReceipts(tmp)).toHaveLength(2);
  // a complete line without its newline is read (not cached) and then cached once the newline comes
  appendFileSync(f, full);
  expect(readReceipts(tmp)).toHaveLength(3);
  appendFileSync(f, "\n");
  expect(plain(readReceipts(tmp))).toEqual(plain(fullRead()));
});

test("receipts from the cache are frozen", () => {
  writeReceipt(tmp, money("10.00"));
  const r = readReceipts(tmp)[0]!;
  expect(Object.isFrozen(r)).toBe(true);
  expect(Object.isFrozen(r.receipt)).toBe(true);
  expect(() => {
    (r.receipt as { amount?: string }).amount = "0";
  }).toThrow();
});

test("appends by another process are seen", async () => {
  const day = writeReceipt(tmp, money("10.00")).ts.slice(0, 10);
  expect(spentToday(tmp, "issue_refund", "USD", day)).toBe("10.00");
  const code = `process.env.STET_TEST="1";process.env.STET_TODAY="2026-12-07";const {writeReceipt}=await import(${JSON.stringify(join(import.meta.dir, "../src/receipts.ts"))});writeReceipt(${JSON.stringify(tmp)},${JSON.stringify(money("7.25"))});`;
  const p = Bun.spawnSync(["bun", "-e", code]);
  expect(p.exitCode).toBe(0);
  expect(spentToday(tmp, "issue_refund", "USD", day)).toBe("17.25");
});

test("sumDecimals equals adding one by one", () => {
  let seed = 7;
  const rnd = (n: number) => ((seed = (seed * 1103515245 + 12345) % 2 ** 31) % n);
  for (let k = 0; k < 300; k++) {
    const xs = Array.from({ length: rnd(30) }, () => `${rnd(100000)}${rnd(3) ? "." + String(rnd(10 ** (1 + rnd(8)))).padStart(1 + rnd(3), "0") : ""}`);
    expect({ xs, s: sumDecimals(xs) }).toEqual({ xs, s: xs.reduce(addDecimal, "0") });
  }
  // other strings: the old one-by-one sum (same result, same errors)
  for (const xs of [["1.5", "-0.25"], ["1.2.3", "4"], ["007", "0.10"]]) expect(sumDecimals(xs)).toBe(xs.reduce(addDecimal, "0"));
  expect(() => sumDecimals(["1", "abc"])).toThrow();
  expect(sumDecimals([])).toBe("0");
});

test("tail reads: a line longer than the tail and torn lines at the end", () => {
  writeReceipt(tmp, money("10.00"));
  const f = dayFile();
  const big = JSON.stringify({ x: "y".repeat(200_000) });
  appendFileSync(f, big + "\n");
  expect(lastLine(tmp)).toBe(big);
  const t = tailLines(f, 1024);
  expect(t.whole).toBe(false);
  expect(t.lines).toEqual([]);
  // many torn lines at the end, beyond the tail: the next receipt still chains to the real last line
  for (let i = 0; i < 2000; i++) appendFileSync(f, "torn" + i + "\n");
  const before = readFileSync(f, "utf8").split("\n").filter(Boolean).at(-1)!;
  expect(lastLine(tmp)).toBe(before);
  const r = writeReceipt(tmp, money("1.00"));
  expect(r.prev).toBe(new Bun.CryptoHasher("sha256").update(before).digest("hex"));
});

test("checkReceipts: one signature check per receipt gives the same problems as before", () => {
  const req = buildRequest(tmp, { id: "agent:acme.com/bot", operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  const cert = selfDeclare(tmp, req, { issued: "2026-12-01T00:00:00Z" });
  for (let i = 0; i < 4; i++) writeReceipt(tmp, money("10.00"));
  const lines = readReceipts(tmp).map((e) => e.line);
  // a changed amount breaks the signature (and the chain of the next line)
  lines[1] = lines[1]!.replace('"amount":"10.00"', '"amount":"1.00"');
  const c = checkReceipts(cert, lines);
  expect(c.problems.filter((p) => p.problem === "bad_signature")).toHaveLength(1);
  expect(c.problems.map((p) => p.problem).sort()).toEqual(["bad_signature", "broken_chain"]);
  const v = verifyCert(cert, { roots: [], receipts: lines, on: "2026-12-07" });
  expect(v.reasons).toContain("bad_receipts");
});

test("P-001: a same-size rewrite with no pause is seen at once (verify every read) and within 1 s by default", () => {
  for (let i = 0; i < 5; i++) writeReceipt(tmp, money("10.00"));
  const f = dayFile();
  const rewrite = (from: string, to: string) => writeFileSync(f, readFileSync(f, "utf8").replace(`"amount":"${from}"`, `"amount":"${to}"`));
  // every read compared in full
  process.env.STET_RECEIPT_CACHE_VERIFY_MS = "0";
  try {
    for (let k = 0; k < 50; k++) {
      readReceipts(tmp);
      rewrite(k % 2 ? "99.00" : "10.00", k % 2 ? "10.00" : "99.00");
      expect(plain(readReceipts(tmp))).toEqual(plain(fullRead()));
    }
  } finally {
    delete process.env.STET_RECEIPT_CACHE_VERIFY_MS;
  }
  // default: an edit the time stamps do not show is seen after at most 1 s, also when the file grew
  readReceipts(tmp);
  rewrite("10.00", "77.00");
  writeReceipt(tmp, money("1.00"));
  Bun.sleepSync(1100);
  expect(plain(readReceipts(tmp))).toEqual(plain(fullRead()));
  expect(readReceipts(tmp).some((e) => e.receipt.amount === "77.00")).toBe(true);
}, 30_000);

test("P-002: a non-string amount still throws, as before", () => {
  expect(() => sumDecimals([["12"]] as unknown as string[])).toThrow();
  expect(() => [["12"]].reduce((a, b) => addDecimal(a, b as unknown as string), "0")).toThrow();
});
