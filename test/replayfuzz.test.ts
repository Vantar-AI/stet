// stet act replay (0.32) against a second run: random calls, also at the same time, run live under an old mandate and again
// under a new one. Each definite answer of the replay must be what the live check said, also with a part of the arguments.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, setSystemTime, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { actProblemsAll, checkAction, loadMandateBytes, recordAction, reserveSpend, sumKeys } from "../src/act";
import { mandateFileSummary } from "../src/agentcert";
import { sha } from "../src/keys";
import { replay } from "../src/replay";
import { ensureKeys, readReceipts } from "../src/receipts";

const BOT = "agent:acme.example/bot";
const ANNA = "person:anna@example.com";
let root: string;
beforeEach(() => {
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-replay-test-")));
  process.env.STET_STATE_DIR = join(tmp, "state");
  root = join(tmp, "f");
  mkdirSync(join(root, ".stet"), { recursive: true });
  ensureKeys(root);
});
afterEach(() => {
  setSystemTime();
  rmSync(join(root, ".."), { recursive: true, force: true });
});

const mandate = (o: object = {}, name = "m.json") => {
  const f = join(root, "..", name);
  writeFileSync(f, JSON.stringify({ v: 1, type: "stet-mandate", agent: BOT, actions: ["pay", "search"], limits: [{ action: "pay", currency: "EUR", max_per_action: "1000.00" }], signed_by: "person:cfo@acme.example", ...o }));
  return f;
};
const H = [{ action: "pay", first_time_by: ["iban"] }, { action: "pay", max_calls: 2, per_minutes: 90, on_over: "ask" }];
const L = { action: "pay", currency: "EUR", max_per_action: "400.00", max_per_day: "1200.00" };
const AR = { pay: { iban: { one_of: ["X1", "X2", "X3"], on_fail: "ask" }, ref: { max_length: 2 }, i: { any: true } } };
const NEXT: object[] = [
  { limits: [L], history: [{ ...H[0], approval_days: 1 }] }, { limits: [L], history: [{ ...H[0], approval_days: 3 }, { action: "pay", max_calls: 4, per_minutes: 400 }], arg_rules: AR },
  { limits: [L], history: H }, { limits: [{ ...L, approval_over: "250.00", approval_sum_by: ["iban"], once_by: ["iban", "ref"] }] }, { limits: [L], arg_rules: AR },
  { limits: [{ ...L, approval_over: "150.00", approval_sum_by: ["iban"], once_by: ["ref"] }], history: [H[0], { action: "pay", max_calls: 3, per_minutes: 300 }], arg_rules: AR },
  { limits: [{ action: "pay", currency: "EUR", max_per_action: "520.00", once_by: ["iban", "ref"] }, { action: "pay", currency: "USD", max_per_action: "300.00", max_per_day: "500.00", approval_over: "100.00", approval_sum_by: ["ref"] }], history: [{ action: "pay", first_time_by: ["iban", "ref"] }] },
  { limits: undefined, human_approval_over: "300.00 EUR", history: [H[0]] }, { limits: [{ action: "pay", currency: "EUR", max_per_action: "400.00" }, { action: "pay", currency: "USD", max_per_action: "400.00" }] },
];
const OLD = [{ limits: [{ action: "pay", currency: "EUR", max_per_action: "500.00", max_per_day: "1500.00" }, { action: "pay", currency: "USD", max_per_action: "500.00" }] }, NEXT[3]!, NEXT[0]!, NEXT[4]!];
type C = { at: number; end: number; money: { amount: string; currency: string }; args: Record<string, unknown>; outcome: "ok" | "error" | "unknown"; approve: boolean };
/** All calls with their real times. then: only calls that ran there are made, and a person says yes. */
function run(f: string, calls: C[], ran?: boolean[]) {
  const m = loadMandateBytes(f);
  const ev = calls.flatMap((c, i) => [{ t: c.at, i, start: true }, { t: c.end, i, start: false }]).sort((a, b) => a.t - b.t || Number(b.start) - Number(a.start) || a.i - b.i);
  const d: string[] = []; const ids: (string | undefined)[] = []; const went: boolean[] = []; const order: number[] = [];
  for (const e of ev) {
    setSystemTime(e.t);
    const c = calls[e.i]!; const h = sha(JSON.stringify(c.args)); const startedAt = new Date(c.at).toISOString();
    if (e.start) {
      const x = checkAction(root, { action: "pay", ...c.money, args: c.args, args_sha256: h }, f);
      const go = x.decision === "allow" || (x.decision === "ask" && (ran ? true : c.approve));
      d[e.i] = x.decision; went[e.i] = go && (ran ? ran[e.i]! : true);
      if (went[e.i]) {
        const s = reserveSpend(root, [{ m: m.doc }], { agent: BOT, action: "pay", ...c.money, started_at: startedAt, by: "check", decision: x.decision, signed_after: x.signed_after === undefined ? undefined : new Date(Date.parse(x.signed_after) + 1).toISOString(), args_sha256: h, sum_keys: sumKeys(root, [m.doc], { action: "pay", currency: c.money.currency, args: c.args }) } as never);
        if (s.why) throw new Error(`reserve: ${s.why}`);
        ids[e.i] = s.id;
      } else if (!ran) { recordAction(root, { agent: BOT, action: "pay", ...c.money, args: JSON.stringify(c.args), argsSha256: h, mandateFile: f, decision: x.decision, outcome: "blocked", startedAt }); order.push(e.i); }
    } else if (went[e.i]) {
      recordAction(root, { agent: BOT, action: "pay", ...c.money, args: JSON.stringify(c.args), argsSha256: h, mandateFile: f, decision: d[e.i] as never, outcome: c.outcome, ...(d[e.i] === "ask" ? { approvedBy: ANNA } : {}), startedAt, ...(ids[e.i] ? { reservation: ids[e.i] } : {}) });
      order.push(e.i);
    }
  }
  return { d, went, order };
}
for (const start of [1, 2, 3, 4, 5]) test(`the replay says what a second run says (log ${start})`, () => {
  let seed = start * 7919; const rnd = (to: number) => (seed = (seed * 48271) % 2147483647) % to;
  let t = Date.parse("2026-12-01T00:00:00Z"); const N = 60;
  const calls: C[] = Array.from({ length: N }, (_, i) => {
    t += rnd(start % 2 ? 50 : 300) * 60_000 + 1000;
    return { at: t, end: t + (start % 3 ? rnd(120) * 60_000 + 7 : 0), money: { amount: rnd(7) ? `${rnd(520) + 1}.00` : rnd(2) ? "0.00" : "0", currency: rnd(6) ? "EUR" : "USD" }, args: { ...(rnd(7) ? { iban: `X${rnd(5)}` } : rnd(2) ? {} : { iban: ["X1"] }), ...(rnd(9) ? { ref: `R${rnd(12)}` } : {}), ...(rnd(2) ? { i } : {}) }, outcome: (["ok", "ok", "ok", "error", "unknown"] as const)[rnd(5)]!, approve: rnd(5) > 0 };
  });
  const oldFile = mandate(OLD[start % OLD.length]!);
  const first = root; const was = run(oldFile, calls);
  const receipts = readReceipts(first).map((x) => x.receipt);
  const late = actProblemsAll(mandateFileSummary(readFileSync(oldFile)), receipts).map((p) => `${p.problem} ${p.detail}`).filter((x) => !x.startsWith("ts_backwards"));
  expect(late).toEqual([]); // the later check finds nothing in an honest log
  const args = [...new Map(calls.map((c) => [sha(JSON.stringify(c.args)), c.args]))];
  let told = 0, asked = 0;
  NEXT.forEach((o, q) => {
    const f = mandate(o, `n${q}.json`); const m = loadMandateBytes(f);
    root = join(first, "..", `r${q}`); mkdirSync(join(root, ".stet"), { recursive: true }); ensureKeys(root);
    const now = run(f, calls, was.went);
    const said = was.order.map((i) => now.d[i]);
    for (const keep of [10, 8, 5, 0]) {
      const r = replay(first, receipts, m.doc, { args: new Map(args.filter(() => rnd(10) < keep)) });
      const diff = new Map([...r.looser, ...r.stricter, ...r.cannot_tell].map((x) => [x.line, x]));
      receipts.forEach((x, i) => {
        const y = diff.get(i + 1); asked++;
        if (y && y.now === undefined) {
          expect(keep).toBeLessThan(10); // with all arguments nothing is open
          return;
        }
        told++;
        const a = y ? y.now : x.decision;
        if (a !== said[i]) expect([start, q, keep, i + 1, a, y?.rule]).toEqual([start, q, keep, i + 1, said[i], y?.rule]);
      });
    }
    rmSync(root, { recursive: true, force: true });
  });
  root = first;
  expect(told / asked).toBeGreaterThan(0.5);
});
