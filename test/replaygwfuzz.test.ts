// stet act replay (0.32) against a second run through the gateway: random calls, two gateways on one folder, and mandates
// that read the tools in different ways (tool_map). Each definite answer must be what the gateway says to the same calls.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, setSystemTime, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadMandateBytes } from "../src/act";
import { buildRequest, selfDeclare } from "../src/agentcert";
import { argsHash, Gateway } from "../src/gateway";
import { sha } from "../src/keys";
import { readReceipts } from "../src/receipts";
import { replay } from "../src/replay";

const AGENT = "agent:acme.com/pay";
const START = Date.parse("2026-12-01T00:00:00Z");
let tmp: string;
beforeEach(() => {
  process.env.STET_TEST = "1";
  tmp = mkdtempSync(join(tmpdir(), "stet-replay-gwf-"));
  process.env.STET_STATE_DIR = join(tmp, "state");
});
afterEach(() => {
  setSystemTime();
  rmSync(tmp, { recursive: true, force: true });
});

const MAP = { action: "pay", amount_arg: "amount", currency_arg: "currency" };
const MAPS: object[] = [{ send: MAP }, { send: { ...MAP, arg_names: { memo: "note" } } }, { send: { ...MAP, arg_names: { note: "memo" } } }, { send: { ...MAP, amount_arg: "total" } }];
const EUR = { action: "pay", currency: "EUR", max_per_action: "400.00" };
const USD = { ...EUR, currency: "USD" };
const AR = { pay: { iban: { one_of: ["X0", "X1", "X2"] }, ref: { any: true }, note: { any: true }, total: { any: true }, memo: { any: true } } };
const RULES: object[] = [
  { limits: [EUR, USD] },
  { limits: [{ ...EUR, max_per_day: "600.00" }, USD] },
  { limits: [{ ...EUR, once_by: ["iban"] }, USD] },
  { limits: [EUR, { ...USD, once_by: ["iban"] }] },
  { limits: [{ ...EUR, approval_over: "350.00", approval_sum_by: ["iban"] }, { ...USD, once_by: ["iban", "ref"] }], arg_rules: AR },
  { limits: [EUR, USD], history: [{ action: "pay", max_calls: 2, per_minutes: 240 }], arg_rules: AR },
  { limits: [EUR, USD], history: [{ action: "pay", first_time_by: ["iban"] }] },
];
type C = { at: number; end: number; args: Record<string, unknown>; fails: boolean };
let n = 0;

/** The calls with their times, each second one through a second gateway. `then`: stop where the two runs cannot have the same past. */
async function run(o: object, calls: C[], then?: { ran: boolean[] }) {
  setSystemTime(START - 1000);
  const root = mkdtempSync(join(tmp, "f-"));
  const file = join(tmp, `m${n++}.json`);
  writeFileSync(file, JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, signed_by: "person:cfo@acme.com", actions: ["pay"], ...o }));
  const cert = join(root, "cert.json");
  writeFileSync(cert, JSON.stringify(selfDeclare(root, buildRequest(root, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: file }))));
  const open = () => Gateway.open({ root, status: { allowSelfDeclared: true }, mandateFile: file, cert, log: () => {} });
  const gates = [await open(), await open()];
  const events = calls.flatMap((c, i) => [{ t: c.at, i, start: true }, { t: c.end, i, start: false }]).sort((a, b) => a.t - b.t);
  const [said, ran, order, ends]: [string[], boolean[], number[], (() => Promise<unknown>)[]] = [[], [], [], []];
  const newest = () => readReceipts(root).at(-1)!.receipt.decision as string;
  let stop = calls.length;
  for (const e of events) {
    setSystemTime(e.t);
    const c = calls[e.i]!;
    if (e.start && e.i < stop) {
      let finish!: () => void;
      let went = false;
      const gone = new Promise<void>((r) => (finish = r));
      let out!: () => void;
      const sent = new Promise<void>((r) => (out = r));
      const done = gates[e.i % 2]!.call(1, { name: "send", arguments: c.args }, async () => {
        went = true;
        out();
        await gone;
        return { jsonrpc: "2.0", id: 1, result: { content: [], ...(c.fails ? { isError: true } : {}) } } as never;
      });
      await Promise.race([sent, done]);
      ran[e.i] = went;
      if (went) ends[e.i] = () => (finish(), done);
      else order.push(e.i);
      said[e.i] = went ? "allow" : newest();
      if (then && went !== then.ran[e.i] && said[e.i] !== "deny") stop = e.i + 1; // from here on the past is another one
    } else if (!e.start && ends[e.i]) {
      await ends[e.i]!();
      order.push(e.i);
    }
  }
  return { root, file, said, ran, order, stop };
}

const SEEDS = process.env.STET_FUZZ ? process.env.STET_FUZZ.split("-").map(Number) : [1, 6];
for (let start = SEEDS[0]!; start <= SEEDS[1]!; start++) test(`the replay says what the gateway says (log ${start})`, async () => {
  let seed = start * 7919;
  const rnd = (to: number) => (seed = (seed * 48271) % 2147483647) % to;
  let [t, last] = [START, [0, 0]];
  const calls: C[] = Array.from({ length: 14 }, (_, i) => {
    t = Math.max(t + rnd(start % 2 ? 40 : 700) * 60_000 + 1000, last[i % 2]! + 1000);
    const end = t + (start % 3 ? rnd(90) * 60_000 + 7 : 1);
    last[i % 2] = end;
    return { at: t, end, fails: rnd(6) === 0, args: { amount: rnd(12) ? `${rnd(rnd(4) ? 200 : 450) + 1}.00` : "0.00", currency: rnd(4) ? "EUR" : "USD", ...(rnd(12) ? { iban: `X${rnd(5)}` } : {}), ...(rnd(3) ? { ref: `R${rnd(4)}` } : {}), ...(rnd(4) ? {} : { note: "a" }), ...(rnd(3) ? {} : { total: `${rnd(300) + 1}.00` }) } };
  });
  const old = { ...RULES[start % 3 ? 0 : rnd(RULES.length)], tool_map: MAPS[rnd(MAPS.length)] };
  const log = await run(old, calls);
  const receipts = readReceipts(log.root).map((x) => x.receipt);
  const wrong: unknown[] = [];
  let told = 0;
  for (const [q, rules] of RULES.entries()) {
    const map = rnd(2) ? old.tool_map : MAPS[rnd(MAPS.length)];
    const now = await run({ ...rules, tool_map: map }, calls, log);
    const m = loadMandateBytes(now.file);
    for (const keep of [10, 6, 0]) for (const against of [false, true]) {
      const before = new Map([m, ...(against ? [loadMandateBytes(log.file)] : [])].map((x) => [sha(x.bytes), x] as const));
      const r = replay(log.root, receipts, m.doc, { toolMap: m.toolMap, before, args: new Map(calls.filter(() => rnd(10) < keep).map((c) => [argsHash(c.args), c.args])) });
      const diff = new Map([...r.looser, ...r.stricter, ...r.cannot_tell].map((x) => [x.line, x]));
      receipts.forEach((x, k) => {
        const i = log.order[k]!;
        const y = diff.get(k + 1);
        if (i >= now.stop || (y && y.now === undefined)) return;
        told++;
        const a = y ? y.now : x.decision;
        if (a !== now.said[i]) wrong.push({ q, keep, against, line: k + 1, replay: a, rule: y?.rule, gateway: now.said[i], map, old: old.tool_map, args: calls[i]!.args });
      });
    }
  }
  expect(wrong).toEqual([]);
  expect(told).toBeGreaterThan(50);
  if (process.env.STET_FUZZ) console.log("told", told);
}, 60_000);
