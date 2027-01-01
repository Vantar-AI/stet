// stet act replay (0.32) against the gateway: what the replay says about a log is what the gateway says to the same calls.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadMandateBytes } from "../src/act";
import { buildRequest, selfDeclare } from "../src/agentcert";
import { argsHash, Gateway, META_ON_BEHALF_OF } from "../src/gateway";
import { sha } from "../src/keys";
import { readReceipts } from "../src/receipts";
import { replay, type Replay } from "../src/replay";

const AGENT = "agent:acme.com/pay";
const PEER = "agent:peer.com/asker";
const A = "DE89370400440532013000";
type Call = { tool: string; args: Record<string, unknown>; peer?: string };
const OLD = {
  actions: ["pay", "search"],
  limits: [{ action: "pay", currency: "EUR", max_per_action: "5000.00" }],
  tool_map: { send: { action: "pay", amount_arg: "amount", currency_arg: "currency" }, find: { action: "search" } },
};
let tmp: string;
beforeEach(() => {
  process.env.STET_TEST = "1";
  tmp = mkdtempSync(join(tmpdir(), "stet-replay-gw-"));
  process.env.STET_STATE_DIR = join(tmp, "state");
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

let n = 0;
/** These calls through a gateway with this mandate, in a folder of its own. The decision of each, and the folder. */
async function live(o: object, calls: Call[]) {
  const root = mkdtempSync(join(tmp, "f-"));
  const file = join(tmp, `m${n++}.json`);
  writeFileSync(file, JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, signed_by: "person:cfo@acme.com", ...o }));
  const cert = join(root, "cert.json");
  writeFileSync(cert, JSON.stringify(selfDeclare(root, buildRequest(root, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: file }))));
  const g = await Gateway.open({ root, status: { allowSelfDeclared: true }, mandateFile: file, cert, log: () => {} });
  for (const c of calls) await g.call(1, { name: c.tool, arguments: c.args, ...(c.peer ? { _meta: { [META_ON_BEHALF_OF]: c.peer } } : {}) }, async () => ({ jsonrpc: "2.0", id: 1, result: { content: [] } }) as never);
  const receipts = readReceipts(root).map((x) => x.receipt);
  return { root, file, receipts, said: receipts.map((r) => r.decision) };
}
const ask = (log: Awaited<ReturnType<typeof live>>, file: string, calls: Call[] | undefined, against?: string) => {
  const m = loadMandateBytes(file);
  const before = new Map([m, ...(against ? [loadMandateBytes(against)] : [])].map((x) => [sha(x.bytes), x] as const));
  return replay(log.root, log.receipts, m.doc, { toolMap: m.toolMap, before, ...(calls ? { args: new Map(calls.map((c) => [argsHash(c.args), c.args])) } : {}) });
};
/** The answer for each line: the decision, or ? when nobody can tell. */
const answers = (r: Replay, was: unknown[]) => was.map((w, i) => {
  const x = [...r.looser, ...r.stricter, ...r.cannot_tell].find((y) => y.line === i + 1);
  return x ? (x.now ?? "?") : w;
});

const CALLS: Call[] = [
  { tool: "send", args: { amount: "20.00", currency: "EUR", iban: A } },
  { tool: "find", args: { q: 1 } },
  { tool: "other", args: { total: "9.00" } },
  { tool: "send", args: { amount: "6000.00", currency: "EUR", iban: A } },
  { tool: "send", args: { amount: "1", currency: "EUR", iban: A, total: "70.00" } },
];
const { limits: _l, tool_map: _t, ...BARE } = OLD;
const NEW: [string, object][] = [
  ["the same", OLD],
  ["a tool is no longer in tool_map", { ...OLD, tool_map: { find: OLD.tool_map.find } }],
  ["strict arguments", { ...OLD, tool_map: { send: { ...OLD.tool_map.send, strict_args: true, allowed_args: [] }, find: { action: "search", strict_args: true, allowed_args: [] } } }],
  ["the amount is in another argument", { ...OLD, limits: [{ action: "pay", currency: "EUR", max_per_action: "50.00" }], tool_map: { ...OLD.tool_map, send: { action: "pay", amount_arg: "total", currency_arg: "currency" } } }],
  ["no tool_map, and an amount that asks", { ...BARE, actions: ["send", "find", "other"], human_approval_over: "10.00 EUR" }],
  ["no tool_map, and no limit", { ...BARE, actions: ["send", "find", "other"] }],
  ["another action", { ...OLD, actions: ["pay", "look"], tool_map: { ...OLD.tool_map, find: { action: "look" } } }],
  ["a tool has the name of an action", { ...OLD, actions: ["pay", "search", "other"], tool_map: { ...OLD.tool_map, x: { action: "other" } } }],
];

test("a changed tool_map: the replay reads the calls again, and says what the gateway says", async () => {
  for (const [from, old] of [NEW[0]!, NEW[4]!, NEW[5]!] as const) {
    const log = await live(old, CALLS);
    for (const [name, next] of NEW) {
      const now = await live(next, CALLS);
      const all = answers(ask(log, now.file, CALLS), log.said);
      expect([from, name, all]).toEqual([from, name, now.said]);
      // Without the arguments some are open, but none is wrong. With the old mandate fewer are open.
      const none = answers(ask(log, now.file, undefined), log.said);
      const against = answers(ask(log, now.file, undefined, log.file), log.said);
      for (const some of [none, against]) expect([from, name, some.map((x, i) => (x === "?" ? now.said[i] : x))]).toEqual([from, name, now.said]);
      expect(against.filter((x) => x === "?").length).toBeLessThanOrEqual(none.filter((x) => x === "?").length);
    }
  }
  // The old mandate shows that the amounts are the same: only the call that it stopped because of its arguments stays open.
  const log = await live(OLD, CALLS);
  const now = await live({ ...OLD, limits: [{ action: "pay", currency: "EUR", max_per_action: "10.00" }] }, CALLS);
  expect(answers(ask(log, now.file, undefined, log.file), log.said)).toEqual(["deny", "allow", "?", "deny", "allow"]);
  expect(answers(ask(log, now.file, undefined), log.said)).toEqual(["?", "allow", "?", "?", "?"]);
});

test("the tool_map also says which arguments the rules see", async () => {
  const mail = (entry: object | undefined, rules: object) => ({ actions: ["mail", "send_mail"], arg_rules: { mail: rules, send_mail: rules }, tool_map: { ...(entry ? { send_mail: entry } : {}), x: { action: "other" } } });
  const to = { to: { email_domain: ["acme.com"] } };
  const cases: [string, object, object, Call[]][] = [
    ["a name goes away", mail({ action: "mail", arg_names: { to: "recipient" } }, to), mail({ action: "mail" }, to), [{ tool: "send_mail", args: { recipient: "x@acme.com" } }]],
    ["the amount goes away", mail({ action: "mail", amount_arg: "amount", currency_arg: "currency" }, { item: { any: true } }), mail({ action: "mail" }, { item: { any: true } }), [{ tool: "send_mail", args: { item: "a", amount: "1.00", currency: "EUR" } }]],
    ["the tool goes away", mail({ action: "send_mail", arg_names: { to: "recipient" } }, to), mail(undefined, to), [{ tool: "send_mail", args: { recipient: "x@acme.com" } }]],
  ];
  for (const [name, old, next, calls] of cases) {
    const fix = (m: object) => ({ ...m, actions: ["mail", "send_mail", "other"] });
    const log = await live(fix(old), calls);
    const now = await live(fix(next), calls);
    expect([name, log.said, now.said]).toEqual([name, ["allow"], ["deny"]]);
    expect([name, answers(ask(log, now.file, calls), log.said)]).toEqual([name, ["deny"]]);
    for (const against of [undefined, log.file]) expect([name, answers(ask(log, now.file, undefined, against), log.said)]).toEqual([name, ["?"]]);
  }
});

test("a call for another agent that the old mandate stopped is compared", async () => {
  const calls = [{ ...CALLS[0]!, peer: PEER }, { ...CALLS[1]!, peer: PEER }, { ...CALLS[1]!, peer: "nobody" }];
  const log = await live(OLD, calls);
  expect(log.said).toEqual(["deny", "deny", "deny"]);
  const now = await live({ ...OLD, on_behalf: "own_mandate" }, calls);
  const r = ask(log, now.file, calls);
  expect(answers(r, log.said)).toEqual(["allow", "allow", "?"]);
  expect([now.said, r.not_compared, r.looser.length]).toEqual([["allow", "allow", "deny"], 0, 2]);
  const signed = await live({ ...OLD, on_behalf: "own_mandate", on_behalf_requires_signature: true }, calls);
  expect(answers(ask(log, signed.file, calls), log.said).slice(0, 2)).toEqual(signed.said.slice(0, 2));
  const both = ask(log, (await live({ ...OLD, on_behalf: "both" }, calls)).file, calls);
  expect(both.cannot_tell).toHaveLength(3);
  expect(JSON.parse(readFileSync(log.file, "utf8")).on_behalf).toBeUndefined();
});

test("the currency, the names and the keys of before: three cases of review K", async () => {
  const pay = (amount: string, currency: string, more: object = {}) => ({ tool: "send", args: { amount, currency, iban: "X1", ...more } });
  const lim = (currency: string, more: object = {}) => ({ action: "pay", currency, max_per_action: "400.00", ...more });
  // K-1: the log does not say the currency of the first one, so it can be the same payment.
  const two = [pay("300.00", "EUR"), pay("200.00", "EUR")];
  const old = await live({ ...OLD, limits: [lim("EUR")] }, two);
  const once = await live({ ...OLD, limits: [lim("EUR", { once_by: ["iban"] })] }, two);
  expect([old.said, once.said]).toEqual([["allow", "allow"], ["allow", "ask"]]);
  expect(answers(ask(old, once.file, [two[1]!]), old.said)).toEqual(["?", "?"]);
  expect(answers(ask(old, once.file, two), old.said)).toEqual(once.said);
  // K-4: the same arg_names, but the old gateway had no reason to look at the names.
  const map = { tool_map: { send: { ...OLD.tool_map.send, arg_names: { note: "memo" } } } };
  const named = [pay("60.00", "EUR", { note: "a" })];
  const log = await live({ ...OLD, ...map, limits: [lim("EUR"), lim("USD")] }, named);
  const next = await live({ ...OLD, ...map, limits: [lim("EUR"), lim("USD", { once_by: ["iban"] })] }, named);
  expect([log.said, next.said]).toEqual([["allow"], ["deny"]]);
  expect([answers(ask(log, next.file, undefined, log.file), log.said), answers(ask(log, next.file, named), log.said)]).toEqual([["?"], ["deny"]]);
  // K-6: the old mandate named the payee of the first one, the new one does not.
  const mix = [pay("60.00", "EUR"), pay("70.00", "USD")];
  const was = await live({ ...OLD, limits: [lim("EUR", { once_by: ["iban"] }), lim("USD")] }, mix);
  const usd = await live({ ...OLD, limits: [lim("EUR"), lim("USD", { once_by: ["iban"] })] }, mix);
  expect(answers(ask(was, usd.file, mix), was.said)).toEqual(usd.said);
});
