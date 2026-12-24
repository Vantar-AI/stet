// Group 4, part B: what a client sends is bounded before it reaches a receipt, and a cut text never changes a decision.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decide, loadMandate, recordAction } from "../src/act";
import { buildRequest, selfDeclare } from "../src/agentcert";
import { makeApproval } from "../src/approval";
import { bounded, MAX_LINE, MAX_NAME } from "../src/bounds";
import { Gateway, nameParts } from "../src/gateway";
import { generateEd25519, privateKeyFromPem, sha } from "../src/keys";
import { makeOnBehalfRequest, requestShapeProblems } from "../src/onbehalf";
import { ensureKeys, readReceipts, writeReceipt } from "../src/receipts";
import { getFact, searchFacts } from "../src/serve";

const AGENT = "agent:acme.com/bot";
const PEER = "agent:peer.com/asker";
const jane = generateEd25519();
const mandate = (o: object = {}) => ({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer", "refund"], signed_by: "person:jane@acme.com", ...o });
let tmp: string;
beforeEach(() => {
  process.env.STET_TEST = "1";
  tmp = mkdtempSync(join(tmpdir(), "stet-bounds-"));
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

const load = (m: object) => {
  writeFileSync(join(tmp, "load.json"), JSON.stringify(m));
  return loadMandate(join(tmp, "load.json")).doc;
};

async function gateway(m: object, observe = false) {
  const mf = join(tmp, "m.json");
  writeFileSync(mf, JSON.stringify(m));
  writeFileSync(join(tmp, "cert.json"), JSON.stringify(selfDeclare(tmp, buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: mf }))));
  const logs: string[] = [];
  const g = await Gateway.open({ root: tmp, status: { allowSelfDeclared: true }, mandateFile: mf, cert: join(tmp, "cert.json"), observe, log: (l) => logs.push(l) });
  let sent = 0;
  const call = async (params: object) => {
    const r = await g.call(1, params, async () => (sent++, { jsonrpc: "2.0", id: 1, result: { content: [{ type: "text", text: "done" }] } }));
    return (r.result?.content as { text: string }[])[0]!.text;
  };
  return { call, sent: () => sent, logs };
}
const lines = () => {
  const d = join(tmp, ".stet", "receipts");
  return readdirSync(d).filter((f) => f.endsWith(".jsonl")).flatMap((f) => readFileSync(join(d, f), "utf8").split("\n").filter(Boolean));
};
const last = () => readReceipts(tmp).at(-1)!.receipt;

test("bounded: short text is unchanged, a cut text keeps its start and the hash of the full text", () => {
  const a = "n".repeat(MAX_NAME);
  expect(bounded(a)).toBe(a);
  const x = bounded(`${a}1`);
  const y = bounded(`${a}2`);
  expect(x).not.toBe(y);
  expect(x).toContain(sha(`${a}1`));
  expect(x.length).toBeLessThanOrEqual(MAX_NAME);
  expect(bounded("😀".repeat(400)).isWellFormed()).toBe(true); // a pair is not cut in half
});

test("a tool name of megabytes: denied, a small receipt; two long names stay different", async () => {
  const g = await gateway(mandate());
  for (const end of ["a", "b"]) await g.call({ name: "n".repeat(3_000_000) + end, arguments: {} });
  expect(g.sent()).toBe(0);
  const [a, b] = readReceipts(tmp).slice(-2).map((r) => r.receipt);
  expect(a!.tool).not.toBe(b!.tool);
  expect(a!.action).not.toBe(b!.action);
  expect(a).toMatchObject({ outcome: "blocked", decision: "deny" });
  for (const l of lines()) expect(l.length).toBeLessThan(4000);
});

test("a long name that the mandate itself names keeps its full action, and the cut form of a name never stands in for it", async () => {
  const long = `mcp__server__${"x".repeat(400)}`;
  const g = await gateway(mandate({ actions: ["answer", long] }));
  expect(await g.call({ name: long, arguments: {} })).toBe("done");
  expect(last().action).toBe(long);
  expect(last().tool).toBe(bounded(long));
  expect(await g.call({ name: bounded(long), arguments: {} })).toContain("mandate_deny");
  const other = `mcp__server__${"x".repeat(399)}y`;
  expect(await g.call({ name: other, arguments: {} })).toContain("mandate_deny");
  expect(g.sent()).toBe(1);
});

test("names as long as MCP servers use them (server prefix, 64 to 200 characters) are written as they are", async () => {
  for (const n of [64, 128, 200, 256]) {
    const name = `mcp__claude_ai_Google_Calendar__${"a".repeat(n - 32)}`;
    recordAction(tmp, { agent: AGENT, action: name, tool: name, outcome: "blocked", decision: "deny" });
    expect(last()).toMatchObject({ tool: name, action: name });
  }
});

test("amounts: 18 digits before the point pass, 19 do not, in the gateway, decide, record, approval, request and mandate", async () => {
  const ok = "9".repeat(18);
  const no = "9".repeat(19);
  const m = load(mandate());
  expect(decide(m, { action: "refund", amount: ok, currency: "USD" }).decision).toBe("allow");
  expect(decide(m, { action: "refund", amount: no, currency: "USD" }).decision).toBe("deny");
  expect(() => recordAction(tmp, { agent: AGENT, action: "refund", amount: no, currency: "USD", outcome: "ok", decision: "allow" })).toThrow("amount");
  const key = privateKeyFromPem(jane.privatePem);
  expect(() => makeApproval(key, { agent: AGENT, action: "refund", amount: no, currency: "USD", by: "person:j@a.com" })).toThrow("amount");
  expect(() => makeOnBehalfRequest(key, { requester: PEER, agent: AGENT, action: "refund", argsSha256: sha("x"), executorKeySha256: sha("y"), amount: no, currency: "USD" })).toThrow("amount");
  expect(() => load(mandate({ limits: [{ action: "refund", max_per_action: no, currency: "USD" }] }))).toThrow("max_per_action");
  const g = await gateway(mandate({ limits: [{ action: "refund", max_per_action: "200", currency: "USD" }], tool_map: { rf: { action: "refund", amount_arg: "a", currency_arg: "c" } } }));
  for (const a of ["9".repeat(1_000_000), `${"0".repeat(1_000_000)}5`]) expect(await g.call({ name: "rf", arguments: { a, c: "USD" } })).toContain("bad_arguments");
  expect(g.sent()).toBe(0);
  for (const l of lines()) expect(l.length).toBeLessThan(4000);
});

test("an on-behalf request with an oversized or foreign field is not kept, and a requester id has a length", async () => {
  const req = makeOnBehalfRequest(privateKeyFromPem(jane.privatePem), { requester: PEER, agent: AGENT, action: "answer", argsSha256: sha("x"), executorKeySha256: sha("y") });
  expect(requestShapeProblems(req)).toEqual([]);
  for (const bad of [{ ...req, sig: "x".repeat(4_000_000) }, { ...req, action: "x".repeat(4_000_000) }, { ...req, issued_at: `${"2".repeat(4_000_000)}` }, { ...req, ["k".repeat(4_000_000)]: 1 }, { ...req, ...Object.fromEntries(Array.from({ length: 50_000 }, (_, i) => [`k${i}`, 1])) }]) {
    const p = requestShapeProblems(bad);
    expect(p.length).toBeGreaterThan(0);
    expect(p.join("; ").length).toBeLessThan(3000);
  }
  const g = await gateway(mandate({ on_behalf: "both" }));
  await g.call({ name: "answer", arguments: {}, _meta: { "stet/on_behalf_of": PEER, "stet/on_behalf_request": { ...req, sig: "x".repeat(4_000_000) } } });
  expect(last().on_behalf_request).toBeUndefined();
  await g.call({ name: "answer", arguments: {}, _meta: { "stet/on_behalf_of": `agent:${"a".repeat(3_000_000)}.com/x` } });
  expect(last().on_behalf_of).toBeUndefined();
  expect(g.sent()).toBe(0);
  for (const l of [...lines(), ...g.logs]) expect(l.length).toBeLessThan(4000);
});

test("a file path or query of megabytes is served, and written short", () => {
  writeFileSync(join(tmp, "f.md"), "# x\n");
  ensureKeys(tmp);
  getFact(tmp, `${"./".repeat(1_500_000)}f.md`, { agent: "a", mode: "annotate" });
  expect(last().facts).toHaveLength(1);
  getFact(tmp, "./f.md", { agent: "a" });
  expect(last().query).toBe("./f.md");
  writeFileSync(join(tmp, ".stet", "config.yml"), "receipts:\n  query: plain\n");
  searchFacts(tmp, "x ".repeat(1_000_000), { agent: `agent:${"c".repeat(2_000_000)}` });
  for (const l of lines()) expect(l.length).toBeLessThan(6000);
});

test("last guard: no receipt line over 1 MB", () => {
  expect(() => writeReceipt(tmp, { kind: "act", agent: AGENT, tool: "t", facts: [], approved_by: "x".repeat(MAX_LINE) })).toThrow("too long");
  expect(readReceipts(tmp)).toHaveLength(0);
});

test("the split of argument names is linear and gives the same parts as before", () => {
  const old = (n: string) => n.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").split(/[^A-Za-z]+/).filter(Boolean).map((p) => p.toLowerCase());
  let seed = 7;
  const rnd = (n: number) => (seed = (seed * 48271) % 2147483647) % n;
  for (let i = 0; i < 20_000; i++) {
    const s = Array.from({ length: 1 + rnd(12) }, () => "ABZabz_1-"[rnd(9)]).join("");
    expect([s, nameParts(s)]).toEqual([s, old(s)]);
  }
  for (const s of ["totalUSDAmount", "HTMLPrice", "amountUSD", "order_total", "ABc", "ABcDEf"]) expect(nameParts(s)).toEqual(old(s));
  const t0 = performance.now();
  nameParts("A".repeat(1_000_000));
  expect(performance.now() - t0).toBeLessThan(2000);
});
