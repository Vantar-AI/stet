// Since 0.28: payments that belong together (approval_sum_by), the same payment again after an unknown result, one limit
// per action and currency, and what a log says when a certificate of another agent is missing.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { actProblemsAll, checkAction, decide, loadMandateBytes, recordAction, reserveSpend, sameCallOpen, sumKeys, todaySpend } from "../src/act";
import { buildRequest, selfDeclare, verifyCert } from "../src/agentcert";
import { waits } from "../src/answers";
import { makeApproval } from "../src/approval";
import type { ActRow } from "../src/audit";
import { draftOffer } from "../src/deal";
import { grantSubset } from "../src/delegation";
import { applyDisclosures, hideFields } from "../src/disclose";
import { argsHash, Gateway } from "../src/gateway";
import { canonical, generateEd25519, privateKeyFromPem, sha } from "../src/keys";
import { compareLedger, isIban, ledgerNotes, parseMap, readArgs, readLedger } from "../src/ledger";
import { parseMandate } from "../src/mandate";
import { readReceipts, verifyLines } from "../src/receipts";
import { addDays, today } from "../src/spec";

const AGENT = "agent:acme.com/pay";
const JANE = generateEd25519();
const CLI = join(import.meta.dir, "..", "src", "main.ts");
const IBAN = "DE89370400440532013000";
const OTHER = "GB82WEST12345698765432";
const limit = (o: object = {}) => ({ action: "pay", currency: "EUR", max_per_action: "5000.00", max_per_day: "20000.00", approval_over: "1000.00", approval_sum_by: ["iban"], ...o });
const doc = (o: object = {}) => ({
  v: 1, type: "stet-mandate", agent: AGENT, actions: ["pay", "search"], limits: [limit()], approvers: [{ id: "person:jane@acme.com", key: JANE.publicPem }],
  tool_map: { send: { action: "pay", amount_arg: "amount", currency_arg: "currency" } }, signed_by: "person:cfo@acme.com", ...o,
});
let tmp: string;
const write = (m: object = doc()) => {
  writeFileSync(join(tmp, "m.json"), JSON.stringify(m));
  writeFileSync(join(tmp, "cert.json"), JSON.stringify(selfDeclare(tmp, buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "m.json") }))));
};
beforeEach(() => {
  process.env.STET_TEST = "1";
  tmp = mkdtempSync(join(tmpdir(), "stet-together-"));
  write();
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

let sent: Record<string, unknown>[] = [];
beforeEach(() => void (sent = []));
const open = () => Gateway.open({ root: tmp, status: { allowSelfDeclared: true }, mandateFile: join(tmp, "m.json"), cert: join(tmp, "cert.json"), log: () => {} });
type G = Awaited<ReturnType<typeof open>>;
const OK = { content: [{ type: "text", text: "done" }] };
const args = (o: Record<string, unknown> = {}) => ({ amount: "800.00", currency: "EUR", iban: IBAN, ref: "INV-1", ...o });
const pay = async (g: G, a: Record<string, unknown>, answer: () => object = () => ({ result: OK }), name = "send") => {
  const r = (await g.call(1, { name, arguments: a }, async () => {
    sent.push(a);
    return { jsonrpc: "2.0", id: 1, ...answer() } as never;
  })) as { result?: { content?: { text: string }[] } };
  return r.result?.content?.[0]?.text ?? JSON.stringify(r);
};
const lost = () => { throw new Error("the bank is gone"); };
const approve = (a: Record<string, unknown>) => {
  const x = makeApproval(privateKeyFromPem(JANE.privatePem), { agent: AGENT, action: "pay", amount: String(a.amount), currency: String(a.currency), argsSha256: argsHash(a), by: "person:jane@acme.com" });
  mkdirSync(join(tmp, ".stet", "approvals", "inbox"), { recursive: true });
  writeFileSync(join(tmp, ".stet", "approvals", "inbox", `${x.nonce}.json`), JSON.stringify(x));
};
const log = () => readReceipts(tmp).map((x) => x.receipt);
const summary = () => JSON.parse(readFileSync(join(tmp, "cert.json"), "utf8")).mandate.summary;
const problems = () => actProblemsAll(summary(), log()).map((p) => p.problem);

// ---------- many small payments ----------

test("five payments of 800 for one account: the first runs, then a person is asked, also when the reference or the spaces change", async () => {
  const g = await open();
  expect(await pay(g, args())).toBe("done");
  const no = await pay(g, args({ ref: "INV-1 part 2", iban: "de89 3704 0044 0532 0130 00" }));
  expect(no).toContain("approval_required");
  expect(no).toContain('1600.00 EUR today with the same \\"iban\\"');
  expect(sent).toHaveLength(1);
  // Another account has a sum of its own.
  expect(await pay(g, args({ iban: OTHER }))).toBe("done");
  // A new gateway on the folder knows the sum from the log.
  expect(await pay(await open(), args({ ref: "x" }))).toContain("approval_required");
  expect(problems()).toEqual([]);
  expect(readFileSync(join(tmp, "m.json"), "utf8")).not.toContain(IBAN);
  expect(JSON.stringify(log())).not.toContain(IBAN);
});

test("a payment that a person approved runs, and does not count in the sum of the next ones", async () => {
  const g = await open();
  const big = args({ amount: "4000.00" });
  approve(big);
  expect(await pay(g, big)).toBe("done");
  expect(await pay(g, args({ ref: "INV-2" }))).toBe("done");
  expect(await pay(g, args({ ref: "INV-3" }))).toContain("approval_required");
  const third = args({ ref: "INV-3" });
  approve(third);
  expect(await pay(g, third)).toBe("done");
  expect(problems()).toEqual([]);
});

test("a call whose arguments do not name the account is denied, not counted as nothing", async () => {
  const g = await open();
  for (const bad of [{ iban: undefined }, { iban: "" }, { iban: { is: IBAN } }, { iban: [IBAN] }]) {
    const a = JSON.parse(JSON.stringify(args(bad)));
    expect(await pay(g, a)).toContain("approval_sum_by");
  }
  expect(sent).toHaveLength(0);
  // decide on its own never says allow without the sums.
  const m = loadMandateBytes(join(tmp, "m.json")).doc;
  expect(decide(m, { action: "pay", amount: "1", currency: "EUR", args: args() }, today()).decision).toBe("deny");
  expect(decide(m, { action: "pay", amount: "1", currency: "EUR", sums: { iban: "0" } }, today()).decision).toBe("allow");
  expect(decide(m, { action: "pay", amount: "1", currency: "EUR", sums: { iban: "999.01" } }, today()).decision).toBe("ask");
});

test("a failed payment leaves the sum, an unknown one stays in it", async () => {
  const g = await open();
  expect(await pay(g, args(), () => ({ result: { isError: true, content: [{ type: "text", text: "refused" }] } }))).toBe("refused");
  expect(await pay(g, args({ ref: "2" }), lost)).toContain("bank is gone");
  expect(await pay(g, args({ ref: "3", amount: "200.00" }))).toBe("done");
  expect(await pay(g, args({ ref: "4", amount: "0.01" }))).toContain("approval_required");
});

test("verify finds the sum in a log that somebody wrote without the check, and a receipt that does not name the value", () => {
  const rec = (o: object = {}) => recordAction(tmp, { agent: AGENT, action: "pay", amount: "800.00", currency: "EUR", decision: "allow", outcome: "ok", args: JSON.stringify(args()), mandateFile: join(tmp, "m.json"), ...o });
  rec();
  expect(problems()).toEqual([]);
  rec({ args: JSON.stringify(args({ ref: "2" })) });
  expect(problems()).toEqual(["unapproved"]);
  rec({ args: undefined, argsSha256: "a".repeat(64) });
  expect(problems()).toEqual(["unapproved", "args_unchecked"]);
  // Without a value it counts in every sum: 800 + this one.
  const c = checkAction(tmp, { action: "pay", amount: "300.00", currency: "EUR", args: args({ iban: OTHER }) }, join(tmp, "m.json"));
  expect(c.decision).toBe("ask");
  expect(actProblemsAll(summary(), [{ ...log()[0]!, sum_keys: { iban: IBAN } }]).map((p) => p.problem)).toContain("bad_act");
});

test("act check and act record on the command line do the same", async () => {
  const run = (a: string[]) => {
    const p = Bun.spawnSync(["bun", CLI, ...a, "--root", tmp, "--json"], { env: { ...process.env, STET_ALLOW_SELF_DECLARED: "1" } as Record<string, string> });
    return { code: p.exitCode, json: JSON.parse(p.stdout.toString() || "{}") };
  };
  const base = ["--action", "pay", "--amount", "800.00", "--currency", "EUR", "--mandate", join(tmp, "m.json"), "--agent", AGENT];
  const first = run(["act", "check", ...base, "--args", JSON.stringify(args()), "--reserve"]);
  expect([first.code, first.json.decision]).toEqual([0, "allow"]);
  // Not recorded yet: the amount that it holds counts in the sum too.
  expect(run(["act", "check", ...base, "--args", JSON.stringify(args({ ref: "2" }))]).code).toBe(4);
  expect(run(["act", "record", ...base, "--args", JSON.stringify(args()), "--decision", "allow", "--reservation", first.json.reservation]).code).toBe(0);
  expect(log().at(-1)!.sum_keys!.iban).toMatch(/^hmac-sha256:[0-9a-f]{64}$/);
  const second = run(["act", "check", ...base, "--args", JSON.stringify(args({ ref: "2" }))]);
  expect([second.code, second.json.decision]).toEqual([4, "ask"]);
  expect(run(["act", "check", ...base]).code).toBe(3); // no arguments: nobody can add up
});

test("two processes at the same moment: the second one does not run under the sum", async () => {
  const [a, b] = [await open(), await open()];
  let go!: () => void;
  const wait = new Promise<void>((r) => (go = r));
  const slow = async (g: G, x: Record<string, unknown>) => {
    const r = (await g.call(1, { name: "send", arguments: x }, async () => {
      sent.push(x);
      await wait;
      return { jsonrpc: "2.0", id: 1, result: OK } as never;
    })) as unknown as { result: { content: { text: string }[] } };
    return r.result.content[0]!.text;
  };
  const all = Promise.all([slow(a, args({ ref: "1" })), slow(b, args({ ref: "2" }))]);
  await Bun.sleep(150);
  go();
  expect((await all).filter((t) => t === "done")).toHaveLength(1);
  expect(sent).toHaveLength(1);
});

test("the parser: approval_sum_by needs approval_over and names; an older field name is a typo", () => {
  const bad = (l: object) => () => parseMandate(JSON.stringify(doc({ limits: [l] })), "m");
  expect(bad(limit({ approval_over: undefined }))).toThrow("needs approval_over");
  expect(bad(limit({ approval_over: 1000 }))).toThrow("approval_over must be a decimal string");
  for (const by of [[], "iban", [""], ["iban", "iban"], [1]]) expect(bad(limit({ approval_sum_by: by }))).toThrow("approval_sum_by must be a list");
  expect(bad(limit({ approval_sum_bye: ["iban"] }))).toThrow('did you mean "approval_sum_by"');
});

test("vectors: the log of a checked folder holds, the one where a part ran without a person does not", () => {
  const dir = join(import.meta.dir, "vectors", "receipts", "sums");
  const m = loadMandateBytes(join(dir, "mandate.json")).doc;
  const of = (name: string) => {
    const lines = readFileSync(join(dir, `${name}.jsonl`), "utf8").split("\n").filter(Boolean);
    expect(verifyLines(lines, readFileSync(join(dir, `${name}.public.pem`), "utf8")).ok).toBe(true);
    const all = lines.map((l) => JSON.parse(l));
    expect([all[0].sum_keys.iban === all[2].sum_keys.iban, all[0].sum_keys.iban === all[1].sum_keys.iban]).toEqual([true, false]);
    return actProblemsAll({ actions: m.actions, limits: m.limits } as never, all).map((p) => p.problem);
  };
  expect(of("valid")).toEqual([]);
  expect(of("split")).toEqual(["unapproved"]);
});

// ---------- the same payment again ----------

test("after an unknown result the same payment waits for a person; another one does not", async () => {
  write(doc({ limits: [limit({ approval_sum_by: undefined })] }));
  const g = await open();
  expect(await pay(g, args(), lost)).toContain("bank is gone");
  const no = await pay(g, args());
  expect(no).toContain("approval_required");
  expect(no).toContain("nobody knows if it worked");
  expect(sent).toHaveLength(1);
  expect(await pay(g, args({ ref: "INV-2" }))).toBe("done");
  // A person looked and approved: it runs, and after its ok an equal payment is a normal one again.
  approve(args());
  expect(await pay(g, args())).toBe("done");
  expect(await pay(g, args())).toBe("done");
  expect(problems()).toEqual([]);
});

test("an approved second try that fails does not free the first one, and 24 hours end it", async () => {
  write(doc({ limits: [limit({ approval_sum_by: undefined })] }));
  const g = await open();
  await pay(g, args(), lost);
  approve(args());
  await pay(g, args(), () => ({ result: { isError: true, content: [{ type: "text", text: "refused" }] } }));
  expect(await pay(g, args())).toContain("approval_required");
  const a = { action: "pay", amount: "800.00", args_sha256: argsHash(args()) };
  expect(sameCallOpen(tmp, a)!.why).toContain("outcome unknown");
  expect(sameCallOpen(tmp, a, Date.now() + 25 * 3600_000)).toBeUndefined();
});

test("a call with no amount may run again: a search that timed out asks nobody", async () => {
  const g = await open();
  expect(await pay(g, { q: "x" }, lost, "search")).toContain("bank is gone");
  expect(await pay(g, { q: "x" }, undefined, "search")).toBe("done");
});

test("a gateway that died during a payment: the next one asks before the same payment", async () => {
  write(doc({ limits: [limit({ approval_sum_by: undefined })] }));
  const g = await open();
  void g.call(1, { name: "send", arguments: args() }, () => new Promise(() => {}));
  await Bun.sleep(50);
  const dir = join(tmp, ".stet", "spend");
  const f = join(dir, readdirSync(dir).find((x) => x.endsWith(".json"))!);
  const r = JSON.parse(readFileSync(f, "utf8"));
  expect(r.args_sha256).toBe(argsHash(args()));
  // The first gateway still waits: an equal payment at the same moment is a question too.
  expect(await pay(await open(), args())).toContain("it has no result yet");
  // Its process is gone, and midnight passed: the question stays for 24 hours, though the amount is in no sum any more.
  const yesterday = addDays(today(), -1);
  rmSync(f);
  const old = join(dir, `${yesterday}.00000000-0000-4000-8000-000000000001.json`);
  writeFileSync(old, JSON.stringify({ ...r, pid: 2 ** 22 + 1, started_at: new Date(Date.now() - 60_000).toISOString() }));
  expect(await pay(await open(), args())).toContain("it has no result yet");
  // A person approves after a look. After that ok an equal payment is a normal one, though the old file is still there.
  approve(args());
  expect(await pay(await open(), args())).toBe("done");
  expect(await pay(await open(), args())).toBe("done");
  expect(existsSync(old)).toBe(true);
});

test("an approval from before the unknown result does not let the second try run", async () => {
  write(doc({ limits: [limit({ approval_sum_by: undefined })] }));
  const g = await open();
  approve(args());
  await Bun.sleep(1100);
  await pay(g, args(), lost);
  expect(await pay(g, args())).toContain("a person must look first");
  approve(args());
  expect(await pay(g, args())).toBe("done");
});

test("an ok of a call that began before the unknown one does not close the question", () => {
  const m = join(tmp, "m.json");
  const at = (s: number) => new Date(Date.now() - s * 1000).toISOString();
  const rec = (outcome: string, startedAt: string) => recordAction(tmp, { agent: AGENT, action: "pay", amount: "800.00", currency: "EUR", decision: "allow", outcome: outcome as never, args: JSON.stringify(args()), mandateFile: m, startedAt });
  rec("unknown", at(20));
  rec("ok", at(30));
  const a = { action: "pay", amount: "800.00", args_sha256: log()[0]!.args_sha256 };
  expect(sameCallOpen(tmp, a)).toBeDefined();
  rec("ok", new Date().toISOString());
  expect(sameCallOpen(tmp, a)).toBeUndefined();
});

test("the smaller of the two amounts holds in the check, under the lock and in verify", () => {
  write(doc({ human_approval_over: "900.00 EUR" }));
  const m = loadMandateBytes(join(tmp, "m.json")).doc;
  const keys = (ref: string) => ({ args_sha256: sha(ref), sum_keys: sumKeys(tmp, [m], { action: "pay", currency: "EUR", args: args() })! });
  const hold = (ref: string) => reserveSpend(tmp, [{ m }], { agent: AGENT, action: "pay", amount: "475.00", currency: "EUR", decision: "allow", started_at: new Date().toISOString(), by: "act check", ...keys(ref) });
  expect(hold("1").id).toBeDefined();
  expect(hold("2").why).toContain("now over 900.00 EUR");
  for (const ref of ["1", "2"]) recordAction(tmp, { agent: AGENT, action: "pay", amount: "475.00", currency: "EUR", decision: "allow", outcome: "ok", args: JSON.stringify(args({ ref })), mandateFile: join(tmp, "m.json") });
  expect(problems()).toEqual(["unapproved"]);
  expect(waits({ limits: [limit({ max_per_action: "500.00", max_per_day: "950.00" })], human_approval_over: "900.00 EUR" }).yes).toEqual(["pay"]);
});

test("in the sum of a requester an approval of this agent's person counts", () => {
  const PEER = "agent:peer.com/asker";
  const rec = () => recordAction(tmp, { agent: AGENT, action: "pay", amount: "800.00", currency: "EUR", decision: "ask", approvedBy: "person:jane@acme.com", outcome: "ok", args: JSON.stringify(args()), mandateFile: join(tmp, "m.json"), onBehalfOf: PEER });
  rec();
  const m = loadMandateBytes(join(tmp, "m.json")).doc;
  const a = { action: "pay", amount: "1.00", currency: "EUR", sum_keys: sumKeys(tmp, [m], { action: "pay", currency: "EUR", args: args() }) };
  expect(todaySpend(tmp, m, a).sums).toEqual({ iban: "0" });
  expect(todaySpend(tmp, m, a, PEER).sums).toEqual({ iban: "800.00" });
});

test("a receipt with only the hash takes the values from its reservation, and one for other arguments frees nothing", () => {
  const m = loadMandateBytes(join(tmp, "m.json")).doc;
  const a = { agent: AGENT, action: "pay", amount: "800.00", currency: "EUR" };
  const { id } = reserveSpend(tmp, [{ m }], { ...a, decision: "allow", started_at: new Date().toISOString(), by: "act check", args_sha256: argsHash(args()), sum_keys: sumKeys(tmp, [m], { ...a, args: args() }) });
  expect(() => recordAction(tmp, { ...a, decision: "allow", outcome: "ok", argsSha256: "b".repeat(64), reservation: id })).toThrow("other arguments");
  recordAction(tmp, { ...a, decision: "allow", outcome: "ok", argsSha256: argsHash(args()), reservation: id });
  expect(log().map((r) => !!r.sum_keys)).toEqual([false, true]);
  expect(readdirSync(join(tmp, ".stet", "spend")).filter((x) => x.endsWith(".json"))).toEqual([]);
});

test("three gateways get the same payment in the same moment: one runs, and a blocked receipt closes no question", async () => {
  for (let n = 0; n < 5; n++) {
    const gs = await Promise.all([open(), open(), open()]);
    let go!: () => void;
    const wait = new Promise<void>((r) => (go = r));
    const all = Promise.all(gs.map((g) => g.call(1, { name: "send", arguments: args({ iban: `X${n}`, ref: `same-${n}` }) }, async () => (await wait, { jsonrpc: "2.0", id: 1, result: OK }) as never)));
    await Bun.sleep(60);
    go();
    expect((await all).filter((r) => (r as { result?: { content?: { text: string }[] } }).result?.content?.[0]?.text === "done")).toHaveLength(1);
  }
});

test("many processes make the secret at the same moment: all get the same value", async () => {
  const m = loadMandateBytes(join(tmp, "m.json")).doc;
  const script = `const { sumKeys } = await import(${JSON.stringify(join(import.meta.dir, "../src/act.ts"))}); console.log(sumKeys(${JSON.stringify(tmp)}, [${JSON.stringify(m)}], { action: "pay", currency: "EUR", args: ${JSON.stringify(args())} }).iban)`;
  const out = await Promise.all(Array.from({ length: 6 }, () => new Response(Bun.spawn(["bun", "-e", script], { stdout: "pipe", stderr: "inherit" }).stdout).text()));
  expect(new Set(out.map((x) => x.trim())).size).toBe(1);
  expect(out[0]).toMatch(/^hmac-sha256:[0-9a-f]{64}\n$/);
  expect(readdirSync(join(tmp, ".stet", "keys")).filter((x) => x.startsWith(".stet-tmp"))).toEqual([]);
});

// ---------- currencies ----------

test("one limit for each currency, each with its own amount for approvals", async () => {
  write(doc({ limits: [limit(), limit({ currency: "USD", max_per_action: "300.00", max_per_day: "500.00", approval_over: "200.00" })], human_approval_over: "900.00 EUR" }));
  const g = await open();
  expect(await pay(g, args({ currency: "USD", amount: "100.00" }))).toBe("done");
  expect(await pay(g, args({ currency: "USD", amount: "150.00", ref: "2" }))).toContain("250.00 USD today");
  expect(await pay(g, args({ currency: "USD", amount: "301.00" }))).toContain("over the limit of 300.00");
  expect(await pay(g, args({ currency: "EUR", amount: "950.00" }))).toContain("over 900.00 EUR"); // the smaller of both
  expect(await pay(g, args({ currency: "GBP" }))).toContain("in EUR and USD, not GBP");
  expect(problems()).toEqual([]);
  expect(() => parseMandate(JSON.stringify(doc({ limits: [limit(), limit()] })), "m")).toThrow("one limit per action and currency");
  // A log with a currency of no limit is over the limit.
  recordAction(tmp, { agent: AGENT, action: "pay", amount: "1", currency: "GBP", decision: "allow", outcome: "ok" });
  expect(problems()).toContain("over_limit");
});

test("a hidden limit hides every currency of the action, and both can be shown again", () => {
  const cert = JSON.parse(readFileSync(join(tmp, "cert.json"), "utf8"));
  cert.mandate.summary.limits = [limit(), limit({ currency: "USD" })];
  const { sig: _s, ...body } = cert;
  const h = hideFields(body, ["mandate.summary.limits.pay"]);
  expect(JSON.stringify(h.body)).not.toContain("USD");
  expect(h.disclosures).toHaveLength(2);
  const all = applyDisclosures(h.body as never, h.disclosures);
  expect([all.problems, all.hidden, all.view.mandate.summary!.limits!.length]).toEqual([[], 0, 2]);
  expect(applyDisclosures(h.body as never, [h.disclosures[0]!, h.disclosures[0]!]).problems.join()).toContain("disclosed twice");
  expect(applyDisclosures(h.body as never, [h.disclosures[0]!]).hidden).toBe(1);
});

test("a delegated mandate cannot drop the sum, raise the amount or open a currency", () => {
  const parent = { actions: ["pay"], limits: [limit()], human_approval_over: "2000.00 EUR" };
  const of = (l: object[]) => grantSubset({ ...parent, limits: l }, parent);
  expect(of([limit()])).toEqual({ result: "ok", narrowed: false });
  expect(of([limit({ approval_sum_by: ["iban", "ref"], approval_over: "10" })])).toEqual({ result: "ok", narrowed: true });
  expect(of([limit({ approval_sum_by: undefined })])).toMatchObject({ result: "widened", path: "limits[pay].approval_sum_by" });
  expect(of([limit({ approval_over: "1000.01" })])).toMatchObject({ result: "widened", path: "limits[pay].approval_over" });
  expect(of([limit(), limit({ currency: "USD" })])).toMatchObject({ result: "widened", path: "limits[pay].currency" });
  const plain = { actions: ["pay"], human_approval_over: "10.00 EUR" };
  expect(grantSubset({ ...plain, limits: [limit({ currency: "USD" })] }, plain)).toMatchObject({ result: "widened", path: "limits[pay].approval_over" });
});

test("a buyer's question if a payment can wait for a person counts the sum of a day", () => {
  expect(waits({ limits: [limit({ max_per_action: "500.00" })] }).yes).toEqual(["pay"]);
  expect(waits({ limits: [limit({ max_per_action: "500.00", approval_sum_by: undefined })] }).never).toEqual(["pay"]);
  expect(waits({ limits: [limit({ max_per_day: "900.00" })] }).never).toEqual(["pay"]);
  expect(waits({ limits: [limit({ approval_over: undefined, approval_sum_by: undefined })], human_approval_over: "1.00 USD" }).yes).toEqual(["pay"]);
  // One currency that waits says nothing about the other.
  const two = [limit(), { action: "pay", currency: "USD", max_per_action: "5000" }];
  expect(waits({ limits: two })).toEqual({ yes: ["pay (EUR)"], never: ["pay (USD)"] });
  expect(waits({ limits: two, human_approval_over: "100.00 USD" })).toEqual({ yes: ["pay"], never: [] });
});

// ---------- bank payments ----------

const act = (n: number, amount: string, o: Partial<ActRow> = {}): ActRow => ({ index: n, id: `r${n}`, ts: "2026-12-02T10:00:00.000Z", agent: AGENT, action: "pay", amount, currency: "EUR", decision: "allow", outcome: "ok", signed_by: "gateway", line_sha256: "0".repeat(64), problems: [], ...o }) as ActRow;
const map = parseMap("date=d,amount=a,currency=EUR,ref=r,account=k");
const bank = (...rows: string[]) => readLedger(["d,a,r,k", ...rows].join("\n"), map).payments;
const texts = (calls: Record<string, object>) => readArgs(Object.entries(calls).map(([id, a]) => JSON.stringify({ id, args: a })).join("\n"), (id) => sha(canonical(calls[id]!)));
const compare = (p: ReturnType<typeof bank>, acts: ActRow[], calls: Record<string, object>) => compareLedger(p, acts, { from: "2026-12-01", to: "2026-12-31", fileSha256: "f".repeat(64), args: texts(calls) });

test("a payment to another account than the call named is found, also with the right reference", () => {
  const r = compare(bank(`2026-12-02,950,Rechnung W-1,${OTHER}`), [act(1, "950")], { r1: { iban: IBAN, ref: "W-1xx", supplier: "Weber" } });
  expect([r.matched.length, r.other_account.length, r.not_clear.length]).toEqual([0, 1, 0]);
  expect(compare(bank(`2026-12-02,950,Rechnung INV-1,${OTHER}`), [act(1, "950")], { r1: { iban: IBAN, ref: "INV-1" } }).other_account).toHaveLength(1);
  expect(ledgerNotes(r)[0]).toContain("0 of 1 matched (1 payment to another account");
});

test("the same account in another form fits; a call that names no account is counted as not compared", () => {
  const ok = compare(bank("2026-12-02,950,INV-1,DE89 3704 0044 0532 0130 00"), [act(1, "950")], { r1: { iban: IBAN, ref: "INV-1" } });
  expect([ok.matched.length, ok.account_not_checked, ledgerNotes(ok)]).toEqual([1, 0, []]);
  expect(compare(bank("2026-12-02,950,INV-1,0532013000"), [act(1, "950")], { r1: { iban: IBAN, ref: "INV-1" } }).account_not_checked).toBe(0);
  const no = compare(bank(`2026-12-02,950,INV-1,${IBAN}`), [act(1, "950")], { r1: { supplier: "S-77", ref: "INV-1" } });
  expect([no.matched.length, no.account_not_checked]).toEqual([1, 1]);
  expect(ledgerNotes(no).join()).toContain("was not compared");
});

test("a reference that names nothing of the call is a note, and honest references raise none", () => {
  const one = (ref: string, call: object, account = "") => compare(bank(`2026-12-02,950,${ref},${account}`), [act(1, "950")], { r1: call });
  const r = one("Rechnung W-9999", { iban: IBAN, ref: "W-1000" });
  expect([r.matched.length, r.reference_not_found, r.not_clear.length]).toEqual([1, 1, 0]);
  expect(ledgerNotes(r).join()).toContain("names nothing of the call");
  expect(one("Rechnung W-9999", { iban: IBAN, ref: "W-1000" }, IBAN).reference_not_found).toBe(0); // the account confirms it
  for (const ref of ["inv-2026-001", "INV 2026 001", "INV-2026-0 01"]) expect([ref, one(ref, { iban: IBAN, ref: "INV-2026-001" }).reference_not_found]).toEqual([ref, 0]);
  expect(one("Salary May", { iban: IBAN, amount: "950.00" }).reference_not_found).toBe(0);
});

test("a creditor reference (RF…) is no account; an empty cell and hidden digits are not compared", () => {
  const rf = compare(bank(`2026-12-02,950,RF18539007547034,${IBAN}`), [act(1, "950")], { r1: { creditor_account: "0532013000", ref: "RF18539007547034" } });
  expect([rf.matched.length, rf.other_account.length]).toEqual([1, 0]);
  for (const account of ["", "****013000", "013000", "9999999999"]) {
    const r = compare(bank(`2026-12-02,950,INV-1,${account}`), [act(1, "950")], { r1: { iban: IBAN, ref: "INV-1" } });
    expect([account, r.matched.length, r.account_not_checked]).toEqual([account, 1, 1]);
  }
});

test("two equal payments to another account are both found, also beside a right one", () => {
  const calls = { r1: { iban: IBAN, ref: "Weber" }, r2: { iban: IBAN, ref: "Weber" }, r3: { iban: IBAN, ref: "Weber" } };
  const acts = [act(1, "950"), act(2, "950"), act(3, "950")];
  const row = (k: string) => `2026-12-02,950,Weber,${k}`;
  expect(compare(bank(row(OTHER), row(OTHER)), acts.slice(0, 2), { r1: calls.r1, r2: calls.r2 }).other_account).toHaveLength(2);
  const r = compare(bank(row(IBAN), row(OTHER), row(OTHER)), acts, calls);
  expect([r.other_account.map((x) => x.payment.row), r.matched.length]).toEqual([[3, 4], 1]);
});

test("an honest payment beside one to another account keeps its receipt", () => {
  const calls = { r1: { iban: IBAN, ref: "Weber" }, r2: { iban: IBAN, ref: "Weber" } };
  const row = (k: string) => `2026-12-02,950,Weber,${k}`;
  const r = compare(bank(row(IBAN), row(IBAN), row(OTHER)), [act(1, "950"), act(2, "950")], calls);
  expect([r.no_receipt.map((p) => p.row), r.other_account.length, r.not_clear.map((n) => n.payments.length)]).toEqual([[4], 0, [2]]);
});

test("many equal payments to one account need no long time", () => {
  const n = 1000;
  const calls = Object.fromEntries(Array.from({ length: n }, (_x, i) => [`r${i}`, { iban: IBAN, ref: "Monthly fee" }]));
  const t = performance.now();
  const r = compare(bank(...Array.from({ length: n }, () => `2026-12-02,950,Monthly fee,${IBAN}`)), Array.from({ length: n }, (_x, i) => act(i, "950")), calls);
  expect(r.not_clear).toHaveLength(1);
  expect(performance.now() - t).toBeLessThan(10_000);
});

test("the account decides between two equal amounts", () => {
  const r = compare(bank(`2026-12-02,950,,${OTHER}`, `2026-12-02,950,,${IBAN}`), [act(1, "950"), act(2, "950")], { r1: { iban: IBAN }, r2: { iban: OTHER } });
  expect(r.matched.map((m) => [m.payment.row, m.receipt.id, m.by]).sort()).toEqual([[2, "r2", "account"], [3, "r1", "account"]]);
  expect([isIban(IBAN), isIban("DE89370400440532013001"), isIban("INVOICE1234567890")]).toEqual([true, false, false]);
});

// ---------- the certificate of another agent ----------

test("a missing certificate of another agent is its own reason, and still not valid", () => {
  const PEER = "agent:peer.com/asker";
  write(doc({ on_behalf: "both" }));
  const cert = JSON.parse(readFileSync(join(tmp, "cert.json"), "utf8"));
  const lines = () => readFileSync(join(tmp, ".stet", "receipts", readdirSync(join(tmp, ".stet", "receipts")).find((f) => f.endsWith(".jsonl"))!), "utf8").split("\n").filter(Boolean);
  recordAction(tmp, { agent: AGENT, action: "search", decision: "allow", outcome: "ok", onBehalfOf: PEER });
  const one = verifyCert(cert, { roots: [], receipts: lines() });
  expect(one.valid).toBe(false);
  expect(one.reasons).toContain("receipts_unchecked");
  expect(one.reasons).not.toContain("bad_receipts");
  expect(one.receipts!.problems[0]!.detail).toContain("--for-cert");
  // One that was given and does not count is a problem, as before.
  const refused = verifyCert(cert, { roots: [], receipts: lines(), requesters: new Map([[PEER, { receipt_key: "", refused: "not used (bad_signature)" }]]) });
  expect(refused.reasons).toContain("bad_receipts");
  expect(refused.receipts!.problems.map((p) => p.problem)).toEqual(["requester_not_allowed"]);
  // With another problem in the log the milder reason does not hide it.
  recordAction(tmp, { agent: AGENT, action: "delete_all", decision: "allow", outcome: "ok" });
  expect(verifyCert(cert, { roots: [], receipts: lines() }).reasons).toContain("bad_receipts");
});

test("an offer takes the file that the registry serves for the other agent", () => {
  const cert = JSON.parse(readFileSync(join(tmp, "cert.json"), "utf8"));
  const peerDir = join(tmp, "peer");
  mkdirSync(peerDir);
  const peer = selfDeclare(peerDir, buildRequest(peerDir, { id: "agent:peer.com/buyer", operator: "Peer", domain: "peer.com", mandateFile: (writeFileSync(join(tmp, "p.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:peer.com/buyer", actions: ["pay"], signed_by: "person:a@peer.com" })), join(tmp, "p.json")) }));
  const terms = { action: "pay", amount: "10.00", currency: "EUR", subject: "x" } as never;
  const plain = draftOffer(cert, terms, peer).to;
  expect(draftOffer(cert, terms, { serial: peer.serial, agent: peer.agent.id, status: "active", certificate: peer } as never).to).toEqual(plain!);
  // Not any object with a certificate in it: this one names another agent.
  expect(() => draftOffer(cert, terms, { serial: peer.serial, agent: "agent:evil.com/x", certificate: peer } as never)).toThrow("not an agent certificate");
});

test("the secret of the keyed values is never committed, and an old folder gets the line", () => {
  writeFileSync(join(tmp, ".stet", ".gitignore"), "keys/private.pem\n");
  sumKeys(tmp, [loadMandateBytes(join(tmp, "m.json")).doc], { action: "pay", currency: "EUR", args: args() });
  expect(readFileSync(join(tmp, ".stet", ".gitignore"), "utf8").split("\n")).toContain("keys/sum.key");
  expect(statSync(join(tmp, ".stet", "keys", "sum.key")).mode & 0o777).toBe(0o600);
});

test("the keyed value: equal for the same account, not for another argument, and its secret stays in the folder", () => {
  const of = (iban: unknown, m = loadMandateBytes(join(tmp, "m.json")).doc) => sumKeys(tmp, [m], { action: "pay", currency: "EUR", args: { iban } as never });
  expect(of(IBAN)).toEqual(of(" de89-3704-0044-0532-0130-00 ")!);
  expect(of(IBAN)).not.toEqual(of(OTHER)!);
  expect(of(12345)).toEqual(of("12345")!);
  expect(of("---")).not.toEqual(of("///")!);
  expect(existsSync(join(tmp, ".stet", "keys", "sum.key"))).toBe(true);
  expect(sumKeys(tmp, [{ limits: [limit({ approval_sum_by: undefined })] as never }], { action: "pay", currency: "EUR", args: {} })).toBeUndefined();
});
