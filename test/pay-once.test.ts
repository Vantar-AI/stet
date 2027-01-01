// Since 0.28: a second payment for the same thing waits for a person (once_by, RECEIPTS.md "Pay once").
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, setSystemTime, test } from "bun:test";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { actProblemsAll, checkAction, decide, loadMandateBytes, recordAction, reserveSpend, startOf, sumKeys, todaySpend } from "../src/act";
import { buildRequest, selfDeclare } from "../src/agentcert";
import { makeApproval } from "../src/approval";
import { grantSubset } from "../src/delegation";
import { argsHash, Gateway } from "../src/gateway";
import { generateEd25519, privateKeyFromPem, sha } from "../src/keys";
import { parseMandate } from "../src/mandate";
import { publicKeyPem, readReceipts, verifyLines } from "../src/receipts";

const AGENT = "agent:acme.com/pay";
const PEER = "agent:peer.com/asker";
const JANE = generateEd25519();
const CLI = join(import.meta.dir, "..", "src", "main.ts");
const IBAN = "DE89370400440532013000";
const limit = (o: object = {}) => ({ action: "pay", currency: "EUR", max_per_action: "5000.00", max_per_day: "20000.00", once_by: ["iban", "ref"], ...o });
const doc = (o: object = {}) => ({
  v: 1, type: "stet-mandate", agent: AGENT, actions: ["pay", "search"], limits: [limit(), limit({ currency: "USD" })], approvers: [{ id: "person:jane@acme.com", key: JANE.publicPem }],
  tool_map: { send: { action: "pay", amount_arg: "amount", currency_arg: "currency" } }, signed_by: "person:cfo@acme.com", ...o,
});
let tmp: string;
const file = () => join(tmp, "m.json");
const write = (m: object = doc()) => {
  writeFileSync(file(), JSON.stringify(m));
  writeFileSync(join(tmp, "cert.json"), JSON.stringify(selfDeclare(tmp, buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: file() }))));
};
let sent: Record<string, unknown>[] = [];
beforeEach(() => {
  process.env.STET_TEST = "1";
  sent = [];
  tmp = mkdtempSync(join(tmpdir(), "stet-once-"));
  write();
});
afterEach(() => {
  setSystemTime();
  rmSync(tmp, { recursive: true, force: true });
});

const open = () => Gateway.open({ root: tmp, status: { allowSelfDeclared: true }, mandateFile: file(), cert: join(tmp, "cert.json"), log: () => {} });
type G = Awaited<ReturnType<typeof open>>;
const OK = { content: [{ type: "text", text: "done" }] };
const args = (o: Record<string, unknown> = {}) => ({ amount: "480.00", currency: "EUR", iban: IBAN, ref: "INV-1", ...o });
const pay = async (g: G, a: Record<string, unknown>, answer: () => object = () => ({ result: OK }), name = "send") => {
  const r = (await g.call(1, { name, arguments: a }, async () => {
    sent.push(a);
    return { jsonrpc: "2.0", id: 1, ...answer() } as never;
  })) as { result?: { content?: { text: string }[] } };
  return r.result?.content?.[0]?.text ?? JSON.stringify(r);
};
const lost = () => { throw new Error("the bank is gone"); };
const failed = () => ({ result: { isError: true, content: [{ type: "text", text: "refused" }] } });
const approve = (a: Record<string, unknown>) => {
  const x = makeApproval(privateKeyFromPem(JANE.privatePem), { agent: AGENT, action: "pay", amount: String(a.amount), currency: String(a.currency), argsSha256: argsHash(a), by: "person:jane@acme.com" });
  mkdirSync(join(tmp, ".stet", "approvals", "inbox"), { recursive: true });
  writeFileSync(join(tmp, ".stet", "approvals", "inbox", `${x.nonce}.json`), JSON.stringify(x));
};
const log = () => readReceipts(tmp).map((x) => x.receipt);
const summary = () => JSON.parse(readFileSync(join(tmp, "cert.json"), "utf8")).mandate.summary;
const problems = () => actProblemsAll(summary(), log()).map((p) => p.problem);
const mandate = () => loadMandateBytes(file()).doc;
const rec = (o: object = {}, a: object = args()) => recordAction(tmp, { agent: AGENT, action: "pay", amount: "480.00", currency: "EUR", decision: "allow", outcome: "ok", args: JSON.stringify(a), mandateFile: file(), ...o });
const check = (a = args()) => checkAction(tmp, { action: "pay", amount: String(a.amount), currency: String(a.currency), args: a, args_sha256: argsHash(a) }, file());

test("the same invoice a second time waits for a person, also with another amount, currency or note, or in another form", async () => {
  const g = await open();
  expect(await pay(g, args())).toBe("done");
  for (const o of [{}, { amount: "479.99" }, { currency: "USD" }, { note: "again" }, { ref: "inv 1", iban: "de89 3704 0044 0532 0130 00" }]) {
    const no = await pay(g, args(o));
    expect(no).toContain("approval_required");
    expect(no).toContain('the same \\"iban\\" and \\"ref\\" was made already');
    expect(no).toContain("outcome ok");
  }
  expect(sent).toHaveLength(1);
  // Another invoice, and the same number of another supplier.
  expect(await pay(g, args({ ref: "INV-2" }))).toBe("done");
  expect(await pay(g, args({ iban: "GB82WEST12345698765432" }))).toBe("done");
  expect(await pay(g, { ref: "INV-1", iban: IBAN }, undefined, "search")).toBe("done"); // another action
  expect(problems()).toEqual([]);
  expect(readFileSync(join(tmp, ".stet", "receipts", readdirSync(join(tmp, ".stet", "receipts")).find((f) => f.endsWith(".jsonl"))!), "utf8")).not.toContain(IBAN);
});

test("a payment that failed can be made again, one with an unknown result not", async () => {
  const g = await open();
  await pay(g, args(), failed);
  expect(await pay(g, args())).toBe("done");
  await pay(g, args({ ref: "INV-2" }), lost);
  expect(await pay(g, args({ ref: "INV-2", amount: "1.00" }))).toContain("outcome unknown");
  expect(sent).toHaveLength(3);
});

test("weeks later, and after a restart, the invoice is still known", async () => {
  setSystemTime(new Date(Date.now() - 40 * 86_400_000));
  rec();
  setSystemTime();
  const c = check();
  expect(c.decision).toBe("ask");
  expect(c.why).toContain("outcome ok");
});

test("a person approves the second one: only after a look at the first, and for one call", async () => {
  const g = await open();
  approve(args());
  await Bun.sleep(1100);
  expect(await pay(g, args())).toBe("done"); // needs no approval
  expect(await pay(g, args())).toContain("approval_required"); // the approval from before does not count
  approve(args());
  expect(await pay(g, args())).toBe("done");
  expect(await pay(g, args())).toContain("approval_required");
  expect(sent).toHaveLength(2);
  expect(problems()).toEqual([]);
});

test("copies of an agent with one gateway each send one invoice at the same moment: one payment", async () => {
  for (let n = 0; n < 5; n++) {
    const gs = await Promise.all([open(), open(), open(), open()]);
    let go!: () => void;
    const wait = new Promise<void>((r) => (go = r));
    let paid = 0;
    const all = Promise.all(gs.map((g, i) => g.call(1, { name: "send", arguments: args({ ref: `same-${n}`, note: `copy ${i}` }) }, async () => (paid++, await wait, { jsonrpc: "2.0", id: 1, result: OK }) as never)));
    await Bun.sleep(60);
    go();
    await all;
    expect(paid).toBe(1);
  }
});

test("under the lock: what ran after the check stops the call, also one that a person approved", () => {
  const m = mandate();
  const keys = { args_sha256: argsHash(args()), sum_keys: sumKeys(tmp, [m], { action: "pay", currency: "EUR", args: args() })! };
  const hold = (o: object = {}) => reserveSpend(tmp, [{ m }], { agent: AGENT, action: "pay", amount: "480.00", currency: "EUR", decision: "allow", started_at: new Date().toISOString(), by: "act check", ...keys, args_sha256: "a".repeat(64), ...o });
  expect(hold({ sum_keys: undefined }).why).toContain("no text or number");
  expect(hold().id).toBeDefined();
  expect(hold().why).toContain("no result yet");
  expect(hold({ decision: "ask" }).why).toContain("Make the call again");
  expect(hold({ decision: "ask", signed_after: new Date(Date.now() - 5000).toISOString() }).why).toContain("no result yet");
  expect(hold({ decision: "ask", signed_after: check().signed_after }).id).toBeDefined();
});

test("the limits stay: an amount over them is denied, and a large second one names both reasons", async () => {
  write(doc({ limits: [limit({ approval_over: "400.00", approval_sum_by: ["iban"] })] }));
  rec({ decision: "ask", approvedBy: "person:jane@acme.com" });
  const c = check();
  expect(c.decision).toBe("ask");
  expect(c.why).toContain("is over 400.00 EUR");
  expect(c.why).toContain("was made already");
  expect(c.signed_after).toBe(log()[0]!.ts);
  expect(Object.keys(c.sum_keys!).sort()).toEqual(['["iban","ref"]', "iban"]);
  expect(check(args({ amount: "5000.01" })).decision).toBe("deny");
});

test("a call without the invoice number is denied, and decide alone never says yes", async () => {
  const g = await open();
  for (const ref of [undefined, "", "  ", null, ["INV-1"], { a: 1 }]) expect(await pay(g, args({ ref }))).toContain("once_by");
  expect(sent).toEqual([]);
  expect(await pay(g, args({ ref: 17 }))).toBe("done");
  expect(await pay(g, args({ ref: "17" }))).toContain("approval_required");
  const a = { action: "pay", amount: "1.00", currency: "EUR", args: args() };
  expect(decide(mandate(), a).decision).toBe("deny");
  expect(decide(mandate(), { ...a, once: {} }).decision).toBe("allow");
});

test("a log from before the rule: only the same call is known; a damaged log denies with its own reason", () => {
  write(doc({ limits: [limit({ once_by: undefined })] }));
  rec();
  write();
  expect(check().why).toContain("was made already");
  // It does not say which invoice it paid: for 24 hours each other one asks too, in this currency.
  expect(check(args({ ref: "INV-2" }))).toMatchObject({ decision: "ask", why: expect.stringContaining('does not say its "iban" and "ref"') });
  expect(check(args({ ref: "INV-2", currency: "USD" })).decision).toBe("allow");
  setSystemTime(new Date(Date.now() + 25 * 3600_000));
  expect(check().decision).toBe("ask");
  expect(check(args({ ref: "INV-2" })).decision).toBe("allow");
  setSystemTime();
  rec({}, args({ ref: "INV-9" }));
  rmSync(join(tmp, ".stet", "keys", "sum.key"));
  expect(check(args({ ref: "INV-9" })).decision).toBe("ask");
  const dir = join(tmp, ".stet", "receipts");
  const f = join(dir, readdirSync(dir).find((x) => x.endsWith(".jsonl"))!);
  rec({}, args({ ref: "INV-3" }));
  writeFileSync(f, readFileSync(f, "utf8").split("\n").slice(1).join("\n"));
  const c = check(args({ ref: "INV-4" }));
  expect(c.decision).toBe("deny");
  expect(c.why).toContain("cannot be trusted");
});

test("verify finds a second payment that no person approved, and a receipt that does not name the invoice", () => {
  rec();
  rec({ currency: "USD" }, args({ currency: "USD" }));
  expect(actProblemsAll(summary(), log())).toEqual([{ id: log()[1]!.id, problem: "unapproved", detail: expect.stringContaining(`as receipt ${log()[0]!.id}`) }]);
  rec({ outcome: "blocked", decision: "ask" });
  rec({ outcome: "error" }, args({ ref: "INV-5" }));
  rec({}, args({ ref: "INV-5" }));
  expect(problems()).toEqual(["unapproved"]);
  rec({ args: undefined, argsSha256: "b".repeat(64) });
  expect(problems()).toEqual(["args_unchecked", "unapproved"]);
  expect(verifyLines(readReceipts(tmp).map((x) => x.line), publicKeyPem(tmp)).problems).toEqual([]);
});

test("vectors: the second payment of an invoice waited in one log, and ran without a person in the other", () => {
  const dir = join(import.meta.dir, "vectors", "receipts", "once");
  const m = loadMandateBytes(join(dir, "mandate.json")).doc;
  const of = (name: string) => {
    const lines = readFileSync(join(dir, `${name}.jsonl`), "utf8").split("\n").filter(Boolean);
    expect(verifyLines(lines, readFileSync(join(dir, `${name}.public.pem`), "utf8")).ok).toBe(true);
    return actProblemsAll({ actions: m.actions, limits: m.limits } as never, lines.map((l) => JSON.parse(l))).map((p) => p.problem);
  };
  expect(of("valid")).toEqual([]);
  expect(of("twice")).toEqual(["unapproved"]);
});

test("for a requester with the rule only the calls made for it count, and an approval of this agent's person does not help", () => {
  const m = mandate();
  rec();
  const a = { action: "pay", amount: "1.00", currency: "EUR", sum_keys: sumKeys(tmp, [m], { action: "pay", currency: "EUR", args: args() }), args_sha256: "c".repeat(64) };
  expect(todaySpend(tmp, m, a).once?.why).toBeDefined();
  expect(todaySpend(tmp, m, a, PEER).once).toEqual({});
  rec({ onBehalfOf: PEER, decision: "ask", approvedBy: "person:jane@acme.com" });
  expect(todaySpend(tmp, m, a, PEER).once?.why).toBeDefined();
  const own = { ...m, limits: undefined };
  const r = reserveSpend(tmp, [{ m: own }, { m, requester: PEER }], { agent: AGENT, on_behalf_of: PEER, decision: "ask", signed_after: new Date().toISOString(), started_at: new Date().toISOString(), by: "act check", ...a });
  expect(r.why).toContain("was made already");
});

test("the parser and a delegated mandate", () => {
  const p = (o: object) => () => parseMandate(JSON.stringify(doc({ limits: [limit(o)] })), "m.json");
  expect(p({})).not.toThrow();
  for (const once_by of [[], ["a", "a"], "ref", [""], [1], ['["ref"]'], Array.from({ length: 9 }, (_, i) => `n${i}`)]) expect(p({ once_by })).toThrow("once_by must be a list of 1 to 8");
  expect(p({ approval_over: "1.00", approval_sum_by: ['["iban","ref"]'] })).toThrow("approval_sum_by must be");
  const g = (once_by?: string[]) => ({ actions: ["pay"], limits: [limit({ once_by }) as never] });
  expect(grantSubset(g(["ref"]), g(["iban", "ref"]))).toMatchObject({ result: "widened" }); // a call without iban: the parent denies
  expect(grantSubset(g(["ref", "iban"]), g(["iban", "ref"])).result).toBe("ok");
  expect(grantSubset(g(), g(["ref"]))).toMatchObject({ result: "widened", path: "limits[pay].once_by" });
  expect(grantSubset(g(["ref", "note"]), g(["ref"]))).toMatchObject({ result: "widened" });
});

test("on the command line: mandate new, act check --reserve, act record", async () => {
  const run = async (...a: string[]) => {
    const p = Bun.spawn(["bun", CLI, ...a, "--json"], { cwd: tmp, stdout: "pipe", stderr: "pipe", env: { ...process.env, STET_DIR: tmp } });
    const [out, code] = [await new Response(p.stdout).text(), await p.exited];
    return { code, ...JSON.parse(out) };
  };
  const made = await run("mandate", "new", "new.json", "--agent", AGENT, "--by", "person:cfo@acme.com", "--action", "pay", "--amount-actions", "pay", "--max-per-action", "5000.00", "--max-per-day", "20000.00", "--currency", "EUR", "--once-by", "iban,ref");
  expect(made.code).toBe(0);
  expect(JSON.parse(readFileSync(join(tmp, "new.json"), "utf8")).limits[0].once_by).toEqual(["iban", "ref"]);
  const call = ["--agent", AGENT, "--action", "pay", "--amount", "480.00", "--currency", "EUR", "--mandate", "new.json", "--args", JSON.stringify(args())];
  const first = await run("act", "check", ...call, "--reserve");
  expect(first).toMatchObject({ code: 0, decision: "allow" });
  expect(await run("act", "check", ...call, "--reserve")).toMatchObject({ code: 4, decision: "ask" });
  expect((await run("act", "record", ...call, "--reservation", first.reservation, "--decision", "allow", "--outcome", "ok")).code).toBe(0);
  expect(log()[0]!.started_at).toBeDefined(); // from the reservation
  // A file with an approval that cannot be read: the command says why, and the receipt keeps its start time (review R3-001).
  const other = [...call.slice(0, -1), JSON.stringify({ ...args(), ref: "other" })];
  const held = await run("act", "check", ...other, "--reserve");
  writeFileSync(join(tmp, "twice.json"), '{"amount":"1.00","amount":"480.00"}');
  expect(await run("act", "record", ...other, "--reservation", held.reservation, "--decision", "allow", "--outcome", "ok", "--approval", "twice.json")).toMatchObject({ code: 1, written: true, ignored: expect.arrayContaining([expect.stringContaining("has a key twice")]) });
  expect(log()[1]!.started_at).toBeDefined();
  const again = await run("act", "check", ...call, "--reserve");
  expect(again).toMatchObject({ code: 4, decision: "ask" });
  expect(again.why).toContain("outcome ok");
  // A name alone does not say what the person knew. With the time of the question it does.
  const by = ["--reserve", "--approved-by", "person:jane@acme.com"];
  expect(await run("act", "check", ...call, ...by)).toMatchObject({ code: 3, decision: "deny", why: expect.stringContaining("The yes of person:jane@acme.com does not count: nobody can tell") });
  expect(await run("act", "check", ...call, ...by, "--asked-at", first.asked_at ?? "2026-01-01T00:00:00.000Z")).toMatchObject({ code: 3, why: expect.stringContaining("from before that call") });
  expect((await run("act", "check", ...call, ...by, "--asked-at", "2099-01-01T00:00:00Z")).code).toBe(2);
  expect(await run("act", "check", ...call, ...by, "--asked-at", again.asked_at)).toMatchObject({ code: 4, decision: "ask", reservation: expect.any(String) });
  // An approver without an amount, and the warning when there is none.
  expect(made.warnings.join()).toContain("nobody can approve a second payment");
  writeFileSync(join(tmp, "jane.pem"), JANE.publicPem);
  const two = await run("mandate", "new", "two.json", "--agent", AGENT, "--by", "person:cfo@acme.com", "--action", "pay", "--amount-actions", "pay", "--max-per-action", "5000.00", "--max-per-day", "20000.00", "--currency", "EUR", "--once-by", "iban,ref", "--approver", "person:jane@acme.com=jane.pem");
  expect(two).toMatchObject({ code: 0 });
  expect(two.warnings).toBeUndefined();
});

const KEY = '["iban","ref"]';
const reserveCall = (o: object = {}, a = args()) => {
  const m = mandate();
  return reserveSpend(tmp, [{ m }], { agent: AGENT, action: "pay", amount: "480.00", currency: "EUR", decision: "allow", started_at: new Date().toISOString(), by: "act check", args_sha256: argsHash(a), sum_keys: sumKeys(tmp, [m], { action: "pay", currency: "EUR", args: a }), ...o }).id!;
};

test("a receipt takes the invoice from its reservation, also when nobody gives the arguments", () => {
  recordAction(tmp, { agent: AGENT, action: "pay", amount: "480.00", currency: "EUR", decision: "allow", outcome: "ok", reservation: reserveCall() });
  expect(log()[0]!.sum_keys?.[KEY]).toBeDefined();
  expect(check(args({ note: "again" })).why).toContain("was made already");
  expect(check(args({ ref: "INV-2" })).decision).toBe("allow");
});

test("a receipt without an amount names its invoice, and the command that repairs one asks for the arguments", () => {
  rec({ amount: undefined, currency: undefined });
  expect(log()[0]!.sum_keys?.[KEY]).toBeDefined();
  const c = check(args({ ref: "INV-2" }));
  expect(c.decision).toBe("deny");
  expect(c.why).toContain("--args-file");
  rec({ tool: `repair:${log()[0]!.id}` });
  expect(check(args({ ref: "INV-2" })).decision).toBe("allow");
  expect(check(args({ amount: "480.0" })).decision).toBe("ask");
  // Repaired without the arguments: any invoice can be the one that it paid.
  rec({ amount: undefined, currency: undefined, args: undefined });
  rec({ tool: `repair:${log().at(-1)!.id}`, args: undefined });
  expect(check(args({ ref: "INV-3" })).why).toContain("does not say its");
});

test("verify: the order in which the calls began counts, and an approval from before the first call does not", () => {
  const jane = (at: Date) => {
    setSystemTime(at);
    const x = makeApproval(privateKeyFromPem(JANE.privatePem), { agent: AGENT, action: "pay", amount: "480.00", currency: "EUR", argsSha256: argsHash(args()), by: "person:jane@acme.com" });
    setSystemTime();
    return x;
  };
  const ago = (s: number) => new Date(Date.now() - s * 1000);
  const approved = (at: Date, startedAt: Date) => recordAction(tmp, { agent: AGENT, action: "pay", amount: "480.00", currency: "EUR", decision: "ask", outcome: "ok", args: JSON.stringify({ amount: "480.00", currency: "EUR", iban: IBAN, ref: "INV-1" }), argsSha256: undefined, approval: jane(at), tool: "pay", mandateFile: file(), startedAt: startedAt.toISOString() });
  const body = JSON.stringify(args());
  expect(argsHash(args())).toBe(argsHash(JSON.parse(body)));
  // B was approved while A ran, and ended first: nothing is wrong.
  approved(ago(20), ago(10));
  rec({ startedAt: ago(30).toISOString() });
  expect(problems()).toEqual([]);
  // A third one, with an approval from before the second.
  approved(ago(25), new Date());
  expect(actProblemsAll(summary(), log())).toEqual([{ id: log()[2]!.id, problem: "unapproved", detail: expect.stringContaining("from before that call began") }]);
});

test("signed_only and a second payment: the reason names both", () => {
  write(doc({ on_behalf_actions: { pay: "signed_only" }, on_behalf: "both" }));
  rec({ decision: "ask", approvedBy: "person:jane@acme.com" });
  const why = check().why;
  expect(why).toContain("signed_only");
  expect(why).toContain("was made already");
});

test("a call whose process died: its file stays, days later too, and an unreadable or future one is no yes", () => {
  const dir = join(tmp, ".stet", "spend");
  const id = reserveCall();
  const text = readFileSync(join(dir, `${id}.json`), "utf8");
  setSystemTime(new Date(Date.now() + 4 * 86_400_000));
  reserveCall({}, args({ ref: "INV-2" })); // removes what is old
  expect(check().why).toContain("no result yet");
  expect(check(args({ ref: "INV-3" })).decision).toBe("allow");
  setSystemTime();
  rmSync(dir, { recursive: true });
  mkdirSync(dir);
  const at = (d: number) => join(dir, `${new Date(Date.now() + d * 86_400_000).toISOString().slice(0, 10)}.00000000-0000-4000-8000-000000000001.json`);
  writeFileSync(at(1), text);
  expect(check().why).toContain("no result yet");
  rmSync(at(1));
  writeFileSync(at(-1), text.slice(0, 40));
  expect(check()).toMatchObject({ decision: "ask", why: expect.stringContaining("nobody can tell") });
});

test("under the lock an approval does not cover a call that began before it and was written after it", () => {
  const early = new Date(Date.now() - 60_000).toISOString();
  reserveCall({ started_at: early });
  const m = mandate();
  const second = reserveSpend(tmp, [{ m }], { agent: AGENT, action: "pay", amount: "480.00", currency: "EUR", decision: "ask", signed_after: new Date(Date.now() - 30_000).toISOString(), started_at: early, by: "act check", args_sha256: argsHash(args()), sum_keys: sumKeys(tmp, [m], { action: "pay", currency: "EUR", args: args() }) });
  expect(second.why).toContain("no result yet");
});

test("invisible letters do not make another invoice", () => {
  rec();
  for (const x of ["\u3164", "\u115f", "\uffa0", "\u200b", "\u00ad"]) expect(check(args({ ref: `INV-1${x}` })).decision).toBe("ask");
});

test("only a real repair hides a receipt: not a tool with that name, and not one that says no invoice", async () => {
  const g = await open();
  expect(await pay(g, args())).toBe("done");
  const id = log()[0]!.id;
  expect(await pay(g, {}, undefined, `repair:${id}`)).toContain("mandate_deny");
  recordAction(tmp, { agent: AGENT, action: "search", tool: `repair:${id}`, decision: "deny", outcome: "blocked" });
  rec({ tool: `repair:${id}` }, args({ ref: "INV-8" })); // a receipt that names its invoice cannot be repaired away
  expect(check(args({ note: "x" })).why).toContain("was made already");
  // The first receipt has the invoice and no amount, the repair has no arguments: the invoice stays known.
  rec({ amount: undefined, currency: undefined }, args({ ref: "INV-6" }));
  rec({ tool: `repair:${log().at(-1)!.id}`, args: undefined });
  setSystemTime(new Date(Date.now() + 2 * 86_400_000));
  expect(check(args({ ref: "INV-6", note: "x" })).why).toContain("was made already");
  expect(check(args({ ref: "INV-7" })).decision).toBe("allow");
});

test("the reservation of another call gives no invoice to a receipt", () => {
  const id = reserveCall();
  expect(() => recordAction(tmp, { agent: AGENT, action: "pay", amount: "99.00", currency: "EUR", decision: "allow", outcome: "ok", reservation: id, mandateFile: file() })).toThrow("is for another call");
  expect(log()[0]!.sum_keys).toBeUndefined();
  expect(check(args({ ref: "INV-2", amount: "99.00" })).decision).toBe("ask");
  // The start time of its own call, when the caller says an earlier one.
  const own = reserveCall({ decision: "ask", signed_after: new Date().toISOString() }, args({ ref: "INV-3" }));
  const call = { agent: AGENT, action: "pay", amount: "480.00", currency: "EUR", reservation: own, decision: "ask" as const };
  const at = JSON.parse(readFileSync(join(tmp, ".stet", "spend", `${own}.json`), "utf8")).started_at;
  expect(startOf(tmp, { ...call, startedAt: "2026-01-01T00:00:00Z" })).toBe(at);
  expect(startOf(tmp, { ...call, startedAt: "2099-01-01T00:00:00Z" })).toBe("2099-01-01T00:00:00Z");
  expect(startOf(tmp, { ...call, amount: "1.00", startedAt: "2026-01-01T00:00:00Z" })).toBe("2026-01-01T00:00:00Z");
  expect(startOf(tmp, { ...call, decision: "allow" })).toBe(at);
  expect(startOf(tmp, call)).toBeUndefined();
});

test("verify does not accuse the first payment when the approved second one began to ask earlier", () => {
  const start = (s: number) => new Date(Date.now() - s * 1000).toISOString();
  approve(args());
  const dir = join(tmp, ".stet", "approvals", "inbox");
  const approval = JSON.parse(readFileSync(join(dir, readdirSync(dir)[0]!), "utf8"));
  const second = (o: object = {}) => ({ id: "b", kind: "act", agent: AGENT, action: "pay", amount: "480.00", currency: "EUR", decision: "ask", outcome: "ok", args_sha256: argsHash(args()), sum_keys: { [KEY]: `hmac-sha256:${"a".repeat(64)}` }, ts: start(1), started_at: start(30), approved_by: "person:jane@acme.com", approval, ...o });
  const first = second({ id: "a", decision: "allow", approval: undefined, approved_by: undefined, ts: start(5), started_at: start(10) });
  const said = (l: object[]) => actProblemsAll(summary(), l as never).filter((p) => p.detail?.includes("once_by")).map((p) => p.id);
  expect(said([first, second()])).toEqual([]);
  // In the same second, but the person signed before the other one began.
  const t = Date.parse(approval.approved_at);
  expect(said([second({ started_at: new Date(t).toISOString() }), second({ id: "c", decision: "allow", approval: undefined, started_at: new Date(t + 1).toISOString(), ts: new Date(t + 2).toISOString() })])).toEqual(["c"]);
  // Without a person who knew, the later one is the second.
  expect(said([first, second({ decision: "allow", approval: undefined })])).toEqual(["a"]);
});

test("a file that nobody can read: it stays, and a person who saw it can approve", async () => {
  const dir = join(tmp, ".stet", "spend");
  mkdirSync(dir, { recursive: true });
  const f = join(dir, `${new Date(Date.now() - 3 * 86_400_000).toISOString().slice(0, 10)}.00000000-0000-4000-8000-000000000001.json`);
  writeFileSync(f, "{");
  const g = await open();
  expect(await pay(g, args())).toContain("cannot be read as a reserved amount");
  await Bun.sleep(1100);
  approve(args());
  expect(await pay(g, args())).toBe("done");
  expect(readdirSync(dir)).toHaveLength(1);
  expect(await pay(g, args({ ref: "INV-2" }))).toContain("cannot be read as a reserved amount");
});

test("a file that cannot be read hides no payment that is in the log: both reasons, and the later time counts", async () => {
  const dir = join(tmp, ".stet", "spend");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, `${new Date(Date.now() - 86_400_000).toISOString().slice(0, 10)}.00000000-0000-4000-8000-000000000001.json`), "{");
  await Bun.sleep(1100);
  approve(args());
  approve(args());
  await Bun.sleep(1100);
  const g = await open();
  expect(await pay(g, args())).toBe("done");
  const no = await pay(g, args());
  expect(no).toContain("was made already");
  expect(no).toContain("cannot be read as a reserved amount");
  expect(sent).toHaveLength(1);
});

test("a repair with other values does not hide a call with exactly the same arguments", () => {
  rec({ args: undefined, argsSha256: argsHash(args()) });
  rec({ tool: `repair:${log()[0]!.id}` }, args({ ref: "Z" }));
  expect(check()).toMatchObject({ decision: "ask" });
  expect(check(args({ ref: "INV-2" })).decision).toBe("allow");
});

test("an approved call recorded after another one, without a start time, keeps its approval", async () => {
  write(doc({ limits: [limit({ once_by: undefined, approval_over: "100.00" })] }));
  const run = async (...a: string[]) => {
    const p = Bun.spawn(["bun", CLI, "act", ...a, "--action=pay", "--currency=EUR", `--agent=${AGENT}`, "--mandate=m.json", "--json"], { cwd: tmp, stdout: "pipe", stderr: "pipe", env: { ...process.env, STET_DIR: tmp } });
    return { out: JSON.parse(await new Response(p.stdout).text()), code: await p.exited };
  };
  const body = JSON.stringify(args());
  approve(args());
  const x = makeApproval(privateKeyFromPem(JANE.privatePem), { agent: AGENT, action: "pay", amount: "480.00", currency: "EUR", argsSha256: sha(body), by: "person:jane@acme.com" });
  writeFileSync(join(tmp, "a.json"), JSON.stringify(x));
  const c = await run("check", "--amount=480.00", `--args=${body}`, "--reserve", "--approval=a.json");
  expect(c.code).toBe(0);
  rec({ amount: "5.00" }, args({ ref: "INV-5" }));
  expect((await run("record", "--amount=480.00", `--args=${body}`, "--decision=ask", "--outcome=ok", "--approval=a.json", `--reservation=${c.out.reservation}`)).code).toBe(0);
  expect(log().at(-1)!.approved_by).toBe("person:jane@acme.com");
});
