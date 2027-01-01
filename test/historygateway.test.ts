// The history rules through stet gateway (0.32): signed approvals, parallel calls, calls for another agent, a lost log.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, setSystemTime, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { actProblemsAll, recordAction, reserveSpend, loadMandateBytes, sumKeys, todaySpend } from "../src/act";
import { buildRequest, selfDeclare } from "../src/agentcert";
import { makeApproval } from "../src/approval";
import { argsHash, Gateway } from "../src/gateway";
import { generateEd25519, privateKeyFromPem, sha, signWith } from "../src/keys";
import { DaySums } from "../src/history";
import { readReceipts } from "../src/receipts";

const AGENT = "agent:acme.com/pay";
const PEER = "agent:peer.com/asker";
const JANE = generateEd25519();
const A = "DE89370400440532013000";
const B = "GB82WEST12345698765432";
let tmp: string;
const file = () => join(tmp, "m.json");
const write = (history: unknown[]) => {
  writeFileSync(file(), JSON.stringify({
    v: 1, type: "stet-mandate", agent: AGENT, actions: ["pay", "search"], limits: [{ action: "pay", currency: "EUR", max_per_action: "5000.00" }], history, approvers: [{ id: "person:jane@acme.com", key: JANE.publicPem }],
    tool_map: { send: { action: "pay", amount_arg: "amount", currency_arg: "currency" }, find: { action: "search" } }, signed_by: "person:cfo@acme.com",
  }));
  writeFileSync(join(tmp, "cert.json"), JSON.stringify(selfDeclare(tmp, buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: file() }))));
};
beforeEach(() => {
  process.env.STET_TEST = "1";
  tmp = mkdtempSync(join(tmpdir(), "stet-history-gw-"));
});
afterEach(() => {
  setSystemTime();
  rmSync(tmp, { recursive: true, force: true });
});
const open = () => Gateway.open({ root: tmp, status: { allowSelfDeclared: true }, mandateFile: file(), cert: join(tmp, "cert.json"), log: () => {} });
type G = Awaited<ReturnType<typeof open>>;
let went = 0;
const send = async (g: G, name: string, a: Record<string, unknown>, answer: () => object = () => ({ result: { content: [{ type: "text", text: "done" }] } })) => {
  const r = (await g.call(1, { name, arguments: a }, async () => {
    went++;
    return { jsonrpc: "2.0", id: 1, ...answer() } as never;
  })) as { result?: { content?: { text: string }[] } };
  return r.result?.content?.[0]?.text ?? JSON.stringify(r);
};
const args = (iban: string, amount = "20.00") => ({ amount, currency: "EUR", iban });
const approve = (a: Record<string, unknown>, bind = true) => {
  const x = makeApproval(privateKeyFromPem(JANE.privatePem), { agent: AGENT, action: "pay", amount: String(a.amount), currency: "EUR", ...(bind ? { argsSha256: argsHash(a) } : {}), by: "person:jane@acme.com" });
  mkdirSync(join(tmp, ".stet", "approvals", "inbox"), { recursive: true });
  writeFileSync(join(tmp, ".stet", "approvals", "inbox", `${x.nonce}.json`), JSON.stringify(x));
};
const problems = () => actProblemsAll(JSON.parse(readFileSync(join(tmp, "cert.json"), "utf8")).mandate.summary, readReceipts(tmp).map((x) => x.receipt)).map((p) => p.problem);

test("a person approves the first payment to an account once, also over a restart; the log holds", async () => {
  write([{ action: "pay", first_time_by: ["iban"] }]);
  const g = await open();
  expect(await send(g, "send", args(A))).toContain("first_time_by");
  approve(args(A), false); // it does not say which account: no approval for this call
  expect(await send(g, "send", args(A))).not.toBe("done");
  approve(args(A));
  expect(await send(g, "send", args(A))).toBe("done");
  expect(await send(g, "send", args(A, "3000.00"))).toBe("done");
  expect(await send(await open(), "send", args(A))).toBe("done");
  expect(await send(g, "send", args(B))).toContain("first_time_by");
  expect(await send(g, "send", { amount: "1.00", currency: "EUR" })).toContain("no text or number");
  expect(await send(g, "find", {})).toBe("done");
  expect(problems()).toEqual([]);
});

test("an approval that does not count makes no payee known: of another key, in a line without our signature, used before, or of a person who may no longer approve", async () => {
  write([{ action: "pay", first_time_by: ["iban"] }]);
  const g = await open();
  const m = loadMandateBytes(file()).doc;
  const big = args(A, "4999.00");
  const sum_keys = sumKeys(tmp, [m], { action: "pay", currency: "EUR", args: big });
  // The agent takes its own mandate with its own approver, and records a payment that never was.
  const own = generateEd25519();
  const mine = { doc: { ...m, approvers: [{ id: "person:jane@acme.com", key: own.publicPem }] }, path: "own.json" };
  const ap = (pem: string, a = big, of = a) => makeApproval(privateKeyFromPem(pem), { agent: AGENT, action: "pay", amount: a.amount, currency: "EUR", argsSha256: argsHash(of), by: "person:jane@acme.com" });
  const rec = (approval: unknown, a = big, more: object = {}) => recordAction(tmp, { agent: AGENT, action: "pay", amount: a.amount, currency: "EUR", args: JSON.stringify(a), argsSha256: argsHash(a), decision: "ask", outcome: "ok", approval, mandateFile: mine, ...more });
  rec(ap(own.privatePem));
  expect(readReceipts(tmp).at(-1)!.receipt.approved_by).toBe("person:jane@acme.com");
  const asks = async () => expect(await send(g, "send", big)).toContain("first_time_by");
  await asks();
  // A line that somebody wrote into the file, with the right values and no signature of this folder.
  const day = join(tmp, ".stet", "receipts", readdirSync(join(tmp, ".stet", "receipts")).at(-1)!);
  const last = readReceipts(tmp).at(-1)!;
  writeFileSync(day, `${JSON.stringify({ ...last.receipt, id: "x1", approval: ap(JANE.privatePem), prev: sha(last.line), sig: "forged" })}\n`, { flag: "a" });
  await asks();
  // A real approval for another account, with the keyed value of this one.
  const other = args(B, "1.00");
  recordAction(tmp, { agent: AGENT, action: "pay", amount: "1.00", currency: "EUR", argsSha256: argsHash(other), sumKeys: sum_keys, decision: "ask", outcome: "ok", approval: ap(JANE.privatePem, other), approvedBy: "person:jane@acme.com", mandateFile: file() });
  const key = { mandate: m, known: (signer?: string) => todaySpend(tmp, m, { action: "pay", amount: "1.00", currency: "EUR", sum_keys }, undefined, Object.assign(new DaySums(), { signer })).known };
  // The folder key signed it. A gateway with its own key believes only its own receipts.
  expect(key.known(generateEd25519().publicPem)).toBe(false);
});

test("somebody who can write files but has no private key makes no payee known, also with a public key of their own in the folder", async () => {
  write([{ action: "pay", first_time_by: ["iban"] }]);
  const g = await open();
  const m = loadMandateBytes(file()).doc;
  expect(await send(g, "find", {})).toBe("done"); // the log has a line
  const [real, big] = [args(B, "1.00"), args(A, "4999.00")];
  // A real approval for B that was not used yet, in a receipt with the keyed value of A.
  const approval = makeApproval(privateKeyFromPem(JANE.privatePem), { agent: AGENT, action: "pay", amount: "1.00", currency: "EUR", argsSha256: argsHash(real), by: "person:jane@acme.com" });
  const thief = generateEd25519();
  const last = readReceipts(tmp).at(-1)!;
  const day = join(tmp, ".stet", "receipts", readdirSync(join(tmp, ".stet", "receipts")).at(-1)!);
  const log = readFileSync(day, "utf8");
  const add = (pem: string) => {
    const { sig: _, ...old } = last.receipt;
    const body = { ...old, id: "x2", tool: undefined, action: "pay", amount: "1.00", currency: "EUR", args_sha256: argsHash(real), sum_keys: sumKeys(tmp, [m], { action: "pay", currency: "EUR", args: big }), decision: "ask", approved_by: "person:jane@acme.com", approval, checked_by: "gateway", outcome: "ok", prev: sha(last.line) };
    const clean = JSON.parse(JSON.stringify(body)) as object;
    writeFileSync(day, `${log}${JSON.stringify({ ...clean, sig: signWith(privateKeyFromPem(pem), clean) })}\n`);
  };
  const keys = join(tmp, ".stet", "keys");
  const known = () => {
    const x = todaySpend(tmp, m, { action: "pay", amount: "1.00", currency: "EUR", sum_keys: sumKeys(tmp, [m], { action: "pay", currency: "EUR", args: big }) });
    return x.known === true && x.cut === undefined; // cut: the log is not trusted, and the call is denied
  };
  add(thief.privatePem);
  expect(known()).toBe(false);
  writeFileSync(join(keys, "gateway.pub.pem"), thief.publicPem);
  expect(known()).toBe(false);
  const pub = readFileSync(join(keys, "public.pem"), "utf8");
  // Stet reads the key file again when its size or its time is another one. Two changes in one tick of the clock look the same.
  const put = (pem: string, second: number) => (writeFileSync(join(keys, "public.pem"), pem), utimesSync(join(keys, "public.pem"), second, second));
  put(thief.publicPem, 1_800_000_001);
  expect(known()).toBe(false);
  put(pub, 1_800_000_002);
  // The same line with the key of the folder counts: so it is the key that decides here (LIMITS.md).
  add(readFileSync(join(keys, "private.pem"), "utf8"));
  expect(known()).toBe(true);
  add(thief.privatePem);
  expect(await send(g, "send", big)).toContain("first_time_by");
  expect(await send(await open(), "send", big)).toContain("first_time_by");
});

test("a person who may no longer approve: the payee is new again, live and in the later check", async () => {
  write([{ action: "pay", first_time_by: ["iban"] }]);
  approve(args(A));
  expect(await send(await open(), "send", args(A))).toBe("done");
  expect(await send(await open(), "send", args(A))).toBe("done");
  const k = generateEd25519();
  const old = JSON.parse(readFileSync(file(), "utf8"));
  writeFileSync(file(), JSON.stringify({ ...old, approvers: [{ id: "person:eve@acme.com", key: k.publicPem }] }));
  const m = loadMandateBytes(file()).doc;
  const a = { action: "pay", amount: "1.00", currency: "EUR", sum_keys: sumKeys(tmp, [m], { action: "pay", currency: "EUR", args: args(A) }) };
  expect(todaySpend(tmp, m, a).known).toBe(false);
});

test("two payees that look alike are two payees", async () => {
  write([{ action: "pay", first_time_by: ["iban"] }]);
  const g = await open();
  for (const [known, near] of [["jane@doe-corp.com", "janedoe@corp.com"], ["pay@b-ank.com", "payb@ank.com"], ["-1.5", "15"], ["कि", "का"], ["0xAb12", "0xab12"]] as const) {
    approve(args(known));
    expect([known, await send(g, "send", args(known))]).toEqual([known, "done"]);
    expect([near, await send(g, "send", args(near, "4999.00"))]).toEqual([near, expect.stringContaining("first_time_by")]);
  }
  // A number that JSON cannot hold exactly is no name of a payee.
  expect(await send(g, "send", { ...args(A), iban: 12345678901234567890 })).toContain("no text or number");
  expect(problems()).toEqual([]);
});

test("40 calls of four gateways at the same moment: 10 go out, and the log holds", async () => {
  write([{ action: "search", max_calls: 10, per_minutes: 60 }]);
  went = 0;
  const gs = await Promise.all([open(), open(), open(), open()]);
  const all = await Promise.all(Array.from({ length: 40 }, (_, i) => send(gs[i % 4]!, "find", { q: i })));
  expect([went, all.filter((x) => x === "done").length]).toEqual([10, 10]);
  expect(all.filter((x) => x.includes("max_calls")).length).toBeGreaterThan(0);
  expect(problems()).toEqual([]);
});

test("the window moves: after it is over calls go out again, and errors are in it", async () => {
  write([{ action: "search", max_calls: 2, per_minutes: 5 }]);
  const g = await open();
  const t = Date.now();
  expect(await send(g, "find", {})).toBe("done");
  await send(g, "find", {}, () => ({ error: { code: -1, message: "no" } }));
  expect(await send(g, "find", {})).toContain("max_calls");
  setSystemTime(t + 4 * 60_000);
  expect(await send(g, "find", {})).toContain("max_calls");
  setSystemTime(t + 5 * 60_000 + 2000);
  expect(await send(g, "find", {})).toBe("done");
  expect(problems()).toEqual([]);
});

test("rules of a requester: its person is not here, and only calls for it count", () => {
  write([{ action: "pay", first_time_by: ["iban"] }, { action: "pay", max_calls: 1, per_minutes: 60, on_over: "ask" }]);
  const m = loadMandateBytes(file()).doc;
  const a = { action: "pay", amount: "1.00", currency: "EUR", sum_keys: sumKeys(tmp, [m], { action: "pay", currency: "EUR", args: args(A) }) };
  const hold = (requester?: string) => reserveSpend(tmp, [{ m, requester }], { agent: AGENT, ...(requester ? { on_behalf_of: requester } : {}), decision: "ask", started_at: new Date().toISOString(), by: "act check", ...a });
  expect(hold().why).toBeUndefined();
  expect(todaySpend(tmp, m, a, PEER)).toMatchObject({ known: false, calls: { 60: 0 } });
  expect(hold(PEER).why).toBeUndefined();
  expect(hold(PEER).why).toContain(`a rule of ${PEER}`);
  expect(hold().why).toBeUndefined(); // a person here approved one more
});
