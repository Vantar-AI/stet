// Group 4, parts D and E: approvals. An approved call without an amount keeps the receipt order (F80).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import Ajv2020 from "ajv/dist/2020";
import { join } from "node:path";
import { actProblemsAll, reserveNonce } from "../src/act";
import { buildRequest, selfDeclare } from "../src/agentcert";
import { makeApproval } from "../src/approval";
import { bounded } from "../src/bounds";
import { grantProblems } from "../src/delegation";
import { Gateway } from "../src/gateway";
import { canonical, generateEd25519, keyFingerprint, sha } from "../src/keys";
import { mandatePartProblems, parseMandate } from "../src/mandate";
import { approvalState } from "../src/ocsf";
import { releaseRequest, reserveRequest } from "../src/onbehalfcheck";
import { createPrivateKey } from "node:crypto";
import { readReceipts } from "../src/receipts";

const AGENT = "agent:acme.com/bot";
const JANE = "person:jane@acme.com";
const k = generateEd25519();
const jane = createPrivateKey(k.privatePem);
const mandate = (o: object = {}) => ({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer", "share", "refund"], arg_rules: { share: { to: { email_domain: ["acme.com"], on_fail: "ask" } } }, approvers: [{ id: JANE, key: k.publicPem }], signed_by: JANE, ...o });
let tmp: string;
let sent: string[];
beforeEach(() => {
  process.env.STET_TEST = "1";
  tmp = mkdtempSync(join(tmpdir(), "stet-bind-"));
  sent = [];
  use(mandate());
});
afterEach(() => {
  delete process.env.STET_NONCE_DIR;
  rmSync(tmp, { recursive: true, force: true });
});
const use = (m: object) => {
  writeFileSync(join(tmp, "m.json"), JSON.stringify(m));
  writeFileSync(join(tmp, "cert.json"), JSON.stringify(selfDeclare(tmp, buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "m.json") }))));
};
const inbox = () => join(tmp, ".stet", "approvals", "inbox");
const lines: string[] = [];
const open = () => Gateway.open({ root: tmp, status: { allowSelfDeclared: true }, mandateFile: join(tmp, "m.json"), cert: join(tmp, "cert.json"), log: (l) => lines.push(l) });
const approve = (action: string, args: object, o: object = {}) => {
  mkdirSync(inbox(), { recursive: true });
  const a = makeApproval(jane, { agent: AGENT, action, argsSha256: sha(canonical(args)), by: JANE, ...o });
  writeFileSync(join(inbox(), `${a.nonce}.json`), JSON.stringify(a));
  return a;
};
const call = async (g: Awaited<ReturnType<typeof open>>, name: string, args: object, ms = 0) => {
  const r = await g.call(1, { name, arguments: args }, async () => {
    sent.push(name);
    await Bun.sleep(ms);
    return { jsonrpc: "2.0", id: 1, result: { content: [{ type: "text", text: "done" }] } };
  });
  return (r as unknown as { result: { content: { text: string }[] } }).result.content[0]!.text;
};
const last = (action: string) => readReceipts(tmp).map((r) => r.receipt).filter((r) => r.action === action).at(-1)!;

test("F80: another call that ends during an approved call without an amount does not void the approval", async () => {
  const g = await open();
  const args = { to: "x@other.com" };
  approve("share", args);
  const shared = call(g, "share", args, 150);
  await Bun.sleep(40);
  const answered = call(g, "answer", { q: "1" });
  expect(await shared).toBe("done");
  expect(await answered).toBe("done");
  expect(last("share")).toMatchObject({ outcome: "ok", decision: "ask", approved_by: JANE });
  expect(last("share").approval).toBeDefined();
});

test("calls that can never ask still run in parallel", async () => {
  const g = await open();
  const t0 = Date.now();
  await Promise.all([1, 2, 3, 4].map((q) => call(g, "answer", { q }, 150)));
  expect(Date.now() - t0).toBeLessThan(450);
});

test("F107: with a shared nonce store one approval runs once, over all gateways and replicas", async () => {
  const other = mkdtempSync(join(tmpdir(), "stet-bind2-"));
  const store = join(tmp, "store");
  try {
    const nonce = "ab".repeat(16);
    expect(reserveNonce(tmp, nonce, {})).toBe(true); // before the store was used
    process.env.STET_NONCE_DIR = store;
    expect(reserveNonce(tmp, nonce, {})).toBe(false); // the old place still counts
    const n2 = "cd".repeat(16);
    expect(reserveNonce(tmp, n2, {})).toBe(true);
    expect(reserveNonce(other, n2, {})).toBe(false);
    expect(readdirSync(join(store, "approvals"))).toEqual([n2]);
    delete process.env.STET_NONCE_DIR;
    expect(reserveNonce(tmp, n2, {})).toBe(false); // G4-001: reserved in the folder too, for a process without the store
    expect(reserveNonce(other, n2, {})).toBe(false); // the store said no: this folder remembers it
  } finally {
    rmSync(other, { recursive: true, force: true });
  }
});

test("G4-001: a process with the store and one without it, in one folder: an approval and a request run once, in both orders", () => {
  const store = join(tmp, "store");
  const take = { approvals: reserveNonce, "on-behalf": reserveRequest } as const;
  for (const kind of ["approvals", "on-behalf"] as const) {
    for (const [i, first] of [store, undefined].entries()) {
      const nonce = `${i}a`.repeat(16);
      const at = (s: string | undefined) => {
        if (s) process.env.STET_NONCE_DIR = s;
        else delete process.env.STET_NONCE_DIR;
        return take[kind](tmp, nonce, {});
      };
      expect([kind, at(first), at(first ? undefined : store)]).toEqual([kind, true, false]);
    }
  }
  // The store is another path to the folder's own .stet: one place, not two.
  symlinkSync(join(tmp, ".stet"), join(tmp, "alias"));
  process.env.STET_NONCE_DIR = join(tmp, "alias");
  expect([reserveNonce(tmp, "ef".repeat(16), {}), reserveNonce(tmp, "ef".repeat(16), {})]).toEqual([true, false]);
});

test("G4-001: killed between the two places: never used twice. The folder does not use it any more; the store is free for a replica", () => {
  const other = mkdtempSync(join(tmpdir(), "stet-bind2-"));
  try {
    const nonce = "0c".repeat(16);
    mkdirSync(join(tmp, ".stet", "approvals"), { recursive: true });
    writeFileSync(join(tmp, ".stet", "approvals", nonce), ""); // what the kill leaves: the folder's own file only
    process.env.STET_NONCE_DIR = join(tmp, "store");
    expect(reserveNonce(tmp, nonce, {})).toBe(false);
    expect([reserveNonce(other, nonce, {}), reserveNonce(tmp, nonce, {})]).toEqual([true, false]);
  } finally {
    rmSync(other, { recursive: true, force: true });
  }
});

test("G4-001: the store goes away during an approved call: the receipt is still written", async () => {
  const store = join(tmp, "store");
  process.env.STET_NONCE_DIR = store;
  const args = { to: "x@other.com" };
  approve("share", args);
  const g = await open();
  const p = call(g, "share", args, 150);
  await Bun.sleep(50);
  rmSync(store, { recursive: true });
  writeFileSync(store, "x");
  expect(await p).toBe("done");
  expect(last("share")).toMatchObject({ outcome: "ok", approved_by: JANE });
});

test("G4-001: a request given back is free in both places, also after the store could not be written", () => {
  const nonce = "0d".repeat(16);
  process.env.STET_NONCE_DIR = join(tmp, "store");
  expect(reserveRequest(tmp, nonce, {})).toBe(true);
  releaseRequest(tmp, nonce);
  expect(reserveRequest(tmp, nonce, {})).toBe(true);
  writeFileSync(join(tmp, "file"), "x");
  process.env.STET_NONCE_DIR = join(tmp, "file");
  expect(() => reserveRequest(tmp, "0e".repeat(16), {})).toThrow();
  delete process.env.STET_NONCE_DIR;
  expect(reserveRequest(tmp, "0e".repeat(16), {})).toBe(true); // that call did not run
});

test("F107: a store that cannot be written: the call does not run and the requester keeps its request", async () => {
  writeFileSync(join(tmp, "file"), "x");
  process.env.STET_NONCE_DIR = join(tmp, "file");
  const args = { to: "x@other.com" };
  approve("share", args);
  expect(await call(await open(), "share", args)).toContain("internal_error");
  expect(sent).toEqual([]);
});

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const cli = async (...a: string[]) => {
  const p = Bun.spawn(["bun", CLI, ...a, "--root", tmp, "--json"], { stdout: "pipe", stderr: "pipe" });
  const [out] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text()]);
  return { code: await p.exited, out: JSON.parse(out) as Record<string, unknown> & { why?: string } };
};

test("decision 6: act check denies a mandate of another agent, or another mandate than the certificate's", async () => {
  const check = (m: string, ...more: string[]) => cli("act", "check", "--action=answer", `--mandate=${join(tmp, m)}`, ...more);
  const cert = `--cert=${join(tmp, "cert.json")}`;
  const own = "--allow-self-declared";
  writeFileSync(join(tmp, "wide.json"), JSON.stringify(mandate({ description: "x" })));
  writeFileSync(join(tmp, "noagent.json"), JSON.stringify(mandate({ agent: undefined })));
  expect((await check("m.json", `--agent=${AGENT}`, cert, own)).code).toBe(0);
  expect((await check("m.json")).code).toBe(0);
  expect((await check("noagent.json", `--agent=${AGENT}`)).code).toBe(0); // it names nobody: as before
  const other = await check("m.json", "--agent=agent:acme.com/other");
  expect([other.code, other.out.why]).toEqual([3, expect.stringContaining(`the mandate is for ${AGENT}`)]);
  const wide = await check("wide.json", cert, own);
  expect([wide.code, wide.out.why]).toEqual([3, expect.stringContaining("not the certificate's mandate")]);
  const seen = await check("wide.json", cert, own, "--observe");
  expect([seen.code, seen.out.decision]).toEqual([0, "deny"]);
}, 30_000);

const ok = (n: string, doc: unknown) => new Ajv2020({ strict: false }).compile(JSON.parse(readFileSync(join(import.meta.dir, "..", "schema", n), "utf8")))(doc);
const TWO = { tool_map: { pay_card: { action: "refund", amount_arg: "a", currency_arg: "c" }, pay_wire: { action: "refund", amount_arg: "a", currency_arg: "c" } }, human_approval_over: "10 USD" };
const usd = { a: "50", c: "USD" };
const money = { amount: "50", currency: "USD" };
const fp = () => keyFingerprint(readFileSync(join(tmp, ".stet", "keys", "public.pem"), "utf8"));

test("F131: without the opt-in an approval works as before, and the gateway warns about two tools on one action", async () => {
  use(mandate(TWO));
  lines.length = 0;
  const g = await open();
  expect(lines.filter((l) => l.includes("pay_card") && l.includes("pay_wire") && l.includes("approval_binds"))).toHaveLength(1);
  approve("refund", usd, money);
  expect(await call(g, "pay_wire", usd)).toBe("done");
  use(mandate({ ...TWO, approval_binds: ["tool", "executor"] }));
  lines.length = 0;
  await open();
  expect(lines.filter((l) => l.includes("approval_binds"))).toEqual([]);
});

test("F131: approval_binds: the approval must name this tool and this gateway key; the shown command does", async () => {
  use(mandate({ ...TWO, approval_binds: ["tool", "executor"] }));
  const g = await open();
  const asked = await call(g, "pay_card", usd);
  expect(asked).toContain("--tool pay_card");
  expect(asked).toContain(`--executor-key ${fp()}`);
  approve("refund", usd, money); // what 0.23 signs
  expect(await call(g, "pay_card", usd)).toContain("names no tool");
  approve("refund", usd, { ...money, tool: "pay_wire", executorKeySha256: fp() });
  approve("refund", usd, { ...money, tool: "pay_card", executorKeySha256: "0".repeat(64) });
  expect(sent).toEqual([]);
  expect(await call(g, "pay_card", usd)).toContain("Blocked");
  approve("refund", usd, { ...money, tool: "pay_card", executorKeySha256: fp() });
  expect(await call(g, "pay_card", usd)).toBe("done");
  const r = last("refund");
  expect(r).toMatchObject({ tool: "pay_card", approved_by: JANE, approval: { tool: "pay_card", executor_key_sha256: fp() } });
  expect(ok("receipt.v1.schema.json", r)).toBe(true);
  // verify reads the same rule from the certificate's summary
  const summary = buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "m.json") }).mandate.summary!;
  expect(summary.approval_binds).toEqual(["tool", "executor"]);
  const key = () => readFileSync(join(tmp, ".stet", "keys", "public.pem"), "utf8");
  expect(actProblemsAll(summary, [r], [], undefined, key)).toEqual([]);
  expect(actProblemsAll(summary, [{ ...r, tool: "pay_wire" }], [], undefined, key).map((p) => p.problem)).toEqual(["approval_bad", "unapproved"]);
  expect(actProblemsAll(summary, [r], [], undefined, () => k.publicPem).map((p) => p.problem)).toEqual(["approval_bad", "unapproved"]);
  expect(approvalState(r as unknown as Record<string, unknown>)).toBe("well_formed");
});

test("a field that is there is checked also without the opt-in; a long tool name can never be bound", async () => {
  use(mandate(TWO));
  const g = await open();
  approve("refund", usd, { ...money, tool: "pay_wire" });
  expect(await call(g, "pay_card", usd)).toContain("Blocked");
  expect(await call(g, "pay_wire", usd)).toBe("done");
  const long = "t".repeat(300);
  for (const tool of [long, bounded(long), ""]) expect(() => makeApproval(jane, { agent: AGENT, action: "refund", tool, by: JANE })).toThrow("--tool");
  expect(() => makeApproval(jane, { agent: AGENT, action: "refund", executorKeySha256: "x", by: JANE })).toThrow("executor");
});

test("act check --approval: --tool, and the folder key as the executor", async () => {
  use(mandate({ ...TWO, approval_binds: ["tool", "executor"] }));
  // What stet act approve --mandate passes on: a person never signs an approval that cannot count.
  expect(() => makeApproval(jane, { agent: AGENT, action: "refund", by: JANE, binds: ["tool"] })).toThrow("--tool");
  expect(() => makeApproval(jane, { agent: AGENT, action: "refund", by: JANE, tool: "pay_card", binds: ["tool", "executor"] })).toThrow("--executor-key");
  const check = async (o: object, ...more: string[]) => {
    const f = join(tmp, "a.json");
    writeFileSync(f, JSON.stringify(makeApproval(jane, { agent: AGENT, action: "refund", ...money, by: JANE, ...o })));
    return cli("act", "check", "--action=refund", "--amount=50", "--currency=USD", `--agent=${AGENT}`, `--mandate=${join(tmp, "m.json")}`, `--approval=${f}`, ...more);
  };
  expect((await check({ tool: "pay_card", executorKeySha256: fp() }, "--tool=pay_card")).code).toBe(0);
  expect((await check({ tool: "pay_card", executorKeySha256: fp() }, "--tool=pay_wire")).code).toBe(4);
  expect((await check({ tool: "pay_card", executorKeySha256: "0".repeat(64) }, "--tool=pay_card")).code).toBe(4);
  expect((await check({})).code).toBe(4);
}, 30_000);

test("approval_binds: strict form, needs approvers, in no certificate that does not set it", () => {
  const parse = (o: object) => parseMandate(JSON.stringify(mandate(o)), "m");
  for (const bad of ["tool", [], ["tool", "tool"], ["args"], [1], null]) expect(() => parse({ approval_binds: bad })).toThrow("approval_binds");
  expect(() => parse({ approval_binds: ["tool"], approvers: undefined })).toThrow("needs approvers");
  expect("approval_binds" in parse({})).toBe(false);
  const summary = { actions: ["refund"], approval_binds: ["x"] };
  expect(mandatePartProblems({ summary }, { hidden: false, mode: "verify" })).toEqual([expect.stringContaining("mandate.summary.approval_binds")]);
  expect(mandatePartProblems({ summary: { ...summary, approval_binds: ["tool"] } }, { hidden: false, mode: "verify" })).toEqual([]);
  // The shipped schemas know the same fields.
  expect([ok("mandate.v1.schema.json", mandate({ approval_binds: ["tool"] })), ok("mandate.v1.schema.json", mandate({ approval_binds: [] })), ok("mandate.v1.schema.json", mandate({ approval_binds: ["tool"], approvers: undefined }))]).toEqual([true, false, false]);
  use(mandate({ approval_binds: ["tool"] }));
  expect(ok("agent-cert.v1.schema.json", JSON.parse(readFileSync(join(tmp, "cert.json"), "utf8")))).toBe(true);
  // A sub-mandate cannot name it, so it cannot drop or loosen it: the root's rule stays.
  expect(grantProblems({ actions: ["refund"], approval_binds: ["tool"] }).join()).toContain("stays with the root mandate");
});
