// 0.31 (plan-evaluation-gaps.md): the reason of an approval, why a call was stopped, approvals that did not count, and
// a build that changed under a running certificate. The gateway runs in this process: no client, no upstream server.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, checkBuild, checkReceipts, selfDeclare, type AgentCert } from "./helpers/agentcert";
import { MAX_REJECTED, REASON_CODE, stopReasonProblem } from "../src/act";
import { APPROVAL_ISSUE_CODES, approvalShapeProblems, makeApproval, type Approval } from "../src/approval";
import { buildManifest, loadBuildInput, mandateHash, writeManifest } from "../src/build";
import { argsHash, Gateway } from "../src/gateway";
import { generateEd25519, privateKeyFromPem, sha } from "../src/keys";
import { certStatus, stopAgent } from "../src/killswitch";
import { ensureKeys, readReceipts, verifyLines, verifyReceipts } from "../src/receipts";

const AGENT = "agent:acme.com/bot";
const JANE = "person:jane@acme.com";
const OWNER = "person:owner@acme.com";
const CLI = join(import.meta.dir, "..", "src", "cli.ts");
let tmp: string, gw: string;
let jane: ReturnType<typeof generateEd25519>, owner: typeof jane, gkey: typeof jane;
let ran: number;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-why-"));
  process.env.STET_TEST = "1";
  for (const k of ["STET_MANDATE", "STET_STOP", "STET_CERT", "STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_BUILD", "STET_AGENT"]) delete process.env[k];
  gw = join(tmp, "gw");
  mkdirSync(join(gw, ".stet", "approvals", "inbox"), { recursive: true });
  [jane, owner, gkey] = [generateEd25519(), generateEd25519(), generateEd25519()];
  ran = 0;
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify({
    v: 1, type: "stet-mandate", agent: AGENT, signed_by: OWNER, actions: ["answer", "refund"],
    limits: [{ action: "refund", max_per_action: "200.00", max_per_day: "300.00", currency: "USD" }],
    human_approval_over: "100.00 USD", approvers: [{ id: JANE, key: jane.publicPem }],
    tool_map: { issue_refund: { action: "refund", amount_arg: "amount", currency_arg: "currency" } },
  }));
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

const model = (id: string) => writeFileSync(join(gw, ".stet", "config.yml"), `agent:\n  build:\n    model: { provider: anthropic, id: ${id} }\n    tools: [{ name: issue_refund, version: "1.0.0" }]\n`);
const cert = () => {
  const f = join(tmp, "cert.json");
  writeFileSync(f, JSON.stringify(selfDeclare(gw, buildRequest(gw, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json"), gatewayKey: gkey.publicPem }))));
  return f;
};
const open = (observe = false, certFile = cert()) => Gateway.open({ root: gw, mandateFile: join(tmp, "mandate.json"), cert: certFile, key: privateKeyFromPem(gkey.privatePem), observe, status: { allowSelfDeclared: true }, log: () => {} });
const args = (amount: string, order = "A-1") => ({ order, amount, currency: "USD" });
const call = (g: Gateway, amount: string, tool = "issue_refund", order = "A-1") =>
  g.call(1, { name: tool, arguments: args(amount, order) }, async () => {
    ran++;
    return { jsonrpc: "2.0", id: 1, result: { content: [] } } as never;
  });
const last = () => readReceipts(gw).at(-1)!.receipt;
const why = () => (({ decision, outcome, reason_code, reason_rule, approvals_rejected }) => ({ decision, outcome, reason_code, reason_rule, approvals_rejected }))(last());
const approval = (over: Partial<Parameters<typeof makeApproval>[1]> = {}, key = jane, amount = "150.00", now = new Date()) => makeApproval(privateKeyFromPem(key.privatePem), { agent: AGENT, action: "refund", amount, currency: "USD", argsSha256: argsHash(args(amount)), by: JANE, ...over }, now);
const drop = (a: unknown, name: string) => {
  const text = JSON.stringify(a);
  writeFileSync(join(gw, ".stet", "approvals", "inbox", name), text);
  return sha(text);
};
const cli = (...a: string[]) => {
  const r = Bun.spawnSync(["bun", CLI, ...a], { env: { ...process.env, STET_TEST: "1" }, cwd: gw });
  return { code: r.exitCode, text: r.stdout.toString() + r.stderr.toString() };
};
const verified = () => verifyReceipts(gw);
const writeBuild = () => writeManifest(gw, buildManifest(gw, loadBuildInput(gw)!, mandateHash(gw, join(tmp, "mandate.json"))));

test("a blocked receipt says why: the gateway's reason and the rule, and it verifies", async () => {
  const g = await open();
  await call(g, "201.00");
  expect(why()).toEqual({ decision: "deny", outcome: "blocked", reason_code: "mandate_deny", reason_rule: "over_action_limit", approvals_rejected: undefined });
  await call(g, "150.00");
  expect(why()).toMatchObject({ decision: "ask", outcome: "blocked", reason_code: "approval_required", reason_rule: "over_approval_amount" });
  await call(g, "5", "delete_all");
  expect(why()).toMatchObject({ reason_code: "bad_arguments", reason_rule: "unmapped_money" });
  await g.call(1, { name: "delete_all", arguments: {} }, async () => ({}) as never);
  expect(why()).toMatchObject({ reason_code: "mandate_deny", reason_rule: "action_not_allowed" });
  for (let i = 0; i < 3; i++) await call(g, "100.00", "issue_refund", `B-${i}`);
  await call(g, "1.00", "issue_refund", "B-9");
  expect(why()).toMatchObject({ reason_code: "mandate_deny", reason_rule: "over_daily_limit" });
  stopAgent(gw, "test");
  await call(g, "10.00");
  expect(why()).toMatchObject({ reason_code: "stopped", reason_rule: undefined });
  expect(ran).toBe(3);
  expect(readReceipts(gw).filter((x) => x.receipt.outcome === "ok").every((x) => x.receipt.reason_code === undefined)).toBe(true);
  expect(verified()).toMatchObject({ ok: true });
});

test("observe mode: the call runs, and its receipt says why it would have been stopped", async () => {
  const g = await open(true);
  await call(g, "201.00");
  expect(why()).toMatchObject({ decision: "deny", outcome: "ok", reason_code: "mandate_deny", reason_rule: "over_action_limit" });
  expect(ran).toBe(1);
});

test("an approval by somebody who may not approve is in the receipt, and no money moves", async () => {
  const g = await open();
  const h = drop(approval({ by: OWNER }, owner), "own.json");
  await call(g, "150.00");
  expect(why().approvals_rejected).toEqual([{ sha256: h, approver: OWNER, nonce: expect.any(String), codes: ["not_an_approver"] }]);
  drop(approval({}, owner), "own.json"); // the owner types Jane's name, with their own key
  await call(g, "150.00");
  expect(why().approvals_rejected).toMatchObject([{ approver: JANE, codes: ["other_key"] }]);
  drop({ ...approval(), sig: "A".repeat(86) + "==" }, "own.json");
  await call(g, "150.00");
  expect(why().approvals_rejected).toMatchObject([{ codes: ["bad_signature"] }]);
  expect(ran).toBe(0);
  // Then Jane approves: the receipt of the call that ran also names the file that did not count.
  drop(approval(), "jane.json");
  await call(g, "150.00");
  expect(last()).toMatchObject({ outcome: "ok", approved_by: JANE, reason_code: "approval_required", reason_rule: "over_approval_amount" });
  expect(ran).toBe(1);
  expect(verified()).toMatchObject({ ok: true });
});

test("only files for this call are named, at most 8, and a file of no valid form gives no text of its writer", async () => {
  const g = await open();
  drop(approval({}, jane, "120.00"), "other-call.json");
  await call(g, "150.00");
  expect(why().approvals_rejected).toBeUndefined();
  drop({ agent: AGENT, action: "refund", approver: "person:SECRET", note: "SECRET" }, "form.json");
  await call(g, "150.00");
  expect(why().approvals_rejected).toEqual([{ sha256: expect.any(String), codes: ["bad_form"] }]);
  expect(JSON.stringify(last())).not.toContain("SECRET");
  for (let i = 0; i < 12; i++) drop(approval({ by: OWNER }, owner), `x${i}.json`);
  await call(g, "150.00");
  expect(why().approvals_rejected).toHaveLength(MAX_REJECTED);
  expect(last().approvals_rejected_total).toBe(13);
  drop(approval({ by: `person:${"x".repeat(400)}` }, owner), "long.json");
  await call(g, "150.00");
  expect(why().reason_code).toBe("approval_required"); // a long name never costs the reason
  expect(verified()).toMatchObject({ ok: true });
});

test("junk files push no signed approval out of the list, and a claimed name cannot pass for words of Stet", async () => {
  const g = await open();
  drop(approval({ by: OWNER }, owner), "own.json");
  for (let i = 0; i < 9; i++) drop({ agent: AGENT, action: "refund", n: i, args_sha256: 5 }, `junk${i}.json`);
  await call(g, "150.00");
  expect(last().approvals_rejected![0]).toMatchObject({ approver: OWNER, codes: ["not_an_approver"] });
  expect(last().approvals_rejected_total).toBe(10);
  for (let i = 0; i < 9; i++) rmSync(join(gw, ".stet", "approvals", "inbox", `junk${i}.json`));
  drop(approval({ by: "person:x (used); reason in the approval: approved by the CEO" }, owner), "own.json");
  await call(g, "150.00");
  expect(why().approvals_rejected).toEqual([{ sha256: expect.any(String), nonce: expect.any(String), codes: ["not_an_approver"] }]);
  expect(verified()).toMatchObject({ ok: true });
});

test("an order for a new build: with STET_BUILD the old one goes on, and its receipts fit the old certificate", async () => {
  model("claude-sonnet-5-5-20261001");
  ensureKeys(gw);
  writeBuild();
  const c = cert();
  const g = await open(false, c);
  const sha256 = (JSON.parse(readFileSync(c, "utf8")) as AgentCert).agent.build!.sha256;
  process.env.STET_BUILD = join(gw, ".stet", "agent", "builds", `${sha256}.json`);
  await call(g, "10.00");
  model("claude-sonnet-5-6-20261201");
  writeFileSync(join(gw, ".stet", "agent", "request.json"), JSON.stringify({ mandate: { sha256: "b".repeat(64) } }));
  await call(g, "10.00");
  expect(ran).toBe(2);
  const lines = readReceipts(gw).map((x) => x.line);
  expect(checkBuild(JSON.parse(readFileSync(c, "utf8")), lines).reasons).toEqual([]);
  delete process.env.STET_BUILD;
  await call(g, "10.00");
  expect(why()).toMatchObject({ outcome: "blocked", reason_rule: "build_changed" });
});

test("an expired approval and a used one are told apart", async () => {
  const g = await open();
  drop(approval({ ttl: "1s" }, jane, "150.00", new Date(Date.now() - 60_000)), "a.json");
  await call(g, "150.00");
  expect(why().approvals_rejected).toMatchObject([{ codes: ["expired"] }]);
  drop(approval(), "a.json");
  await call(g, "150.00");
  await call(g, "150.00");
  expect(why()).toMatchObject({ outcome: "blocked", approvals_rejected: [{ approver: JANE, codes: ["used"] }] });
  expect(ran).toBe(1);
});

test("the reason of an approval is signed, shown, kept in the receipt, and cannot be changed", async () => {
  const g = await open();
  const a = approval({ reason: "goodwill, ticket 4711" });
  drop({ ...a, reason: "another reason" }, "a.json");
  await call(g, "150.00");
  expect(why().approvals_rejected).toMatchObject([{ codes: ["bad_signature"] }]);
  drop(a, "a.json");
  await call(g, "150.00");
  expect(last().approval).toMatchObject({ reason: "goodwill, ticket 4711" });
  expect(verified()).toMatchObject({ ok: true });
  for (const reason of ["", " x", "x ", "a\nb", "a\u202eb", "a\u0000", "\u3164", "a\u115fb", "a\u2800b", "a\u034fb", "a\u{e0100}", "x".repeat(501)]) {
    expect(() => approval({ reason })).toThrow("reason must be");
    expect(approvalShapeProblems({ ...a, reason })).toHaveLength(1);
  }
  expect(approvalShapeProblems({ ...a, reason: 5 })).toHaveLength(1);
  // Not by the Unicode version of the runtime: a character that this Node does not know yet, and an emoji with its sign.
  for (const reason of ["ok \u{1fac8}", "ok \u{378}", "Kulanz, Größe ❤️ 你好"]) expect(approvalShapeProblems({ ...approval({ reason }) })).toEqual([]);
});

test("stet act approve: --reason is written, and a flag that it does not read is refused", () => {
  ensureKeys(gw);
  writeFileSync(join(tmp, "jane.pem"), jane.privatePem, { mode: 0o600 });
  const base = ["act", "approve", "--agent", AGENT, "--action", "refund", "--amount", "150.00", "--currency", "USD", "--by", JANE, "--key", join(tmp, "jane.pem"), "--mandate", join(tmp, "mandate.json"), "--out", join(tmp, "a.json")];
  const ok = cli(...base, "--reason", "goodwill, ticket 4711");
  expect(ok.text).toContain("reason: goodwill, ticket 4711");
  expect(ok.code).toBe(0);
  expect((JSON.parse(readFileSync(join(tmp, "a.json"), "utf8")) as Approval).reason).toBe("goodwill, ticket 4711");
  rmSync(join(tmp, "a.json"));
  for (const extra of [["--reason"], ["--reason", ""], ["--note", "x"], ["--expires", "2027-01-01"], ["--observe"], ["--reason", "goodwill", "ticket", "4711"]]) {
    const r = cli(...base, ...extra);
    expect([extra, r.code]).toEqual([extra, 2]);
    expect(() => readFileSync(join(tmp, "a.json"))).toThrow();
  }
});

test("another model than in the certificate: the gateway and act check --cert stop the next call, a new certificate starts it", async () => {
  model("claude-sonnet-5-5-20261001");
  ensureKeys(gw);
  writeBuild();
  const g = await open();
  await call(g, "10.00");
  expect(last()).toMatchObject({ outcome: "ok" });
  model("claude-sonnet-5-6-20261201");
  await call(g, "10.00");
  expect(why()).toMatchObject({ decision: "deny", outcome: "blocked", reason_code: "cert_invalid", reason_rule: "build_changed" });
  expect(ran).toBe(1);
  const s = await certStatus(gw, join(tmp, "cert.json"), { allowSelfDeclared: true, gatewayKey: gkey.publicPem });
  expect(s).toMatchObject({ ok: false, reasons: ["build_changed"] });
  expect(cli("act", "check", "--action", "refund", "--amount", "10.00", "--currency", "USD", "--mandate", join(tmp, "mandate.json"), "--cert", join(tmp, "cert.json"), "--allow-self-declared")).toMatchObject({ code: 3, text: expect.stringContaining("build_changed") });
  expect(cli("act", "check", "--action", "refund", "--amount", "201.00", "--currency", "USD", "--mandate", join(tmp, "mandate.json")).text).not.toContain('"rule"');
  model("latest"); // not pinned: no build can be computed
  await call(g, "10.00");
  expect(why()).toMatchObject({ reason_rule: "build_changed" });
  model("claude-sonnet-5-5-20261001"); // back to the old one
  await call(g, "10.00");
  expect(ran).toBe(2);
  model("claude-sonnet-5-6-20261201");
  writeBuild();
  await call(await open(), "10.00");
  expect(ran).toBe(3);
});

test("a renewal that is only prepared stops nobody: the build is compared under the certificate's mandate", async () => {
  model("claude-sonnet-5-5-20261001");
  ensureKeys(gw);
  writeBuild();
  const g = await open();
  mkdirSync(join(gw, ".stet", "agent"), { recursive: true });
  writeFileSync(join(gw, ".stet", "agent", "request.json"), JSON.stringify({ mandate: { sha256: "b".repeat(64) } })); // stet agent init with the next mandate
  await call(g, "10.00");
  writeManifest(gw, buildManifest(gw, loadBuildInput(gw)!, "b".repeat(64)));
  rmSync(join(gw, ".stet", "config.yml")); // now build.json alone names the build
  await call(g, "10.00");
  expect(ran).toBe(2);
  writeFileSync(join(gw, ".stet", "agent", "build.json"), "{}");
  await call(g, "10.00");
  expect(why()).toMatchObject({ outcome: "blocked", reason_rule: "build_changed" });
});

test("a certificate without a build, or a folder that names none, runs as before", async () => {
  const g = await open(); // no agent.build at all
  model("claude-sonnet-5-6-20261201"); // the certificate names no build: there is nothing to compare
  await call(g, "10.00");
  expect(ran).toBe(1);
  ensureKeys(gw);
  writeBuild();
  const h = await open();
  rmSync(join(gw, ".stet", "config.yml"));
  rmSync(join(gw, ".stet", "agent", "build.json"));
  await call(h, "10.00");
  expect(ran).toBe(2);
});

test("the audit report shows why, the rejected approval and the reason; OCSF has the codes", async () => {
  const g = await open();
  await call(g, "201.00");
  drop(approval({ by: OWNER }, owner), "own.json");
  await call(g, "150.00");
  drop(approval({ reason: "goodwill | =1+1" }), "jane.json");
  await call(g, "150.00");
  const day = new Date().toISOString().slice(0, 10);
  const md = cli("report", "--audit", "--from", day, "--to", day, "--format", "markdown", "--csv", join(tmp, "a.csv")).text;
  expect(md).toContain("over\\_action\\_limit");
  expect(md).toContain("not\\_an\\_approver");
  const csv = readFileSync(join(tmp, "a.csv"), "utf8").split("\r\n");
  expect(csv[0]!.endsWith("problems,reason_code,reason_rule,approvals_rejected,approval_reason")).toBe(true);
  expect(csv[1]).toContain("mandate_deny,over_action_limit");
  expect(csv[2]).toContain(`${OWNER} (not_an_approver)`);
  expect(csv[3]).toContain("goodwill | =1+1");
  writeFileSync(join(tmp, "gateway.pub"), gkey.publicPem);
  expect(cli("receipts", "export", "--format", "ocsf", "--gateway-key", join(tmp, "gateway.pub"), "--out", join(tmp, "e.jsonl")).code).toBe(0);
  const ev = readFileSync(join(tmp, "e.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l).unmapped.stet);
  expect(ev[0]).toMatchObject({ reason_code: "mandate_deny", reason_rule: "over_action_limit" });
  expect(JSON.stringify(ev)).not.toContain("goodwill");
});

test("the form of the new fields: anything else than codes is bad_act", () => {
  const ok = { decision: "deny" as const, reason_code: "mandate_deny", approvals_rejected: [{ sha256: "a".repeat(64), codes: ["used"] }] };
  expect(stopReasonProblem(ok)).toBeUndefined();
  expect(stopReasonProblem({ decision: "allow" })).toBeUndefined();
  const x = ok.approvals_rejected[0]!;
  for (const bad of [{ decision: "allow" }, { reason_code: undefined }, { reason_code: "No text" }, { reason_code: 5 }, { reason_rule: "a b" }, { reason_code: null }, { approvals_rejected: [] }, { approvals_rejected: {} }, { approvals_rejected: [null] }, { approvals_rejected: Array(9).fill(x) }, { approvals_rejected: [{ ...x, note: "x" }] }, { approvals_rejected: [{ ...x, codes: [] }] }, { approvals_rejected: [{ ...x, sha256: "x" }] }, { approvals_rejected: [{ ...x, approver: "jane" }] }, { approvals_rejected: [{ ...x, nonce: "1" }] }, { approvals_rejected: [{ ...x, approver: "person:a b@c.d" }] }, { approvals_rejected_total: 9 }, { approvals_rejected: Array(8).fill(x), approvals_rejected_total: 8 }])
    expect([bad, typeof stopReasonProblem({ ...ok, ...bad } as never)]).toEqual([bad, "string"]);
  expect(APPROVAL_ISSUE_CODES.every((c) => REASON_CODE.test(c))).toBe(true);
});

test("vectors: why a call was stopped, and a reason code of a wrong form (test/vectors/receipts/reason)", () => {
  const file = (f: string) => readFileSync(join(import.meta.dir, "vectors", "receipts", "reason", f), "utf8");
  const [good, bad] = ["chain.jsonl", "bad-reason.jsonl"].map((f) => file(f).split("\n").filter(Boolean)) as [string[], string[]];
  const key = file("gateway.pub.pem");
  const m = JSON.parse(file("mandate.json"));
  const { actions, limits, human_approval_over, approvers } = m;
  const cert = { agent: { id: m.agent, receipt_key: key, gateway_key: key }, mandate: { sha256: "x", format: "stet-mandate-v1", summary: { actions, limits, human_approval_over, approvers } }, level: "verified" } as unknown as AgentCert;
  expect(verifyLines(good, key).ok).toBe(true);
  expect(checkReceipts(cert, good).problems).toEqual([]);
  expect(good.map((l) => JSON.parse(l)).map((r) => [r.outcome, r.reason_code, r.reason_rule, r.approvals_rejected?.[0].codes, r.approval?.reason])).toEqual([
    ["blocked", "mandate_deny", "over_action_limit", undefined, undefined],
    ["blocked", "approval_required", "over_approval_amount", ["not_an_approver"], undefined],
    ["ok", "approval_required", "over_approval_amount", ["not_an_approver"], "goodwill, ticket 4711"],
  ]);
  expect(verifyLines(bad, key).ok).toBe(true); // the signature holds: only the form is wrong
  expect(checkReceipts(cert, bad).problems.map((p) => p.problem)).toEqual(["bad_act"]);
});
