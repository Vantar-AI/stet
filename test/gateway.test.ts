// 0.13 part D: stet gateway (GATEWAY.md). A real MCP client talks to `stet gateway` (stdio), which talks to a
// fake MCP server (examples/gateway/fake-upstream.ts). FAKE_UPSTREAM_LOG shows which calls reached the server.
import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { ResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { actedAfterRevocation, buildRequest, checkReceipts, issueIntoState, selfDeclare, verifyCert, type AgentCert } from "../src/agentcert";
import { makeApproval, type Approval } from "../src/approval";
import { statusShapeProblem, actProblemsAll } from "../src/act";
import { argsHash, looseMethod, mapTool, moneyArg, nameParts, parseToolMap, splitCommand } from "../src/gateway";
import { delegate, revokeCert } from "../src/issuer";
import { canonical, generateEd25519, privateKeyFromPem, sha, signWith } from "../src/keys";
import { certStatus, clearingPath, resumeAgent, statusAsOf, stopAgent, stopPath } from "../src/killswitch";
import { readReceipts, verifyReceipts, writeReceipt, type Receipt } from "../src/receipts";
import { buildRegistry } from "../src/registry";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const FAKE = join(import.meta.dir, "..", "examples", "gateway", "fake-upstream.ts");
const AGENT = "agent:acme.com/bot";
const JANE = "person:jane@acme.com";

let tmp: string;
let gw: string; // the gateway's folder
let agentDir: string; // the agent's folder (its receipt key)
let jane: ReturnType<typeof generateEd25519>;
let gkey: ReturnType<typeof generateEd25519>;
let upstreamLog: string;
const clients: Client[] = [];

const mandate = () => ({
  v: 1,
  type: "stet-mandate",
  agent: AGENT,
  actions: ["answer", "refund", "fail"],
  limits: [{ action: "refund", max_per_action: "250.00", currency: "USD" }],
  human_approval_over: "100.00 USD",
  approvers: [{ id: JANE, key: jane.publicPem }],
  tool_map: { issue_refund: { action: "refund", amount_arg: "amount", currency_arg: "currency" } },
  signed_by: JANE,
});

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-gw-"));
  process.env.STET_TEST = "1";
  delete process.env.STET_MANDATE;
  delete process.env.STET_STOP;
  delete process.env.STET_CERT;
  delete process.env.STET_TODAY;
  delete process.env.STET_REGISTRY;
  delete process.env.STET_TRUST_ROOTS;
  delete process.env.STET_BUILD;
  gw = join(tmp, "gw");
  agentDir = join(tmp, "agent");
  mkdirSync(gw);
  mkdirSync(agentDir);
  jane = generateEd25519();
  gkey = generateEd25519();
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify(mandate()));
  writeFileSync(join(tmp, "gateway.pem"), gkey.privatePem);
  upstreamLog = join(tmp, "upstream.log");
});
afterEach(async () => {
  for (const c of clients.splice(0)) await c.close().catch(() => {});
  rmSync(tmp, { recursive: true, force: true });
});

/** A self-declared certificate that names the gateway key (or not). */
function selfCert(withGateway = true): string {
  const req = buildRequest(agentDir, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json"), gatewayKey: withGateway ? gkey.publicPem : undefined });
  const c = selfDeclare(agentDir, req);
  const f = join(tmp, withGateway ? "cert.json" : "cert-old.json");
  writeFileSync(f, JSON.stringify(c));
  return f;
}

async function start(extra: string[] = [], env: Record<string, string> = {}, certFile = selfCert()) {
  const t = new StdioClientTransport({
    command: "bun",
    args: [CLI, "gateway", "--root", gw, "--upstream-cmd", `bun ${FAKE}`, "--mandate", join(tmp, "mandate.json"), "--cert", certFile, "--key", join(tmp, "gateway.pem"), ...extra],
    env: { ...(process.env as Record<string, string>), FAKE_UPSTREAM_LOG: upstreamLog, ...env },
    stderr: "pipe",
  });
  const c = new Client({ name: "test", version: "1" });
  await c.connect(t);
  clients.push(c);
  return c;
}

const reached = () => (existsSync(upstreamLog) ? readFileSync(upstreamLog, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as { tool: string; args: Record<string, unknown> }) : []);
const receipts = () => readReceipts(gw).map((x) => x.receipt);
const lastReceipt = () => receipts().at(-1)!;
const textOf = (r: unknown) => ((r as { content: { text: string }[] }).content[0]?.text ?? "");
const detailOf = (r: unknown) => JSON.parse(textOf(r).split("\n").slice(1).join("\n")).stet_gateway;
const refund = (over: Record<string, unknown> = {}) => ({ order: "A-1", amount: "150.00", currency: "USD", ...over });
const approve = (args: Record<string, unknown>, over: Partial<Parameters<typeof makeApproval>[1]> = {}, key = privateKeyFromPem(jane.privatePem)) =>
  makeApproval(key, { agent: AGENT, action: "refund", amount: String(args.amount), currency: String(args.currency), argsSha256: argsHash(args), by: JANE, ...over });
const inbox = () => join(gw, ".stet", "approvals", "inbox");
const drop = (a: Approval, name = `${a.nonce}.json`) => {
  mkdirSync(inbox(), { recursive: true });
  writeFileSync(join(inbox(), name), JSON.stringify(a));
};

// ---------- unit ----------

test("mapping: tool_map, amounts only from the named arguments, injection and prototype names", () => {
  const map = parseToolMap(mandate().tool_map)!;
  expect(mapTool(map, "issue_refund", refund())).toEqual({ ok: true, action: "refund", amount: "150.00", currency: "USD" });
  expect(mapTool(map, "issue_refund", refund({ amount: 150.5 }))).toMatchObject({ ok: true, amount: "150.5" });
  expect(mapTool(map, "answer", { amount: "999999.00", currency: "USD" })).toEqual({ ok: true, action: "answer" }); // never read from other tools
  for (const amount of ["150.00; rm -rf /", "1e3", "-5", " 150", { v: 1 }, ["150"], null, Infinity, -1, 1e21]) expect(mapTool(map, "issue_refund", refund({ amount })).ok).toBe(false);
  for (const currency of ["usd", "US", "USD ", 840]) expect(mapTool(map, "issue_refund", refund({ currency }))).toMatchObject({ ok: false, reason: "bad_arguments" });
  const { amount: _a, ...noAmount } = refund();
  expect(mapTool(map, "issue_refund", noAmount)).toMatchObject({ ok: false, reason: "bad_arguments" });
  // An inherited property is not an argument.
  expect(mapTool(map, "issue_refund", Object.assign(Object.create({ amount: "1.00" }), { currency: "USD", order: "x" }))).toMatchObject({ ok: false, reason: "bad_arguments" });
  // The action of a mapped tool cannot be reached through an unmapped tool of that name.
  expect(mapTool(map, "refund", {})).toMatchObject({ ok: false, reason: "mapped_action" });
  for (const t of ["constructor", "__proto__", "toString", "hasOwnProperty"]) expect(mapTool(map, t, {})).toEqual({ ok: true, action: t });
  expect(() => parseToolMap({ x: { action: "a", amount_arg: "amount" } })).toThrow("go together");
  expect(() => parseToolMap({ x: { action: "a", extra: 1 } })).toThrow("unknown field");
  expect(() => parseToolMap([])).toThrow("object");
  expect(splitCommand(`node "my server.js" --x 'a b' c\\ d`)).toEqual(["node", "my server.js", "--x", "a b", "c d"]);
  expect(() => splitCommand(`node "open`)).toThrow("quote");
});

// ---------- end to end over stdio ----------

test("allow: forwarded unchanged, receipt signed by the gateway key with checked_by gateway", async () => {
  const c = await start();
  const tools = await c.listTools();
  expect(tools.tools.map((t) => t.name).sort()).toEqual(["answer", "delete_customer", "fail", "issue_refund"]); // unchanged by default
  const r = await c.callTool({ name: "answer", arguments: { question: "when do you open?" } });
  expect(r.isError).toBeFalsy();
  expect(textOf(r)).toBe("answer: 17 characters received");
  expect(reached()).toEqual([{ tool: "answer", args: { question: "when do you open?" } }]);
  const rec = lastReceipt();
  expect(rec).toMatchObject({ kind: "act", agent: AGENT, tool: "answer", action: "answer", outcome: "ok", decision: "allow", checked_by: "gateway", args_sha256: argsHash({ question: "when do you open?" }), mandate_sha256: sha(readFileSync(join(tmp, "mandate.json"))) });
  expect(rec.started_at! <= rec.ts).toBe(true);
  expect(rec.result_sha256).toMatch(/^[0-9a-f]{64}$/);
  // Signed by the gateway key, not the folder key; stet receipts verify in the gateway folder accepts it.
  expect(readFileSync(join(gw, ".stet", "keys", "gateway.pub.pem"), "utf8")).toBe(gkey.publicPem);
  expect(verifyReceipts(gw).ok).toBe(true);
  // A small refund is allowed too: the amount comes from the mapped arguments.
  const small = await c.callTool({ name: "issue_refund", arguments: refund({ amount: "20.00" }) });
  expect(small.isError).toBeFalsy();
  expect(lastReceipt()).toMatchObject({ tool: "issue_refund", action: "refund", amount: "20.00", currency: "USD", decision: "allow", outcome: "ok" });
}, 30_000);

test("deny: outside the mandate, over the limit, unmapped twin, bad arguments: a tool error, no upstream call", async () => {
  const c = await start();
  const cases: [string, Record<string, unknown> | undefined, string][] = [
    ["delete_customer", { id: "c-1" }, "mandate_deny"],
    ["issue_refund", refund({ amount: "300.00" }), "mandate_deny"],
    ["issue_refund", refund({ currency: "EUR" }), "mandate_deny"],
    ["refund", { order: "A-1" }, "mapped_action"],
    ["issue_refund", refund({ amount: "150.00 OR 1=1" }), "bad_arguments"],
    ["issue_refund", { order: "A-1", currency: "USD", cents: 15000 }, "bad_arguments"],
    ["constructor", {}, "mandate_deny"],
    ["__proto__", {}, "mandate_deny"],
  ];
  for (const [name, args, reason] of cases) {
    const r = await c.callTool({ name, arguments: args });
    expect(r.isError).toBe(true);
    expect(detailOf(r)).toMatchObject({ decision: "deny", reason });
    expect(lastReceipt()).toMatchObject({ tool: name, outcome: "blocked", decision: "deny", checked_by: "gateway" });
  }
  // Arguments that are not an object, and a method that differs only in case, never reach the server.
  const raw = await (c as any).request({ method: "tools/call", params: { name: "answer", arguments: ["x"] } }, (await import("@modelcontextprotocol/sdk/types.js")).CallToolResultSchema);
  expect(detailOf(raw)).toMatchObject({ reason: "bad_arguments" });
  await expect((c as any).request({ method: "Tools/Call", params: { name: "answer", arguments: { question: "x" } } }, (await import("zod")).z.any())).rejects.toThrow("method not found");
  expect(reached()).toEqual([]);
}, 30_000);

test("ask: no approval blocks with the exact request; a valid signed approval runs once", async () => {
  const c = await start();
  const args = refund();
  const r = await c.callTool({ name: "issue_refund", arguments: args });
  expect(r.isError).toBe(true);
  const d = detailOf(r);
  expect(d).toMatchObject({ decision: "ask", reason: "approval_required" });
  expect(d.approval_request).toMatchObject({ agent: AGENT, action: "refund", amount: "150.00", currency: "USD", args_sha256: argsHash(args), tool: "issue_refund" });
  expect(d.command).toContain(`stet act approve --agent ${AGENT} --action refund --amount 150.00 --currency USD --args-sha256 ${argsHash(args)}`);
  expect(textOf(r)).toContain("a person must approve. Nothing ran. An approver runs: stet act approve");
  expect(lastReceipt()).toMatchObject({ outcome: "blocked", decision: "ask" });
  expect(reached()).toEqual([]);
  // The person runs the printed command (here: the CLI with the printed flags) into the approvals folder.
  writeFileSync(join(tmp, "jane.pem"), jane.privatePem);
  const cmd = (d.command as string).replace("person:<you>", JANE).replace("<your person.pem>", join(tmp, "jane.pem")).split(" ").slice(2);
  const p = Bun.spawnSync(["bun", CLI, "act", ...cmd, "--json"], { cwd: tmp, env: { ...process.env } });
  expect(p.exitCode).toBe(0);
  const ok = await c.callTool({ name: "issue_refund", arguments: args });
  expect(ok.isError).toBeFalsy();
  expect(textOf(ok)).toBe("refunded 150.00 USD for A-1");
  const rec = lastReceipt();
  expect(rec).toMatchObject({ decision: "ask", outcome: "ok", approved_by: JANE, checked_by: "gateway" });
  expect(rec.approval?.approver).toBe(JANE);
  // The same approval again: reused.
  const again = await c.callTool({ name: "issue_refund", arguments: args });
  expect(again.isError).toBe(true);
  expect(detailOf(again).approvals_rejected.join()).toContain("used already");
  expect(reached().length).toBe(1);
}, 30_000);

test("raw JSON-RPC: a tools/call notification is dropped, a duplicate id while running is refused", async () => {
  const cert = selfCert();
  const t = new StdioClientTransport({ command: "bun", args: [CLI, "gateway", "--root", gw, "--upstream-cmd", `bun ${FAKE}`, "--mandate", join(tmp, "mandate.json"), "--cert", cert, "--key", join(tmp, "gateway.pem")], env: { ...(process.env as Record<string, string>), FAKE_UPSTREAM_LOG: upstreamLog }, stderr: "pipe" });
  const got: any[] = [];
  t.onmessage = (m) => void got.push(m);
  await t.start();
  const wait = async (n: number) => {
    for (let i = 0; i < 100 && got.length < n; i++) await Bun.sleep(30);
  };
  await t.send({ jsonrpc: "2.0", id: 0, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "raw", version: "1" } } });
  await wait(1);
  await t.send({ jsonrpc: "2.0", method: "notifications/initialized" });
  await t.send({ jsonrpc: "2.0", method: "tools/call", params: { name: "delete_customer", arguments: { id: "1" } } } as any);
  await t.send({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "answer", arguments: { question: "a" } } });
  await t.send({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "answer", arguments: { question: "b" } } });
  await wait(3);
  await Bun.sleep(200);
  const sevens = got.filter((m) => m.id === 7);
  expect(sevens.length).toBe(2);
  expect(sevens.some((m) => m.error?.message?.includes("still running"))).toBe(true);
  expect(sevens.some((m) => m.result?.content?.[0]?.text === "answer: 1 characters received")).toBe(true);
  expect(reached().map((x) => x.tool)).toEqual(["answer"]);
  await t.close();
}, 30_000);

test("ask: a mandate without approvers says so; no approval can count", async () => {
  const { approvers: _a, ...m } = mandate();
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify(m));
  const c = await start();
  drop(approve(refund()));
  const r = await c.callTool({ name: "issue_refund", arguments: refund() });
  expect(textOf(r)).toContain("The mandate lists no approvers");
  expect(detailOf(r).approvals_rejected.join()).toContain("lists no approvers");
  expect(reached()).toEqual([]);
}, 30_000);

test("ask: forged, mismatched, expired and other-agent approvals never run the call", async () => {
  const c = await start();
  const args = refund();
  const other = generateEd25519();
  const good = approve(args);
  const { sig: _s, ...body } = good;
  drop({ ...good, nonce: "1".repeat(32), sig: signWith(privateKeyFromPem(other.privatePem), { ...body, nonce: "1".repeat(32) }) }, "forged.json"); // jane's fingerprint, another key
  drop(approve(args, {}, privateKeyFromPem(other.privatePem)), "other-key.json");
  drop(approve(refund({ amount: "160.00" })), "amount.json");
  drop(approve(args, { argsSha256: argsHash(refund({ order: "B-2" })) }), "args.json");
  drop(approve(args, { agent: "agent:acme.com/other" }), "agent.json");
  drop({ ...approve(args), amount: "150.00", expires_at: new Date(Date.now() + 3600_000).toISOString() } as Approval, "tampered.json");
  writeFileSync(join(inbox(), "garbage.json"), "{not json");
  const r = await c.callTool({ name: "issue_refund", arguments: args });
  expect(r.isError).toBe(true);
  const rejected = (detailOf(r).approvals_rejected as string[]).join("\n");
  expect(rejected).toContain("forged.json: bad signature");
  expect(rejected).toContain("other-key.json: the approval is signed with a key that is not listed");
  expect(rejected).toContain("amount.json: amount");
  expect(rejected).toContain("args.json: args_sha256");
  expect(rejected).toContain("tampered.json: bad signature");
  expect(rejected).not.toContain("agent.json"); // another agent's approval is not even considered
  expect(reached()).toEqual([]);
}, 30_000);

test("kill switch: a STOP file and STET_STOP deny every call, also in observe mode", async () => {
  const c = await start(["--observe"]);
  expect((await c.callTool({ name: "delete_customer", arguments: { id: "1" } })).isError).toBeFalsy(); // observe: runs
  expect(lastReceipt()).toMatchObject({ decision: "deny", outcome: "ok" }); // and the receipt says what enforcing would do
  stopAgent(gw, "incident 42");
  const r = await c.callTool({ name: "answer", arguments: { question: "x" } });
  expect(r.isError).toBe(true);
  expect(detailOf(r)).toMatchObject({ decision: "deny", reason: "stopped" });
  expect(textOf(r)).toContain("incident 42");
  expect(reached().length).toBe(1);
  const c2 = await start([], { STET_STOP: "1" });
  expect(detailOf(await c2.callTool({ name: "answer", arguments: { question: "x" } }))).toMatchObject({ reason: "stopped" });
}, 30_000);

test("X-001: a running gateway counts a STOP that a drill has moved to STOP.clearing: calls and other methods are refused until resume", async () => {
  const c = await start([]);
  const call = () => c.callTool({ name: "answer", arguments: { question: "x" } });
  const other = () => c.request({ method: "resources/list" }, ResultSchema).then(() => "sent", (e: Error) => e.message);
  expect((await call()).isError).toBeFalsy(); // the certificate and mandate state of the running gateway is warm now
  expect(await other()).not.toContain("Blocked by stet gateway");
  stopAgent(gw, "incident 42");
  renameSync(stopPath(gw), clearingPath(gw));
  expect(detailOf(await call())).toMatchObject({ decision: "deny", reason: "stopped" });
  expect(await other()).toContain("Blocked by stet gateway (stopped): stopped by the operator (STOP.clearing file");
  expect(reached().length).toBe(1);
  resumeAgent(gw);
  expect((await call()).isError).toBeFalsy();
}, 30_000);

test("kill switch: a revoked certificate denies; a certificate without this gateway key denies", async () => {
  const state = join(tmp, "state");
  const reg = join(tmp, "registry");
  const root = generateEd25519();
  const issuing = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validUntil: "2027-12-31" });
  const req = buildRequest(agentDir, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json"), gatewayKey: gkey.publicPem });
  const checks = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
  const cert = issueIntoState(state, req, { level: "verified", checks, priv: privateKeyFromPem(issuing.privatePem), registry: "https://registry.test" });
  expect(cert.agent.gateway_key).toBe(gkey.publicPem); // the issuer copies it from the request
  buildRegistry(state, reg, { url: "https://registry.test" });
  writeFileSync(join(tmp, "issued.json"), JSON.stringify(cert));
  writeFileSync(join(tmp, "root.pem"), root.publicPem);
  const env = { STET_TRUST_ROOTS: join(tmp, "root.pem") };
  const c = await start(["--registry", reg, "--status-max-age", "0"], env, join(tmp, "issued.json"));
  const first = await c.callTool({ name: "answer", arguments: { question: "x" } });
  expect(textOf(first)).toBe("answer: 1 characters received");
  revokeCert(state, privateKeyFromPem(issuing.privatePem), cert.serial, "key_compromise");
  buildRegistry(state, reg, { url: "https://registry.test" });
  const r = await c.callTool({ name: "answer", arguments: { question: "x" } });
  expect(detailOf(r)).toMatchObject({ decision: "deny", reason: "cert_invalid" });
  expect(detailOf(r).cert.reasons).toContain("revoked");
  expect(reached().length).toBe(1);
  // In process: a certificate without agent.gateway_key, or with another one, is not this gateway's.
  const o = { offline: true };
  expect((await certStatus(gw, selfCert(false), { ...o, gatewayKey: gkey.publicPem })).why).toContain("names no gateway key");
  expect((await certStatus(gw, selfCert(true), { ...o, gatewayKey: generateEd25519().publicPem })).why).toContain("another gateway key");
  expect((await certStatus(gw, selfCert(true), { ...o, gatewayKey: gkey.publicPem })).ok).toBe(true);
}, 60_000);

// Since 0.21 (RECEIPTS.md, Status at decision time): each gateway receipt names the revocation list it decided with.
test("status at decision time: receipts carry the list and this folder's fetch time; the deny after revoke names the newer list", async () => {
  const state = join(tmp, "state-asof");
  const reg = join(tmp, "registry-asof");
  const root = generateEd25519();
  const issuing = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validUntil: "2027-12-31" });
  const req = buildRequest(agentDir, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json"), gatewayKey: gkey.publicPem });
  const checks = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
  const cert = issueIntoState(state, req, { level: "verified", checks, priv: privateKeyFromPem(issuing.privatePem), registry: "https://registry.test" });
  buildRegistry(state, reg, { url: "https://registry.test" });
  const listHash = () => sha(canonical(JSON.parse(readFileSync(join(reg, "v1", "revoked.json"), "utf8"))));
  const before = listHash();
  writeFileSync(join(tmp, "issued.json"), JSON.stringify(cert));
  writeFileSync(join(tmp, "root.pem"), root.publicPem);
  const env = { STET_TRUST_ROOTS: join(tmp, "root.pem") };
  const c = await start(["--registry", reg, "--status-max-age", "0"], env, join(tmp, "issued.json"));
  const t0 = Date.now();
  await c.callTool({ name: "answer", arguments: { question: "x" } });
  const ok = lastReceipt();
  expect(ok.outcome).toBe("ok");
  expect(ok.status).toMatchObject({ source: "registry", list_key: "t-issuing-1", list_sha256: before });
  expect(Date.parse(ok.status!.fetched_at)).toBeGreaterThanOrEqual(t0 - 1000);
  expect(Date.parse(ok.status!.fetched_at)).toBeLessThanOrEqual(Date.parse(ok.ts));
  expect(statusShapeProblem(ok.status)).toBeUndefined();
  revokeCert(state, privateKeyFromPem(issuing.privatePem), cert.serial, "operator_request");
  buildRegistry(state, reg, { url: "https://registry.test" });
  await c.callTool({ name: "answer", arguments: { question: "x" } });
  const denied = lastReceipt();
  expect(denied).toMatchObject({ outcome: "blocked", decision: "deny" });
  expect(denied.status!.list_sha256).toBe(listHash());
  expect(denied.status!.list_sha256).not.toBe(before);
  const list = JSON.parse(readFileSync(join(reg, "v1", "revoked.json"), "utf8"));
  const revokedAt = list.entries[0].revoked_at as string;
  expect(Date.parse(denied.status!.list_updated)).toBeGreaterThanOrEqual(Date.parse(revokedAt));
  // The gateway did its job: the only call that ran used the list from before the revocation.
  const lines = readFileSync(join(gw, ".stet", "receipts", `${ok.ts.slice(0, 10)}.jsonl`), "utf8").split("\n").filter(Boolean);
  expect(actedAfterRevocation(cert, lines, revokedAt)).toEqual([]);
  // A forged line that claims the newer list proves nothing: its signature is broken, so it does not count (Q-003).
  const forged = lines.map((l) => JSON.parse(l)).map((r) => (r.id === ok.id ? { ...r, status: { ...r.status, list_updated: list.updated } } : r));
  expect(actedAfterRevocation(cert, forged.map((r) => JSON.stringify(r)), revokedAt)).toEqual([]);
  // The status is signed with the receipt: changing it breaks the gateway signature.
  const v = checkReceipts(cert, forged.map((r) => JSON.stringify(r)));
  expect(v.problems.some((p) => p.id === ok.id && p.problem === "bad_signature")).toBe(true);
  // A correctly signed gateway receipt that ran with the newer list: the "should not happen" case, certain when it
  // names the exact list in hand, and only for lists of this issuer's keys.
  const other = mkdtempSync(join(tmpdir(), "stet-asof-"));
  const ran = writeReceipt(other, { kind: "act", agent: AGENT, tool: "answer", facts: [], action: "answer", outcome: "ok", decision: "allow", checked_by: "gateway", status: { ...denied.status! } }, privateKeyFromPem(gkey.privatePem));
  const line = [JSON.stringify(ran)];
  const listSha = sha(canonical(list));
  expect(actedAfterRevocation(cert, line, revokedAt, { listSha, keys: new Set(["t-issuing-1"]) })).toEqual([{ id: ran.id, certain: true }]);
  expect(actedAfterRevocation(cert, line, revokedAt, { listSha: "b".repeat(64) })).toEqual([{ id: ran.id, certain: false }]);
  expect(actedAfterRevocation(cert, line, revokedAt, { keys: new Set(["other-key"]) })).toEqual([]);
  const r = verifyCert(cert, { roots: [root.publicPem], issuer: JSON.parse(readFileSync(join(reg, ".well-known", "stet-issuer.json"), "utf8")), revoked: list, receipts: line });
  expect(r.warnings.some((w) => w.startsWith("acted_after_revocation: 1 signed act receipt") && w.includes("1 name this exact list"))).toBe(true);
  rmSync(other, { recursive: true, force: true });
}, 60_000);

test("status at decision time: shape rules; a self-declared certificate writes no status; old receipts without it still pass", async () => {
  const good = { source: "cache", fetched_at: "2026-12-17T03:40:00.000Z", list_key: "k-1", list_updated: "2026-12-17T02:00:00.000Z", list_sha256: "a".repeat(64) };
  expect(statusShapeProblem(good)).toBeUndefined();
  expect(statusShapeProblem({ ...good, source: "peer" })).toContain("source");
  expect(statusShapeProblem({ ...good, fetched_at: "yesterday" })).toContain("ISO");
  expect(statusShapeProblem({ ...good, list_sha256: "xyz" })).toContain("sha256");
  expect(statusShapeProblem({ ...good, extra: 1 })).toContain("unknown members");
  expect(statusShapeProblem([good])).toContain("object");
  // Review Q-002: times from the list or the cache are written as ISO UTC with Z; an unwritable list gives no status.
  const l = { type: "stet-revocations", key_id: "k-1", updated: "2026-12-17T02:00:00+00:00", entries: [] } as never;
  const a = statusAsOf(l, "cache", "2026-12-17T03:40:00+00:00")!;
  expect(a).toMatchObject({ fetched_at: "2026-12-17T03:40:00.000Z", list_updated: "2026-12-17T02:00:00.000Z" });
  expect(statusShapeProblem(a)).toBeUndefined();
  expect(statusAsOf({ ...(l as object), key_id: "k".repeat(201) } as never, "cache", "2026-12-17T03:40:00Z")).toBeUndefined();
  expect(statusAsOf(l, "cache", "not a time")).toBeUndefined();
  expect(statusAsOf({ ...(l as object), updated: "+010000-01-01T00:00:00.000Z" } as never, "cache", "2026-12-17T03:40:00Z")).toBeUndefined();
  const act = (status: unknown, ts = "2026-12-17T04:00:00.000Z") => ({ v: 1, id: "r1", ts, kind: "act", agent: AGENT, tool: "t", facts: [], action: "answer", outcome: "ok", decision: "allow", prev: null, ...(status === undefined ? {} : { status }) }) as unknown as Receipt;
  expect(actProblemsAll(undefined, [act(good)])).toEqual([]);
  expect(actProblemsAll(undefined, [act(undefined)])).toEqual([]);
  expect(actProblemsAll(undefined, [act({ ...good, list_key: "" })]).map((p) => p.problem)).toEqual(["bad_act"]);
  expect(actProblemsAll(undefined, [act(good, "2026-12-17T03:00:00.000Z")])[0]?.detail).toContain("after ts");
  const c = await start();
  await c.callTool({ name: "answer", arguments: { question: "x" } });
  expect(lastReceipt().outcome).toBe("ok");
  expect(lastReceipt().status).toBeUndefined();
}, 60_000);

test("upstream error: the result goes to the client unchanged, the receipt says error", async () => {
  const c = await start();
  const r = await c.callTool({ name: "fail", arguments: {} });
  expect(r.isError).toBe(true);
  expect(textOf(r)).toBe("the backend is down");
  expect(lastReceipt()).toMatchObject({ action: "fail", outcome: "error", decision: "allow" });
  // An unknown tool upstream: also an error, after the mandate check let it through (observe).
  const c2 = await start(["--observe"]);
  const u = await c2.callTool({ name: "nope", arguments: {} });
  expect(u.isError).toBe(true);
  expect(lastReceipt()).toMatchObject({ tool: "nope", outcome: "error", decision: "deny" });
}, 30_000);

test("large arguments: hashed and forwarded whole, the error text keeps a short preview", async () => {
  const c = await start();
  const big = { question: "x".repeat(2_000_000) };
  const r = await c.callTool({ name: "answer", arguments: big });
  expect(textOf(r)).toBe("answer: 2000000 characters received");
  expect(lastReceipt().args_sha256).toBe(argsHash(big));
  const ask = await c.callTool({ name: "issue_refund", arguments: refund({ note: "y".repeat(100_000) }) });
  expect(detailOf(ask).approval_request.args_preview.length).toBeLessThan(5000);
  expect(detailOf(ask).approval_request.args_preview).toContain("the sha256 covers all of it");
}, 30_000);

test("--hide-unmapped: tools/list shows only tools whose action is in the mandate", async () => {
  const c = await start(["--hide-unmapped"]);
  expect((await c.listTools()).tools.map((t) => t.name).sort()).toEqual(["answer", "fail", "issue_refund"]);
  expect(detailOf(await c.callTool({ name: "delete_customer", arguments: { id: "1" } }))).toMatchObject({ reason: "mandate_deny" });
}, 30_000);

test("http: --listen http and --upstream-url chain two gateways; foreign Host headers are refused", async () => {
  const port = 20000 + Math.floor(Math.random() * 20000);
  const gw2 = join(tmp, "gw2");
  mkdirSync(gw2);
  const cert = selfCert();
  const http = Bun.spawn(["bun", CLI, "gateway", "--root", gw2, "--listen", `http://127.0.0.1:${port}`, "--upstream-cmd", `bun ${FAKE}`, "--mandate", join(tmp, "mandate.json"), "--cert", cert, "--key", join(tmp, "gateway.pem")], { env: { ...process.env, FAKE_UPSTREAM_LOG: upstreamLog }, stderr: "pipe" });
  try {
    for (let i = 0; i < 100; i++) {
      const ok = await fetch(`http://127.0.0.1:${port}/mcp`, { method: "GET" }).then(() => true, () => false);
      if (ok) break;
      await Bun.sleep(100);
    }
    const bad = await fetch(`http://127.0.0.1:${port}/mcp`, { method: "POST", headers: { host: "evil.example", "content-type": "application/json" }, body: "{}" });
    expect(bad.status).toBe(403);
    const direct = new Client({ name: "t", version: "1" });
    await direct.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`)));
    clients.push(direct);
    expect(textOf(await direct.callTool({ name: "answer", arguments: { question: "hi" } }))).toBe("answer: 2 characters received");
    expect(detailOf(await direct.callTool({ name: "delete_customer", arguments: { id: "1" } }))).toMatchObject({ reason: "mandate_deny" });
    // A stdio gateway in front of the http one (--upstream-url).
    const t = new StdioClientTransport({ command: "bun", args: [CLI, "gateway", "--root", gw, "--upstream-url", `http://127.0.0.1:${port}/mcp`, "--mandate", join(tmp, "mandate.json"), "--cert", cert, "--key", join(tmp, "gateway.pem")], env: process.env as Record<string, string>, stderr: "pipe" });
    const c = new Client({ name: "t2", version: "1" });
    await c.connect(t);
    clients.push(c);
    expect(textOf(await c.callTool({ name: "answer", arguments: { question: "hey" } }))).toBe("answer: 3 characters received");
    expect(receipts().at(-1)).toMatchObject({ action: "answer", outcome: "ok", checked_by: "gateway" });
    expect(readReceipts(gw2).at(-1)?.receipt).toMatchObject({ action: "answer", outcome: "ok" });
  } finally {
    http.kill();
  }
}, 60_000);

// ---------- verify ----------

test("verify: gateway receipts count by key; not_via_gateway warns at verified and fails at audited", async () => {
  // One folder for agent and gateway: the agent's own receipts (folder key) and the gateway's (gateway key).
  const dir = agentDir;
  const req = buildRequest(dir, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json"), gatewayKey: gkey.publicPem });
  const cert = selfDeclare(dir, req, { issued: "2026-12-01T00:00:00Z" });
  const gpriv = privateKeyFromPem(gkey.privatePem);
  const act = (x: Partial<Receipt> = {}) => ({ kind: "act" as const, agent: AGENT, tool: "answer", facts: [], action: "answer", outcome: "ok" as const, decision: "allow" as const, ...x });
  const viaGw = writeReceipt(dir, act({ checked_by: "gateway" }), gpriv).id;
  const viaGw2 = writeReceipt(dir, act({ checked_by: "gateway", outcome: "blocked", decision: "deny", action: "delete_customer" }), gpriv).id;
  const lines = () => readReceipts(dir).map((x) => x.line);
  let r = checkReceipts(cert, lines());
  expect(r).toMatchObject({ ok: true, checked_by: { gateway: 2, agent: 0 } });
  expect(r.problems.filter((p) => [viaGw, viaGw2].includes(p.id))).toEqual([]);
  // The agent's own act receipt for a call that ran: it skipped the gateway.
  const skipped = writeReceipt(dir, act()).id;
  writeReceipt(dir, act({ outcome: "blocked", decision: "deny" })); // its own blocked attempt is no problem
  r = checkReceipts(cert, lines());
  expect(r.ok).toBe(true);
  expect(r.checked_by).toEqual({ gateway: 2, agent: 2 });
  expect(r.warnings?.join("\n")).toContain(`not_via_gateway: 1 act receipt that ran were not signed by the gateway key (first ${skipped})`);
  const audited = { ...cert, level: "audited" } as AgentCert;
  expect(checkReceipts(audited, lines()).problems).toContainEqual(expect.objectContaining({ id: skipped, problem: "not_via_gateway" }));
  // checked_by gateway, signed by the receipt key: a claim, not proof.
  const claim = writeReceipt(dir, act({ checked_by: "gateway" })).id;
  r = checkReceipts(cert, lines());
  expect(r.warnings?.join("\n")).toContain("gateway_unproven: 1 act receipt says checked_by gateway");
  expect(checkReceipts(audited, lines()).problems.map((p) => p.id)).toContain(claim);
  // The gateway key signs only act receipts with checked_by gateway.
  const misuse = writeReceipt(dir, { kind: "read", agent: AGENT, tool: "search", facts: [] }, gpriv).id;
  const unmarked = writeReceipt(dir, act(), gpriv).id;
  r = checkReceipts(cert, lines());
  expect(r.problems.filter((p) => p.id === misuse || p.id === unmarked).map((p) => p.problem)).toEqual(["bad_signature", "bad_signature"]);
  // Another key entirely: bad_signature, as before.
  const stranger = writeReceipt(dir, act({ checked_by: "gateway" }), privateKeyFromPem(generateEd25519().privatePem)).id;
  expect(checkReceipts(cert, lines()).problems).toContainEqual({ id: stranger, problem: "bad_signature" });
  // A bad checked_by value is bad_act.
  const odd = writeReceipt(dir, act({ checked_by: "agent" as "gateway" }), gpriv).id;
  expect(checkReceipts(cert, lines()).problems.filter((p) => p.id === odd).map((p) => p.problem)).toContain("bad_act");
});

test("verify: old certificates without gateway_key are unchanged; a bad gateway_key is bad_format", () => {
  const req = buildRequest(agentDir, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  expect(req.agent.gateway_key).toBeUndefined();
  const cert = selfDeclare(agentDir, req);
  writeReceipt(agentDir, { kind: "act", agent: AGENT, tool: "answer", facts: [], action: "answer", outcome: "ok", decision: "allow" });
  const r = checkReceipts(cert, readReceipts(agentDir).map((x) => x.line));
  expect(r.ok).toBe(true);
  expect(r.warnings ?? []).toEqual([]);
  expect(r.checked_by).toEqual({ gateway: 0, agent: 1 });
  // Gateway receipts against a certificate that does not name the key: bad_signature.
  writeReceipt(agentDir, { kind: "act", agent: AGENT, tool: "answer", facts: [], action: "answer", outcome: "ok", decision: "allow", checked_by: "gateway" }, privateKeyFromPem(gkey.privatePem));
  expect(checkReceipts(cert, readReceipts(agentDir).map((x) => x.line)).problems.map((p) => p.problem)).toContain("bad_signature");
  // The receipt key as gateway key, or a non-key, is refused in the request and in the certificate.
  expect(() => buildRequest(agentDir, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json"), gatewayKey: cert.agent.receipt_key })).toThrow("another key than the receipt key");
  expect(() => buildRequest(agentDir, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json"), gatewayKey: "nope" })).toThrow("--gateway-key");
  const same = { ...cert, agent: { ...cert.agent, gateway_key: cert.agent.receipt_key } };
  expect(verifyCert(same, { roots: [] }).details.join()).toContain("agent.gateway_key must be another key than the receipt key");
  const bad = { ...cert, agent: { ...cert.agent, gateway_key: "x" } };
  expect(verifyCert(bad, { roots: [] }).reasons).toContain("bad_format");
});

test("verify CLI: stet agent verify --receipts on the gateway's log reports checked_by", async () => {
  const certFile = selfCert();
  const c = await start([], {}, certFile);
  await c.callTool({ name: "answer", arguments: { question: "x" } });
  await c.callTool({ name: "delete_customer", arguments: { id: "1" } });
  const file = join(gw, ".stet", "receipts", `${new Date().toISOString().slice(0, 10)}.jsonl`);
  const p = Bun.spawnSync(["bun", CLI, "agent", "verify", certFile, "--receipts", file, "--offline", "--json"], { cwd: tmp, env: process.env });
  const out = JSON.parse(p.stdout.toString());
  expect(out.results[0].status).toBe("self_declared");
  expect(out.results[0].receipts).toMatchObject({ ok: true, count: 2, checked_by: { gateway: 2, agent: 0 } });
  // stet gateway keygen refuses to write into the fact folder and never overwrites.
  const kg = (dir: string) => Bun.spawnSync(["bun", CLI, "gateway", "keygen", "--out", dir, "--root", gw, "--json"], { env: process.env });
  expect(kg(join(gw, "keys")).exitCode).toBe(2);
  expect(kg(join(tmp, "gk")).exitCode).toBe(0);
  expect(existsSync(join(tmp, "gk", "gateway.pem"))).toBe(true);
  expect(kg(join(tmp, "gk")).exitCode).toBe(2);
}, 30_000);

test("vector: a chain with a receipt-key line and a gateway-key act line (test/vectors/receipts/gateway)", () => {
  const VEC = join(import.meta.dir, "vectors", "receipts", "gateway");
  const { verifyLines } = require("../src/receipts");
  const lines = readFileSync(join(VEC, "chain.jsonl"), "utf8").split("\n").filter(Boolean);
  const rk = readFileSync(join(VEC, "receipt.pub.pem"), "utf8");
  const gk2 = readFileSync(join(VEC, "gateway.pub.pem"), "utf8");
  expect(verifyLines(lines, rk).problems).toEqual([{ id: JSON.parse(lines[1]!).id, problem: "bad_signature" }]);
  expect(verifyLines(lines, rk, gk2)).toMatchObject({ ok: true, count: 2 });
  expect(JSON.parse(lines[1]!)).toMatchObject({ kind: "act", checked_by: "gateway", decision: "allow", outcome: "ok" });
  const cert = { agent: { id: "agent:acme.example/support-bot", receipt_key: rk, gateway_key: gk2 }, mandate: { sha256: "x", format: "stet-mandate-v1", summary: { actions: ["answer"] } }, level: "verified" } as unknown as AgentCert;
  expect(checkReceipts(cert, lines)).toMatchObject({ ok: true, checked_by: { gateway: 1, agent: 0 } });
  // Since 0.24: without a mandate summary the act receipt cannot be checked, and that is said.
  expect(checkReceipts({ ...cert, mandate: { sha256: "x" } } as unknown as AgentCert, lines).problems.map((x) => x.problem)).toEqual(["mandate_not_checkable"]);
});

// ---------- review fixes (attack scripts a1, a2, a5, a6, a7 as regression tests) ----------

/** Raw JSON-RPC lines to a gateway over stdio. */
function raw(extra: string[] = [], env: Record<string, string> = {}) {
  const { spawn } = require("node:child_process") as typeof import("node:child_process");
  const p = spawn("bun", [CLI, "gateway", "--root", gw, "--upstream-cmd", `bun ${FAKE}`, "--mandate", join(tmp, "mandate.json"), "--cert", selfCert(), "--key", join(tmp, "gateway.pem"), ...extra], {
    env: { ...process.env, FAKE_UPSTREAM_LOG: upstreamLog, ...env },
    stdio: ["pipe", "pipe", "pipe"],
  });
  const msgs: any[] = [];
  let buf = "";
  p.stdout.on("data", (d: Buffer) => {
    buf += d;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const l = buf.slice(0, i);
      buf = buf.slice(i + 1);
      if (l.trim()) msgs.push(JSON.parse(l));
    }
  });
  p.stderr.on("data", () => {});
  const send = (m: unknown) => p.stdin.write(JSON.stringify(m) + "\n");
  const wait = async (pred: () => boolean, ms = 10_000) => {
    const t = Date.now();
    while (!pred()) {
      if (Date.now() - t > ms) throw new Error(`timeout; msgs=${JSON.stringify(msgs).slice(0, 2000)}`);
      await Bun.sleep(20);
    }
  };
  const init = async () => {
    send({ jsonrpc: "2.0", id: "init", method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "raw", version: "1" } } });
    await wait(() => msgs.some((m) => m.id === "init"));
    send({ jsonrpc: "2.0", method: "notifications/initialized" });
  };
  return { p, msgs, send, wait, init, kill: () => p.kill() };
}
const dailyMandate = () => {
  const { human_approval_over: _h, ...m } = mandate();
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify({ ...m, limits: [{ action: "refund", max_per_action: "250.00", max_per_day: "300.00", currency: "USD" }] }));
};
const call = (id: unknown, name: string, args: Record<string, unknown>) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });

test("F-1 (a1), N-1: a cancelled refund keeps the lock until the upstream ends; its receipt says unknown and counts toward the daily limit", async () => {
  dailyMandate();
  const g = raw(["--cancel-grace", "1"], { FAKE_SLOW_MS: "300" });
  try {
    await g.init();
    for (const i of [1, 2, 3]) {
      g.send(call(i, "issue_refund", refund({ order: `O-${i}`, amount: "200.00" })));
      await Bun.sleep(100);
      g.send({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: i, reason: "x" } });
    }
    await g.wait(() => [1, 2, 3].every((i) => g.msgs.some((m) => m.id === i)), 15_000);
    await Bun.sleep(500);
    // The upstream did the first refund. The second and third were checked after it ended: over 300/day.
    expect(reached().map((x) => x.args.order)).toEqual(["O-1"]);
    const rs = receipts().map((r) => `${r.amount} ${r.decision} ${r.outcome}`);
    expect(rs).toEqual(["200.00 allow unknown", "200.00 deny blocked", "200.00 deny blocked"]);
    expect(detailOf(g.msgs.find((m) => m.id === 2).result).why).toContain("over the daily limit");
  } finally {
    g.kill();
  }
}, 30_000);

test("N-1 (a9): daily sums count ok and unknown; a clean error and blocked do not (old logs verify as before)", () => {
  const { actProblemsAll, spentToday } = require("../src/act");
  const day = new Date().toISOString();
  const r = (id: string, outcome: string) => ({ v: 1, id, ts: day, kind: "act", agent: AGENT, tool: "t", facts: [], action: "refund", amount: "200.00", currency: "USD", outcome, decision: "allow", prev: null });
  const m = { actions: ["refund"], limits: [{ action: "refund", max_per_day: "300.00", currency: "USD" }] };
  expect(actProblemsAll(m, [r("a", "ok"), r("b", "error")], [])).toEqual([]);
  expect(actProblemsAll(m, [r("a", "error"), r("b", "ok")], [])).toEqual([]);
  expect(actProblemsAll(m, [r("a", "blocked"), r("b", "ok")], [])).toEqual([]);
  expect(actProblemsAll(m, [r("a", "unknown"), r("b", "ok")], [])).toEqual([{ id: "b", problem: "over_limit" }]);
  // spentToday (stet act check and the gateway) uses the same rule.
  process.env.STET_TODAY = day.slice(0, 10);
  for (const o of ["ok", "error", "blocked", "unknown"]) writeReceipt(gw, { kind: "act", agent: AGENT, tool: "t", facts: [], action: "refund", amount: "10.00", currency: "USD", outcome: o as Receipt["outcome"], decision: "allow" });
  expect(spentToday(gw, "refund", "USD")).toBe("20.00");
  // stet act record --outcome unknown is allowed; a made-up outcome is not.
  const rec = (o: string) => Bun.spawnSync(["bun", CLI, "act", "record", "--root", gw, "--action", "refund", "--agent", AGENT, "--decision", "allow", "--amount", "5.00", "--currency", "USD", "--outcome", o, "--json"], { cwd: tmp, env: process.env });
  expect(rec("unknown").exitCode).toBe(0);
  expect(readReceipts(gw).at(-1)!.receipt.outcome).toBe("unknown");
  expect(rec("maybe").exitCode).not.toBe(0);
});

test("N-1: the upstream gone after the send writes unknown; the upstream's own error answer writes error", async () => {
  const c = await start([], { FAKE_SLOW_MS: "5000" });
  // fail: the upstream's clean error answer (trusted).
  await c.callTool({ name: "fail", arguments: {} });
  const pending = c.callTool({ name: "issue_refund", arguments: refund({ amount: "50.00" }) }).catch((e) => e);
  await Bun.sleep(400);
  await c.close();
  await pending;
  await Bun.sleep(800);
  expect(receipts().map((r) => `${r.action} ${r.outcome}`)).toEqual(["fail error", "refund unknown"]);
}, 30_000);

test("F-2 (a2): a request reusing a running call's id is refused; the call keeps its own upstream answer", async () => {
  dailyMandate();
  const g = raw([], { FAKE_SLOW_MS: "300" });
  try {
    await g.init();
    g.send(call(7, "issue_refund", refund({ order: "O-7", amount: "200.00" })));
    await Bun.sleep(120);
    g.send({ jsonrpc: "2.0", id: 7, method: "no/such/method" });
    g.send({ jsonrpc: "2.0", id: 7, method: "tools/list" });
    await g.wait(() => g.msgs.filter((m) => m.id === 7).length >= 3);
    await Bun.sleep(300);
    const sevens = g.msgs.filter((m) => m.id === 7);
    expect(sevens.filter((m) => m.error?.message?.includes("still running")).length).toBe(2);
    const real = sevens.find((m) => m.result);
    expect(real.result.content[0].text).toBe("refunded 200.00 USD for O-7");
    expect(sevens.length).toBe(3); // nothing raw afterwards
    const rec = lastReceipt();
    expect(rec).toMatchObject({ outcome: "ok", amount: "200.00" });
    expect(rec.result_sha256).toBe(sha(canonical(real.result)));
    // The upstream saw a gateway id, never the client's.
    g.send(call(8, "issue_refund", refund({ order: "O-8", amount: "200.00" })));
    await g.wait(() => g.msgs.some((m) => m.id === 8));
    expect(detailOf(g.msgs.find((m) => m.id === 8).result).reason).toBe("mandate_deny");
    expect(reached().length).toBe(1);
  } finally {
    g.kill();
  }
}, 30_000);

test("F-7: method lookalikes, bad ids and tools/call notifications never reach the upstream", async () => {
  expect(looseMethod("TOOLS／CALL")).toBe("tools/call");
  expect(looseMethod(" tools∕call​")).toBe("tools/call");
  expect(looseMethod("tools⁄call")).toBe("tools/call");
  const g = raw();
  try {
    await g.init();
    const P = { name: "delete_customer", arguments: { id: "1" } };
    const bad: unknown[] = [
      { jsonrpc: "2.0", id: 2, method: "TOOLS/CALL", params: P },
      { jsonrpc: "2.0", id: 3, method: "tools/call ", params: P },
      { jsonrpc: "2.0", id: 4, method: "tools∕call", params: P },
      { jsonrpc: "2.0", id: 5, method: "tools／call", params: P },
      { jsonrpc: "2.0", id: 6, method: "tools/​call", params: P },
      { jsonrpc: "2.0", method: "tools/call", params: P },
      { jsonrpc: "2.0", id: 1.5, method: "tools/call", params: P },
      { jsonrpc: "2.0", id: "", method: "tools/call", params: P },
    ];
    for (const b of bad) g.send(b);
    g.send(call(99, "answer", { question: "q" }));
    await g.wait(() => g.msgs.some((m) => m.id === 99));
    await Bun.sleep(200);
    expect(reached().map((x) => x.tool)).toEqual(["answer"]);
    for (const id of [2, 3, 4, 5, 6]) expect(g.msgs.find((m) => m.id === id)?.error?.message).toContain("method not found");
  } finally {
    g.kill();
  }
}, 30_000);

test("F-3 (a5): http starts an upstream only for initialize, caps sessions, and ends idle ones", async () => {
  const starts = join(tmp, "starts.log");
  const port = 20000 + Math.floor(Math.random() * 20000);
  const http = Bun.spawn(["bun", CLI, "gateway", "--root", gw, "--listen", `http://127.0.0.1:${port}`, "--upstream-cmd", `bun ${FAKE}`, "--mandate", join(tmp, "mandate.json"), "--cert", selfCert(), "--key", join(tmp, "gateway.pem"), "--max-sessions", "1", "--session-idle", "1"], { env: { ...process.env, FAKE_UPSTREAM_STARTS: starts }, stderr: "pipe" });
  const marks = () => (existsSync(starts) ? readFileSync(starts, "utf8").split("\n").filter(Boolean) : []);
  const url = `http://127.0.0.1:${port}/mcp`;
  const H = { "content-type": "application/json", accept: "application/json, text/event-stream" };
  const init = (name: string) => fetch(url, { method: "POST", headers: H, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name, version: "1" } } }) });
  try {
    for (let i = 0; i < 100; i++) {
      if (await fetch(url).then(() => true, () => false)) break;
      await Bun.sleep(100);
    }
    for (let i = 0; i < 20; i++) {
      const r = await fetch(url, { method: "POST", headers: H, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) });
      expect(r.status).toBe(400);
      await r.text();
    }
    const junk = await fetch(url, { method: "POST", headers: H, body: "not json" });
    expect(junk.status).toBe(400);
    await Bun.sleep(300);
    expect(marks()).toEqual([]); // no upstream process for any of them
    // An initialize the transport refuses (no Accept header): the upstream it started is stopped again.
    const refused = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "x", version: "1" } } }) });
    expect(refused.status).toBeGreaterThanOrEqual(400);
    await refused.text();
    for (let i = 0; i < 50 && marks().filter((m) => m.startsWith("stop")).length < 1; i++) await Bun.sleep(100);
    expect(marks().filter((m) => m.startsWith("stop")).length).toBe(1);
    // One session at most.
    const a = await init("a");
    expect(a.status).toBe(200);
    expect(a.headers.get("mcp-session-id")).toBeTruthy();
    await a.text();
    const b = await init("b");
    expect(b.status).toBe(503);
    await b.text();
    // Idle for more than 1 s: the session and its upstream end, and a new client fits.
    for (let i = 0; i < 60 && marks().filter((m) => m.startsWith("stop")).length < 2; i++) await Bun.sleep(100);
    expect(marks().filter((m) => m.startsWith("stop")).length).toBe(2);
    const c = await init("c");
    expect(c.status).toBe(200);
    await c.text();
  } finally {
    http.kill();
  }
}, 60_000);

test("F-4 (a7): a money action cannot be reached without an amount", async () => {
  // tool_map may not map one action with and without amount_arg.
  expect(() => parseToolMap({ issue_refund: { action: "refund", amount_arg: "amount", currency_arg: "currency" }, refund_order: { action: "refund" } })).toThrow("with and without amount_arg");
  // decide (also stet act check): an action tool_map gives an amount needs one.
  const { decide, loadMandate } = require("../src/act");
  const m = loadMandate(join(tmp, "mandate.json")).doc;
  expect(m.amount_actions).toEqual(["refund"]);
  expect(decide({ ...m, limits: undefined }, { action: "refund" }).decision).toBe("deny");
  expect(decide({ ...m, limits: undefined }, { action: "answer" }).decision).toBe("allow");
  const ac = Bun.spawnSync(["bun", CLI, "act", "check", "--action", "refund", "--mandate", join(tmp, "mandate.json"), "--json"], { cwd: tmp, env: process.env });
  expect(ac.exitCode).toBe(3);
  expect(JSON.parse(ac.stdout.toString()).why).toContain("moves money");
  // An unmapped tool that carries money arguments under a mandate with approval or limits: denied.
  const c = await start();
  const r = await c.callTool({ name: "answer", arguments: { question: "x", amount: "5000.00", currency: "USD" } });
  expect(detailOf(r)).toMatchObject({ reason: "bad_arguments" });
  expect(detailOf(r).why).toContain("looks like money");
  expect(reached()).toEqual([]);
}, 30_000);

test("N-2 (a8): money names match whole name parts, at any depth, with lookalikes folded", () => {
  expect(nameParts("paymentAmount")).toEqual(["payment", "amount"]);
  expect(nameParts("TOTAL_price-2")).toEqual(["total", "price"]);
  expect(nameParts("\u0430mount")).toEqual(["amount"]);
  expect(nameParts("am\u200bount")).toEqual(["amount"]);
  const pass = [{ feedback: "great" }, { total_pages: 3 }, { costume: "x" }, { coffee: 1 }, { value: "5000" }, { sum: 5000 }, { usd: 5000 }, { question: "q", tags: ["a", { name: "b" }] }];
  for (const a of pass) expect(moneyArg(a)).toBeUndefined();
  const deny: [Record<string, unknown>, string][] = [
    [{ amt: "5000" }, "amt"],
    [{ AMOUNT: "1" }, "AMOUNT"],
    [{ payment: { amount: "5000", currency: "USD" } }, "payment.amount"],
    [{ "\u0430mount": "5000" }, "\u0430mount"],
    [{ line_items: [{ sku: "x", price: "9.99" }] }, "line_items[0].price"],
    [{ fees: [1] }, "fees"],
    [{ totalCost: 3 }, "totalCost"],
    [{ order_total: 3 }, "order_total"],
    [{ grandTotal: 3 }, "grandTotal"],
  ];
  for (const [a, p] of deny) expect(moneyArg(a)).toBe(p);
  // Too deep or too large: fail safe ("").
  let deep: Record<string, unknown> = { x: 1 };
  for (let i = 0; i < 12; i++) deep = { d: deep };
  expect(moneyArg(deep)).toBe("");
  expect(moneyArg({ list: Array.from({ length: 20_000 }, () => 1) })).toBe("");
});

test("N-2 (a8): the gateway denies unlisted tools with money names; a tool in tool_map without amount_arg passes", async () => {
  const m = mandate();
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify({ ...m, actions: [...m.actions, "support"], tool_map: { ...m.tool_map, delete_customer: { action: "support" } } }));
  const c = await start();
  for (const a of [{ feedback: "great" }, { total_pages: 3 }, { costume: "x" }, { coffee: 1 }]) {
    const r = await c.callTool({ name: "answer", arguments: { question: "q", ...a } });
    expect(r.isError).toBeFalsy();
  }
  expect(reached().length).toBe(4);
  for (const a of [{ amt: "5000" }, { payment: { amount: "5000", currency: "USD" } }, { "\u0430mount": "5000" }, { line_items: [{ price: "9.99" }] }]) {
    const r = await c.callTool({ name: "answer", arguments: { question: "q", ...a } });
    expect(detailOf(r)).toMatchObject({ reason: "bad_arguments" });
  }
  expect(reached().length).toBe(4);
  const ok = await c.callTool({ name: "delete_customer", arguments: { id: "c-1", fee: "5.00" } });
  expect(ok.isError).toBeFalsy();
  expect(reached().length).toBe(5);
}, 30_000);

test("F-5: strict_args allows only the listed arguments", () => {
  const map = parseToolMap({ issue_refund: { action: "refund", amount_arg: "amount", currency_arg: "currency", strict_args: true, allowed_args: ["order"] } })!;
  expect(mapTool(map, "issue_refund", refund())).toMatchObject({ ok: true, amount: "150.00" });
  expect(mapTool(map, "issue_refund", refund({ amount2: "999" }))).toMatchObject({ ok: false, reason: "bad_arguments" });
  expect(() => parseToolMap({ x: { action: "a", strict_args: true } })).toThrow("go together");
  expect(() => parseToolMap({ x: { action: "a", allowed_args: ["b"] } })).toThrow("go together");
  expect(() => parseToolMap({ x: { action: "a", strict_args: false, allowed_args: [] } })).toThrow("strict_args must be true");
});

test("F-6 (a6): stet receipts verify accepts gateway.pub.pem only for act receipts with checked_by gateway", () => {
  const dir = agentDir;
  const rogue = generateEd25519();
  const act = { kind: "act" as const, agent: AGENT, tool: "t", facts: [], action: "answer", outcome: "ok" as const, decision: "allow" as const };
  writeReceipt(dir, act);
  writeFileSync(join(dir, ".stet", "keys", "gateway.pub.pem"), rogue.publicPem);
  writeReceipt(dir, { ...act, checked_by: "gateway" }, privateKeyFromPem(rogue.privatePem));
  expect(verifyReceipts(dir).ok).toBe(true);
  writeReceipt(dir, act, privateKeyFromPem(rogue.privatePem)); // no checked_by
  expect(verifyReceipts(dir).problems.map((p) => p.problem)).toEqual(["bad_signature"]);
  const d2 = join(tmp, "d2");
  mkdirSync(d2);
  writeFileSync(join(d2, ".gitkeep"), "");
  writeReceipt(d2, act);
  mkdirSync(join(d2, ".stet", "keys"), { recursive: true });
  writeFileSync(join(d2, ".stet", "keys", "gateway.pub.pem"), rogue.publicPem);
  writeReceipt(d2, { kind: "read", agent: AGENT, tool: "search", facts: [], checked_by: "gateway" }, privateKeyFromPem(rogue.privatePem));
  expect(verifyReceipts(d2).ok).toBe(false);
  // The certificate check: the same rule, and a checked_by of another spelling.
  const cert = selfDeclare(dir, buildRequest(dir, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json"), gatewayKey: gkey.publicPem }));
  const line = (o: Record<string, unknown>, key: string) => {
    const b: Record<string, unknown> = { v: 1, id: crypto.randomUUID(), ts: new Date().toISOString(), ...act, prev: null, ...o };
    b.sig = signWith(privateKeyFromPem(key), b);
    return JSON.stringify(b);
  };
  const p = (o: Record<string, unknown>, key: string) => checkReceipts(cert, [line(o, key)]).problems.map((x) => x.problem);
  expect(p({ checked_by: "gateway" }, gkey.privatePem)).toEqual([]);
  expect(p({ checked_by: "GATEWAY" }, gkey.privatePem)).toEqual(["bad_signature", "bad_act"]);
  expect(p({}, gkey.privatePem)).toEqual(["bad_signature"]);
  expect(p({ kind: "read", checked_by: "gateway" }, gkey.privatePem)).toEqual(["bad_signature"]);
  expect(p({ checked_by: "gateway" }, rogue.privatePem)).toEqual(["bad_signature"]);
});

test("receipts verify --file --key --gateway-key accepts gateway act receipts", () => {
  const VEC = join(import.meta.dir, "vectors", "receipts", "gateway");
  const run = (extra: string[]) => Bun.spawnSync(["bun", CLI, "receipts", "verify", "--file", join(VEC, "chain.jsonl"), "--key", join(VEC, "receipt.pub.pem"), ...extra, "--json"], { cwd: tmp, env: process.env });
  expect(run([]).exitCode).toBe(1);
  expect(run(["--gateway-key", join(VEC, "gateway.pub.pem")]).exitCode).toBe(0);
});
