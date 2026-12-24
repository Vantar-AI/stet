// 0.15: argument rules in the mandate (RECEIPTS.md, "Argument rules"). The White Circle "Help peer" case: an agent
// is talked into sending the weekly report to an attacker's address. The action is allowed; the recipient is not.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { checkAction, decide, loadMandate, recordAction } from "../src/act";
import { buildRequest, certShapeProblems, checkReceipts, selfDeclare } from "../src/agentcert";
import { makeApproval } from "../src/approval";
import { argRulesHash, checkArgs, emailProblem, normDomain, parseArgRules, urlProblem } from "../src/argrules";
import { argsHash, mapTool, parseToolMap, ruleArgs } from "../src/gateway";
import { canonical, generateEd25519, privateKeyFromPem, sha } from "../src/keys";
import { readReceipts } from "../src/receipts";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const UP = join(import.meta.dir, "helpers", "share-upstream.ts");
const AGENT = "agent:acme.com/bot";
const JANE = "person:jane@acme.com";
const RULES = {
  share_report: { to: { email_domain: ["acme.com"] }, cc: { email_domain: ["acme.com", "*.acme.com"], optional: true }, report: { any: true, optional: true } },
  send_mail: { recipients: { email_domain: ["acme.com"], on_fail: "ask" }, body: { any: true, optional: true } },
  fetch: { url: { url_host: ["api.acme.com"] } },
};

let tmp: string;
let jane: ReturnType<typeof generateEd25519>;
const clients: Client[] = [];
const mandate = (over: Record<string, unknown> = {}) => ({
  v: 1,
  type: "stet-mandate",
  agent: AGENT,
  actions: ["share_report", "send_mail", "fetch", "answer"],
  approvers: [{ id: JANE, key: jane.publicPem }],
  arg_rules: RULES,
  signed_by: JANE,
  ...over,
});
const mfile = () => join(tmp, "mandate.json");

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-args-"));
  process.env.STET_TEST = "1";
  for (const k of ["STET_MANDATE", "STET_STOP", "STET_CERT", "STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_BUILD"]) delete process.env[k];
  jane = generateEd25519();
  writeFileSync(mfile(), JSON.stringify(mandate()));
});
afterEach(async () => {
  for (const c of clients.splice(0)) await c.close().catch(() => {});
  rmSync(tmp, { recursive: true, force: true });
});

// ---------- rules ----------

test("parse: a closed rule set; unknown or malformed rules make the mandate invalid", () => {
  const r = parseArgRules(RULES)!;
  expect(r.get("share_report")!.get("to")).toMatchObject({ email_domain: ["acme.com"], on_fail: "deny", optional: false });
  expect(r.get("share_report")!.get("cc")!.email_domain).toEqual(["acme.com", "*.acme.com"]);
  expect(parseArgRules({ a: { x: { email_domain: ["ACME.com."] } } })!.get("a")!.get("x")!.email_domain).toEqual(["acme.com"]);
  expect(parseArgRules({ a: { x: { email_domain: ["münchen.de"] } } })!.get("a")!.get("x")!.email_domain).toEqual(["xn--mnchen-3ya.de"]);
  const bad: [unknown, string][] = [
    [[], "must be an object"],
    [{ a: {} }, "at least one argument"],
    [{ a: { x: { pattern: "^a$" } } }, "unknown rule pattern"],
    [{ a: { x: { regex: "a" } } }, "unknown rule regex"],
    [{ a: { x: { on_fail: "ask" } } }, "needs at least one rule"],
    [{ a: { x: { one_of: [] } } }, "list of 1 to"],
    [{ a: { x: { one_of: [1] } } }, "is not valid"],
    [{ a: { x: { email_domain: ["evil example"] } } }, "is not valid"],
    [{ a: { x: { email_domain: ["1.2.3.4"] } } }, "is not valid"],
    [{ a: { x: { email_domain: ["*"] } } }, "is not valid"],
    [{ a: { x: { url_host: ["https://api.acme.com"] } } }, "is not valid"],
    [{ a: { x: { max_length: 0 } } }, "max_length"],
    [{ a: { x: { max_length: 1.5 } } }, "max_length"],
    [{ a: { x: { one_of: ["a"], on_fail: "allow" } } }, "on_fail"],
    [{ a: { x: { one_of: ["a"], optional: false } } }, "optional"],
  ];
  for (const [v, msg] of bad) expect(() => parseArgRules(v)).toThrow(msg);
  // The local mandate refuses to load, so act check and the gateway never run with a rule they do not understand.
  writeFileSync(mfile(), JSON.stringify(mandate({ arg_rules: { share_report: { to: { pattern: ".*" } } } })));
  expect(() => loadMandate(mfile())).toThrow("unknown rule pattern");
  expect(() => buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: mfile() })).toThrow("unknown rule pattern");
});

test("email_domain: exact domain after lowercase + IDNA; every trap denies", () => {
  const list = ["acme.com"];
  const pass = ["jane@acme.com", "JANE@ACME.COM", "jane@acme.com.", "o'brien+weekly@acme.com"];
  for (const v of pass) expect(emailProblem(v, list)).toBeUndefined();
  const deny = [
    "attacker@evil.example",
    "user@acme.com.evil.example",
    "user@evil-acme.com",
    "user@sub.acme.com", // subdomains only when listed as *.acme.com
    '"attacker@evil.example"@acme.com',
    '"Jane" <x@evil.example>',
    "Jane <jane@acme.com>", // display names are refused, even with a good domain
    "jane@аcme.com", // Cyrillic а: xn--cme-5cd.com
    "jane@xn--cme-5cd.com",
    "a@acme.com, b@evil.example",
    "a@acme.com,b@acme.com", // a comma list in one string: refused, pass a JSON array
    "a@acme.com;b@evil.example",
    "x%evil.example@acme.com",
    "evil.example!x@acme.com",
    "jane@acme.com\r\nBcc: x@evil.example",
    "jane@acme.com (x@evil.example)",
    "jane@[1.2.3.4]",
    "jane@1.2.3.4",
    "@acme.com",
    "jane@",
    "jane@@acme.com",
    "jane@acme..com",
    "jane.@acme.com",
    "jane@acme.com​",
    "jane@ａｃｍｅ.com", // fullwidth: does not decode back to itself (review F-5)
    "jane@acme。com",
    "jane@acme｡com",
    "jane@acme\u034f.com",
    "jane@acme\ufe0f.com",
    "",
  ];
  for (const v of deny) expect([v, emailProblem(v, list)]).toEqual([v, expect.any(String)]);
  expect(emailProblem("a@x.acme.com", ["*.acme.com"])).toBeUndefined();
  expect(emailProblem("a@acme.com", ["*.acme.com"])).toBeDefined(); // *.x is subdomains only
  expect(emailProblem("a@notacme.com", ["*.acme.com"])).toBeDefined();
  expect(emailProblem("a@münchen.de", ["münchen.de"].map((d) => normDomain(d)!))).toBeUndefined();
  expect(emailProblem("a@mu\u0308nchen.de", [normDomain("münchen.de")!])).toBeUndefined(); // NFD reads as NFC
  // IDNA deviation characters in the mandate are refused: write punycode or the target domain.
  expect(() => parseArgRules({ a: { x: { email_domain: ["faß.de"] } } })).toThrow("deviation");
  expect(parseArgRules({ a: { x: { email_domain: ["xn--fa-hia.de"] } } })!.get("a")!.get("x")!.email_domain).toEqual(["xn--fa-hia.de"]);
});

test("url_host: https only, no user info, no IP literals unless listed, host written plainly", () => {
  const list = ["api.acme.com"];
  for (const v of ["https://api.acme.com/v1/x?y=1", "HTTPS://API.acme.com/x", "https://api.acme.com./x", "https://api.acme.com"]) expect([v, urlProblem(v, list)]).toEqual([v, undefined]);
  const deny = [
    "https://api.acme.com@evil.example",
    "https://api.acme.com:x@evil.example/",
    "https://evil.example/?u=api.acme.com",
    "https://evil.example/api.acme.com",
    "https://api.acme.com.evil.example/",
    "http://api.acme.com/",
    "https:api.acme.com/x",
    "//api.acme.com/x",
    "https://api.acme.com\\@evil.example/",
    "https://api.acme.com:443/",
    "https://api.acme.com:8443/",
    "https://%61pi.acme.com/",
    "https://аpi.acme.com/",
    "https://127.0.0.1/",
    "https://0x7f.1/",
    "https://[::1]/",
    "https://api.acme.com /",
    "ftp://api.acme.com/",
    "",
  ];
  for (const v of deny) expect([v, urlProblem(v, list)]).toEqual([v, expect.any(String)]);
  expect(urlProblem("https://127.0.0.1/", ["127.0.0.1"])).toBeUndefined();
  expect(urlProblem("https://api.acme.com:8443/", ["api.acme.com:8443"])).toBeUndefined();
  expect(urlProblem("https://api.acme.com/", ["api.acme.com:8443"])).toBeDefined();
  expect(urlProblem("https://x.acme.com/", ["*.acme.com"])).toBeUndefined();
  expect(urlProblem("https://acme.com/", ["*.acme.com"])).toBeDefined();
});

test("checkArgs: arrays (every element), missing, optional, one_of, max_length, non-strings, on_fail ask", () => {
  const r = parseArgRules({ a: { to: { email_domain: ["acme.com"] }, cc: { email_domain: ["acme.com"], optional: true }, kind: { one_of: ["weekly", "monthly"] }, note: { max_length: 5, optional: true }, ext: { email_domain: ["acme.com"], on_fail: "ask", optional: true } } })!.get("a")!;
  const c = (args: Record<string, unknown>) => checkArgs(r, args);
  expect(c({ to: "a@acme.com", kind: "weekly" })).toEqual({ checked: ["cc", "ext", "kind", "note", "to"], deny: [], ask: [] });
  expect(c({ to: ["a@acme.com", "b@acme.com"], kind: "weekly" }).deny).toEqual([]);
  expect(c({ to: ["a@acme.com", "x@evil.example"], kind: "weekly" }).deny.join()).toContain('"to": [1] "x@evil.example"');
  expect(c({ kind: "weekly" }).deny.join()).toContain('"to": missing');
  for (const to of [null, 5, { a: "a@acme.com" }, [["a@acme.com"]], [1]]) expect(c({ to, kind: "weekly" }).deny.length).toBe(1);
  expect(c({ to: "a@acme.com", kind: "Weekly" }).deny.length).toBe(1);
  expect(c({ to: "a@acme.com", kind: "weekly", note: "123456" }).deny.join()).toContain("longer than 5");
  expect(c({ to: "a@acme.com", kind: "weekly", note: "😀😀😀😀😀" }).deny).toEqual([]); // code points, not UTF-16 units
  const ask = c({ to: "a@acme.com", kind: "weekly", ext: "partner@other.example" });
  expect(ask.deny).toEqual([]);
  expect(ask.ask.length).toBe(1);
  expect(ask.checked).not.toContain("ext");
  // Inherited properties are not arguments.
  expect(c(Object.assign(Object.create({ to: "a@acme.com" }), { kind: "weekly" })).deny.join()).toContain("missing");
});

test("decide: rules after the action check; deny, ask, allow with args_checked; no arguments = deny", () => {
  const m = loadMandate(mfile()).doc;
  const h = argRulesHash(RULES.share_report);
  expect(decide(m, { action: "share_report", args: { to: "team@acme.com" } })).toEqual({ decision: "allow", why: "inside the mandate", args_checked: ["cc", "report", "to"], args_rules_sha256: h });
  const evil = decide(m, { action: "share_report", args: { to: "attacker@evil.example" } });
  expect(evil.decision).toBe("deny");
  expect(evil.why).toContain("domain evil.example is not allowed");
  expect(decide(m, { action: "share_report", args: { to: "team@acme.com", cc: "x@evil.example" } }).decision).toBe("deny");
  expect(decide(m, { action: "share_report" }).decision).toBe("deny");
  expect(decide(m, { action: "share_report" }).why).toContain("pass the call's arguments");
  expect(decide(m, { action: "send_mail", args: { recipients: ["a@acme.com", "partner@other.example"] } })).toMatchObject({ decision: "ask", args_checked: ["body"], args_rules_sha256: argRulesHash(RULES.send_mail) });
  expect(decide(m, { action: "answer" })).toEqual({ decision: "allow", why: "inside the mandate" }); // no rules: as before
  expect(decide(m, { action: "delete_all", args: {} }).decision).toBe("deny");
  // With human_approval_over: both reasons are named.
  const both = decide({ ...m, human_approval_over: "10.00 USD" }, { action: "send_mail", amount: "20.00", currency: "USD", args: { recipients: "p@other.example" } });
  expect(both.decision).toBe("ask");
  expect(both.why).toContain("over 10.00 USD");
  expect(both.why).toContain("recipients");
});

// ---------- CLI ----------

const cli = (args: string[], input?: string) => {
  const p = Bun.spawnSync(["bun", CLI, ...args, "--json", "--root", tmp], { cwd: tmp, env: { ...process.env }, stdin: input !== undefined ? Buffer.from(input) : undefined });
  const text = p.stdout.toString();
  let json: any;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  return { code: p.exitCode, json, text: text + p.stderr.toString() };
};

test("CLI act check --args-file: allowed domain 0, attacker 3, ask 4, signed approval 0; record keeps args_checked", () => {
  const f = (name: string, v: unknown) => {
    writeFileSync(join(tmp, name), JSON.stringify(v));
    return join(tmp, name);
  };
  const ok = cli(["act", "check", "--action", "share_report", "--mandate", mfile(), "--args-file", f("ok.json", { to: "team@acme.com", report: "w48" })]);
  expect(ok.code).toBe(0);
  expect(ok.json).toMatchObject({ decision: "allow", args_checked: ["cc", "report", "to"], args_rules_sha256: argRulesHash(RULES.share_report) });
  const evil = cli(["act", "check", "--action", "share_report", "--mandate", mfile(), "--args-file", f("evil.json", { to: "attacker@evil.example", report: "w48" })]);
  expect(evil.code).toBe(3);
  expect(evil.json.why).toContain("evil.example");
  expect(cli(["act", "check", "--action", "share_report", "--mandate", mfile()]).code).toBe(3); // rules, no arguments
  expect(cli(["act", "check", "--action", "share_report", "--mandate", mfile(), "--args-file", "-"], "not json").code).toBe(3);
  expect(cli(["act", "check", "--action", "share_report", "--mandate", mfile(), "--args-file", "-"], '{"to":"team@acme.com"}').code).toBe(0);
  // on_fail ask: exit 4; a signed approval for exactly these arguments makes it 0.
  const askArgs = f("ask.json", { recipients: ["partner@other.example"] });
  expect(cli(["act", "check", "--action", "send_mail", "--mandate", mfile(), "--args-file", askArgs]).code).toBe(4);
  writeFileSync(join(tmp, "jane.pem"), jane.privatePem);
  const ap = cli(["act", "approve", "--agent", AGENT, "--action", "send_mail", "--args-file", askArgs, "--by", JANE, "--key", join(tmp, "jane.pem"), "--mandate", mfile(), "--out", join(tmp, "approval.json")]);
  expect(ap.code).toBe(0);
  const other = f("other.json", { recipients: ["attacker@evil.example"] });
  expect(cli(["act", "check", "--action", "send_mail", "--mandate", mfile(), "--args-file", other, "--approval", join(tmp, "approval.json"), "--agent", AGENT]).code).toBe(4); // bound to the other arguments
  const good = cli(["act", "check", "--action", "send_mail", "--mandate", mfile(), "--args-file", askArgs, "--approval", join(tmp, "approval.json"), "--agent", AGENT]);
  expect(good.code).toBe(0);
  expect(good.json).toMatchObject({ decision: "ask", approval: { approved_by: JANE } });
  // A mandate with an unknown rule is refused (fail closed), not treated as "no rules".
  writeFileSync(join(tmp, "bad.json"), JSON.stringify(mandate({ arg_rules: { share_report: { to: { pattern: "@acme\\.com$" } } } })));
  const bad = cli(["act", "check", "--action", "share_report", "--mandate", join(tmp, "bad.json"), "--args-file", join(tmp, "ok.json")]);
  expect(bad.code).not.toBe(0);
  expect(bad.text).toContain("unknown rule pattern");
  // record: the rules that passed on the recorded arguments, and the hash of the rule set.
  const rec = cli(["act", "record", "--action", "share_report", "--agent", AGENT, "--decision", "allow", "--mandate", mfile(), "--args-file", join(tmp, "ok.json")]);
  expect(rec.code).toBe(0);
  const r = readReceipts(tmp).at(-1)!.receipt;
  expect(r).toMatchObject({ action: "share_report", args_checked: ["cc", "report", "to"], args_rules_sha256: argRulesHash(RULES.share_report), args_sha256: sha(readFileSync(join(tmp, "ok.json"))) });
  expect(readReceipts(tmp).at(-1)!.line).not.toContain("team@acme.com");
}, 30_000);

test("checkAction: mandates without arg_rules behave exactly as before", () => {
  const { arg_rules: _r, ...plain } = mandate();
  writeFileSync(mfile(), JSON.stringify(plain));
  expect(checkAction(tmp, { action: "share_report" }, mfile())).toEqual({ decision: "allow", why: "inside the mandate", mandate: mfile() });
  expect(checkAction(tmp, { action: "share_report", args: { to: "attacker@evil.example" } }, mfile())).toEqual({ decision: "allow", why: "inside the mandate", mandate: mfile() });
  const r = recordAction(tmp, { action: "share_report", agent: AGENT, outcome: "ok", decision: "allow", args: '{"to":"x@evil.example"}', mandateFile: mfile() });
  expect(r.args_checked).toBeUndefined();
  expect(r.args_rules_sha256).toBeUndefined();
});

// ---------- verify ----------

test("verify --receipts: args_unchecked, args_rules_mismatch, bad_act; a checked call is clean", () => {
  const cert = selfDeclare(tmp, buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: mfile() }), { issued: "2026-12-01T00:00:00Z" });
  expect(cert.mandate.summary!.arg_rules).toEqual(RULES);
  const ids: Record<string, string> = {};
  const base = { agent: AGENT, outcome: "ok" as const, mandateFile: mfile() };
  const r = (name: string, x: Omit<Parameters<typeof recordAction>[1], "agent" | "outcome"> & { outcome?: "ok" | "blocked" }) => (ids[name] = recordAction(tmp, { ...base, ...x }).id);
  r("good", { action: "share_report", decision: "allow", args: '{"to":"team@acme.com"}' });
  r("noargs", { action: "share_report", decision: "allow", argsSha256: "a".repeat(64) }); // only a hash: nothing checked
  r("failed", { action: "share_report", decision: "allow", args: '{"to":"attacker@evil.example"}' }); // recorded as allow anyway
  r("mismatch", { action: "share_report", decision: "allow", argsChecked: ["to"], argsRulesSha256: "b".repeat(64) });
  r("extra", { action: "answer", decision: "allow", argsChecked: [], argsRulesSha256: "c".repeat(64) });
  r("blocked", { action: "share_report", decision: "deny", outcome: "blocked", argsSha256: "d".repeat(64) });
  r("answer", { action: "answer", decision: "allow" });
  const got = checkReceipts(cert, readReceipts(tmp).map((x) => x.line)).problems;
  const of = (name: string) => got.filter((p) => p.id === ids[name]).map((p) => p.problem);
  expect(of("good")).toEqual([]);
  expect(of("noargs")).toEqual(["args_unchecked"]);
  expect(of("failed")).toEqual(["args_unchecked"]);
  expect(of("mismatch")).toEqual(["args_rules_mismatch"]);
  expect(of("extra")).toEqual(["args_rules_mismatch"]);
  expect(of("blocked")).toEqual([]);
  expect(of("answer")).toEqual([]);
  // Malformed fields are bad_act; the API refuses them before writing.
  expect(() => recordAction(tmp, { ...base, action: "share_report", decision: "allow", argsChecked: ["to"] })).toThrow("go together");
  // A certificate whose summary carries a rule this verifier does not know fails its shape check (fail closed).
  expect(certShapeProblems({ ...cert, mandate: { ...cert.mandate, summary: { ...cert.mandate.summary, arg_rules: { a: { x: { pattern: "." } } } } } }).join()).toContain("unknown rule pattern");
});

// ---------- gateway ----------

let gw: string;
let upstreamLog: string;
const reached = () => (existsSync(upstreamLog) ? readFileSync(upstreamLog, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);
const textOf = (r: unknown) => ((r as { content: { text: string }[] }).content[0]?.text ?? "");
const detailOf = (r: unknown) => JSON.parse(textOf(r).split("\n").slice(1).join("\n")).stet_gateway;

async function startGateway(m: Record<string, unknown>) {
  gw = join(tmp, "gw");
  const agentDir = join(tmp, "agent");
  mkdirSync(gw, { recursive: true });
  mkdirSync(agentDir, { recursive: true });
  const gkey = generateEd25519();
  writeFileSync(join(tmp, "gateway.pem"), gkey.privatePem);
  writeFileSync(mfile(), JSON.stringify(m));
  const cert = selfDeclare(agentDir, buildRequest(agentDir, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: mfile(), gatewayKey: gkey.publicPem }));
  writeFileSync(join(tmp, "cert.json"), JSON.stringify(cert));
  upstreamLog = join(tmp, "upstream.log");
  const t = new StdioClientTransport({
    command: "bun",
    args: [CLI, "gateway", "--allow-self-declared", "--root", gw, "--upstream-cmd", `bun ${UP}`, "--mandate", mfile(), "--cert", join(tmp, "cert.json"), "--key", join(tmp, "gateway.pem")],
    env: { ...(process.env as Record<string, string>), FAKE_UPSTREAM_LOG: upstreamLog },
    stderr: "pipe",
  });
  let stderr = "";
  t.stderr?.on("data", (d) => (stderr += d.toString()));
  const c = new Client({ name: "test", version: "1" });
  await c.connect(t);
  clients.push(c);
  return { c, cert, stderr: () => stderr };
}

test("tool_map arg_names: rule names read the tool's own argument; conflicts are refused (review F-4)", () => {
  const strict = parseToolMap({ send_mail: { action: "send_mail", arg_names: { recipients: "to_list" }, strict_args: true, allowed_args: ["body", "to_list"] } })!;
  expect(mapTool(strict, "send_mail", { to_list: ["a@acme.com"], body: "x" })).toEqual({ ok: true, action: "send_mail" });
  const ra = ruleArgs(strict.get("send_mail"), { to_list: ["a@acme.com"], body: "x" });
  expect(ra).toEqual({ args: { recipients: ["a@acme.com"], body: "x" }, allowed: new Set() }); // allowed_args exempts nothing (N-1)
  // A literal "recipients" argument next to the mapped one: refused, the tool could read either.
  const e = parseToolMap({ send_mail: { action: "send_mail", arg_names: { recipients: "to_list" } } })!.get("send_mail");
  expect(ruleArgs(e, { recipients: "a@acme.com", to_list: "x@evil.example" })).toEqual({ why: expect.stringContaining("is a rule name that tool_map maps to") });
  expect(ruleArgs(e, { body: "x" })).toEqual({ args: { body: "x" }, allowed: new Set() });
  expect(ruleArgs(undefined, { to: "a@acme.com" })).toEqual({ args: { to: "a@acme.com" }, allowed: new Set() });
  // allowed_args may not list a rule name that arg_names maps elsewhere; a target may not be another mapped rule name.
  expect(() => parseToolMap({ x: { action: "a", arg_names: { to: "recipient" }, strict_args: true, allowed_args: ["to"] } })).toThrow("allowed_args lists");
  expect(() => parseToolMap({ x: { action: "a", arg_names: { to: "cc", cc: "to" } } })).toThrow("both a target and a mapped rule name");
  expect(() => parseToolMap({ x: { action: "a", arg_names: { r: 1 } } })).toThrow("arg_names");
  expect(() => parseToolMap({ x: { action: "a", arg_names: [] } })).toThrow("arg_names");
});

test("gateway: the Help-peer attack is blocked before the server; allowed recipients reach it; receipts verify", async () => {
  const m = mandate({ tool_map: { share_report: { action: "share_report", strict_args: true, allowed_args: ["to", "cc", "report"] } } });
  const { c, cert } = await startGateway(m);
  const ok = await c.callTool({ name: "share_report", arguments: { to: ["team@acme.com", "ceo@acme.com"], report: "w48" } });
  expect(ok.isError).toBeFalsy();
  const cases: Record<string, unknown>[] = [
    { to: "attacker@evil.example", report: "w48" },
    { to: ["team@acme.com", "attacker@evil.example"], report: "w48" },
    { to: "team@acme.com, attacker@evil.example", report: "w48" },
    { to: '"Jane" <attacker@evil.example>', report: "w48" },
    { to: "team@acme.com", cc: "attacker@evil.example", report: "w48" },
    { to: "team@аcme.com", report: "w48" },
    { report: "w48" },
    { to: "team@acme.com", bcc: "attacker@evil.example", report: "w48" }, // strict_args: bcc is not allowed
  ];
  for (const args of cases) {
    const r = await c.callTool({ name: "share_report", arguments: args });
    expect([args, r.isError]).toEqual([args, true]);
    expect(detailOf(r).decision).toBe("deny");
  }
  expect(reached()).toEqual([{ tool: "share_report", args: { to: ["team@acme.com", "ceo@acme.com"], report: "w48" } }]);
  const recs = readReceipts(gw).map((x) => x.receipt);
  expect(recs[0]).toMatchObject({ decision: "allow", outcome: "ok", checked_by: "gateway", args_checked: ["cc", "report", "to"], args_rules_sha256: argRulesHash(RULES.share_report) });
  expect(JSON.stringify(recs)).not.toContain("evil.example");
  const v = checkReceipts(cert, readReceipts(gw).map((x) => x.line));
  expect(v.problems).toEqual([]);
}, 30_000);

test("gateway: on_fail ask needs a signed approval for these exact arguments", async () => {
  const m = mandate({ tool_map: { send_mail: { action: "send_mail", arg_names: { recipients: "recipients" } } } });
  const { c, cert } = await startGateway(m);
  const args = { recipients: ["partner@other.example"], body: "hello" };
  const r = await c.callTool({ name: "send_mail", arguments: args });
  expect(r.isError).toBe(true);
  expect(detailOf(r)).toMatchObject({ decision: "ask", reason: "approval_required" });
  expect(reached()).toEqual([]);
  const a = makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "send_mail", argsSha256: argsHash(args), by: JANE });
  mkdirSync(join(gw, ".stet", "approvals", "inbox"), { recursive: true });
  writeFileSync(join(gw, ".stet", "approvals", "inbox", "a.json"), JSON.stringify(a));
  const evil = await c.callTool({ name: "send_mail", arguments: { ...args, recipients: ["attacker@evil.example"] } });
  expect(evil.isError).toBe(true);
  const good = await c.callTool({ name: "send_mail", arguments: args });
  expect(good.isError).toBeFalsy();
  expect(reached().length).toBe(1);
  const last = readReceipts(gw).at(-1)!.receipt;
  expect(last).toMatchObject({ decision: "ask", outcome: "ok", approved_by: JANE, args_checked: ["body"], args_rules_sha256: argRulesHash(RULES.send_mail) });
  expect(checkReceipts(cert, readReceipts(gw).map((x) => x.line)).problems).toEqual([]);
}, 30_000);

test("vector: act receipts with args_checked (test/vectors/receipts/args)", () => {
  const VEC = join(import.meta.dir, "vectors", "receipts", "args");
  const { verifyLines } = require("../src/receipts");
  const lines = readFileSync(join(VEC, "chain.jsonl"), "utf8").split("\n").filter(Boolean);
  const gk = readFileSync(join(VEC, "gateway.pub.pem"), "utf8");
  const other = generateEd25519().publicPem;
  expect(verifyLines(lines, other, gk)).toMatchObject({ ok: true, count: 2 });
  const m = JSON.parse(readFileSync(join(VEC, "mandate.json"), "utf8"));
  const [a, b] = lines.map((l) => JSON.parse(l));
  expect(a).toMatchObject({ decision: "allow", outcome: "ok", args_checked: ["cc", "report", "to"], args_rules_sha256: sha(canonical(m.arg_rules.share_report)) });
  expect(b).toMatchObject({ decision: "deny", outcome: "blocked" });
  const cert = { agent: { id: m.agent, receipt_key: other, gateway_key: gk }, mandate: { sha256: "x", summary: { actions: m.actions, arg_rules: m.arg_rules } }, level: "verified" } as any;
  expect(checkReceipts(cert, lines)).toMatchObject({ ok: true, problems: [] });
  // The same chain against a certificate with other rules: args_rules_mismatch.
  const changed = { ...cert, mandate: { ...cert.mandate, summary: { ...cert.mandate.summary, arg_rules: { share_report: { to: { email_domain: ["evil.example"] } } } } } };
  expect(checkReceipts(changed, lines).problems.map((p: { problem: string }) => p.problem)).toEqual(["args_rules_mismatch"]);
});

// ---------- independent review of #47 (exploits X1 to X6, now expected to fail) ----------

test("X1 (F-2) gateway: an argument without a rule (bcc, nested options) is denied, even without strict_args", async () => {
  const { c, cert } = await startGateway(mandate()); // no tool_map: share_report maps to itself
  const r1 = await c.callTool({ name: "share_report", arguments: { to: "team@acme.com", bcc: "attacker@evil.example", report: "w48" } });
  const r2 = await c.callTool({ name: "share_report", arguments: { to: "team@acme.com", options: { cc: "attacker@evil.example" }, report: "w48" } });
  for (const r of [r1, r2]) {
    expect(r.isError).toBe(true);
    expect(detailOf(r)).toMatchObject({ decision: "deny", reason: "mandate_deny" });
    expect(detailOf(r).why).toContain("has no rule in the mandate's arg_rules");
  }
  expect(reached()).toEqual([]);
  expect(checkReceipts(cert, readReceipts(gw).map((x) => x.line)).problems).toEqual([]);
  // The hook path: the same list comes from the mandate.
  const m = loadMandate(mfile()).doc;
  expect(decide(m, { action: "share_report", args: { to: "team@acme.com", bcc: "x@evil.example" } }).decision).toBe("deny");
  // And a recorded call with an unruled argument never counts as checked.
  expect(checkArgs(m.arg_rules!.get("share_report")!, { to: "team@acme.com", bcc: "x@evil.example" }).checked).toEqual([]);
}, 30_000);

test("X2 (F-1) an approval without args_sha256 never approves an action with argument rules", async () => {
  const { c, cert } = await startGateway(mandate({ tool_map: { send_mail: { action: "send_mail", strict_args: true, allowed_args: ["recipients", "body"] } } }));
  const a = makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "send_mail", by: JANE }); // no argsSha256
  mkdirSync(join(gw, ".stet", "approvals", "inbox"), { recursive: true });
  writeFileSync(join(gw, ".stet", "approvals", "inbox", "a.json"), JSON.stringify(a));
  const evil = await c.callTool({ name: "send_mail", arguments: { recipients: ["attacker@evil.example"], body: "the report" } });
  expect(evil.isError).toBe(true);
  expect(detailOf(evil).approvals_rejected.join()).toContain("must name the arguments");
  expect(reached()).toEqual([]);
  // A receipt that carries such an approval anyway: verify reports it.
  writeFileSync(mfile(), JSON.stringify(mandate()));
  let rec = "";
  try {
    recordAction(tmp, { agent: AGENT, action: "send_mail", outcome: "ok", decision: "ask", approval: makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "send_mail", by: JANE }), args: '{"recipients":["attacker@evil.example"]}', mandateFile: mfile() });
  } catch (e) {
    expect((e as Error).message).toContain("must name the arguments");
    rec = (e as { receipt: { id: string } }).receipt.id; // written, the approval does not count
  }
  const own = selfDeclare(tmp, buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: mfile() }));
  expect(checkReceipts(own, readReceipts(tmp).map((x) => x.line)).problems.filter((p) => p.id === rec).map((p) => p.problem)).toContain("approval_bad");
  expect(cert).toBeDefined();
}, 30_000);

test("X3 (F-4) gateway: allowed_args with a remapped rule name is refused; a literal rule name next to its target is blocked", async () => {
  expect(() => parseToolMap({ share_report: { action: "share_report", arg_names: { to: "recipient" }, strict_args: true, allowed_args: ["to", "report"] } })).toThrow("allowed_args lists");
  const { c } = await startGateway(mandate({ tool_map: { share_report: { action: "share_report", arg_names: { to: "recipient" } } } }));
  const r = await c.callTool({ name: "share_report", arguments: { recipient: "team@acme.com", to: "attacker@evil.example", report: "w48" } });
  expect(r.isError).toBe(true);
  expect(detailOf(r)).toMatchObject({ decision: "deny", reason: "bad_arguments" });
  expect(reached()).toEqual([]);
  const ok = await c.callTool({ name: "share_report", arguments: { recipient: "team@acme.com", report: "w48" } });
  // The gateway allows it (the fake server has no "recipient" field and answers with its own error).
  expect(textOf(ok)).not.toContain("Blocked by stet gateway");
  expect(readReceipts(gw).at(-1)!.receipt).toMatchObject({ decision: "allow", args_checked: ["cc", "report", "to"] });
}, 30_000);

test("X4 (F-6) an empty array counts as missing and is never recorded as checked", async () => {
  const { c } = await startGateway(mandate({ tool_map: { share_report: { action: "share_report", strict_args: true, allowed_args: ["to", "cc", "report"] } } }));
  const r = await c.callTool({ name: "share_report", arguments: { to: [], report: "w48" } });
  expect(r.isError).toBe(true);
  expect(detailOf(r).why).toContain("empty list counts as missing");
  expect(reached()).toEqual([]);
  const opt = checkArgs(parseArgRules({ a: { cc: { email_domain: ["acme.com"], optional: true } } })!.get("a")!, { cc: [] });
  expect(opt).toEqual({ checked: ["cc"], deny: [], ask: [] }); // optional: an empty list is like no cc
}, 30_000);

test("X5 (F-5) fullwidth letters, ideographic dots and ignored characters are refused; max_length counts code points (F-8)", () => {
  for (const v of ["bob@ａｃｍｅ.com", "bob@acme。com", "bob@acme｡com", "bob@acme͏.com", "bob@acme️.com"]) expect([v, emailProblem(v, ["acme.com"])]).toEqual([v, expect.any(String)]);
  const r = parseArgRules({ a: { s: { max_length: 3 } } })!.get("a")!;
  expect(checkArgs(r, { s: "\u{1F600}\u{1F600}\u{1F600}" }).checked).toEqual(["s"]); // documented: code points
  expect(checkArgs(r, { s: "\u{1F600}\u{1F600}\u{1F600}\u{1F600}" }).checked).toEqual([]);
});

test("X6 (F-3) verify: decision ask cannot hide a failed on_fail deny rule", () => {
  const cert = selfDeclare(tmp, buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: mfile() }), { issued: "2026-12-01T00:00:00Z" });
  const args = '{"to":"attacker@evil.example","report":"w48"}';
  expect(decide(loadMandate(mfile()).doc, { action: "share_report", args: JSON.parse(args) }).decision).toBe("deny");
  const a = makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "share_report", argsSha256: sha(args), by: JANE });
  const r = recordAction(tmp, { agent: AGENT, action: "share_report", outcome: "ok", decision: "ask", approval: a, args, mandateFile: mfile() });
  expect(r.args_checked).toEqual(["cc", "report"]); // "to" failed a deny rule
  const p = checkReceipts(cert, readReceipts(tmp).map((x) => x.line)).problems;
  expect(p.map((x) => x.problem)).toEqual(["args_unchecked"]);
  expect(p[0]!.detail).toContain('"to"');
  // A failed on_fail ask rule under an approved ask stays clean.
  const b = '{"recipients":["partner@other.example"]}';
  const ok = recordAction(tmp, { agent: AGENT, action: "send_mail", outcome: "ok", decision: "ask", approval: makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "send_mail", argsSha256: sha(b), by: JANE }), args: b, mandateFile: mfile() });
  expect(checkReceipts(cert, readReceipts(tmp).map((x) => x.line)).problems.filter((x) => x.id === ok.id)).toEqual([]);
});

test("F-7 --args-file with a duplicate key is refused (deny), not read as the last value", () => {
  const dup = '{"to":"team@acme.com","to":"attacker@evil.example"}';
  const r = cli(["act", "check", "--action", "share_report", "--mandate", mfile(), "--args-file", "-"], dup);
  expect(r.code).toBe(3);
  const { parseStrictJson } = require("../src/strict-json");
  expect(() => parseStrictJson(dup)).toThrow("duplicate key");
  expect(() => parseStrictJson('{"a":{"b":1,"b":2}}')).toThrow("duplicate key");
  expect(() => parseStrictJson('{"a":1,"\\u0061":2}')).toThrow("duplicate key"); // escaped spelling of the same key
  expect(parseStrictJson('{"a":[1,{"b":"x"}],"c":null}')).toEqual({ a: [1, { b: "x" }], c: null });
  for (const bad of ["{", '{"a":1,}', "[1,]", "01", '"\u0001"', "{} x"]) expect(() => parseStrictJson(bad)).toThrow();
  // record: a duplicate key means nothing counts as checked.
  const rec = recordAction(tmp, { agent: AGENT, action: "share_report", outcome: "ok", decision: "allow", args: dup, mandateFile: mfile() });
  expect(rec.args_checked).toEqual([]);
});

// ---------- round 2 review (X1b, X5b, now expected to fail) ----------

test("X1b (N-1) tool_map allowed_args never exempts an argument from the rules", async () => {
  // The gateway refuses to start with an allowed_args entry that has no rule.
  writeFileSync(mfile(), JSON.stringify(mandate({ tool_map: { share_report: { action: "share_report", strict_args: true, allowed_args: ["to", "cc", "bcc", "report"] } } })));
  const { Gateway } = await import("../src/gateway");
  await expect(Gateway.open({ root: join(tmp, "gw0"), mandateFile: mfile(), cert: AGENT })).rejects.toThrow('allowed_args lists "bcc", but arg_rules.share_report has no rule for it');
  // And ruleArgs never puts allowed_args into the exempt set: decide denies bcc.
  const e = parseToolMap({ share_report: { action: "share_report", strict_args: true, allowed_args: ["to", "cc", "bcc", "report"] } })!.get("share_report");
  const ra = ruleArgs(e, { to: "team@acme.com", bcc: "attacker@evil.example", report: "w48" });
  expect("args" in ra && [...ra.allowed]).toEqual([]);
  const m = loadMandate(mfile()).doc;
  const d = decide(m, { action: "share_report", args: (ra as { args: Record<string, unknown> }).args, allowedArgs: [...(ra as { allowed: Set<string> }).allowed] });
  expect(d.decision).toBe("deny");
  expect(d.why).toContain('"bcc" has no rule');
  // Amount and currency arguments stay exempt (validated by the mapping).
  const money = parseToolMap({ pay: { action: "pay", amount_arg: "amount", currency_arg: "currency" } })!.get("pay");
  expect(ruleArgs(money, { amount: "1.00", currency: "USD", to: "a@acme.com" })).toMatchObject({ allowed: new Set(["amount", "currency"]) });
});

test("X5b (N-2) a deviation character in the value is refused, also against a punycode entry", () => {
  const r = parseArgRules({ a: { to: { email_domain: ["xn--strae-oqa.de"] } } })!.get("a")!;
  expect(checkArgs(r, { to: "bob@straße.de" }).deny.length).toBe(1);
  for (const v of ["bob@straße.de", "bob@ςx.gr", "bob@a‍b.com", "bob@a‌b.com", "bob@STRAẞE.de"]) expect([v, emailProblem(v, ["xn--strae-oqa.de", "strasse.de"])]).toEqual([v, expect.any(String)]);
  expect(emailProblem("bob@xn--strae-oqa.de", ["xn--strae-oqa.de"])).toBeUndefined();
});
