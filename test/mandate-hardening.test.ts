// Mandate parse hardening (0.24, design review W1, W2, W3, W7, W8, W9, W10 and the audit report case).
// Each test failed before the fix. Temporary keys only; the certificate vectors use the test root.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ApprovalNotCounted, checkAction, decide, loadMandate, recordAction, type MandateDoc } from "../src/act";
import { buildRequest, certShapeProblems, checkReceipts, issueCert, selfDeclare, verifyCert, type AgentCert, type AgentRequest } from "./helpers/agentcert";
import { verifyDocument } from "../src/agentverify";
import { makeApproval } from "../src/approval";
import { buildAuditReport } from "../src/audit";
import { Gateway } from "../src/gateway";
import { generateEd25519, privateKeyFromPem, sealWith, sha } from "../src/keys";
import { certStatus } from "../src/killswitch";
import { parseMandate } from "../src/mandate";
import { mandateFileProblem, mandateSigStatus, signMandate } from "../src/mandatesig";
import { ensureKeys, folderPrivateKey, readReceiptLines, readReceipts } from "../src/receipts";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const VEC = join(import.meta.dir, "vectors");
const AGENT = "agent:acme.com/bot";
const JANE = "person:jane@acme.com";

let tmp: string;
let root: string;
let state: string;
const prevState = process.env.STET_STATE_DIR;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-mh-"));
  state = mkdtempSync(join(tmpdir(), "stet-mh-state-"));
  process.env.STET_STATE_DIR = state;
  process.env.STET_TEST = "1";
  for (const k of ["STET_MANDATE", "STET_STOP", "STET_CERT", "STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_BUILD", "STET_REQUIRE_MANDATE_SIGNATURE"]) delete process.env[k];
  root = join(tmp, "folder");
  mkdirSync(root);
  ensureKeys(root);
});
afterEach(() => {
  if (prevState === undefined) delete process.env.STET_STATE_DIR;
  else process.env.STET_STATE_DIR = prevState;
  rmSync(tmp, { recursive: true, force: true });
  rmSync(state, { recursive: true, force: true });
});

const base = (over: Record<string, unknown> = {}) => ({
  v: 1,
  type: "stet-mandate",
  agent: AGENT,
  actions: ["answer", "refund"],
  limits: [{ action: "refund", max_per_action: "250.00", currency: "USD" }],
  signed_by: JANE,
  ...over,
});
/** Write a mandate (an object, or raw text for a key that appears twice) and return its path. */
const write = (m: object | string, name = "mandate.json") => {
  const f = join(tmp, name);
  writeFileSync(f, typeof m === "string" ? m : JSON.stringify(m));
  return f;
};
const big = { action: "refund", amount: "5000.00", currency: "USD" };
const cli = (args: string[], cwd = root) => {
  const r = Bun.spawnSync(["bun", CLI, ...args, "--json"], { cwd, env: { ...process.env, STET_STATE_DIR: state, STET_TERM_STATE: "0" } });
  let json: any;
  try {
    json = JSON.parse(r.stdout.toString());
  } catch {}
  return { code: r.exitCode, json, text: r.stdout.toString() + r.stderr.toString() };
};
const gatewayOpen = (mandateFile: string, certFile = "agent:acme.com/bot") => Gateway.open({ root, mandateFile, cert: certFile, status: { offline: true, allowSelfDeclared: true }, log: () => {} });

/** Every reader of a mandate refuses `file`, and the message matches `why`. */
async function refusedEverywhere(file: string, why: RegExp) {
  expect(() => loadMandate(file)).toThrow(why);
  expect(() => checkAction(root, big, file)).toThrow(why); // stet act check
  expect(mandateFileProblem(file)).toMatch(why); // stet mandate verify
  expect(() => signMandate(root, file, JANE, privateKeyFromPem(generateEd25519().privatePem))).toThrow(why); // stet mandate sign
  expect(() => buildRequest(root, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: file })).toThrow(why); // stet agent init
  await expect(gatewayOpen(file)).rejects.toThrow(why); // stet gateway
  // stet act record: the receipt is always written, but an approval checked against this mandate does not count.
  const jane = generateEd25519();
  const approval = makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "refund", amount: "150.00", currency: "USD", argsSha256: sha("{}"), by: JANE });
  let err: unknown;
  try {
    recordAction(root, { agent: AGENT, action: "refund", amount: "150.00", currency: "USD", args: "{}", outcome: "ok", decision: "ask", approval, mandateFile: file });
  } catch (e) {
    err = e;
  }
  expect(err).toBeInstanceOf(ApprovalNotCounted);
  expect((err as ApprovalNotCounted).problems.join("; ")).toMatch(why);
}

// ---------- W1 ----------

test("W1: an unknown top-level field (limit for limits) is refused by every reader, with the field and a hint", async () => {
  const { limits, ...rest } = base();
  const f = write({ ...rest, limit: limits });
  await refusedEverywhere(f, /mandate\.json: unknown field "limit" \(did you mean "limits"\?\)/);
  const c = cli(["act", "check", "--action", "refund", "--amount", "5000.00", "--currency", "USD", "--mandate", f]);
  expect(c.code).not.toBe(0);
  expect(c.json?.decision).toBeUndefined();
  expect(c.text).toContain('unknown field \\"limit\\"');
  const v = cli(["mandate", "verify", f]);
  expect(v.code).not.toBe(0);
  expect(v.json.status).toBe("bad");
  expect(v.json.why).toContain('unknown field "limit"');
});

test("W1: an unknown field inside a limit (actoin for action) is refused with its path", async () => {
  const f = write(base({ limits: [{ actoin: "refund", max_per_action: "250.00", currency: "USD" }] }));
  await refusedEverywhere(f, /limits\[0\]: unknown field "actoin" \(did you mean "action"\?\)/);
});

test("W1: every field is type-checked, and a rule for an action that actions does not list is refused", () => {
  const bad = (over: Record<string, unknown>, why: RegExp) => expect(() => loadMandate(write(base(over)))).toThrow(why);
  bad({ limits: { action: "refund", currency: "USD" } }, /limits must be a list/);
  bad({ limits: ["refund"] }, /limits\[0\] must be an object/);
  bad({ limits: [{ action: "refund", max_per_action: 250, currency: "USD" }] }, /limits\[0\]\.max_per_action must be a decimal string/);
  bad({ limits: [{ action: "refund", max_per_day: "1e3", currency: "USD" }] }, /limits\[0\]\.max_per_day must be a decimal string/);
  bad({ limits: [{ action: "refund", max_per_action: "250.00" }] }, /limits\[0\]\.currency must be an ISO 4217 code/);
  bad({ limits: [{ action: "refund", max_per_action: "250.00", currency: "usd" }] }, /limits\[0\]\.currency must be an ISO 4217 code/);
  bad({ limits: [{ action: "refnd", max_per_action: "250.00", currency: "USD" }] }, /limits\[0\]\.action: "refnd" is not in actions/);
  bad({ actions: ["answer", 7] }, /actions must be a list of action names/);
  bad({ expires: 20270101 }, /expires must be a string/);
  bad({ expires: "2027-1-1" }, /expires must be a date YYYY-MM-DD/);
  bad({ human_approval_over: 100 }, /human_approval_over must be a string/);
  bad({ human_approval_over: "100 usd" }, /human_approval_over must be "<amount> <currency>"/);
  bad({ signed_by: ["jane"] }, /signed_by must be a string/);
  bad({ agent: 1 }, /agent must be a string/);
  bad({ counterparties: ["x"] }, /counterparties must be a string/);
  bad({ tool_map: { issue_refund: { action: "refund", ammount_arg: "amount" } } }, /tool_map\.issue_refund: unknown field ammount_arg/);
  bad({ arg_rules: { refnd: { to: { any: true } } } }, /arg_rules\.refnd: "refnd" is not in actions/);
  bad({ on_behalf: "own_mandate", on_behalf_actions: { refnd: "deny" } }, /on_behalf_actions\.refnd: "refnd" is not in actions/);
  // A mandate that is fine still loads, and decides as before.
  expect(checkAction(root, big, write(base())).decision).toBe("deny");
  expect(checkAction(root, { ...big, amount: "20.00" }, write(base())).decision).toBe("allow");
});

// ---------- W2 ----------

test("an error in a field also says that a corrected mandate needs a new request and certificate", () => {
  const LIM = { action: "issue_refund", max_per_action: "1.00", currency: "USD" };
  const wrong = [{ notes: "x" }, { actions: ["issue_refund"], limits: [LIM, LIM] }, { human_approval_over: "much" }];
  for (const x of wrong) expect(() => parseMandate(JSON.stringify(base(x)), "m.json")).toThrow(/^m\.json: .*A corrected mandate is another file: a certificate that names the old one needs a new request \(stet agent init\) and a new certificate$/);
  expect(() => parseMandate("{", "m.json")).toThrow(/^(?!.*corrected mandate)/);
});

test("W2: a key that appears twice is refused by every reader (the last one no longer wins)", async () => {
  const text = JSON.stringify(base()).replace('"signed_by"', '"limits":[],"signed_by"');
  expect(JSON.parse(text).limits).toEqual([]); // what JSON.parse reads: no limit
  await refusedEverywhere(write(text), /mandate\.json: duplicate key "limits"/);
  // ... at any depth
  const inner = JSON.stringify(base()).replace('"max_per_action":"250.00"', '"max_per_action":"250.00","max_per_action":"99999.00"');
  expect(() => loadMandate(write(inner))).toThrow(/duplicate key "max_per_action"/);
});

test("W2: the hash and the signature of existing signed mandates and vectors do not change", () => {
  // The published vector: mandate, its signature file and the certificate that names both.
  const dir = join(VEC, "mandate-sig");
  const file = join(dir, "mandate.json");
  expect(mandateFileProblem(file)).toBeUndefined();
  const st = mandateSigStatus(root, file, readFileSync(join(dir, "person.pub.pem"), "utf8"));
  expect(st.status).toBe("signed");
  const signed = JSON.parse(readFileSync(join(dir, "signed.json"), "utf8")) as AgentCert;
  expect(sha(readFileSync(file))).toBe(signed.mandate.sha256);
  expect(certShapeProblems(signed)).toEqual([]);
  // Every mandate under test/vectors loads with the strict parser, and its certificate summary is the same as before.
  for (const [m, c] of [["agent-cert/mandate.json", "agent-cert/valid.json"], ["mandate-sig/mandate.json", "mandate-sig/signed.json"]] as const) {
    const cert = JSON.parse(readFileSync(join(VEC, c), "utf8")) as AgentCert;
    // A copy of the same bytes (without the vector's signature file, whose person is not in this test folder).
    const copy = join(tmp, m.replace("/", "-"));
    writeFileSync(copy, readFileSync(join(VEC, m)));
    const req = buildRequest(root, { id: cert.agent.id, operator: "x", domain: cert.operator.domain, mandateFile: copy });
    expect(req.mandate.sha256).toBe(cert.mandate.sha256);
    expect(req.mandate.summary).toEqual(cert.mandate.summary!);
  }
  for (const m of ["receipts/args/mandate.json", "receipts/approval/mandate.json"]) expect(() => loadMandate(join(VEC, m))).not.toThrow();
});

// ---------- W3 ----------

test("W3: two limits for one action are refused at load, by decide and in a certificate summary", async () => {
  const two = [{ action: "refund", max_per_action: "9999.00", currency: "USD" }, { action: "refund", max_per_action: "250.00", currency: "USD" }];
  await refusedEverywhere(write(base({ limits: two })), /limits\[1\]\.action: a second limit for "refund" in "USD": one limit per action and currency/);
  // decide never lets the first one win, also for a mandate that did not come through the parser.
  const d = decide({ actions: ["refund"], limits: two }, big, "2026-12-01");
  expect(d.decision).toBe("deny");
  expect(d.why).toContain("2 limits for refund");
  const cert = JSON.parse(readFileSync(join(VEC, "agent-cert", "valid.json"), "utf8")) as AgentCert;
  cert.mandate.summary!.limits = [...cert.mandate.summary!.limits!, { ...cert.mandate.summary!.limits![0]!, max_per_action: "99999.00" }];
  cert.issued = "2027-02-01T00:00:00Z"; // before this date a 0.23 certificate keeps a second limit, with a warning (review M-001)
  expect(certShapeProblems(cert).join("; ")).toContain('mandate.summary.limits[1].action: a second limit for "issue_refund"');
});

// ---------- W9 ----------

test("W9: unknown fields in a certificate's mandate and mandate.summary are bad_format; actions and limits are type-checked", () => {
  const vec = () => JSON.parse(readFileSync(join(VEC, "agent-cert", "valid.json"), "utf8")) as Omit<AgentCert, "mandate"> & { mandate: Record<string, any> & { summary: Record<string, any> } };
  const problems = (change: (c: ReturnType<typeof vec>) => void) => {
    const c = vec();
    change(c);
    return certShapeProblems(c).join("; ");
  };
  expect(problems(() => {})).toBe("");
  expect(problems((c) => (c.mandate.summary.max_per_week = "1.00"))).toBe("unknown field mandate.summary.max_per_week");
  expect(problems((c) => (c.mandate.limits = []))).toBe("unknown field mandate.limits");
  expect(problems((c) => (c.mandate.summary.actions = "issue_refund"))).toContain("mandate.summary.actions must be a list of strings");
  expect(problems((c) => (c.mandate.summary.actions = ["a", 1]))).toContain("mandate.summary.actions must be a list of strings");
  expect(problems((c) => delete c.mandate.summary.actions)).toContain("mandate.summary.actions must be a list of strings");
  expect(problems((c) => (c.mandate.summary.limits = { action: "issue_refund" }))).toContain("mandate.summary.limits must be a list");
  expect(problems((c) => (c.mandate.summary.limits = [{ action: "issue_refund", currency: "USD", max_per_action: 250 }]))).toContain("mandate.summary.limits[0].max_per_action must be a decimal string");
  expect(problems((c) => (c.mandate.summary.limits = [{ action: "issue_refund", currency: "USD", max_per_action: "250.000000001" }]))).toContain("at most 8 decimals");
  expect(problems((c) => ((c.issued = "2027-02-01T00:00:00Z"), (c.mandate.summary.limits = [{ action: "issue_refund", currency: "USD", per_call: "1.00" }])))).toContain('mandate.summary.limits[0]: unknown field "per_call"');
  expect(problems((c) => (c.mandate.summary.human_approval_over = "lots"))).toContain("mandate.summary.human_approval_over must be");
  expect(problems((c) => (c.mandate.summary = [] as never))).toContain("mandate.summary must be an object");
  // verify says bad_format (fail closed), never valid.
  const c = vec();
  c.mandate.summary.max_per_week = "1.00";
  const r = verifyCert(c as unknown as AgentCert, { roots: [readFileSync(join(VEC, "agent-cert", "root.pub.pem"), "utf8")], on: "2026-12-10" });
  expect(r.valid).toBe(false);
  expect(r.reasons).toEqual(["bad_format"]);

  // Compatibility: the published vectors and the documented opt-in field mandate.signature keep their shape ...
  for (const dir of ["agent-cert", "mandate-sig"]) {
    for (const f of readdirSync(join(VEC, dir)).filter((x) => x.endsWith(".json"))) {
      const d = JSON.parse(readFileSync(join(VEC, dir, f), "utf8"));
      if (d?.type === "stet-agent-cert") expect(certShapeProblems(d).filter((p) => p.includes("mandate"))).toEqual([]);
    }
  }
  // ... and a certificate that hides actions (AGENT-CERT.md, Hidden fields) may leave them out of the summary.
  const req = buildRequest(root, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: write(base()) });
  const hidden = selfDeclare(root, req, { hide: ["mandate.summary.actions", "mandate.summary.limits.refund"], onDisclosures: () => {} });
  expect(hidden.mandate.summary?.actions).toBeUndefined();
  expect(certShapeProblems(hidden)).toEqual([]);
});

test("W9: the issuer and self-declare refuse a request whose mandate summary has an unknown field", () => {
  const req = buildRequest(root, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: write(base()) });
  // A request made by other software: signed with the agent's own key, with a summary field Stet does not know.
  const { sig: _sig, ...body } = req;
  const forged = sealWith(folderPrivateKey(root), { ...body, mandate: { ...body.mandate, summary: { ...body.mandate.summary, max_per_week: "1.00" } } }) as unknown as AgentRequest;
  expect(() => selfDeclare(root, forged)).toThrow(/request: unknown field mandate\.summary\.max_per_week/);
  const k = generateEd25519();
  expect(() => issueCert(forged, { level: "verified", checks: [], priv: privateKeyFromPem(k.privatePem), keyDoc: {} as never, issuerName: "t", serial: "sac_2026_000001" })).toThrow(/request: unknown field mandate\.summary\.max_per_week/);
  expect(() => selfDeclare(root, req)).not.toThrow();
});

// ---------- W10 ----------

test("W10: a limit with 9 decimals is refused at load, and decide denies on any internal error", async () => {
  const nine = [{ action: "refund", max_per_action: "250.000000001", currency: "USD" }];
  await refusedEverywhere(write(base({ limits: nine })), /limits\[0\]\.max_per_action must be a decimal string with at most 8 decimals like "250\.00", not "250\.000000001"/);
  // decide with such a limit (a mandate that did not come through the parser): deny with a reason code, never a throw.
  const d = decide({ actions: ["refund"], limits: nine }, { action: "refund", amount: "5000.00", currency: "USD" }, "2026-12-01");
  expect(d.decision).toBe("deny");
  expect(d.code).toBe("internal_error");
  expect(d.why).toContain("not a decimal amount: 250.000000001");
  // Any other exception inside decide is a deny too.
  expect(decide({ actions: ["refund"], limits: "none" } as unknown as MandateDoc, big, "2026-12-01")).toMatchObject({ decision: "deny", code: "internal_error" });
  expect(decide(null as unknown as MandateDoc, big, "2026-12-01")).toMatchObject({ decision: "deny", code: "internal_error" });
});

test("W10: the gateway blocks a call and writes its receipt when the check throws; the upstream is not called", async () => {
  const mandateFile = write(base({ tool_map: { issue_refund: { action: "refund", amount_arg: "amount", currency_arg: "currency" } } }));
  const req = buildRequest(root, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile });
  const certFile = join(tmp, "cert.json");
  writeFileSync(certFile, JSON.stringify(selfDeclare(root, req)));
  const logs: string[] = [];
  const g = await Gateway.open({ root, mandateFile, cert: certFile, status: { offline: true, allowSelfDeclared: true }, log: (l) => logs.push(l) });
  let forwarded = 0;
  const forward = async () => {
    forwarded++;
    return { jsonrpc: "2.0" as const, id: 1, result: { content: [{ type: "text", text: "refunded" }] } };
  };
  const call = () => g.call(1, { name: "issue_refund", arguments: { order: "A-1", amount: "5000.00", currency: "USD" } }, forward);
  const receipts = () => readReceipts(root).map((x) => x.receipt).filter((r) => r.kind === "act");

  // 1. An exception inside decide (here: a limit that cannot be compared, put into the loaded mandate).
  (g.mandate.limits![0] as { max_per_action: string }).max_per_action = "250.000000001";
  const res = await call();
  expect(forwarded).toBe(0);
  expect(res.result?.isError).toBe(true);
  const text = (res.result!.content as { text: string }[])[0]!.text;
  expect(text).toStartWith("Blocked by stet gateway (internal_error)");
  expect(receipts()).toHaveLength(1);
  expect(receipts()[0]).toMatchObject({ action: "refund", amount: "5000.00", currency: "USD", outcome: "blocked", decision: "deny", checked_by: "gateway" });

  // 2. An exception anywhere else before the call runs (here: the mandate object is gone).
  (g as unknown as { mandate: unknown }).mandate = undefined;
  const res2 = await call();
  expect(forwarded).toBe(0);
  expect((res2.result!.content as { text: string }[])[0]!.text).toStartWith("Blocked by stet gateway (internal_error)");
  expect(receipts()).toHaveLength(2);
  expect(receipts()[1]).toMatchObject({ outcome: "blocked", decision: "deny" });
  expect(logs.join("\n")).toContain("internal_error");
});

// ---------- W7 ----------

test("W7: agent verify --receipts refuses act receipts that name another agent than the certificate", () => {
  const jane = generateEd25519();
  const mandateFile = write(base({ human_approval_over: "100.00 USD", approvers: [{ id: JANE, key: jane.publicPem }] }));
  const cert = selfDeclare(root, buildRequest(root, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile }));
  // The key the certificate names signs a receipt for another agent id, with an approval a person gave that agent.
  const other = "agent:acme.com/other";
  const approval = makeApproval(privateKeyFromPem(jane.privatePem), { agent: other, action: "refund", amount: "150.00", currency: "USD", argsSha256: sha("{}"), by: JANE });
  recordAction(root, { agent: other, action: "refund", amount: "150.00", currency: "USD", args: "{}", outcome: "ok", decision: "ask", approval, mandateFile });
  const r = checkReceipts(cert, readReceiptLines(root));
  expect(r.ok).toBe(false);
  expect(r.problems).toEqual([{ id: readReceipts(root)[0]!.receipt.id, problem: "agent_mismatch", detail: `the receipt names ${other}, the certificate is for ${AGENT}` }]);
  expect(verifyCert(cert, { roots: [], receipts: readReceiptLines(root) }).reasons).toContain("bad_receipts");
  // The same call recorded for the certificate's own agent, with its own approval, is fine.
  const root2 = join(tmp, "folder2");
  mkdirSync(root2);
  ensureKeys(root2);
  const cert2 = selfDeclare(root2, buildRequest(root2, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile }));
  const own = makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "refund", amount: "150.00", currency: "USD", argsSha256: sha("{}"), by: JANE });
  recordAction(root2, { agent: AGENT, action: "refund", amount: "150.00", currency: "USD", args: "{}", outcome: "ok", decision: "ask", approval: own, mandateFile });
  expect(checkReceipts(cert2, readReceiptLines(root2))).toMatchObject({ ok: true, problems: [] });
});

// ---------- W8 ----------

test("W8: a document of another type with a certificate member is not read as a certificate wrapper", async () => {
  const dir = join(VEC, "agent-cert");
  const valid = JSON.parse(readFileSync(join(dir, "valid.json"), "utf8")) as AgentCert;
  const o = { roots: { roots: [readFileSync(join(dir, "root.pub.pem"), "utf8")], source: "override" as const }, issuerFile: join(dir, "issuer.json"), revokedFile: join(dir, "revoked-list.json"), logFile: join(dir, "log.jsonl"), offline: true, on: "2026-12-10" };
  expect((await verifyDocument(valid, o)).valid).toBe(true);
  // A document that reads as an audited certificate for another agent, with a real certificate inside.
  const fake = { ...valid, serial: "sac_2026_009999", level: "audited", agent: { ...valid.agent, id: "agent:evil.example/bot" }, certificate: valid };
  const r = await verifyDocument(fake, o);
  expect(r.valid).toBe(false);
  expect(r.results[0]!.reasons).toContain("bad_format");
  for (const type of ["stet-agent-request", "stet-deal", "anything"]) expect((await verifyDocument({ v: 1, type, certificate: valid }, o)).valid).toBe(false);
  // A registry entry that names another serial or agent than the certificate it holds.
  expect((await verifyDocument({ v: 1, serial: "sac_2026_009999", agent: valid.agent.id, status: "active", certificate: valid }, o)).valid).toBe(false);
  expect((await verifyDocument({ v: 1, serial: valid.serial, agent: "agent:evil.example/bot", status: "active", certificate: valid }, o)).valid).toBe(false);
  // The known wrappers still work: a registry entry and a presentation.
  expect((await verifyDocument({ v: 1, serial: valid.serial, agent: valid.agent.id, status: "active", status_on: "2026-12-10", revocation: null, certificate: valid }, o)).valid).toBe(true);
  expect((await verifyDocument({ v: 1, type: "stet-agent-presentation", certificate: valid, disclosures: [] }, o)).valid).toBe(true);
  // stet act check --cert (the kill switch) reads the same wrappers.
  const f = join(tmp, "fake.json");
  writeFileSync(f, JSON.stringify({ v: 1, type: "anything", certificate: valid }));
  const s = await certStatus(root, f, { offline: true });
  expect(s.ok).toBe(false);
  expect(s.agent).toBeUndefined();
});

// ---------- stet report --audit --cert <another agent's certificate> ----------

test("audit report: a certificate that names another key than the log's is a problem, also when every receipt is outside the period", () => {
  const mandateFile = write(base());
  recordAction(root, { agent: AGENT, action: "refund", amount: "900.00", currency: "USD", outcome: "ok", decision: "allow", mandateFile });
  const lines = readReceiptLines(root);
  const publicPem = readFileSync(join(root, ".stet", "keys", "public.pem"), "utf8");
  // Another agent's folder and certificate.
  const rootB = join(tmp, "b");
  mkdirSync(rootB);
  ensureKeys(rootB);
  const certB = selfDeclare(rootB, buildRequest(rootB, { id: "agent:acme.com/b", operator: "Acme", domain: "acme.com", mandateFile: write(base({ agent: "agent:acme.com/b" }), "mandate-b.json") }));
  const period = { from: "2099-01-01", to: "2099-01-31" }; // the receipt is before the period
  const check = verifyCert(certB, { roots: [], receipts: lines });
  expect(check.reasons).toContain("bad_receipts");
  const r = buildAuditReport({ lines, publicPem, ...period, source: root, cert: check });
  expect(r.log.in_period).toBe(0);
  expect(r.ok).toBe(false);
  // (review round 2, Q-004: the log's only act receipt also names another agent id than the certificate.)
  expect(r.problems.map((p) => p.problem)).toEqual(["certificate_other_key", "certificate_other_agent"]);
  expect(r.problems[0]).toMatchObject({ id: "certificate", scope: "certificate", in_period: true });
  // The folder's own certificate, same period: a receipt problem outside the period still does not count (as before).
  const certA = selfDeclare(root, buildRequest(root, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile }));
  const own = verifyCert(certA, { roots: [], receipts: lines });
  expect(own.receipts?.problems.map((p) => p.problem)).toEqual(["over_limit"]);
  const r2 = buildAuditReport({ lines, publicPem, ...period, source: root, cert: own });
  expect(r2.ok).toBe(true);
  expect(r2.problems_outside_period).toBe(1);
});
