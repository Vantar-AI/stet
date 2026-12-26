// Review of PR 88 (0.24, findings M-001 to M-010). Each test failed before its fix. Temporary keys only.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkAction, checkExitCode, decide, loadMandate, recordAction } from "../src/act";
import { buildRequest, certShapeProblems, checkReceipts, issueCert, selfDeclare, verifyCert, type AgentCert, type AgentRequest } from "./helpers/agentcert";
import { makeApproval } from "../src/approval";
import { buildAuditReport, renderAuditMarkdown, renderAuditText } from "../src/audit";
import { unwrapCertificate } from "../src/disclose";
import { ARGS_UNHASHABLE, Gateway } from "../src/gateway";
import { generateEd25519, privateKeyFromPem, sealWith, sha } from "../src/keys";
import { LEGACY_SUMMARY_BEFORE, parseMandate } from "../src/mandate";
import { ensureKeys, folderPrivateKey, readReceiptLines, readReceipts, writeReceipt } from "../src/receipts";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const VEC = join(import.meta.dir, "vectors");
const AGENT = "agent:acme.com/bot";
const JANE = "person:jane@acme.com";

let tmp: string;
let root: string;
let state: string;
const prevState = process.env.STET_STATE_DIR;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-mr-"));
  state = mkdtempSync(join(tmpdir(), "stet-mr-state-"));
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
const write = (m: object | string, name = "mandate.json") => {
  const f = join(tmp, name);
  writeFileSync(f, typeof m === "string" ? m : JSON.stringify(m));
  return f;
};
const cli = (args: string[], cwd = root) => {
  const r = Bun.spawnSync(["bun", CLI, ...args, "--json"], { cwd, env: { ...process.env, STET_STATE_DIR: state, STET_TERM_STATE: "0" } });
  let json: any;
  try {
    json = JSON.parse(r.stdout.toString());
  } catch {}
  return { code: r.exitCode, json, out: r.stdout.toString(), err: r.stderr.toString(), text: r.stdout.toString() + r.stderr.toString() };
};
const request = (mandateFile: string, dir = root, id = AGENT) => buildRequest(dir, { id, operator: "Acme", domain: "acme.com", mandateFile });
type LooseCert = Omit<AgentCert, "mandate"> & { mandate: Record<string, any> };
/** A self-declared certificate as other software (or 0.23) could sign it: `change` edits the body before the seal. */
const forge = (change: (c: LooseCert) => void, issued = "2026-12-20T00:00:00Z", dir = root): AgentCert => {
  const { sig: _s, ...body } = structuredClone(selfDeclare(dir, request(write(base()), dir), { issued })) as unknown as LooseCert & { sig: string };
  change(body as LooseCert);
  return sealWith(folderPrivateKey(dir), body) as unknown as AgentCert;
};
const AFTER = "2027-02-01T00:00:00Z"; // the first `issued` without the tolerance
const act = (dir: string, over: Record<string, unknown> = {}) => recordAction(dir, { agent: AGENT, action: "refund", amount: "20.00", currency: "USD", outcome: "ok", decision: "allow", ...over } as never);

// ---------- M-001 ----------

test("M-001: a certificate issued before the cut-off keeps unknown fields in a limit entry, with a warning; after it, and for every other case, bad_format", () => {
  expect(LEGACY_SUMMARY_BEFORE).toBe("2027-02-01T00:00:00Z");
  const note = (c: LooseCert) => (c.mandate.summary.limits[0].note = "agreed with finance 2026-10");
  // 0.23.0 copied the limit as written into the signed summary, and enforced it. The certificate stays valid.
  const old = forge(note);
  const w: string[] = [];
  expect(certShapeProblems(old, w)).toEqual([]);
  expect(w.join("\n")).toContain("limit entry has fields this verifier does not know: note");
  act(root);
  act(root, { amount: "5000.00" });
  const r = verifyCert(old, { roots: [], receipts: readReceiptLines(root) });
  expect(r.reasons).not.toContain("bad_format");
  expect(r.warnings.join("\n")).toContain("mandate.summary: limits[0]: limit entry has fields this verifier does not know: note");
  // The limit is still enforced: the 5000.00 receipt is over it.
  expect(r.receipts?.problems.map((p) => p.problem)).toEqual(["over_limit"]);
  // From the cut-off on: strict, no tolerance.
  expect(certShapeProblems(forge(note, AFTER)).join("; ")).toContain('mandate.summary.limits[0]: unknown field "note"');
  expect(verifyCert(forge(note, AFTER), { roots: [], on: "2027-02-02" }).reasons).toEqual(["bad_format"]);
  // Unknown fields anywhere else were never copied by 0.23.0: strict whatever the date.
  expect(certShapeProblems(forge((c) => (c.mandate.summary.max_per_week = "1.00"))).join("; ")).toBe("unknown field mandate.summary.max_per_week");
  expect(certShapeProblems(forge((c) => (c.mandate.note = "x"))).join("; ")).toBe("unknown field mandate.note");
});

test("M-001: the four other cases: two limits tolerated before the cut-off (every limit holds); numeric, 9 decimals and a bad human_approval_over stay strict", () => {
  // Two limits for one action: 0.23.0 enforced the first. Tolerated with a warning; the verifier applies every limit.
  const two = (c: LooseCert) => (c.mandate.summary.limits = [{ action: "refund", max_per_action: "9999.00", currency: "USD" }, { action: "refund", max_per_action: "250.00", currency: "USD" }]);
  const w: string[] = [];
  expect(certShapeProblems(forge(two), w)).toEqual([]);
  expect(w.join("\n")).toContain('limits[1].action: a second limit for "refund": every limit for the action must hold');
  act(root, { amount: "5000.00" });
  expect(checkReceipts(forge(two), readReceiptLines(root)).problems.map((p) => p.problem)).toEqual(["over_limit"]);
  expect(certShapeProblems(forge(two, AFTER)).join("; ")).toContain('a second limit for "refund" in "USD": one limit per action and currency');
  // 0.23.0 threw on every call for these two (no call ran), and denied every call for the third: strict at any date.
  expect(certShapeProblems(forge((c) => (c.mandate.summary.limits[0].max_per_action = 250))).join("; ")).toContain("limits[0].max_per_action must be a decimal string");
  expect(certShapeProblems(forge((c) => (c.mandate.summary.limits[0].max_per_action = "250.000000001"))).join("; ")).toContain("at most 8 decimals");
  expect(certShapeProblems(forge((c) => (c.mandate.summary.human_approval_over = "100 usd"))).join("; ")).toContain("mandate.summary.human_approval_over must be");
});

test("M-001: new issuance is strict with no cut-off (self-declare and issuer), and scripts/cert-shape-scan.ts lists the files that fail", () => {
  const req = request(write(base()));
  const { sig: _s, ...body } = structuredClone(req) as AgentRequest & { sig: string };
  (body.mandate.summary!.limits![0] as unknown as Record<string, unknown>).note = "x";
  const bad = sealWith(folderPrivateKey(root), body) as unknown as AgentRequest;
  expect(() => selfDeclare(root, bad, { issued: "2026-12-20T00:00:00Z" })).toThrow(/limits\[0\]: unknown field "note"/);
  expect(() => issueCert(bad, { level: "verified", checks: [], priv: privateKeyFromPem(generateEd25519().privatePem), keyDoc: {} as never, issuerName: "t", serial: "sac_2026_000001" })).toThrow(/limits\[0\]: unknown field "note"/);

  // The scan: read-only, one line per file, exit 1 when a file fails.
  const dir = join(tmp, "registry");
  mkdirSync(join(dir, "v1", "agents"), { recursive: true });
  const good = selfDeclare(root, req, { issued: "2026-12-20T00:00:00Z" });
  writeFileSync(join(dir, "v1", "agents", "good.json"), JSON.stringify({ v: 1, serial: good.serial, agent: good.agent.id, status: "certified", certificate: good }));
  writeFileSync(join(dir, "v1", "agents", "legacy.json"), JSON.stringify(forge((c) => (c.mandate.summary.limits[0].note = "x"))));
  writeFileSync(join(dir, "v1", "agents", "numeric.json"), JSON.stringify(forge((c) => (c.mandate.summary.limits[0].max_per_action = 250))));
  writeFileSync(join(dir, "index.json"), JSON.stringify({ not: "a certificate" }));
  const before = readFileSync(join(dir, "v1", "agents", "numeric.json"), "utf8");
  const r = Bun.spawnSync(["bun", join(import.meta.dir, "..", "scripts", "cert-shape-scan.ts"), dir, "--json"]);
  const out = JSON.parse(r.stdout.toString());
  expect(r.exitCode).toBe(1);
  expect(out).toMatchObject({ certificates: 3, fail: 1, warn: 1 });
  expect(out.files.find((f: any) => f.file.endsWith("numeric.json")).problems.join("; ")).toContain("max_per_action must be a decimal string");
  expect(out.files.find((f: any) => f.file.endsWith("legacy.json"))).toMatchObject({ problems: [], after_cutoff: [expect.stringContaining('unknown field "note"')] });
  expect(readFileSync(join(dir, "v1", "agents", "numeric.json"), "utf8")).toBe(before);
});

// ---------- M-002 ----------

test("M-002: a near-mandate is never filed as format other: agent init fails with the reason", () => {
  const good = JSON.stringify(base());
  const cases: [string, string | object, RegExp][] = [
    ["v 2", base({ v: 2 }), /is not a stet-mandate v1/],
    ["BOM", "\uFEFF" + good, /mandate-BOM\.json/],
    ["type twice", good.replace('"type":"stet-mandate"', '"type":"stet-mandate","type":"x"'), /"type"/],
  ];
  for (const [name, m, why] of cases) {
    const f = write(m, `mandate-${name.replace(/ /g, "-")}.json`);
    expect(() => request(f)).toThrow(why);
  }
  // A misspelt type, with or without the format flag (review round 2, Q-001).
  const typo = write(base({ type: "stet-mandat" }), "typo.json");
  expect(() => buildRequest(root, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: typo, mandateFormat: "stet-mandate-v1" })).toThrow(/is not a stet-mandate v1/);
  expect(() => request(typo)).toThrow(/is not a stet-mandate v1/);
  // A document in another form is filed by hash only, and the request says that no receipt can be checked against it.
  const otherDoc = write({ type: "acme-policy", text: "refunds up to 250 USD" }, "policy.json");
  const warnings: string[] = [];
  const req = buildRequest(root, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: otherDoc, warnings });
  expect(req.mandate).toMatchObject({ format: "other" });
  expect(req.mandate.summary).toBeUndefined();
  expect(warnings.join("\n")).toContain("act receipts cannot be checked against it");
  // A Stet mandate cannot be filed under another format.
  expect(() => buildRequest(root, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: write(base()), mandateFormat: "other" })).toThrow(/cannot be filed as --mandate-format other/);
});

test("M-002: a certificate without a mandate summary is never a silent ok: a warning for formats other and ap2-intent-mandate, a problem for stet-mandate-v1", () => {
  const noSummary = (c: LooseCert) => {
    delete c.mandate.summary;
    c.mandate.format = "other";
  };
  const cert = forge(noSummary);
  expect(certShapeProblems(cert)).toEqual([]); // format other is a documented format: stored by hash only
  expect(checkReceipts(cert, [])).toMatchObject({ ok: true }); // no act receipt: nothing to check
  act(root, { amount: "99999.00" });
  // Formats other and ap2-intent-mandate are documented as "by hash only": ok as before, with a warning, never silent.
  for (const format of ["other", "ap2-intent-mandate"]) {
    const c = forge((x) => {
      delete x.mandate.summary;
      x.mandate.format = format;
    });
    const r = checkReceipts(c, readReceiptLines(root));
    expect(r).toMatchObject({ ok: true, problems: [] });
    expect(r.warnings?.join("\n")).toContain("mandate_not_checkable: the mandate is not in a form Stet can check: the receipts were not compared with it");
    const v = verifyCert(c, { roots: [], receipts: readReceiptLines(root) });
    expect(v.reasons).not.toContain("bad_receipts");
    // The audit report says it in a note.
    const rep = buildAuditReport({ lines: readReceiptLines(root), publicPem: readFileSync(join(root, ".stet", "keys", "public.pem"), "utf8"), from: "2000-01-01", to: "2099-01-31", source: root, cert: v });
    expect(rep.problems.map((p) => p.problem)).not.toContain("mandate_not_checkable");
    expect(JSON.stringify(rep.certificate)).toContain("mandate_not_checkable");
    expect(JSON.stringify(rep)).toContain("the receipts were not compared with it");
  }
  // format stet-mandate-v1 with no summary: 0.23.0 could issue it (--mandate-format on another file), so a
  // certificate from before the cut-off keeps its shape with a warning, and still mandate_not_checkable.
  const v1 = (c: LooseCert) => {
    delete c.mandate.summary;
    c.mandate.format = "stet-mandate-v1";
  };
  const w: string[] = [];
  expect(certShapeProblems(forge(v1), w)).toEqual([]);
  expect(w.join("\n")).toContain("format stet-mandate-v1 without a summary");
  expect(checkReceipts(forge(v1), readReceiptLines(root)).problems.map((p) => p.problem)).toEqual(["mandate_not_checkable"]);
  expect(verifyCert(forge(v1), { roots: [], receipts: readReceiptLines(root) }).reasons).toContain("bad_receipts");
  expect(certShapeProblems(forge(v1, AFTER))).toEqual(["mandate.format stet-mandate-v1 needs mandate.summary"]);
});

// ---------- M-003 ----------

const deep = (n: number) => {
  let v: unknown = "x";
  for (let i = 0; i < n; i++) v = { a: v };
  return v as Record<string, unknown>;
};
async function gateway(over: Record<string, unknown> = {}, opts: Record<string, unknown> = {}) {
  const mandateFile = write(base({ tool_map: { issue_refund: { action: "refund", amount_arg: "amount", currency_arg: "currency" } }, ...over }));
  const certFile = join(tmp, "cert.json");
  writeFileSync(certFile, JSON.stringify(selfDeclare(root, request(mandateFile))));
  const logs: string[] = [];
  const g = await Gateway.open({ root, mandateFile, cert: certFile, status: { offline: true, allowSelfDeclared: true }, log: (l: string) => logs.push(l), ...opts } as never);
  return { g, logs, mandateFile, certFile };
}
const acts = (dir = root) => readReceipts(dir).map((x) => x.receipt).filter((r) => r.kind === "act");

test("M-003: arguments nested too deep are a blocked call with a receipt (internal_error), also in observe mode", async () => {
  for (const observe of [false, true]) {
    const { g } = await gateway({}, observe ? { observe: true } : {});
    let forwarded = 0;
    const forward = async () => {
      forwarded++;
      return { jsonrpc: "2.0" as const, id: 1, result: { content: [] } };
    };
    const before = acts().length;
    const res = await g.call(1, { name: "issue_refund", arguments: deep(200000), _meta: { "stet/on_behalf_of": "agent:acme.com/requester" } }, forward);
    expect(forwarded).toBe(0);
    expect(res.error).toBeUndefined();
    expect((res.result!.content as { text: string }[])[0]!.text).toStartWith("Blocked by stet gateway (internal_error)");
    expect(acts()).toHaveLength(before + 1);
    // M-009 (receipt part): the requester stays on the receipt; the args hash is the documented marker.
    expect(acts().at(-1)).toMatchObject({ tool: "issue_refund", action: "refund", outcome: "blocked", decision: "deny", args_sha256: ARGS_UNHASHABLE, on_behalf_of: "agent:acme.com/requester" });
  }
  expect(ARGS_UNHASHABLE).toBe(sha("stet-gateway:arguments-not-hashable"));
});

// ---------- M-004, M-005 ----------

test("M-005: agent_mismatch only with an approval or a signed request; another name alone is a warning", () => {
  const jane = generateEd25519();
  const mandateFile = write(base({ human_approval_over: "100.00 USD", approvers: [{ id: JANE, key: jane.publicPem }] }));
  const cert = selfDeclare(root, request(mandateFile));
  // An old log: receipts recorded with a free name.
  act(root, { agent: "bot" });
  act(root, { agent: "AGENT:acme.com/bot" });
  const r = checkReceipts(cert, readReceiptLines(root));
  expect(r).toMatchObject({ ok: true, problems: [] });
  expect(r.warnings?.join("\n")).toContain("agent_name_differs: 2 act receipts name another agent");
  // With an approval the binding matters: a problem.
  const other = "agent:acme.com/other";
  const approval = makeApproval(privateKeyFromPem(jane.privatePem), { agent: other, action: "refund", amount: "150.00", currency: "USD", argsSha256: sha("{}"), by: JANE });
  recordAction(root, { agent: other, action: "refund", amount: "150.00", currency: "USD", args: "{}", outcome: "ok", decision: "ask", approval, mandateFile });
  expect(checkReceipts(cert, readReceiptLines(root)).problems.map((p) => p.problem)).toEqual(["agent_mismatch"]);
});

test("M-005: stet act record warns when --agent is not the folder's agent id, and still writes the receipt", () => {
  const mandateFile = write(base());
  expect(cli(["agent", "init", "--id", AGENT, "--operator", "Acme", "--domain", "acme.com", "--mandate", mandateFile]).code).toBe(0);
  const rec = (agent: string) => cli(["act", "record", "--agent", agent, "--action", "answer", "--decision", "allow", "--mandate", mandateFile]);
  const a = rec("bot");
  expect(a.code).toBe(0);
  expect(a.json).toMatchObject({ ok: true });
  expect(a.err).toContain(`warning: --agent bot is not this folder's agent id ${AGENT}`);
  expect(rec(AGENT).err).not.toContain("warning: --agent");
  expect(acts()).toHaveLength(2);
});

test("M-004: report --audit with another agent's certificate that has the same key: not ok, whatever the period", () => {
  const jane = generateEd25519();
  const mandateFile = write(base({ human_approval_over: "100.00 USD", approvers: [{ id: JANE, key: jane.publicPem }] }));
  const publicPem = readFileSync(join(root, ".stet", "keys", "public.pem"), "utf8");
  // The same folder key, a certificate for another agent id.
  const otherId = "agent:acme.com/other";
  const certOther = selfDeclare(root, buildRequest(root, { id: otherId, operator: "Acme", domain: "acme.com", mandateFile: write(base({ agent: otherId, human_approval_over: "100.00 USD", approvers: [{ id: JANE, key: jane.publicPem }] }), "other.json") }));
  const period = { from: "2099-01-01", to: "2099-01-31" }; // every receipt is before the period
  // 1. Receipts without an approval, every one for another agent id: not ok (round 2, Q-004), and the note.
  act(root);
  let check = verifyCert(certOther, { roots: [], receipts: readReceiptLines(root) });
  let rep = buildAuditReport({ lines: readReceiptLines(root), publicPem, ...period, source: root, cert: check });
  expect(rep.ok).toBe(false);
  expect(rep.problems.map((p) => p.problem)).toEqual(["certificate_other_agent"]);
  expect(JSON.stringify(rep)).toContain("agent_name_differs: 1 act receipt names another agent");
  // 2. A receipt with a signed approval for the log's agent: the certificate is another agent's.
  const approval = makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "refund", amount: "150.00", currency: "USD", argsSha256: sha("{}"), by: JANE });
  recordAction(root, { agent: AGENT, action: "refund", amount: "150.00", currency: "USD", args: "{}", outcome: "ok", decision: "ask", approval, mandateFile });
  check = verifyCert(certOther, { roots: [], receipts: readReceiptLines(root) });
  rep = buildAuditReport({ lines: readReceiptLines(root), publicPem, ...period, source: root, cert: check });
  expect(rep.log.in_period).toBe(0);
  expect(rep.ok).toBe(false);
  expect(rep.problems.map((p) => p.problem)).toEqual(["certificate_other_agent"]);
  expect(rep.problems[0]).toMatchObject({ id: "certificate", scope: "certificate", in_period: true });
});

// ---------- M-006 ----------

test("M-006: a request whose summary a mandate file could not have is refused at issuance", () => {
  const req = request(write(base()));
  const withSummary = (change: (m: Record<string, any>) => void) => {
    const { sig: _s, ...body } = structuredClone(req) as AgentRequest & { sig: string };
    change(body.mandate as unknown as Record<string, any>);
    return sealWith(folderPrivateKey(root), body) as unknown as AgentRequest;
  };
  const refused = (change: (m: Record<string, any>) => void, why: RegExp) => {
    expect(() => selfDeclare(root, withSummary(change))).toThrow(why);
    expect(() => issueCert(withSummary(change), { level: "verified", checks: [], priv: privateKeyFromPem(generateEd25519().privatePem), keyDoc: {} as never, issuerName: "t", serial: "sac_2026_000001" })).toThrow(why);
  };
  refused((m) => (m.summary.limits = [{ action: "refunds", max_per_action: "1.00", currency: "USD" }]), /mandate\.summary\.limits\[0\]\.action: "refunds" is not in actions/);
  refused((m) => (m.summary.limits[0].currency = "usd"), /mandate\.summary\.limits\[0\]\.currency must be an ISO 4217 code/);
  refused((m) => (m.summary.limits[0].currency = "$"), /mandate\.summary\.limits\[0\]\.currency must be an ISO 4217 code/);
  refused((m) => (m.summary.actions = [""]), /mandate\.summary\.actions must be a list of action names \(non-empty strings\)/);
  refused((m) => delete m.summary, /mandate\.format stet-mandate-v1 needs mandate\.summary/);
  refused((m) => (m.summary.limits = [{ action: "refund", currency: "USD" }]), /sets neither max_per_action nor max_per_day/);
  expect(selfDeclare(root, withSummary(() => {})).mandate.summary?.actions).toEqual(["answer", "refund"]);
});

// ---------- M-007 ----------

test("M-007: a certificate wrapper is a presentation or a registry entry with serial and agent; --peer-certs and --executor-key use the same rule", async () => {
  const cert = selfDeclare(root, request(write(base())));
  const entry = { v: 1, serial: cert.serial, agent: cert.agent.id, status: "certified", status_on: "2026-12-20", revocation: null, certificate: cert };
  expect(unwrapCertificate(entry)).toBe(cert); // the shape src/registry.ts writes
  const bare = { certificate: cert };
  expect(unwrapCertificate(bare)).toBe(bare as never); // no serial, no agent: not a registry entry
  expect(unwrapCertificate({ ...entry, agent: "agent:evil.com/x" })).not.toBe(cert);
  const { serial: _x, ...noSerial } = entry;
  expect(unwrapCertificate(noSerial)).not.toBe(cert);

  // --peer-certs: a decoy `certificate` inside another document does not name the peer.
  const peerDir = join(tmp, "peer");
  mkdirSync(peerDir);
  ensureKeys(peerDir);
  const peer = selfDeclare(peerDir, request(write(base({ agent: "agent:acme.com/peer" }), "peer-mandate.json"), peerDir, "agent:acme.com/peer"));
  const decoy = join(tmp, "decoy.json");
  writeFileSync(decoy, JSON.stringify({ type: "something-else", certificate: peer }));
  await expect(gateway({}, { peerCerts: [decoy] })).rejects.toThrow(/--peer-certs: .*names no agent id/);
  const peerEntry = join(tmp, "peer-entry.json");
  writeFileSync(peerEntry, JSON.stringify({ v: 1, serial: peer.serial, agent: peer.agent.id, status: "certified", certificate: peer }));
  await gateway({}, { peerCerts: [peerEntry] }); // a real registry entry still opens

  // --executor-key: the same.
  const jane = generateEd25519();
  const key = join(tmp, "jane.pem");
  writeFileSync(key, jane.privatePem);
  const reqArgs = (file: string) => ["act", "request", "--action", "refund", "--to", "agent:acme.com/peer", "--executor-key", file, "--args", "{}"];
  const help = cli(reqArgs(decoy));
  expect(help.code).not.toBe(0);
  expect(help.text).toContain("--executor-key");
});

// ---------- M-008 ----------

test("M-008: stet act check --observe does not exit 0 when the check itself failed (internal_error)", () => {
  // The rule the CLI uses.
  expect(checkExitCode({ decision: "deny", code: "internal_error" }, false, true)).toBe(3);
  expect(checkExitCode({ decision: "deny", code: "internal_error" }, false, false)).toBe(3);
  expect(checkExitCode({ decision: "deny" }, false, true)).toBe(0);
  expect(checkExitCode({ decision: "ask" }, false, true)).toBe(0);
  expect(checkExitCode({ decision: "ask" }, false, false)).toBe(4);
  expect(checkExitCode({ decision: "ask" }, true, false)).toBe(0);
  expect(checkExitCode({ decision: "allow" }, false, false)).toBe(0);
  // decide gives that code when the check throws (a mandate object that did not come through the parser).
  expect(decide({ actions: ["refund"], limits: [{ action: "refund", max_per_action: "250.000000001", currency: "USD" }] } as never, { action: "refund", amount: "5.00", currency: "USD" }, "2026-12-01")).toMatchObject({ decision: "deny", code: "internal_error" });
  // The plain observe path still exits 0 for a deny (shadow mode), through the CLI.
  const c = cli(["act", "check", "--action", "refund", "--amount", "5000.00", "--currency", "USD", "--mandate", write(base()), "--observe"]);
  expect(c.code).toBe(0);
  expect(c.json).toMatchObject({ decision: "deny", mode: "observe" });
});

// ---------- M-009 ----------

test("M-009: expires must be a real day; a tool_map action must be in actions; a limit must set an amount", () => {
  const refused = (over: Record<string, unknown>, why: RegExp) => {
    const f = write(base(over));
    expect(() => loadMandate(f)).toThrow(why);
    expect(() => checkAction(root, { action: "answer" }, f)).toThrow(why);
    expect(() => request(f)).toThrow(why);
  };
  refused({ expires: "2027-02-31" }, /expires must be a date YYYY-MM-DD/);
  refused({ expires: "2027-02-28T00:00:00Z" }, /expires must be a date YYYY-MM-DD/);
  refused({ tool_map: { issue_refund: { action: "refunds" } } }, /tool_map\.issue_refund\.action: "refunds" is not in actions/);
  refused({ limits: [{ action: "refund", currency: "USD" }] }, /limits\[0\] sets neither max_per_action nor max_per_day/);
  expect(loadMandate(write(base({ expires: "2028-02-29", tool_map: { issue_refund: { action: "refund" } }, limits: [{ action: "refund", max_per_day: "1000.00", currency: "USD" }] }))).doc.actions).toEqual(["answer", "refund"]);
});

// ---------- Break risks ----------

test("notes for people: $schema, description and comment are allowed at the top level only, as strings; sign and verify cover them", () => {
  const notes = { $schema: "https://stet.vantar.xyz/schema/mandate.v1.schema.json", description: "Refund bot, EU shop", comment: "agreed with finance 2026-10" };
  const f = write(base(notes));
  const m = parseMandate(readFileSync(f, "utf8"), f);
  expect(m.actions).toEqual(["answer", "refund"]);
  expect(checkAction(root, { action: "refund", amount: "5000.00", currency: "USD" }, f).decision).toBe("deny");
  // Not copied into the certificate summary.
  const req = request(f);
  expect(Object.keys(req.mandate.summary!).sort()).toEqual(["actions", "limits"]);
  expect(req.mandate.sha256).toBe(sha(readFileSync(f)));
  // The mandate signature covers the whole file: a changed comment is a changed mandate.
  const keys = join(tmp, "keys");
  expect(cli(["init"]).code).toBe(0);
  expect(cli(["person", "keygen", "--out", keys]).code).toBe(0);
  expect(cli(["person", "add", JANE, "--pub", join(keys, "person.pub.pem")]).code).toBe(0);
  expect(cli(["mandate", "sign", f, "--by", JANE, "--key", join(keys, "person.pem")]).code).toBe(0);
  expect(cli(["mandate", "verify", f]).json.status).toBe("signed");
  writeFileSync(f, JSON.stringify(base({ ...notes, comment: "changed" })));
  const changed = cli(["mandate", "verify", f]);
  expect(changed.code).not.toBe(0);
  expect(changed.json.status).not.toBe("signed");
  // Strings only, top level only, no other free field.
  expect(() => parseMandate(JSON.stringify(base({ comment: { limits: [] } })), "m.json")).toThrow(/comment must be a string/);
  expect(() => parseMandate(JSON.stringify(base({ description: 1 })), "m.json")).toThrow(/description must be a string/);
  expect(() => parseMandate(JSON.stringify(base({ limits: [{ action: "refund", max_per_action: "1.00", currency: "USD", comment: "x" }] })), "m.json")).toThrow(/limits\[0\]: unknown field "comment"/);
  expect(() => parseMandate(JSON.stringify(base({ notes: "x" })), "m.json")).toThrow(/unknown field "notes"/);
}, 30_000);

test("break risks named in the release notes: a rule for an action no longer in actions, and expires as a timestamp, fail the load", () => {
  expect(() => parseMandate(JSON.stringify(base({ actions: ["answer"] })), "m.json")).toThrow(/limits\[0\]\.action: "refund" is not in actions/);
  expect(() => parseMandate(JSON.stringify(base({ expires: "2027-06-30T00:00:00Z" })), "m.json")).toThrow(/expires must be a date YYYY-MM-DD/);
});

// ---------- Review round 2 (Q-001 to Q-004) ----------

test("Q-001: the near-mandate check reads the parsed top-level type: no false positive for a mention, no miss for BOM, case, escapes or UTF-16", () => {
  const init = (f: string) => buildRequest(root, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: f });
  // False positive before: a non-Stet document that mentions the word.
  const mention = write({ type: "ap2-style-policy", note: "replaces our old stet-mandate file", nested: { type: "stet-mandate" } }, "mention.json");
  expect(init(mention).mandate).toMatchObject({ format: "other" });
  expect(init(write("This policy replaces the stet-mandate of 2026.", "policy.txt")).mandate).toMatchObject({ format: "other" });
  // A binary document (a PDF) is still filed by hash only.
  const pdf = join(tmp, "policy.pdf");
  writeFileSync(pdf, Buffer.from([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37, 0x0a, 0x00, 0x01, 0x02, 0xff]));
  expect(init(pdf).mandate).toMatchObject({ format: "other" });
  // Misses before: each of these became format other without a summary.
  const good = JSON.stringify(base());
  const escaped = good.replace('"type":"stet-mandate"', '"type":"stet-\\u006dandate"');
  expect(JSON.parse(escaped).type).toBe("stet-mandate");
  const misses: [string, string | Buffer, RegExp][] = [
    ["bom-escaped", "\uFEFF" + escaped.replace('"v":1', '"v":2'), /is not a stet-mandate v1|not valid JSON|BOM/i],
    ["bom-escaped-v1", "\uFEFF" + escaped, /byte order mark/],
    ["case", JSON.stringify(base({ type: "Stet-Mandate" })), /is not a stet-mandate v1/],
    ["underscore", JSON.stringify(base({ type: "stet_mandate" })), /is not a stet-mandate v1/],
    ["short", JSON.stringify(base({ type: "stet-mandat" })), /is not a stet-mandate v1/],
    ["escaped-key-twice", good.replace('"type":"stet-mandate"', '"t\\u0079pe":"stet-mandate","type":"x"'), /"type"/],
    ["utf16le", Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(good, "utf16le")]), /UTF-16.*save it as UTF-8/],
    ["utf16le-no-bom", Buffer.from(good, "utf16le"), /UTF-16.*save it as UTF-8/],
    ["utf16be", Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(good, "utf16le").swap16()]), /UTF-16.*save it as UTF-8/],
  ];
  for (const [name, content, why] of misses) {
    const f = join(tmp, `miss-${name}.json`);
    writeFileSync(f, content);
    expect(() => init(f)).toThrow(why);
  }
});

test("Q-002: receipts.mandate_checked says whether the receipts were compared with a mandate summary (agent verify, audit block and header)", () => {
  const publicPem = readFileSync(join(root, ".stet", "keys", "public.pem"), "utf8");
  act(root);
  const lines = readReceiptLines(root);
  const withSummary = selfDeclare(root, request(write(base())));
  expect(checkReceipts(withSummary, lines)).toMatchObject({ ok: true, mandate_checked: true });
  const other = forge((c) => {
    delete c.mandate.summary;
    c.mandate.format = "other";
  });
  expect(checkReceipts(other, lines)).toMatchObject({ ok: true, mandate_checked: false });
  const period = { from: "2000-01-01", to: "2099-01-31" };
  const yes = buildAuditReport({ lines, publicPem, ...period, source: root, cert: verifyCert(withSummary, { roots: [], receipts: lines }) });
  const no = buildAuditReport({ lines, publicPem, ...period, source: root, cert: verifyCert(other, { roots: [], receipts: lines }) });
  expect(yes.certificate).toMatchObject({ checked: true, mandate_checked: true });
  expect(no.certificate).toMatchObject({ checked: true, mandate_checked: false });
  expect(renderAuditText(yes)).toContain("receipts compared with the mandate: yes");
  expect(renderAuditText(no)).toContain("receipts compared with the mandate: NO");
  expect(renderAuditMarkdown(no)).toContain("Receipts compared with the mandate");
  // Through the CLI: the field is in the JSON of stet agent verify --receipts.
  const certFile = join(tmp, "c.json");
  writeFileSync(certFile, JSON.stringify(other));
  const logFile = join(tmp, "log.jsonl");
  writeFileSync(logFile, lines.join("\n") + "\n");
  const v = cli(["agent", "verify", certFile, "--receipts", logFile]);
  expect(v.json?.results?.[0]?.receipts).toMatchObject({ ok: true, mandate_checked: false });
});

test("Q-004: every act receipt of the log names another agent id than the certificate: certificate_other_agent; some of them: a note", () => {
  const publicPem = readFileSync(join(root, ".stet", "keys", "public.pem"), "utf8");
  const otherId = "agent:acme.com/other";
  const certOther = selfDeclare(root, buildRequest(root, { id: otherId, operator: "Acme", domain: "acme.com", mandateFile: write(base({ agent: otherId }), "other.json") }));
  const period = { from: "2099-01-01", to: "2099-01-31" }; // every receipt is before the period
  const report = () => buildAuditReport({ lines: readReceiptLines(root), publicPem, ...period, source: root, cert: verifyCert(certOther, { roots: [], receipts: readReceiptLines(root) }) });
  // Every act receipt (no approval on any) names agent:acme.com/bot; the certificate is for agent:acme.com/other.
  act(root);
  act(root);
  let rep = report();
  expect(rep.ok).toBe(false);
  expect(rep.problems.map((p) => p.problem)).toEqual(["certificate_other_agent"]);
  expect(rep.problems[0]).toMatchObject({ id: "certificate", scope: "certificate", in_period: true });
  expect(rep.problems[0]!.detail).toContain("every act receipt in the log (2) names another agent");
  // One receipt for the certificate's agent: a partial difference is a note, as before.
  act(root, { agent: otherId });
  rep = report();
  expect(rep.ok).toBe(true);
  expect(rep.notes.join("\n")).toContain("agent_name_differs: 2 act receipts name another agent");
  // A log recorded with a free name (not an agent id) stays a note: older logs did that.
  const root2 = join(tmp, "free");
  mkdirSync(root2);
  ensureKeys(root2);
  const cert2 = selfDeclare(root2, request(write(base()), root2));
  act(root2, { agent: "bot" });
  const lines2 = readReceiptLines(root2);
  const rep2 = buildAuditReport({ lines: lines2, publicPem: readFileSync(join(root2, ".stet", "keys", "public.pem"), "utf8"), ...period, source: root2, cert: verifyCert(cert2, { roots: [], receipts: lines2 }) });
  expect(rep2.ok).toBe(true);
  expect(rep2.notes.join("\n")).toContain("agent_name_differs");
});

test("Q-005: a limit with only action and currency is refused, and the message says what to write", () => {
  expect(() => parseMandate(JSON.stringify(base({ limits: [{ action: "refund", currency: "USD" }] })), "m.json")).toThrow(/limits\[0\] sets neither max_per_action nor max_per_day/);
});

test("F142: a log without the receipt that the certificate names as its head does not pass", () => {
  const op = join(tmp, "f142");
  mkdirSync(op);
  const act = (root: string) => writeReceipt(root, { kind: "read", agent: "agent:acme.com/bot", tool: "t", facts: [] });
  const lines = (root: string) => readReceiptLines(root);
  for (let i = 0; i < 3; i++) act(op);
  const m = join(op, "mandate.json");
  writeFileSync(m, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.com/bot", actions: ["answer"], signed_by: "person:o@acme.com" }));
  const req = (root: string) => buildRequest(root, { id: "agent:acme.com/bot", operator: "Acme", domain: "acme.com", mandateFile: m });
  const cert = selfDeclare(op, req(op));
  const names = (c: AgentCert, l: string[]) => checkReceipts(c, l).problems.map((p) => p.problem);
  expect(names(cert, lines(op))).toEqual([]);
  act(op);
  expect(names(cert, lines(op))).toEqual([]);
  for (const short of [[], lines(op).slice(0, 2)]) expect([short.length, names(cert, short)]).toEqual([short.length, ["head_missing"]]);
  // The same key, a log that starts again.
  const again = join(tmp, "f142b");
  mkdirSync(join(again, ".stet", "keys"), { recursive: true });
  for (const f of ["public.pem", "private.pem"]) writeFileSync(join(again, ".stet", "keys", f), readFileSync(join(op, ".stet", "keys", f)), { mode: 0o600 });
  for (let i = 0; i < 5; i++) act(again);
  expect(names(cert, lines(again))).toEqual(["head_missing"]);
  // The gateway keeps a log of its own, which never had that line.
  const gw = generateEd25519();
  const own = JSON.stringify(sealWith(privateKeyFromPem(gw.privatePem), { v: 1, id: "g1", ts: "2026-12-01T00:00:00.000Z", prev: null, kind: "act", agent: "agent:acme.com/bot", tool: "x", action: "answer", decision: "allow", outcome: "ok", facts: [], checked_by: "gateway" }));
  const g = checkReceipts({ ...cert, agent: { ...cert.agent, gateway_key: gw.publicPem } }, [own]);
  expect([g.problems, g.warnings!.join()]).toEqual([[], expect.stringMatching(/head_not_checked: .*own log with --strict, and the gateway.s log in a second run without it/)]);
  // A certificate made before the first receipt names no head.
  const fresh = join(tmp, "f142c");
  mkdirSync(fresh);
  expect(names(selfDeclare(fresh, req(fresh)), [])).toEqual([]);
});
