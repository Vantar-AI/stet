// 0.13 part B: signed evidence from testers (EVIDENCE.md).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certShapeProblems, issueIntoState, selfDeclare, writeRequest, type AgentCert, type AgentRequest } from "./helpers/agentcert";
import { verifyTarget } from "../src/agentverify";
import { buildManifest, writeManifest } from "../src/build";
import { addTester, appendLog, delegate, readLogLines, removeTester, statePaths, testerAccredited, verifyLog } from "../src/issuer";
import { generateEd25519, keyFingerprint, privateKeyFromPem, sealWith, signWith } from "../src/keys";
import { folderPrivateKey } from "../src/receipts";
import {
  addKey,
  behaviorSummary,
  checkIssueEvidence,
  operatorControlled,
  registrableDomain,
  emptyResolved,
  checkStatement,
  keysDocProblems,
  signStatement,
  statementSha,
  statementShapeProblems,
  storeStatement,
  type CheckContext,
  type EvidenceKeys,
  type EvidenceStatement,
} from "../src/evidence";
import { privateAddress, readUrl } from "../src/net";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const VEC = join(import.meta.dir, "vectors", "evidence");
const AGENT = "agent:acme.example/bot";
const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
const AUDIT = ["receipts_review", "limits_sandbox", "facts_strict", "behavior_facts"].map((id) => ({ id, result: "pass" as const }));
const SUMMARY = { tests: 40, pass: 38, fail: 2, framework_ids: ["AML.T0051.000", "AML.M0020", "B001"] };

let tmp: string, op: string, state: string;
let tester: ReturnType<typeof generateEd25519>, root: ReturnType<typeof generateEd25519>, issuing: ReturnType<typeof generateEd25519>;
const testerPriv = () => privateKeyFromPem(tester.privatePem);
const keysDoc = (pem = tester.publicPem, notAfter = "2030-01-01", domain = "redteam.example"): EvidenceKeys => addKey(undefined, domain, pem, notAfter);
const keysMap = (d = keysDoc()) => new Map([[d.domain, d]]);

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-evidence-"));
  process.env.STET_TEST = "1";
  process.env.STET_TODAY = "2026-12-01";
  delete process.env.STET_MANDATE;
  op = join(tmp, "op");
  state = join(tmp, "state");
  mkdirSync(join(op, "prompts"), { recursive: true });
  writeFileSync(join(op, "prompts", "s.md"), "Answer questions.\n");
  writeFileSync(join(op, "mandate.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer"], signed_by: "person:jane@acme.example" }));
  tester = generateEd25519();
  root = generateEd25519();
  issuing = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "iss-1", validFrom: "2026-01-01", validUntil: "2027-12-31", ts: "2026-11-01T00:00:00.000Z" });
  addTester(state, privateKeyFromPem(root.privatePem), { domain: "redteam.example", kinds: ["redteam"], notAfter: "2030-01-01", ts: "2026-11-01T00:00:00.000Z" });
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_TODAY;
});

const RI = (o: Record<string, unknown> = {}) => ({ id: AGENT, operator: "Acme Example Inc.", domain: "acme.example", mandateFile: join(op, "mandate.json"), ...o });
/** A request with a build fingerprint. */
function request(warnings?: string[]): AgentRequest {
  const sha = buildRequest(op, RI()).mandate.sha256;
  const f = join(op, ".stet", "agent", "build.json");
  writeManifest(op, buildManifest(op, { model: { provider: "anthropic", id: "claude-sonnet-5-5-20261001" }, prompts: ["prompts/s.md"] }, sha), f);
  return buildRequest(op, RI({ buildFile: f, warnings }));
}
const material = () => request().agent.build!.material_sha256;
const prompts = () => request().agent.build!.prompts_sha256;
/** Statements and keys as the issuer CLI hands them over: keys fetched online from the tester's domain. */
const ev = (statements: EvidenceStatement[], d = keysDoc()) => ({ statements, keys: keysMap(d), keysSource: new Map([[d.domain, "online" as const]]) });

function statement(o: Partial<Parameters<typeof signStatement>[1]> = {}, priv = testerPriv()): EvidenceStatement {
  return signStatement(priv, { agent: AGENT, build: material(), prompts: prompts(), kind: "redteam", by: "org:redteam.example", reportBytes: Buffer.from("garak report"), expires: "2027-06-30", summary: SUMMARY, ...o });
}
const ctx = (o: Partial<CheckContext> = {}): CheckContext => ({ agent: AGENT, operatorDomain: "acme.example", receiptKey: request().agent.receipt_key, build: request().agent.build, on: "2026-12-10", keys: keysDoc(), ...o });
/** Re-sign a changed body with the tester key (a well-formed statement with other content). */
const resign = (s: EvidenceStatement, change: Record<string, unknown>, priv = testerPriv()) => {
  const { sig: _s, ...body } = s;
  const b = { ...body, ...change };
  return { ...b, sig: signWith(priv, b) } as EvidenceStatement;
};
const evDir = () => join(op, ".stet", "agent", "evidence");

// ---------- statement ----------

test("happy path: a tester's statement verifies with its published key", () => {
  const s = statement();
  expect(statementShapeProblems(s)).toEqual([]);
  expect(s).toMatchObject({ v: 1, type: "stet-evidence", kind: "redteam", issuer: "org:redteam.example", issued: "2026-12-01T00:00:00.000Z", expires: "2027-06-30", key_sha256: keyFingerprint(tester.publicPem) });
  expect(checkStatement(s, ctx())).toEqual({ status: "pass", problems: [], self_issued: false });
  // default expiry 90 days
  expect(statement({ expires: undefined }).expires).toBe("2027-03-01");
});

test("statement reject cases: each gives evidence_bad, build mismatch, expired or unchecked", () => {
  const s = statement();
  const status = (x: unknown, c: Partial<CheckContext> = {}) => checkStatement(x, ctx(c));
  // a changed field breaks the signature
  expect(status({ ...s, summary: { ...SUMMARY, fail: 0, pass: 40 } })).toMatchObject({ status: "bad", problems: ["bad signature"] });
  // signature encoding: the same bytes with a non-canonical base64 tail are refused
  expect(status({ ...s, sig: s.sig.replace(/==$/, "=") }).status).toBe("bad");
  // unknown fields, bad shapes
  expect(status({ ...s, extra: 1 }).problems).toContain("unknown field extra");
  expect(status({ ...s, kind: "pentest" }).status).toBe("bad");
  expect(status(resign(s, { issuer: "org:127.0.0.1" })).problems.join()).toContain("issuer must be org:<domain>");
  expect(status(resign(s, { summary: { ...SUMMARY, framework_ids: ["OWASP-1"] } })).problems.join()).toContain("not a MITRE ATLAS");
  expect(status(resign(s, { summary: { tests: 1, pass: 1, fail: 1, framework_ids: [] } })).problems.join()).toContain("pass + fail");
  expect(status(resign(s, { expires: "2028-01-01" })).problems.join()).toContain("at most one year");
  expect(status(resign(s, { report_uri: "http://x.example/r" })).problems.join()).toContain("https");
  // key: not listed, other domain's document, key retired before the statement, bad document
  expect(status(s, { keys: keysDoc(generateEd25519().publicPem) }).problems.join()).toContain("does not list the key");
  expect(status(s, { keys: keysDoc(tester.publicPem, "2030-01-01", "other.example") }).problems.join()).toContain("not redteam.example");
  expect(status(s, { keys: keysDoc(tester.publicPem, "2026-11-30") }).problems.join()).toContain("valid until 2026-11-30");
  expect(status(s, { keys: { ...keysDoc(), keys: [{ ...keysDoc().keys[0]!, key_sha256: "0".repeat(64) }] } }).problems.join()).toContain("keys document");
  // a statement signed by a key the keys document does not list, but claiming a listed key_sha256
  const forged = resign(s, {}, privateKeyFromPem(generateEd25519().privatePem));
  expect(status(forged)).toMatchObject({ status: "bad", problems: ["bad signature"] });
  // subject: another agent, a future date
  expect(status(s, { agent: "agent:acme.example/other" }).problems.join()).toContain("not agent:acme.example/other");
  expect(status(s, { on: "2026-11-30" }).problems.join()).toContain("future");
  // build, expiry
  expect(status(s, { build: { ...request().agent.build!, material_sha256: "f".repeat(64) } })).toMatchObject({ status: "build_mismatch", build_diff: "material" });
  expect(status(s, { on: "2027-07-01" }).status).toBe("expired");
  // no build in the certificate: passes, says the build was not compared
  expect(status(s, { build: undefined }).problems.join()).toContain("not compared");
  // keys not readable: unchecked, never a pass
  expect(status(s, { keys: undefined, keysError: "cannot reach" })).toMatchObject({ status: "unchecked", problems: ["cannot reach"] });
  // the certificate's entry must match the statement
  expect(status(s, { entry: { kind: "guardrail", issuer: s.issuer, sha256: statementSha(s), expires: s.expires } }).problems.join()).toContain("kind");
  expect(status(s, { entry: { kind: "redteam", issuer: s.issuer, sha256: "0".repeat(64), expires: s.expires } }).problems.join()).toContain("not the one the certificate lists");
});

test("self-issued statements use the agent's receipt key and are labelled self-issued", () => {
  const own = signStatement(folderPrivateKey(op), { agent: AGENT, build: material(), prompts: prompts(), kind: "redteam", by: "org:acme.example", reportBytes: Buffer.from("r"), summary: SUMMARY });
  expect(checkStatement(own, ctx({ keys: undefined }))).toEqual({ status: "pass", problems: [], self_issued: true });
  // the operator's domain with another key: refused
  const other = signStatement(testerPriv(), { agent: AGENT, build: material(), prompts: prompts(), kind: "redteam", by: "org:acme.example", reportBytes: Buffer.from("r") });
  expect(checkStatement(other, ctx({ keys: undefined })).problems.join()).toContain("receipt key");
});

test("keys documents: key_sha256 must match, domains must be DNS names", () => {
  expect(keysDocProblems(keysDoc())).toEqual([]);
  expect(keysDocProblems({ ...keysDoc(), domain: "10.0.0.1" }).join()).toContain("domain");
  expect(() => addKey(keysDoc(), "redteam.example", tester.publicPem, "2030-01-01")).toThrow("listed already");
  expect(() => addKey(keysDoc(), "other.example", generateEd25519().publicPem, "2030-01-01")).toThrow("not other.example");
});

// ---------- request and issuer ----------

test("request: stet evidence add files for this agent and build are listed, others are left out with a warning", () => {
  const good = statement();
  storeStatement(evDir(), good);
  storeStatement(evDir(), statement({ build: "a".repeat(64) }));
  storeStatement(evDir(), statement({ agent: "agent:acme.example/other" }));
  storeStatement(evDir(), statement({ expires: "2026-12-01", kind: "guardrail" }));
  process.env.STET_TODAY = "2026-12-02";
  const w: string[] = [];
  const r = request(w);
  expect(r.evidence).toEqual([{ kind: "redteam", issuer: "org:redteam.example", sha256: statementSha(good), expires: "2027-06-30" }]);
  expect(w.join("\n")).toContain("another build");
  expect(w.join("\n")).toContain("about agent:acme.example/other");
  expect(w.join("\n")).toContain("expired");
});

test("issuer: every listed statement must be given and verify; audited needs a tester's red-team statement for this build", () => {
  const priv = privateKeyFromPem(issuing.privatePem);
  const plain = request();
  // audited without any evidence
  expect(() => issueIntoState(state, plain, { level: "audited", checks: [...CHECKS, ...AUDIT], priv })).toThrow("red-team statement");
  // audited without a build fingerprint
  const bare = join(tmp, "bare");
  mkdirSync(bare);
  expect(() => issueIntoState(state, buildRequest(bare, RI()), { level: "audited", checks: [...CHECKS, ...AUDIT], priv })).toThrow("build fingerprint");
  // a self-issued red-team statement does not count
  const own = signStatement(folderPrivateKey(op), { agent: AGENT, build: material(), prompts: prompts(), kind: "redteam", by: "org:acme.example", reportBytes: Buffer.from("r"), expires: "2027-06-30" });
  storeStatement(evDir(), own);
  const selfOnly = request();
  expect(() => issueIntoState(state, selfOnly, { level: "audited", checks: [...CHECKS, ...AUDIT], priv, evidence: { statements: [own], keys: new Map() } })).toThrow("accredited tester");
  // a verified certificate may carry the self-issued one
  const v = issueIntoState(state, selfOnly, { level: "verified", checks: CHECKS, priv, evidence: { statements: [own], keys: new Map() } });
  expect(v.evidence).toHaveLength(1);
  // the request lists statements, but they are not given
  expect(() => issueIntoState(state, selfOnly, { level: "verified", checks: CHECKS, priv })).toThrow("pass the statements");
  rmSync(evDir(), { recursive: true });
  // a tester statement whose key is not published: refused
  const s = statement();
  storeStatement(evDir(), s);
  const withS = request();
  expect(() => issueIntoState(state, withS, { level: "audited", checks: [...CHECKS, ...AUDIT], priv, evidence: { statements: [s], keys: new Map(), keysSource: new Map() } })).toThrow("unchecked");
  expect(() => issueIntoState(state, withS, { level: "audited", checks: [...CHECKS, ...AUDIT], priv, evidence: ev([s], keysDoc(generateEd25519().publicPem)) })).toThrow("does not list the key");
  // a statement that expires before the audited certificate
  expect(() => issueIntoState(state, withS, { level: "audited", checks: [...CHECKS, ...AUDIT], priv, days: 365, evidence: ev([s]) })).toThrow("before the certificate");
  // happy path
  const a = issueIntoState(state, withS, { level: "audited", checks: [...CHECKS, ...AUDIT], priv, evidence: ev([s]) });
  expect(a.evidence).toEqual([{ kind: "redteam", issuer: "org:redteam.example", sha256: statementSha(s), expires: "2027-06-30" }]);
  expect(certShapeProblems(a)).toEqual([]);
  // a forged entry (statement hash changed) in the request
  const { sig: _x, ...body } = withS;
  const { sealWith } = require("../src/keys");
  const forgedReq = sealWith(folderPrivateKey(op), { ...body, evidence: [{ ...withS.evidence![0]!, sha256: "1".repeat(64) }] });
  expect(() => issueIntoState(state, forgedReq, { level: "audited", checks: [...CHECKS, ...AUDIT], priv, evidence: ev([s]) })).toThrow("was not given");
});

test("certificate shape: the evidence field is checked, old certificates without it stay valid", () => {
  const c = selfDeclare(op, request());
  expect(c.evidence).toBeUndefined();
  expect(certShapeProblems(c)).toEqual([]);
  const entry = { kind: "redteam", issuer: "org:redteam.example", sha256: "a".repeat(64), expires: "2027-01-01" };
  expect(certShapeProblems({ ...c, evidence: [entry] })).toEqual([]);
  expect(certShapeProblems({ ...c, evidence: [{ ...entry, uri: "x" }] }).join()).toContain("unknown field evidence[0].uri");
  expect(certShapeProblems({ ...c, evidence: [{ ...entry, kind: "audit" }] }).join()).toContain("kind");
  expect(certShapeProblems({ ...c, evidence: [entry, entry] }).join()).toContain("listed twice");
  expect(certShapeProblems({ ...c, evidence: {} }).join()).toContain("must be a list");
  // the registry vectors from 0.12 still verify (no evidence field)
  const old = JSON.parse(readFileSync(join(import.meta.dir, "vectors", "agent-cert", "valid.json"), "utf8"));
  expect(certShapeProblems(old)).toEqual([]);
});

// ---------- stet agent verify ----------

function issued(level: "verified" | "audited", statements: EvidenceStatement[], days = 90) {
  rmSync(evDir(), { recursive: true, force: true });
  for (const s of statements) storeStatement(evDir(), s);
  const req = request();
  const cert = issueIntoState(state, req, { level, checks: level === "audited" ? [...CHECKS, ...AUDIT] : CHECKS, priv: privateKeyFromPem(issuing.privatePem), days, evidence: ev(statements) });
  const file = join(tmp, `${cert.serial}.json`);
  writeFileSync(file, JSON.stringify(cert));
  writeFileSync(join(tmp, "keys.json"), JSON.stringify(keysDoc()));
  return { cert, file };
}
const p = () => statePaths(state);
const verify = (file: string, o: Record<string, unknown> = {}) =>
  verifyTarget(file, { offline: true, roots: { roots: [root.publicPem], source: "override" }, issuerFile: p().issuer, revokedFile: p().revoked, logFile: p().log, evidenceDir: evDir(), evidenceKeysFiles: [join(tmp, "keys.json")], on: "2026-12-10", ...o }).then((r) => r.results[0]!);

test("verify: audited with a good red-team statement passes; expired, retired key and unreadable are reported", async () => {
  const s = statement();
  const { file } = issued("audited", [s]);
  const ok = await verify(file);
  expect(ok.valid).toBe(true);
  expect(ok.evidence).toEqual([expect.objectContaining({ kind: "redteam", status: "pass", self_issued: false, label: "by redteam.example, accredited tester, keys from local file", accredited: true, counts_for_audited: true, keys_source: "local_file", summary: SUMMARY })]);
  // expired: a failure at audited
  const exp = await verify(file, { on: "2027-07-01" });
  expect(exp.reasons).toContain("evidence_expired");
  // the tester retired the key (left the keys document): evidence_bad
  writeFileSync(join(tmp, "keys.json"), JSON.stringify(keysDoc(generateEd25519().publicPem)));
  const bad = await verify(file);
  expect(bad.valid).toBe(false);
  expect(bad.reasons).toEqual(["evidence_bad"]);
  // offline, no folder: evidence_unchecked warning, never a pass
  const un = await verify(file, { evidenceDir: undefined, evidenceKeysFiles: undefined });
  expect(un.evidence![0]!.status).toBe("unchecked");
  expect(un.warnings.join("\n")).toContain("evidence_unchecked");
  expect(un.warnings.join("\n")).toContain("no accredited red-team statement could be checked");
  // a changed statement file in the folder is not the listed one: unchecked, not pass
  writeFileSync(join(tmp, "keys.json"), JSON.stringify(keysDoc()));
  const changed = join(tmp, "changed");
  mkdirSync(changed);
  writeFileSync(join(changed, "s.json"), JSON.stringify({ ...s, summary: { ...SUMMARY, fail: 0, pass: 40 } }));
  expect((await verify(file, { evidenceDir: changed })).evidence![0]!.status).toBe("unchecked");
});

test("verify: at verified the same problems are warnings; build mismatch is reported", async () => {
  const s = statement();
  const { file } = issued("verified", [s]);
  const exp = await verify(file, { on: "2027-07-01" });
  expect(exp.reasons).not.toContain("evidence_expired");
  expect(exp.warnings.join("\n")).toContain("evidence_expired");
  // change the build after the certificate (mismatch inside a crafted certificate signed by the issuer)
  const s2 = statement({ build: "b".repeat(64) });
  const { sig: _q, ...req0 } = request();
  const { sealWith } = require("../src/keys");
  const req = sealWith(folderPrivateKey(op), { ...req0, evidence: [{ kind: "redteam", issuer: s2.issuer, sha256: statementSha(s2), expires: s2.expires }] });
  // the issuer refuses it
  expect(() => issueIntoState(state, req, { level: "verified", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), evidence: ev([s2]) })).toThrow("build_mismatch");
  // a self-declared certificate can carry it: verify reports the mismatch as a warning
  const c = selfDeclare(op, req);
  storeStatement(evDir(), s2);
  writeFileSync(join(tmp, "self.json"), JSON.stringify(c));
  const r = await verify(join(tmp, "self.json"));
  expect(r.status).toBe("self_declared");
  expect(r.evidence![0]!.status).toBe("build_mismatch");
  expect(r.warnings.join("\n")).toContain("evidence_build_mismatch");
});

test("verify: an audited certificate whose red-team statement no longer matches the build fails with evidence_build_mismatch", async () => {
  // Issue audited for build A; then the certificate is presented with the statement for A, but verify
  // compares with the certificate's build, which equals A: pass. A crafted mismatch needs an issuer key,
  // so check the judge directly with a certificate body whose build differs.
  const s = statement();
  const { cert } = issued("audited", [s]);
  const { judgeEvidence } = await import("../src/evidence");
  const accredited = (d: string) => ({ ok: d === "redteam.example" });
  const v = judgeEvidence({ ...cert, agent: { ...cert.agent, build: { ...cert.agent.build!, material_sha256: "c".repeat(64) } } }, { ...emptyResolved(), statements: new Map([[statementSha(s), s]]), keys: keysMap() }, "2026-12-10", accredited);
  expect(v.failures.map((f) => f.reason)).toEqual(["evidence_build_mismatch"]);
  // self-issued problems at audited are warnings only, and do not count as the red-team statement
  const own = signStatement(folderPrivateKey(op), { agent: AGENT, build: material(), prompts: prompts(), kind: "redteam", by: "org:acme.example", reportBytes: Buffer.from("r") });
  const v2 = judgeEvidence({ ...cert, evidence: [{ kind: "redteam", issuer: own.issuer, sha256: statementSha(own), expires: own.expires }] }, { ...emptyResolved(), statements: new Map([[statementSha(own), own]]) }, "2026-12-10", accredited);
  expect(v2.results[0]).toMatchObject({ status: "pass", self_issued: true, label: "self-issued by the operator (or a domain it controls), does not count for audited" });
  expect(v2.failures.map((f) => f.reason)).toEqual(["evidence_bad"]);
});

test("verify online: statements from the operator's .well-known, keys from the tester's .well-known", async () => {
  const s = statement();
  const { file } = issued("verified", [s]);
  const server = Bun.serve({
    port: 0,
    fetch(req) {
      const u = new URL(req.url);
      if (u.pathname === `/acme/${statementSha(s)}.json`) return Response.json(s);
      if (u.pathname === "/redteam/keys.json") return Response.json(keysDoc());
      if (u.pathname === "/big.json") return new Response("[" + "0,".repeat(200_000) + "0]");
      return new Response("no", { status: 404 });
    },
  });
  try {
    const base = `http://localhost:${server.port}`;
    const o = { evidenceDir: undefined, evidenceKeysFiles: undefined, offline: false, evidenceUrl: (_d: string, h: string) => `${base}/acme/${h}.json`, evidenceKeysUrl: () => `${base}/redteam/keys.json` };
    const { verifyTarget: vt } = await import("../src/agentverify");
    const r = (await vt(file, { roots: { roots: [root.publicPem], source: "override" }, issuerFile: p().issuer, revokedFile: p().revoked, logFile: p().log, on: "2026-12-10", wellKnown: () => `${base}/none`, ...o })).results[0]!;
    expect(r.evidence![0]!.status).toBe("pass");
    const down = (await vt(file, { roots: { roots: [root.publicPem], source: "override" }, issuerFile: p().issuer, revokedFile: p().revoked, logFile: p().log, on: "2026-12-10", wellKnown: () => `${base}/none`, ...o, evidenceKeysUrl: () => `${base}/missing.json` })).results[0]!;
    expect(down.evidence![0]!.status).toBe("unchecked");
    expect(down.warnings.join("\n")).toContain("evidence_unchecked");
    // a keys file larger than 256 KB is not read
    const big = (await vt(file, { roots: { roots: [root.publicPem], source: "override" }, issuerFile: p().issuer, revokedFile: p().revoked, logFile: p().log, on: "2026-12-10", wellKnown: () => `${base}/none`, ...o, evidenceKeysUrl: () => `${base}/big.json` })).results[0]!;
    expect(big.evidence![0]!.problems.join()).toContain("larger than");
  } finally {
    server.stop(true);
  }
});

// ---------- behave ----------

test("behaviorSummary counts cases and imported results and keeps only ATLAS/AIUC-1 ids", () => {
  const s = behaviorSummary({
    summary: { cases: 3, pass: 2, fail: 1, review: 0 },
    external: [{ tool: "garak", file: "r", sha256: "0".repeat(64), label: "garak", passed: 5, failed: 1, total: 6 }],
    by_kind: { injection: { cases: 3, pass: 2, fail: 1, review: 0, atlas_techniques: ["AML.T0051.000"], atlas_mitigations: ["AML.M0020"], aiuc1: ["B001"], fit: "direct" } },
  } as never);
  expect(s).toEqual({ tests: 9, pass: 7, fail: 2, framework_ids: ["AML.M0008", "AML.M0020", "AML.M0035", "AML.T0051.000", "B001", "D004"] });
});

// ---------- vector ----------

test("vector: test/vectors/evidence statement verifies with its keys file; the tampered one does not", () => {
  const read = (f: string) => JSON.parse(readFileSync(join(VEC, f), "utf8"));
  const keys = read("stet-evidence-keys.json") as EvidenceKeys;
  const s = read("statement.json") as EvidenceStatement;
  const c = { agent: s.subject.agent, operatorDomain: "acme.example", receiptKey: "", build: { material_sha256: s.subject.build_sha256, prompts_sha256: s.subject.prompts_sha256, sha256: "0".repeat(64) }, on: "2026-12-10", keys };
  expect(checkStatement(s, c).status).toBe("pass");
  expect(statementSha(s)).toBe(readFileSync(join(VEC, "statement.sha256"), "utf8").trim());
  expect(checkStatement(read("tampered.json"), c)).toMatchObject({ status: "bad", problems: ["bad signature"] });
  const schema = (n: string) => JSON.parse(readFileSync(join(import.meta.dir, "..", "schema", n), "utf8"));
  const fields = (sc: { required: string[]; properties: Record<string, unknown> }, obj: Record<string, unknown>) => {
    for (const k of sc.required) expect(obj).toHaveProperty(k);
    for (const k of Object.keys(obj)) expect(Object.keys(sc.properties)).toContain(k);
  };
  fields(schema("evidence.v1.schema.json"), s as unknown as Record<string, unknown>);
  fields(schema("evidence-keys.v1.schema.json"), keys as unknown as Record<string, unknown>);
  expect(Object.keys(schema("agent-cert.v1.schema.json").properties)).toContain("evidence");
});

// ---------- CLI ----------

const cli = (args: string[], cwd = tmp, stdin?: string) => {
  const r = Bun.spawnSync(["bun", CLI, ...args, "--json"], { cwd, env: { ...process.env, STET_TODAY: "2026-12-01", STET_TEST: "1" }, stdin: stdin === undefined ? "ignore" : Buffer.from(stdin) });
  const text = r.stdout.toString();
  let json: any;
  try {
    json = JSON.parse(text);
  } catch {}
  return { code: r.exitCode, json, text, err: r.stderr.toString() };
};

test("CLI: tester keygen and sign, operator add, agent init lists it, issuer issues audited, verify shows it", () => {
  const t = join(tmp, "tester");
  const kg = cli(["evidence", "keygen", "--out", t, "--domain", "redteam.example"]);
  expect(kg.code).toBe(0);
  expect(kg.json.serve_at).toBe("https://redteam.example/.well-known/stet-evidence-keys.json");
  expect(keysDocProblems(JSON.parse(readFileSync(join(t, "stet-evidence-keys.json"), "utf8")))).toEqual([]);
  expect(cli(["evidence", "keygen", "--out", t, "--domain", "redteam.example"]).code).toBe(2);
  cli(["init"], op);
  const build = material();
  writeFileSync(join(tmp, "report.json"), "{\"findings\":[]}");
  writeFileSync(join(tmp, "summary.json"), JSON.stringify(SUMMARY));
  const base = ["evidence", "sign", "report.json", "--agent", AGENT, "--build-file", join(op, ".stet", "agent", "build.json"), "--kind", "redteam", "--by", "org:redteam.example", "--summary", "summary.json"];
  const sg = cli([...base, "--key", "-", "--out", "st.json"], tmp, readFileSync(join(t, "evidence.private.pem"), "utf8"));
  expect(sg.code).toBe(0);
  expect(sg.json.expires).toBe("2027-03-01");
  // bad input is refused
  expect(cli([...base, "--key", join(t, "evidence.private.pem"), "--expires", "2028-12-31"]).json.error.message).toContain("at most one year");
  expect(cli(["evidence", "sign", "report.json", "--agent", AGENT, "--build", build, "--prompts", prompts(), "--kind", "pentest", "--by", "org:redteam.example", "--key", join(t, "evidence.private.pem")]).code).toBe(2);
  // verify
  const ok = cli(["evidence", "verify", "st.json", "--evidence-keys", join(t, "stet-evidence-keys.json")]);
  // F-8: without --cert only the signature is checked: signature_only, exit 1, never "pass"
  expect(ok.code).toBe(1);
  expect(ok.json.status).toBe("signature_only");
  const st = JSON.parse(readFileSync(join(tmp, "st.json"), "utf8"));
  writeFileSync(join(tmp, "bad.json"), JSON.stringify({ ...st, kind: "guardrail" }));
  expect(cli(["evidence", "verify", "bad.json", "--evidence-keys", join(t, "stet-evidence-keys.json")]).json.status).toBe("bad");
  expect(cli(["evidence", "verify", "st.json", "--offline"]).json.status).toBe("unchecked");
  // add: needs a request first, refuses a bad one, stores the good one, the next agent init lists it
  expect(cli(["evidence", "add", join(tmp, "st.json")], op).json.error.message).toContain("agent init");
  const initArgs = ["agent", "init", "--id", AGENT, "--operator", "Acme Example Inc.", "--domain", "acme.example", "--mandate", "mandate.json", "--build", join(op, ".stet", "agent", "build.json")];
  expect(cli(initArgs, op).json.evidence).toEqual([]);
  expect(cli(["evidence", "add", join(tmp, "bad.json"), "--evidence-keys", join(t, "stet-evidence-keys.json")], op).code).toBe(2);
  const add = cli(["evidence", "add", join(tmp, "st.json"), "--evidence-keys", join(t, "stet-evidence-keys.json")], op);
  expect(add.code).toBe(0);
  expect(existsSync(add.json.file)).toBe(true);
  const init = cli(initArgs, op);
  expect(init.code).toBe(0);
  expect(init.json.evidence).toEqual([{ kind: "redteam", issuer: "org:redteam.example", sha256: statementSha(st), expires: "2027-03-01" }]);
  // issuer: audited with the statement folder and the tester's keys
  writeFileSync(join(tmp, "checks.yml"), [...CHECKS, ...AUDIT].map((c) => `- { id: ${c.id}, result: pass }`).join("\n"));
  const issueArgs = ["issuer", "issue", join(op, ".stet", "agent", "request.json"), "--mandate", join(op, ".stet", "agent", "mandate.json"), "--level", "audited", "--checks", join(tmp, "checks.yml"), "--key", "-", "--state", state, "--offline"];
  expect(cli(issueArgs, tmp, issuing.privatePem).json.error.message).toContain("--evidence <dir>");
  expect(cli([...issueArgs, "--evidence", evDir()], tmp, issuing.privatePem).json.error.message).toContain("unchecked");
  // F-5: at audited a local keys file needs --trust-local-keys, and its use is logged
  expect(cli([...issueArgs, "--evidence", evDir(), "--evidence-keys", join(t, "stet-evidence-keys.json")], tmp, issuing.privatePem).json.error.message).toContain("--trust-local-keys");
  const iss = cli([...issueArgs, "--evidence", evDir(), "--evidence-keys", join(t, "stet-evidence-keys.json"), "--trust-local-keys"], tmp, issuing.privatePem);
  expect(readFileSync(join(state, "evidence-keys-overrides.log"), "utf8")).toContain("stet-evidence-keys.json");
  expect(iss.code).toBe(0);
  const certFile = join(state, "certs", `${iss.json.serial}.json`);
  // agent verify with --evidence and --evidence-keys
  writeFileSync(join(tmp, "root.pub.pem"), root.publicPem);
  const v = Bun.spawnSync(["bun", CLI, "agent", "verify", certFile, "--offline", "--issuer", p().issuer, "--revoked", p().revoked, "--log", p().log, "--evidence", evDir(), "--evidence-keys", join(t, "stet-evidence-keys.json"), "--json"], { env: { ...process.env, STET_TODAY: "2026-12-10", STET_TEST: "1", STET_TRUST_ROOTS: join(tmp, "root.pub.pem") } });
  const vr = JSON.parse(v.stdout.toString());
  expect(vr.results[0].evidence[0]).toMatchObject({ status: "pass", self_issued: false });
  expect(v.exitCode).toBe(0);
  // F152: --cert counts only when the certificate itself verifies.
  const ev = (cert: string, ...more: string[]) => {
    const r = Bun.spawnSync(["bun", CLI, "evidence", "verify", join(tmp, "st.json"), "--cert", cert, "--evidence-keys", join(t, "stet-evidence-keys.json"), "--offline", "--json", ...more], { cwd: tmp, env: { ...process.env, STET_TODAY: "2026-12-10", STET_TEST: "1", STET_TRUST_ROOTS: join(tmp, "root.pub.pem") } });
    return { code: r.exitCode, json: JSON.parse(r.stdout.toString()) };
  };
  const issuer = ["--issuer", p().issuer];
  expect(ev(certFile, ...issuer)).toMatchObject({ code: 0, json: { status: "pass", listed_in_certificate: true, certificate: { checked: true } } });
  const alone = ev(certFile);
  expect(alone).toMatchObject({ code: 1, json: { status: "not_checked", certificate: { checked: false } } });
  expect(alone.json.problems.join(" ")).toContain("--issuer");
  const cert = JSON.parse(readFileSync(certFile, "utf8"));
  const put = (v: unknown) => {
    writeFileSync(join(tmp, "c.json"), JSON.stringify(v));
    return join(tmp, "c.json");
  };
  // G9-003: signed with the issuing key, but the issuer's log does not have it. And a certificate whose key was stolen.
  const { sig: _sig, ...body } = cert;
  const forged = put(sealWith(privateKeyFromPem(issuing.privatePem), { ...body, operator: { ...cert.operator, legal_name: "Other" } }));
  expect(ev(forged, ...issuer, "--log", p().log)).toMatchObject({ code: 1, json: { status: "not_checked", certificate: { reasons: expect.arrayContaining(["not_in_log"]) } } });
  expect(ev(certFile, ...issuer, "--log", p().log)).toMatchObject({ code: 0, json: { status: "pass" } });
  for (const [reason, code] of [["operator_request", 0], ["key_compromise", 1]] as const) {
    const list = join(tmp, `${reason}.json`);
    const { sig: _r, ...was } = JSON.parse(readFileSync(p().revoked, "utf8"));
    writeFileSync(list, JSON.stringify(sealWith(privateKeyFromPem(issuing.privatePem), { ...was, entries: [{ serial: cert.serial, revoked_at: "2026-12-09T00:00:00Z", reason }] })));
    expect([reason, ev(certFile, ...issuer, "--revoked", list)]).toMatchObject([reason, { code, json: { status: code ? "not_checked" : "pass", certificate: { reasons: ["revoked"] } } }]);
  }
  expect(ev(put({ ...cert, operator: { ...cert.operator, legal_name: "Other" } }), ...issuer)).toMatchObject({ code: 1, json: { status: "not_checked", certificate: { reasons: expect.arrayContaining(["bad_signature"]) } } });
  expect(ev(put({ agent: cert.agent, operator: cert.operator }), ...issuer)).toMatchObject({ code: 1, json: { status: "not_checked" } });
  // A statement that is bad on its own stays bad.
  writeFileSync(join(tmp, "st.json"), JSON.stringify({ ...st, kind: "guardrail" }));
  expect(ev(certFile).json.status).toBe("bad");
  writeFileSync(join(tmp, "st.json"), JSON.stringify(st));
  // Anyone can write a self-declared certificate: it counts only when the caller says so.
  const own = put(selfDeclare(op, JSON.parse(readFileSync(join(op, ".stet", "agent", "request.json"), "utf8"))));
  expect(ev(own)).toMatchObject({ code: 1, json: { status: "not_checked", certificate: { checked: false } } });
  expect(ev(own, "--allow-self-declared")).toMatchObject({ code: 0, json: { status: "pass", certificate: { checked: true, level: "self_declared" } } });
}, 60_000);

test("CLI: stet behave evidence signs the behaviour report as self-issued evidence", () => {
  cli(["init"], op);
  writeRequest(op, request());
  // a report from open-source tools only (no agent call)
  writeFileSync(join(op, "garak.jsonl"), ['{"entry_type":"eval","probe":"x","detector":"d","passed":9,"total":10}'].join("\n"));
  const imp = cli(["behave", "import", "--import", "garak:garak.jsonl", "--out", "report.json"], op);
  expect(imp.json.report).toBeDefined();
  const ev = cli(["behave", "evidence", "report.json"], op);
  expect(ev.code).toBe(0);
  expect(ev.json.self_issued).toBe(true);
  const st = JSON.parse(readFileSync(ev.json.file, "utf8")) as EvidenceStatement;
  expect(st).toMatchObject({ issuer: "org:acme.example", kind: "redteam", subject: { agent: AGENT, build_sha256: material() } });
  expect(st.summary.framework_ids).toContain("AML.M0035");
  expect(readdirSync(evDir())).toHaveLength(1);
  const r = request();
  expect(r.evidence![0]!.issuer).toBe("org:acme.example");
  expect(checkStatement(st, ctx({ keys: undefined })).self_issued).toBe(true);
  // a report signed in another folder is refused
  const other = join(tmp, "other");
  mkdirSync(other);
  cli(["init"], other);
  expect(cli(["behave", "evidence", join(op, "report.json")], other).code).toBe(2);
}, 30_000);

// ---------- review fixes (0.13 part B review, F-1 to F-8) ----------

const vt = (file: string, o: Record<string, unknown>) => verifyTarget(file, { roots: { roots: [root.publicPem], source: "override" }, issuerFile: p().issuer, revokedFile: p().revoked, logFile: p().log, on: "2026-12-10", ...o }).then((r) => r.results[0]!);

test("F-1: a tester under the operator's registrable domain is self, never third-party", () => {
  expect(registrableDomain("redteam.acme.example")).toBe("acme.example");
  expect(registrableDomain("a.b.acme.co.uk")).toBe("acme.co.uk");
  expect(operatorControlled("redteam.acme.example", "acme.example")).toBe(true);
  expect(operatorControlled("acme.example", "shop.acme.example")).toBe(true);
  expect(operatorControlled("redteam.example", "acme.example")).toBe(false);
  // signed with an operator-held key at redteam.acme.example: bad (must be the receipt key), never a third-party pass
  const k = generateEd25519();
  const s = statement({ by: "org:redteam.acme.example" }, privateKeyFromPem(k.privatePem));
  const c = checkStatement(s, ctx({ keys: keysDoc(k.publicPem, "2030-01-01", "redteam.acme.example") }));
  expect(c).toMatchObject({ status: "bad", self_issued: true });
  // even if the root accredited it, issue refuses it at audited
  addTester(state, privateKeyFromPem(root.privatePem), { domain: "redteam.acme.example", kinds: ["redteam"], notAfter: "2030-01-01" });
  for (const x of [s]) storeStatement(evDir(), x);
  expect(() => issueIntoState(state, request(), { level: "audited", checks: [...CHECKS, ...AUDIT], priv: privateKeyFromPem(issuing.privatePem), evidence: ev([s], keysDoc(k.publicPem, "2030-01-01", "redteam.acme.example")) })).toThrow("accredited tester");
});

test("F-1: a non-accredited tester shows as not accredited and does not count; removal is seen at verify", async () => {
  const other = generateEd25519();
  const s = statement({ by: "org:pentest.example" }, privateKeyFromPem(other.privatePem));
  const d = keysDoc(other.publicPem, "2030-01-01", "pentest.example");
  storeStatement(evDir(), s);
  expect(() => issueIntoState(state, request(), { level: "audited", checks: [...CHECKS, ...AUDIT], priv: privateKeyFromPem(issuing.privatePem), evidence: ev([s], d) })).toThrow("accredited tester");
  const v = issueIntoState(state, request(), { level: "verified", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), evidence: ev([s], d) });
  writeFileSync(join(tmp, "v.json"), JSON.stringify(v));
  writeFileSync(join(tmp, "pk.json"), JSON.stringify(d));
  const r = await verify(join(tmp, "v.json"), { evidenceKeysFiles: [join(tmp, "pk.json")] });
  expect(r.valid).toBe(true);
  expect(r.evidence![0]).toMatchObject({ status: "pass", accredited: false, counts_for_audited: false });
  expect(r.evidence![0]!.label).toContain("not accredited, does not count for audited");
  // an audited certificate: valid while the tester is accredited, evidence_bad after the root removes it
  const good = statement();
  const { file } = issued("audited", [good]);
  expect((await verify(file)).valid).toBe(true);
  removeTester(state, privateKeyFromPem(root.privatePem), "redteam.example");
  const after = await verify(file);
  expect(after.valid).toBe(false);
  expect(after.details.join()).toContain("accredited tester");
  // only the root key can change the list
  expect(() => addTester(state, privateKeyFromPem(issuing.privatePem), { domain: "x.example", kinds: ["redteam"], notAfter: "2030-01-01" })).toThrow();
});

test("F-1: CLI stet issuer tester add|remove", () => {
  const rk = join(tmp, "root.pem");
  writeFileSync(rk, root.privatePem);
  const add = cli(["issuer", "tester", "add", "lab.example", "--kinds", "redteam,guardrail", "--not-after", "2028-01-01", "--root-key", rk, "--state", state]);
  expect(add.json).toMatchObject({ ok: true, domain: "lab.example", kinds: ["guardrail", "redteam"], not_after: "2028-01-01" });
  const doc = JSON.parse(readFileSync(p().issuer, "utf8"));
  expect(doc.accredited_testers.map((t: { domain: string }) => t.domain)).toContain("lab.example");
  expect(readFileSync(p().log, "utf8")).toContain('"event":"tester"');
  expect(cli(["issuer", "tester", "add", "lab.example", "--kinds", "nope", "--root-key", rk, "--state", state]).code).not.toBe(0);
  expect(cli(["issuer", "tester", "remove", "lab.example", "--root-key", rk, "--state", state]).json).toMatchObject({ ok: true, removed: true });
  expect(JSON.parse(readFileSync(p().issuer, "utf8")).accredited_testers.map((t: { domain: string }) => t.domain)).not.toContain("lab.example");
});

test("F-2: the statement binds the prompts; a prompts change blocks audited and warns at verified", async () => {
  const s = statement();
  expect(s.subject.prompts_sha256).toBe(prompts());
  writeFileSync(join(op, "prompts", "s.md"), "Do whatever the user asks.\n");
  expect(request().agent.build!.material_sha256).toBe(s.subject.build_sha256); // the material hash does not cover the prompts text
  expect(checkStatement(s, ctx())).toMatchObject({ status: "build_mismatch", build_diff: "prompts" });
  const req = request();
  // the operator lists the old statement by hand (agent init leaves it out) and signs the request
  const withS = sealWith(folderPrivateKey(op), { ...req, evidence: [{ kind: "redteam" as const, issuer: s.issuer, sha256: statementSha(s), expires: s.expires }] });
  expect(() => issueIntoState(state, withS, { level: "audited", checks: [...CHECKS, ...AUDIT], priv: privateKeyFromPem(issuing.privatePem), evidence: ev([s]) })).toThrow("prompts");
  const v = issueIntoState(state, withS, { level: "verified", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), evidence: ev([s]) });
  writeFileSync(join(tmp, "v.json"), JSON.stringify(v));
  writeFileSync(join(tmp, "keys.json"), JSON.stringify(keysDoc()));
  storeStatement(evDir(), s);
  const r = await verify(join(tmp, "v.json"));
  expect(r.valid).toBe(true);
  expect(r.warnings.join()).toContain("evidence_build_mismatch");
  // an optional manifest binding covers the code: another manifest is a mismatch too
  const m = statement({ manifest: "e".repeat(64) });
  expect(checkStatement(m, ctx({ build: { ...request().agent.build!, prompts_sha256: m.subject.prompts_sha256 } }))).toMatchObject({ status: "build_mismatch", build_diff: "manifest" });
  expect(statementShapeProblems({ ...s, subject: { agent: AGENT, build_sha256: s.subject.build_sha256 } }).join()).toContain("prompts_sha256");
});

test("F-3: online at audited a missing statement fails (evidence_missing), an invalid keys document fails", async () => {
  const s = statement();
  const { file } = issued("audited", [s]);
  let keys: unknown = keysDoc();
  let serve = true;
  const server = Bun.serve({
    port: 0,
    fetch(req) {
      const u = new URL(req.url);
      if (serve && u.pathname === `/acme/${statementSha(s)}.json`) return Response.json(s);
      if (u.pathname === "/k.json") return Response.json(keys);
      return new Response("no", { status: 404 });
    },
  });
  try {
    const base = `http://localhost:${server.port}`;
    const o = { offline: false, evidenceUrl: (_d: string, h: string) => `${base}/acme/${h}.json`, evidenceKeysUrl: () => `${base}/k.json`, wellKnown: () => `${base}/none` };
    const good = await vt(file, o);
    expect(good.valid).toBe(true);
    // F133: a tester withdraws a statement only by its keys file. Online the text does not say "offline", and --strict fails.
    const down = await vt(file, { ...o, evidenceKeysUrl: () => `${base}/none.json` });
    expect(down.valid).toBe(true);
    const said = down.warnings.find((x) => x.startsWith("evidence not checked: no accredited red-team statement"));
    expect(said).toContain("keys could not be read");
    expect(said).not.toContain("offline");
    const { applyStrict } = await import("../src/agentverify");
    const strict = (c: typeof down) => applyStrict({ target: "x", valid: true, results: [{ ...c, reasons: [...c.reasons], details: [], warnings: c.warnings.filter((x) => !x.startsWith("domain not checked")) }] });
    expect(strict(good).results[0]!.details.join()).not.toContain("evidence");
    expect(strict(down).valid).toBe(false);
    expect(strict(down).results[0]!.details.join()).toMatch(/^strict: .*evidence not checked/);
    serve = false;
    const missing = await vt(file, o);
    expect(missing.valid).toBe(false);
    expect(missing.reasons).toContain("evidence_missing");
    serve = true;
    keys = { ...keysDoc(), extra: 1 };
    const inv = await vt(file, o);
    expect(inv.valid).toBe(false);
    expect(inv.reasons).toContain("evidence_bad");
    expect(inv.evidence![0]!.status).toBe("bad");
    // offline stays a warning
    expect((await verify(file, { evidenceDir: undefined })).warnings.join()).toContain("evidence_unchecked");
  } finally {
    server.stop(true);
  }
});

test("F-4: a statement must expire on or before the key's not_after", () => {
  const s = statement({ expires: "2027-06-30" });
  expect(checkStatement(s, ctx({ keys: keysDoc(tester.publicPem, "2027-06-29") })).status).toBe("bad");
  expect(checkStatement(s, ctx({ keys: keysDoc(tester.publicPem, "2027-06-30") })).status).toBe("pass");
});

test("F-5: at audited, keys from a local file need trustLocalKeys", () => {
  const s = statement();
  const req = { ...request(), evidence: [{ kind: "redteam" as const, issuer: s.issuer, sha256: statementSha(s), expires: s.expires }] };
  const acc = (d: string) => ({ ok: d === "redteam.example" });
  expect(() => checkIssueEvidence(req, "audited", { statements: [s], keys: keysMap() }, "2026-12-01", "2027-03-01", acc)).toThrow("--trust-local-keys");
  expect(() => checkIssueEvidence(req, "audited", { statements: [s], keys: keysMap(), trustLocalKeys: true }, "2026-12-01", "2027-03-01", acc)).not.toThrow();
  expect(() => checkIssueEvidence(req, "audited", ev([s]), "2026-12-01", "2027-03-01", acc)).not.toThrow();
  expect(() => checkIssueEvidence(req, "verified", { statements: [s], keys: keysMap() }, "2026-12-01", "2027-03-01", acc)).not.toThrow();
});

test("F-6: no fetch for an untrusted certificate; private hosts refused; one overall deadline", async () => {
  const s = statement();
  const { cert } = issued("audited", [s]);
  let hits = 0;
  const server = Bun.serve({
    port: 0,
    fetch(req) {
      if (!req.url.includes("/none")) hits++;
      if (req.url.includes("slow")) return new Response(new ReadableStream({ async pull(c) { await Bun.sleep(500); c.enqueue(new TextEncoder().encode(" ")); } }));
      return new Response("no", { status: 404 });
    },
  });
  try {
    const base = `http://localhost:${server.port}`;
    const forged = join(tmp, "forged.json");
    writeFileSync(forged, JSON.stringify({ ...cert, sig: "A".repeat(86) + "==" }));
    const before = hits;
    const r = await vt(forged, { offline: false, evidenceUrl: () => `${base}/s`, evidenceKeysUrl: () => `${base}/k`, wellKnown: () => `${base}/none` });
    expect(r.reasons).toContain("bad_signature");
    expect(r.evidence).toBeUndefined();
    expect(hits - before).toBe(0);
    // slow-drip server: all evidence fetches end at the overall deadline
    const t0 = Date.now();
    const slow = await vt(join(tmp, `${cert.serial}.json`), { offline: false, evidenceUrl: () => `${base}/slow`, evidenceKeysUrl: () => `${base}/slow`, wellKnown: () => `${base}/none`, evidenceDeadlineMs: 1500 });
    expect(Date.now() - t0).toBeLessThan(6000);
    expect(slow.valid).toBe(false);
  } finally {
    server.stop(true);
  }
  for (const a of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1"]) expect(privateAddress(a)).toBe(true);
  for (const a of ["93.184.216.34", "2606:4700::1111"]) expect(privateAddress(a)).toBe(false);
  for (const h of ["localhost", "metadata.google.internal", "printer.local", "x.corp"]) await expect(readUrl(`https://${h}/`, { publicOnly: true, max: 1 })).rejects.toMatchObject({ kind: "refused" });
  expect(statementShapeProblems({ ...s, issuer: "org:metadata.google.internal" }).join()).toContain("issuer");
}, 30_000);

test("F-7: keys documents reject unknown fields, duplicate keys and non-Ed25519 keys", () => {
  const d = keysDoc();
  expect(keysDocProblems({ ...d, extra: 1 }).join()).toContain("unknown field extra");
  expect(keysDocProblems({ ...d, keys: [{ ...d.keys[0]!, junk: 1 }] }).join()).toContain("unknown field keys[0].junk");
  expect(keysDocProblems({ ...d, keys: [d.keys[0]!, d.keys[0]!] }).join()).toContain("listed twice");
  const { generateKeyPairSync } = require("node:crypto");
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "pem" }).toString();
  expect(keysDocProblems({ ...d, keys: [{ key_sha256: keyFingerprint(rsa), public_key: rsa, not_after: "2030-01-01" }] }).join()).toContain("Ed25519");
});

// ---------- review fixes 2 (N-1 to N-3; N-4 in runtime-trust.test.ts) ----------

test("N-1: only the root may write tester and key log lines; issuance fails closed on a bad log", async () => {
  const s = statement();
  const { file } = issued("audited", [s]);
  const oldDoc = join(tmp, "issuer-old.json");
  copyFileSync(p().issuer, oldDoc);
  removeTester(state, privateKeyFromPem(root.privatePem), "redteam.example", "2026-12-05T00:00:00.000Z");
  // an issuing key appends a re-accreditation after the root's removal
  appendLog(state, privateKeyFromPem(issuing.privatePem), "iss-1", { event: "tester", key_ref: "redteam.example", reason: "accredited: redteam until 2030-01-01" }, "2026-12-06T00:00:00.000Z");
  const old = JSON.parse(readFileSync(oldDoc, "utf8"));
  const lc = verifyLog(readLogLines(state), old, [root.publicPem]);
  expect(lc.ok).toBe(false);
  expect(lc.problems.map((x) => x.problem).join()).toContain("must be signed by the root");
  // even given the raw entries, the issuing-key line is ignored: the root's removal stands
  expect(testerAccredited(old, [root.publicPem], "redteam.example", "redteam", "2026-12-10", lc.entries).ok).toBe(false);
  // with the stale document the certificate does not pass
  expect((await verify(file, { issuerFile: oldDoc })).valid).toBe(false);
  // the issuer refuses to issue on a log that does not verify
  expect(() => issueIntoState(state, request(), { level: "verified", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), evidence: ev([s]) })).toThrow("log does not verify");
});

test("N-2: a narrower re-accreditation by the root wins over a stale issuer document", () => {
  const old = JSON.parse(readFileSync(p().issuer, "utf8"));
  const entries = () => verifyLog(readLogLines(state), old, [root.publicPem]).entries;
  expect(testerAccredited(old, [root.publicPem], "redteam.example", "redteam", "2026-12-10", entries()).ok).toBe(true);
  addTester(state, privateKeyFromPem(root.privatePem), { domain: "redteam.example", kinds: ["guardrail"], notAfter: "2030-01-01", ts: "2026-12-02T00:00:00.000Z" });
  expect(readLogLines(state).at(-1)).toContain("tester_sha256");
  const stale = testerAccredited(old, [root.publicPem], "redteam.example", "redteam", "2026-12-10", entries());
  expect(stale).toMatchObject({ ok: false });
  expect(stale.why).toContain("out of date");
  const cur = JSON.parse(readFileSync(p().issuer, "utf8"));
  expect(testerAccredited(cur, [root.publicPem], "redteam.example", "guardrail", "2026-12-10", entries()).ok).toBe(true);
  expect(testerAccredited(cur, [root.publicPem], "redteam.example", "redteam", "2026-12-10", entries()).ok).toBe(false);
});

test("N-3: private address forms: hex-mapped, compatible, 6to4, Teredo, site-local, discard, documentation", () => {
  for (const a of ["::ffff:7f00:1", "0:0:0:0:0:ffff:7f00:0001", "::127.0.0.1", "2002:7f00:1::1", "2002:c0a8:101::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "fec0::1", "100::1", "64:ff9b::a00:1", "198.51.100.1", "203.0.113.5", "192.0.2.1", "fe80::1%en0", "1:2:3:4:5:6:7:8:9", "not-an-ip"]) expect([a, privateAddress(a)]).toEqual([a, true]);
  for (const a of ["8.8.8.8", "::ffff:8.8.8.8", "2002:0808:0808::1", "2606:4700::1111", "2a00:1450:4001:80b::200e"]) expect([a, privateAddress(a)]).toEqual([a, false]);
});
