import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, issueIntoState, renewIntoState, verifyCert, type AgentRequest } from "./helpers/agentcert";
import { buildManifest, writeManifest, type BuildInput } from "../src/build";
import { addTester, delegate, loadIssuer, readLogLines, revokeCert } from "../src/issuer";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
import { buildRegistry, verifyRegistry } from "../src/registry";
import { addKey, signStatement, storeStatement, type EvidenceKeys, type EvidenceStatement } from "../src/evidence";

const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
const AUDIT = ["receipts_review", "limits_sandbox", "facts_strict", "behavior_facts"].map((id) => ({ id, result: "pass" as const }));
let tmp: string, op: string, state: string, root: ReturnType<typeof generateEd25519>, key: ReturnType<typeof generateEd25519>;
const priv = () => privateKeyFromPem(key.privatePem);

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-renew-"));
  process.env.STET_TEST = "1";
  op = join(tmp, "op");
  state = join(tmp, "state");
  mkdirSync(join(op, "prompts"), { recursive: true });
  writeFileSync(join(op, "prompts", "s.md"), "Answer refunds.\n");
  writeFileSync(join(op, "mandate.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.com/bot", actions: ["answer"], signed_by: "person:a@acme.com" }));
  root = generateEd25519();
  key = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: key.publicPem, role: "issuing", keyId: "iss-1", validFrom: "2026-01-01", validUntil: "2027-12-31", ts: "2026-11-01T00:00:00.000Z" });
  addTester(state, privateKeyFromPem(root.privatePem), { domain: "redteam.example", kinds: ["redteam"], notAfter: "2030-01-01", ts: "2026-11-01T00:00:00.000Z" });
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

const input = (o: Partial<BuildInput> = {}): BuildInput => ({ model: { provider: "anthropic", id: "claude-sonnet-5-5-20261001" }, prompts: ["prompts/s.md"], tools: [{ name: "refund", version: "1.0.0" }], code: { commit: "a".repeat(40) }, ...o });
const RI = () => ({ id: "agent:acme.com/bot", operator: "Acme", domain: "acme.com", mandateFile: join(op, "mandate.json") });
function req(o: Partial<BuildInput> = {}): AgentRequest {
  const sha = buildRequest(op, RI()).mandate.sha256;
  const f = writeManifest(op, buildManifest(op, input(o), sha), join(tmp, `b-${Math.random()}.json`));
  return buildRequest(op, { ...RI(), buildFile: f });
}

// Audited needs a tester's red-team statement for the request's build (EVIDENCE.md, since 0.13).
const tester = generateEd25519();
const statements: EvidenceStatement[] = [];
const testerKeys = (): Map<string, EvidenceKeys> => new Map([["redteam.example", addKey(undefined, "redteam.example", tester.publicPem, "2030-01-01")]]);
const ev = () => ({ statements: [...statements], keys: testerKeys(), keysSource: new Map([["redteam.example", "online" as const]]) });
function redteam(o: Partial<BuildInput> = {}): AgentRequest {
  const b = req(o).agent.build!;
  const st = signStatement(privateKeyFromPem(tester.privatePem), { agent: "agent:acme.com/bot", build: b.material_sha256, prompts: b.prompts_sha256, kind: "redteam", by: "org:redteam.example", reportBytes: Buffer.from("report"), expires: "2027-12-01", summary: { tests: 10, pass: 10, fail: 0, framework_ids: ["AML.T0051.000"] } });
  statements.push(st);
  storeStatement(join(op, ".stet", "agent", "evidence"), st);
  return req(o);
}

test("minor build change: same expiry, needs behavior_retest, old one superseded in verify and registry", () => {
  const old = issueIntoState(state, req(), { level: "verified", checks: CHECKS, priv: priv(), issued: "2026-12-01T10:00:00.000Z" });
  const next = req({ code: { commit: "b".repeat(40) } });
  expect(() => renewIntoState(state, old.serial, next, { reason: "build_change", checks: [], priv: priv(), issued: "2026-12-05T10:00:00.000Z" })).toThrow("behavior_retest");
  const { cert, change } = renewIntoState(state, old.serial, next, { reason: "build_change", checks: [{ id: "behavior_retest", result: "pass" }], priv: priv(), issued: "2026-12-05T10:00:00.000Z" });
  expect(change).toBe("minor");
  expect(cert.expires).toBe(old.expires);
  const log = readLogLines(state);
  expect(JSON.parse(log[log.length - 1]!)).toMatchObject({ event: "renew", renews: old.serial, reason: "build_change", serial: cert.serial });
  const opts = { roots: [root.publicPem], issuer: loadIssuer(state), log, on: "2026-12-06" };
  expect(verifyCert(old, opts).reasons).toContain("superseded");
  expect(verifyCert(cert, opts).reasons).not.toContain("superseded");
  // renewing the old one twice is refused
  expect(() => renewIntoState(state, old.serial, req({ code: { commit: "c".repeat(40) } }), { reason: "build_change", checks: [{ id: "behavior_retest", result: "pass" }], priv: priv(), issued: "2026-12-06T10:00:00.000Z" })).toThrow("renewed already");
});

test("material change needs all checks and gets a full term; audited also needs build_review", async () => {
  const old = issueIntoState(state, req(), { level: "verified", checks: CHECKS, priv: priv(), issued: "2026-12-01T10:00:00.000Z" });
  const swapped = req({ model: { provider: "anthropic", id: "claude-opus-5-5-20261001" } });
  expect(() => renewIntoState(state, old.serial, swapped, { reason: "build_change", checks: [{ id: "behavior_retest", result: "pass" }], priv: priv() })).toThrow("missing checks");
  const { cert, change } = renewIntoState(state, old.serial, swapped, { reason: "build_change", checks: CHECKS, priv: priv(), issued: "2026-12-05T10:00:00.000Z" });
  expect(change).toBe("material");
  expect(cert.expires).toBe("2027-03-05");
  const out = join(tmp, "reg");
  buildRegistry(state, out, { on: "2026-12-06", url: "https://r.test" });
  const r = await verifyRegistry(out, { roots: [root.publicPem], on: "2026-12-06" });
  expect(r.problems).toEqual([]);
  expect(r.agents.find((a) => a.serial === old.serial)?.status).toBe("superseded");
  expect(r.agents.find((a) => a.serial === cert.serial)?.status).toBe("active");
  expect(JSON.parse(require("node:fs").readFileSync(join(out, "v1", "index.json"), "utf8")).agents["agent:acme.com/bot"]).toBe(cert.serial);
  // audited
  const a = issueIntoState(state, redteam(), { level: "audited", checks: [...CHECKS, ...AUDIT], priv: priv(), evidence: ev() });
  const aNext = req({ tools: [{ name: "refund", version: "1.1.0" }] });
  expect(() => renewIntoState(state, a.serial, aNext, { reason: "build_change", checks: [...CHECKS, ...AUDIT], priv: priv() })).toThrow("build_review");
  // at audited a prompt change is material, too
  writeFileSync(join(op, "prompts", "s.md"), "Answer refunds kindly.\n");
  // the old red-team statement covers the old prompts: at audited the tester signs the new build (review F-2)
  expect(() => renewIntoState(state, a.serial, req(), { reason: "build_change", checks: [...CHECKS, ...AUDIT, { id: "build_review", result: "pass" }], priv: priv(), evidence: ev() })).toThrow("accredited tester");
  expect(renewIntoState(state, a.serial, redteam(), { reason: "build_change", checks: [...CHECKS, ...AUDIT, { id: "build_review", result: "pass" }], priv: priv(), evidence: ev() }).change).toBe("material");
});

test("renew refuses another agent, another key, a revoked or unchanged certificate", () => {
  const old = issueIntoState(state, req(), { level: "verified", checks: CHECKS, priv: priv(), issued: "2026-12-01T10:00:00.000Z" });
  expect(() => renewIntoState(state, old.serial, req(), { reason: "build_change", checks: CHECKS, priv: priv() })).toThrow("same build");
  expect(() => renewIntoState(state, old.serial, req(), { reason: "bogus" as never, checks: CHECKS, priv: priv() })).toThrow("--reason");
  const other = join(tmp, "other");
  mkdirSync(other);
  const otherReq = buildRequest(other, RI());
  expect(() => renewIntoState(state, old.serial, otherReq, { reason: "scheduled", checks: CHECKS, priv: priv() })).toThrow("receipt key changed");
  revokeCert(state, priv(), old.serial, "operator_request");
  expect(() => renewIntoState(state, old.serial, req({ code: { commit: "b".repeat(40) } }), { reason: "scheduled", checks: CHECKS, priv: priv() })).toThrow("revoked");
});

test("a renew line signed by an auditor key cannot supersede another key's certificate", () => {
  const aud = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: aud.publicPem, role: "auditor", keyId: "aud-1", validUntil: "2027-12-31", auditor: "auditor:firm" });
  const old = issueIntoState(state, req(), { level: "verified", checks: CHECKS, priv: priv() });
  expect(() => renewIntoState(state, old.serial, req({ code: { commit: "b".repeat(40) } }), { reason: "build_change", checks: [{ id: "behavior_retest", result: "pass" }], priv: privateKeyFromPem(aud.privatePem) })).toThrow("only an issuing key");
});

test("G-003: a minor renewal that also changes the mandate needs all checks", () => {
  const { sealWith } = require("../src/keys");
  const { folderPrivateKey } = require("../src/receipts");
  const old = issueIntoState(state, req(), { level: "verified", checks: CHECKS, priv: priv(), issued: "2026-12-01T10:00:00.000Z" });
  writeFileSync(join(op, "mandate.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.com/bot", actions: ["answer", "pay"], limits: [{ action: "pay", max_per_action: "1000000.00", currency: "USD" }], signed_by: "person:a@acme.com" }));
  const fresh = buildRequest(op, RI());
  const { sig: _s, ...body } = fresh;
  // the operator keeps the old material hash by hand and changes only build.sha256
  const forged = sealWith(folderPrivateKey(op), { ...body, agent: { ...body.agent, build: { ...old.agent.build!, sha256: "f".repeat(64) } } });
  expect(() => renewIntoState(state, old.serial, forged, { reason: "build_change", checks: [{ id: "behavior_retest", result: "pass" }], priv: priv(), issued: "2026-12-05T10:00:00.000Z" })).toThrow("missing checks");
  expect(renewIntoState(state, old.serial, forged, { reason: "build_change", checks: CHECKS, priv: priv(), issued: "2026-12-05T10:00:00.000Z" }).change).toBe("material");
});

test("G-010: scheduled with a material change at audited needs build_review; a revoke in the log blocks renew", () => {
  const a = issueIntoState(state, redteam(), { level: "audited", checks: [...CHECKS, ...AUDIT], priv: priv(), evidence: ev() });
  const next = req({ tools: [{ name: "refund", version: "2.0.0" }] });
  expect(() => renewIntoState(state, a.serial, next, { reason: "scheduled", checks: [...CHECKS, ...AUDIT], priv: priv() })).toThrow("build_review");
  const { appendLog } = require("../src/issuer");
  appendLog(state, priv(), "iss-1", { event: "revoke", serial: a.serial, reason: "operator_request" });
  expect(() => renewIntoState(state, a.serial, next, { reason: "scheduled", checks: [...CHECKS, ...AUDIT, { id: "build_review", result: "pass" }], priv: priv() })).toThrow("revoked");
});
