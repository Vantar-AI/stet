import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certShapeProblems, issueCert, issueIntoState, selfDeclare, verifyCert, verifyRequest, type AgentCert, type AgentRequest } from "./helpers/agentcert";
import { delegate, loadIssuer, readLogLines, revokeKey, statePaths, verifyLog, type IssuerDoc, type RevocationList } from "../src/issuer";
import { generateEd25519, keyFingerprint, privateKeyFromPem, samePublicKey, signWith, verifyWith } from "../src/keys";
import { loadPrivateKey } from "../src/loadkey";
import { trustRoots, PINNED_ROOTS } from "../src/trust";
import { generateKeyPairSync } from "node:crypto";

const VEC = join(import.meta.dir, "vectors", "agent-cert");
const ON = "2026-12-10";
const vec = <T = AgentCert>(f: string): T => JSON.parse(readFileSync(join(VEC, f), "utf8")) as T;
const text = (f: string) => readFileSync(join(VEC, f), "utf8");
const lines = (f: string) => text(f).split("\n").filter(Boolean);
const ROOT = text("root.pub.pem");
const issuer = () => vec<IssuerDoc>("issuer.json");
const revoked = () => vec<RevocationList>("revoked-list.json");
const domainSerials = () => vec<{ agents: { serial: string }[] }>("stet-agent.json").agents.map((a) => a.serial);
const full = (cert: AgentCert, extra: Partial<Parameters<typeof verifyCert>[1]> = {}) =>
  verifyCert(cert, { roots: [ROOT], issuer: issuer(), revoked: revoked(), log: lines("log.jsonl"), domainSerials: domainSerials(), on: ON, ...extra });

let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-agent-"));
  process.env.STET_TODAY = "2026-12-01";
  delete process.env.STET_TRUST_ROOTS;
  delete process.env.STET_MANDATE;
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_TRUST_ROOTS;
});

const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));

function operator(dir: string): AgentRequest {
  const mandate = join(dir, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.example/bot", actions: ["answer_questions"], signed_by: "person:jane@acme.example" }));
  return buildRequest(dir, { id: "agent:acme.example/bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile: mandate });
}

test("keys: canonical sign and verify, Ed25519 only, fingerprints ignore PEM formatting", () => {
  const k = generateEd25519();
  const priv = privateKeyFromPem(k.privatePem);
  const sig = signWith(priv, { b: 2, a: 1, skip: undefined });
  expect(verifyWith(k.publicPem, { a: 1, b: 2 }, sig)).toBe(true);
  expect(verifyWith(k.publicPem, { a: 1, b: 3 }, sig)).toBe(false);
  expect(verifyWith("not a key", { a: 1 }, sig)).toBe(false);
  expect(samePublicKey(k.publicPem, k.publicPem.replace(/\n/g, "\r\n"))).toBe(true);
  expect(keyFingerprint(k.publicPem)).toMatch(/^[0-9a-f]{64}$/);
  const rsa = generateKeyPairSync("rsa", { modulusLength: 1024 }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  expect(() => privateKeyFromPem(rsa)).toThrow(/Ed25519/);
  const f = join(tmp, "k.pem");
  writeFileSync(f, k.privatePem);
  expect(samePublicKey(generateEd25519().publicPem, k.publicPem)).toBe(false);
  expect(loadPrivateKey(f).asymmetricKeyType).toBe("ed25519");
});

test("trust: the real Stet root is pinned, a test-root certificate fails against it; STET_TRUST_ROOTS replaces the pinned roots and is reported", () => {
  expect(PINNED_ROOTS.length).toBe(1);
  expect(keyFingerprint(PINNED_ROOTS[0]!)).toBe("21bf1a96d5f80b24dd8f026c29887969024863c3bf95d62aff8215885db6ca9f");
  expect(trustRoots(undefined)).toEqual({ roots: [...PINNED_ROOTS], source: "pinned" });
  const r = verifyCert(vec("valid.json"), { ...trustRoots(undefined), issuer: issuer(), on: ON });
  expect(r.valid).toBe(false);
  expect(r.reasons).toContain("untrusted_issuer");
  const t = trustRoots(join(VEC, "root.pub.pem"));
  expect(t.source).toBe("override");
  const ok = verifyCert(vec("valid.json"), { roots: t.roots, rootsSource: t.source, issuer: issuer(), revoked: revoked(), log: lines("log.jsonl"), domainSerials: domainSerials(), on: ON });
  expect(ok.valid).toBe(true);
  expect(ok.warnings.join(" ")).toContain("STET_TRUST_ROOTS");
  expect(() => trustRoots("/no/such/root.pem")).toThrow();
});

test("valid certificate verifies against the test root", () => {
  const r = full(vec("valid.json"));
  expect(r).toMatchObject({ valid: true, status: "certified", label: "Stet Certified Agent: Verified", level: "verified", agent: "agent:acme.example/support-bot", reasons: [], warnings: ["mandate not signed: signed_by person:jane@acme.example is a name only (stet mandate sign, since 0.20)", "status_stale: the revocation list names no next_update: its age is not known, a newer revocation may be missing"] }); // the vectors predate signed mandates
  expect(r.mandate?.limits?.[0]?.max_per_action).toBe("250.00");
  expect(verifyRequest(vec<AgentRequest>("request.json"))).toBe(true);
  expect(certShapeProblems(vec("valid.json"))).toEqual([]);
});

test("one changed field gives bad_signature", () => {
  const r = full(vec("tampered.json"));
  expect(r.valid).toBe(false);
  expect(r.reasons).toContain("bad_signature");
  expect(r.label).toBeNull();
});

test("a key that does not chain to a pinned root gives untrusted_issuer", () => {
  expect(full(vec("wrong-root.json")).reasons).toContain("untrusted_issuer");
  expect(full(vec("valid.json"), { roots: [text("wrong-root.pub.pem")] }).reasons).toContain("untrusted_issuer");
  expect(full(vec("valid.json"), { issuer: undefined }).reasons).toContain("untrusted_issuer");
});

test("an issuing key outside its validity on the issue date gives untrusted_issuer", () => {
  const root = generateEd25519();
  const k = generateEd25519();
  const state = join(tmp, "state");
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: k.publicPem, role: "issuing", keyId: "short-1", validFrom: "2026-12-01", validUntil: "2026-12-31" });
  const keyDoc = loadIssuer(state).keys[0]!;
  const req = operator(join(tmp));
  // issueIntoState refuses a date outside the key's window ...
  expect(() => issueIntoState(state, req, { level: "verified", checks: CHECKS, priv: privateKeyFromPem(k.privatePem), issued: "2027-01-05T00:00:00Z" })).toThrow(/cannot issue/);
  // ... and verify catches it when a lower layer signs one anyway.
  const cert = issueCert(req, { level: "verified", checks: CHECKS, priv: privateKeyFromPem(k.privatePem), keyDoc, issuerName: "t", serial: "sac_2027_000001", issued: "2027-01-05T00:00:00Z" });
  const r = verifyCert(cert, { roots: [root.publicPem], issuer: loadIssuer(state), on: "2027-01-06" });
  expect(r.reasons).toEqual(["untrusted_issuer"]);
});

test("auditor sub-key verifies; after the root revokes it, untrusted_issuer", () => {
  const root = generateEd25519();
  const aud = generateEd25519();
  const state = join(tmp, "state");
  const rootKey = privateKeyFromPem(root.privatePem);
  delegate(state, rootKey, { publicPem: aud.publicPem, role: "auditor", keyId: "firm-1", validUntil: "2027-12-31", auditor: "auditor:test-firm" });
  const cert = issueIntoState(state, operator(tmp), { level: "verified", checks: CHECKS, priv: privateKeyFromPem(aud.privatePem), license: "lic-001" });
  expect(cert.auditor).toEqual({ id: "auditor:test-firm", license: "lic-001" });
  const opts = () => ({ roots: [root.publicPem], issuer: loadIssuer(state), log: readLogLines(state), domainSerials: [cert.serial], on: ON });
  expect(verifyCert(cert, opts())).toMatchObject({ valid: true, reasons: [] });
  // claiming another auditor with this key fails
  const other = issueCert(operator(tmp), { level: "verified", checks: CHECKS, priv: privateKeyFromPem(aud.privatePem), keyDoc: { ...loadIssuer(state).keys[0]!, auditor: "auditor:someone-else" }, issuerName: "t", serial: "sac_2026_000077" });
  expect(verifyCert(other, opts()).reasons).toContain("untrusted_issuer");
  revokeKey(state, rootKey, "firm-1", "license_end");
  expect(verifyCert(cert, opts()).reasons).toContain("untrusted_issuer");
});

test("after expires gives expired", () => {
  expect(full(vec("expired.json")).reasons).toEqual(["expired", "domain_mismatch"]);
  expect(full(vec("valid.json"), { on: "2027-03-02" }).reasons).toEqual(["expired"]);
  expect(full(vec("valid.json"), { on: "2027-03-01" }).valid).toBe(true); // last valid day
});

test("serial in revoked.json gives revoked; a tampered revoked.json is rejected", () => {
  expect(full(vec("revoked.json"), { domainSerials: undefined }).reasons).toEqual(["revoked"]);
  const t = revoked();
  t.entries = [];
  const r = full(vec("revoked.json"), { revoked: t, domainSerials: undefined });
  expect(r.valid).toBe(false);
  expect(r.reasons).toEqual(["bad_revocation_list", "revoked"]); // the log still has the revoke entry
  const offline = full(vec("valid.json"), { revoked: undefined });
  expect(offline.valid).toBe(true);
  expect(offline.warnings).toContain("revocation not checked");
});

test("serial missing from the log, or a broken log chain, gives not_in_log", () => {
  const log = lines("log.jsonl");
  expect(full(vec("valid.json"), { log: log.filter((l) => !l.includes('"sac_2026_000001"')) }).reasons).toEqual(["not_in_log"]);
  expect(full(vec("valid.json"), { log: log.slice(1) }).reasons).toEqual(["not_in_log"]);
  expect(verifyLog(log, issuer(), [ROOT]).ok).toBe(true);
  expect(verifyLog(log.slice(1), issuer(), [ROOT]).problems.map((p) => p.problem)).toContain("broken_chain");
  const edited = [...log];
  edited[1] = edited[1]!.replace('"event":"issue"', '"event":"renew"');
  expect(verifyLog(edited, issuer(), [ROOT]).ok).toBe(false);
});

test("self-declared: format valid, level self_declared, the mark is never shown", () => {
  const req = operator(tmp);
  const cert = selfDeclare(tmp, req);
  const r = verifyCert(cert, { roots: [ROOT], on: "2026-12-02" });
  expect(r).toMatchObject({ valid: false, status: "self_declared", level: "self_declared", label: "Self-declared, not checked by Stet", reasons: ["self_declared"] });
  expect(JSON.stringify(r)).not.toContain("Stet Certified");
  const forged = { ...cert, operator: { ...cert.operator, legal_name: "Someone Else" } };
  expect(verifyCert(forged, { roots: [ROOT], on: "2026-12-02" })).toMatchObject({ status: "invalid", reasons: ["bad_signature", "self_declared"] });
  // a self-declared certificate cannot pretend to be verified
  const promoted = { ...cert, level: "verified" as const };
  expect(verifyCert(promoted, { roots: [ROOT], on: "2026-12-02" }).valid).toBe(false);
});

test("--receipts: receipts signed with receipt_key pass; receipts from another key fail", () => {
  expect(full(vec("valid.json"), { receipts: lines("receipts.jsonl") })).toMatchObject({ valid: true, receipts: { ok: true, count: 2, problems: [] } });
  const bad = full(vec("valid.json"), { receipts: lines("receipts-other-key.jsonl") });
  expect(bad.reasons).toEqual(["bad_receipts"]);
  expect(bad.receipts?.problems.map((p) => p.problem)).toContain("bad_signature");
});

test("domain proof: a stet-agent.json without the serial gives domain_mismatch", () => {
  expect(full(vec("valid.json"), { domainSerials: ["sac_2026_000042"] }).reasons).toEqual(["domain_mismatch"]);
  expect(full(vec("valid.json"), { domainSerials: undefined }).warnings).toContain("domain not checked");
});

test("issue refuses a bad request signature, failed checks and missing checks; never signs with the root", () => {
  const root = generateEd25519();
  const k = generateEd25519();
  const state = join(tmp, "state");
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: k.publicPem, role: "issuing", keyId: "t-1", validUntil: "2027-12-31" });
  const req = operator(tmp);
  const priv = privateKeyFromPem(k.privatePem);
  expect(() => issueIntoState(state, { ...req, operator: { ...req.operator, legal_name: "Other" } }, { level: "verified", checks: CHECKS, priv })).toThrow(/request signature/);
  expect(() => issueIntoState(state, req, { level: "verified", checks: [...CHECKS.slice(1), { id: "entity", result: "fail" }], priv })).toThrow(/did not pass/);
  expect(() => issueIntoState(state, req, { level: "verified", checks: CHECKS.slice(1), priv })).toThrow(/missing checks/);
  expect(() => issueIntoState(state, req, { level: "audited", checks: CHECKS, priv })).toThrow(/receipts_review/);
  expect(() => issueIntoState(state, req, { level: "verified", checks: CHECKS, priv: privateKeyFromPem(root.privatePem) })).toThrow(/root key/);
  const cert = issueIntoState(state, req, { level: "verified", checks: CHECKS, priv });
  expect(cert.serial).toBe("sac_2026_000001");
  expect(cert.checks.find((c) => c.id === "key_possession")?.result).toBe("pass");
  expect(issueIntoState(state, req, { level: "verified", checks: CHECKS, priv }).serial).toBe("sac_2026_000002");
  expect(JSON.parse(readFileSync(statePaths(state).revoked, "utf8")).entries).toEqual([]);
});

test("request: agent id must match the operator domain and be path-safe", () => {
  const m = join(tmp, "m.json");
  writeFileSync(m, "{}");
  const base = { operator: "Acme", domain: "acme.example", mandateFile: m };
  expect(() => buildRequest(tmp, { ...base, id: "agent:evil.example/bot" })).toThrow(/must equal --domain/);
  expect(() => buildRequest(tmp, { ...base, id: "agent:acme.example/../x" })).toThrow(/agent:<domain>\/<name>/);
  expect(buildRequest(tmp, { ...base, id: "agent:acme.example/bot" }).mandate.format).toBe("other");
});

test("vectors match the JSON schemas' field lists", () => {
  const schema = (n: string) => JSON.parse(readFileSync(join(import.meta.dir, "..", "schema", n), "utf8"));
  const fields = (s: { required: string[]; properties: Record<string, unknown> }, obj: Record<string, unknown>) => {
    for (const k of s.required) expect(obj).toHaveProperty(k);
    for (const k of Object.keys(obj)) expect(Object.keys(s.properties)).toContain(k);
  };
  fields(schema("agent-cert.v1.schema.json"), vec("valid.json") as unknown as Record<string, unknown>);
  for (const l of lines("log.jsonl")) fields(schema("log-entry.v1.schema.json"), JSON.parse(l));
  fields(schema("issuer.v1.schema.json"), vec("issuer.json") as unknown as Record<string, unknown>);
  fields(schema("mandate.v1.schema.json"), vec("mandate.json") as unknown as Record<string, unknown>);
});

// Build fingerprint vectors (0.12): one certificate with agent.build, receipts for each verify row.
test("vectors: build-valid certificate passes the full check and each receipts file gives its row", () => {
  const c = vec("build-valid.json");
  expect(c.agent.build?.proof).toBe("declared");
  expect(certShapeProblems(c)).toEqual([]);
  const ds = [...domainSerials(), c.serial];
  const v = (file: string) => full(c, { receipts: lines(file), domainSerials: ds });
  expect(v("build-same.jsonl").valid).toBe(true);
  expect(v("build-same.jsonl").retest_due).toBeUndefined();
  const changed = v("build-changed.jsonl");
  expect(changed.valid).toBe(false);
  expect(changed.reasons).toEqual(["build_changed"]);
  const retest = v("build-retest.jsonl");
  expect(retest.valid).toBe(true);
  expect(retest.retest_due).toBe(true);
  const unrep = v("build-unreported.jsonl");
  expect(unrep.valid).toBe(true);
  expect(unrep.warnings.join(" ")).toContain("build_unreported");
  expect(v("build-error.jsonl").reasons).toEqual(["build_changed"]);
  // forging the build hash in a receipt breaks its signature
  const forged = lines("build-changed.jsonl").map((l) => l.replace(/"build_material_sha256":"[0-9a-f]{64}"/, `"build_material_sha256":"${c.agent.build!.material_sha256}"`));
  expect(full(c, { receipts: forged, domainSerials: ds }).reasons).toContain("bad_receipts");
});
