// The certificate carries the mandate signature (plan-signed-mandate.md B2). Vectors: test/vectors/mandate-sig
// (scripts/make-mandate-sig-vectors.ts, a TEST root).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certShapeProblems, issueIntoState, mandateSignatureProblem, parseChecks, renewIntoState, selfDeclare, verifyCert, type AgentCert, type AgentRequest, type Check } from "./helpers/agentcert";
import { delegate } from "../src/issuer";
import type { IssuerDoc, RevocationList } from "../src/issuer";
import { generateEd25519, keyFingerprint, privateKeyFromPem, sealWith } from "../src/keys";
import { signMandate } from "../src/mandatesig";
import { addPerson, leavePerson, planLeave } from "../src/people";
import { folderPrivateKey, writeReceipt } from "../src/receipts";

const VEC = join(import.meta.dir, "vectors", "mandate-sig");
const text = (f: string) => readFileSync(join(VEC, f), "utf8");
const vec = <T = AgentCert>(f: string): T => JSON.parse(text(f)) as T;
const verify = (cert: AgentCert) =>
  verifyCert(cert, { roots: [text("root.pub.pem")], issuer: vec<IssuerDoc>("issuer.json"), revoked: vec<RevocationList>("revoked-list.json"), log: text("log.jsonl").split("\n").filter(Boolean), domainSerials: [vec("signed.json").serial], on: "2026-12-10" });

let tmp: string;
const prevState = process.env.STET_STATE_DIR;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-cms-"));
  process.env.STET_STATE_DIR = join(tmp, "state");
  process.env.STET_TODAY = "2026-12-01";
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  if (prevState === undefined) delete process.env.STET_STATE_DIR;
  else process.env.STET_STATE_DIR = prevState;
});

test("a certificate with a signed mandate is valid and names the signer and key", () => {
  const r = verify(vec("signed.json"));
  expect(r.valid).toBe(true);
  expect(r.reasons).toEqual([]);
  expect(r.mandate_signature).toEqual({ signed_by: "person:jane@acme.example", signed_at: "2026-11-30T08:00:00Z", key_sha256: keyFingerprint(text("person.pub.pem")), key_confirmed: true });
  expect(r.warnings.join(" ")).not.toContain("mandate not signed");
  // The signature in the certificate is the same one stet mandate sign wrote next to the mandate file.
  expect(vec<any>("mandate.json.sig.json").sig).toBe(vec("signed.json").mandate.signature!.sig);
});

test("a correctly issued certificate whose mandate signature does not hold is not valid", () => {
  const r = verify(vec("bad-mandate-sig.json"));
  expect(r.valid).toBe(false);
  // The issuer key signed it (no bad_signature); the log holds the hash of the real certificate, so not_in_log too.
  expect(r.reasons).toEqual(["mandate_bad_signature", "not_in_log"]);
  expect(r.mandate_signature).toBeUndefined();
});

test("changing the mandate signature in a certificate breaks both signatures", () => {
  const c = vec("signed.json");
  c.mandate.signature!.key = generateEd25519().publicPem;
  const r = verify(c);
  expect(r.reasons).toContain("bad_signature");
  expect(r.reasons).toContain("mandate_bad_signature");
});

test("shape: unknown fields and a non-UTC time are bad_format", () => {
  const c = vec<any>("signed.json");
  c.mandate.signature.extra = 1;
  c.mandate.signature.signed_at = "2026-11-30";
  const p = certShapeProblems(c).join(" ");
  expect(p).toContain("unknown field mandate.signature.extra");
  expect(p).toContain("signed_at must be an ISO time");
});

test("agent init carries the signature; a broken signature file stops the request; a broken request signature is refused", () => {
  const op = join(tmp, "op");
  require("node:fs").mkdirSync(op);
  const jane = generateEd25519();
  const mandateFile = join(op, "mandate.json");
  writeFileSync(mandateFile, text("mandate.json"));
  writeReceipt(op, { kind: "read", agent: "agent:acme.example/support-bot", tool: "get", facts: [] });
  addPerson(op, "person:jane@acme.example", jane.publicPem);
  const input = { id: "agent:acme.example/support-bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile };
  expect(buildRequest(op, input).mandate.signature).toBeUndefined(); // not signed yet: the request is as before

  signMandate(op, mandateFile, "person:jane@acme.example", privateKeyFromPem(jane.privatePem));
  const req = buildRequest(op, input);
  expect(mandateSignatureProblem(req.mandate)).toBeUndefined();
  expect(selfDeclare(op, req).mandate.signature?.sig).toBe(req.mandate.signature!.sig);

  // A request whose mandate signature was changed, re-sealed with the folder key, is refused.
  const { sig: _s, ...body } = JSON.parse(JSON.stringify(req)) as AgentRequest & { sig: string };
  body.mandate.signature!.signed_at = "2020-01-01T00:00:00Z";
  const forged = sealWith(folderPrivateKey(op), body) as AgentRequest;
  expect(() => selfDeclare(op, forged)).toThrow("mandate signature does not verify");

  // The mandate edited after signing: agent init stops instead of sending a broken signature.
  writeFileSync(mandateFile, text("mandate.json").replace("250.00", "25000.00"));
  expect(() => buildRequest(op, input)).toThrow("does not hold");
});

/** An operator folder with a mandate signed by Jane, a test root and issuer state. */
function signedSetup() {
  const op = join(tmp, "op2");
  mkdirSync(op);
  const jane = generateEd25519();
  const mandateFile = join(op, "mandate.json");
  writeFileSync(mandateFile, text("mandate.json"));
  writeReceipt(op, { kind: "read", agent: "agent:acme.example/support-bot", tool: "get", facts: [] });
  addPerson(op, "person:jane@acme.example", jane.publicPem);
  signMandate(op, mandateFile, "person:jane@acme.example", privateKeyFromPem(jane.privatePem));
  const req = buildRequest(op, { id: "agent:acme.example/support-bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile, responsible: "person:jane@acme.example" });
  const root = generateEd25519();
  const issuing = generateEd25519();
  const state = join(tmp, "issuer");
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-1", validFrom: "2026-01-01", validUntil: "2027-12-31" });
  const checks = (keySha?: string): Check[] => ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const, ...(id === "mandate_signed" && keySha ? { key_sha256: keySha } : {}) }));
  return { op, jane, req, state, priv: privateKeyFromPem(issuing.privatePem), checks };
}

test("F-001: the issuer refuses a signed mandate unless mandate_signed names the signer's key", () => {
  const { jane, req, state, priv, checks } = signedSetup();
  expect(() => issueIntoState(state, req, { level: "verified", checks: checks(), priv })).toThrow("add key_sha256");
  // An operator's own key, signed "as Jane": the issuer confirmed Jane's real key, so the fingerprints differ.
  expect(() => issueIntoState(state, req, { level: "verified", checks: checks(keyFingerprint(generateEd25519().publicPem)), priv })).toThrow("add key_sha256");
  const cert = issueIntoState(state, req, { level: "verified", checks: checks(keyFingerprint(jane.publicPem)), priv });
  expect(cert.checks.find((c) => c.id === "mandate_signed")?.key_sha256).toBe(keyFingerprint(jane.publicPem));
});

test("F-004: renew also refuses a request whose mandate signature was changed", () => {
  const { op, jane, req, state, priv, checks } = signedSetup();
  const cert = issueIntoState(state, req, { level: "verified", checks: checks(keyFingerprint(jane.publicPem)), priv });
  const { sig: _s, ...body } = JSON.parse(JSON.stringify(req)) as AgentRequest & { sig: string };
  body.mandate.signature!.signed_at = "2020-01-01T00:00:00Z";
  const forged = sealWith(folderPrivateKey(op), body) as AgentRequest;
  expect(() => renewIntoState(state, cert.serial, forged, { level: "verified", checks: checks(keyFingerprint(jane.publicPem)), priv, reason: "scheduled" } as never)).toThrow("mandate signature does not verify");
});

test("F-002: an invalid certificate does not report mandate_signature", () => {
  const c = vec("signed.json");
  c.serial = "sac_2026_000777"; // breaks the issuer signature, the mandate signature still holds
  const r = verify(c);
  expect(r.valid).toBe(false);
  expect(r.mandate_signature).toBeUndefined();
});

test("parseChecks reads key_sha256 and refuses a bad one; signed_by must be person:<email>", () => {
  expect(parseChecks(`- id: mandate_signed\n  result: pass\n  key_sha256: ${"a".repeat(64)}\n`)[0]!.key_sha256).toBe("a".repeat(64));
  expect(() => parseChecks("- id: mandate_signed\n  result: pass\n  key_sha256: xyz\n")).toThrow("64 hex");
  const m = vec("signed.json").mandate;
  expect(mandateSignatureProblem({ ...m, signed_by: "person:" })).toContain("person:<email>");
});

test("G-001: a certificate whose issuer did not name the key (an issuer before 0.20) is valid but not key_confirmed", () => {
  const { jane, req, state, priv, checks } = signedSetup();
  const cert = issueIntoState(state, req, { level: "verified", checks: checks(keyFingerprint(jane.publicPem)), priv });
  // What a 0.19 issuer would have signed: the same certificate without key_sha256 in mandate_signed.
  const { sig: _s, ...body } = JSON.parse(JSON.stringify(cert)) as AgentCert & { sig: string };
  delete body.checks.find((c) => c.id === "mandate_signed")!.key_sha256;
  const old = sealWith(priv, body) as AgentCert;
  const issuer = JSON.parse(readFileSync(join(state, "issuer.json"), "utf8"));
  const r = verifyCert(old, { roots: [issuer.root], issuer, on: "2026-12-10" });
  expect(r.reasons).toEqual([]);
  expect(r.mandate_signature?.key_confirmed).toBe(false);
  expect(r.warnings.join(" ")).toContain("mandate key not confirmed");
  const ok = verifyCert(cert, { roots: [issuer.root], issuer, on: "2026-12-10" });
  expect(ok.mandate_signature?.key_confirmed).toBe(true);
  expect(ok.warnings.join(" ")).not.toContain("mandate key not confirmed");
});

test("G-003/G-005: two mandate_signed checks are refused; key_sha256 only on mandate_signed, as 64 hex", () => {
  const { jane, req, state, priv, checks } = signedSetup();
  const fp = keyFingerprint(jane.publicPem);
  const two = [...checks(fp), { id: "mandate_signed", result: "pass" as const, key_sha256: keyFingerprint(generateEd25519().publicPem) }];
  expect(() => issueIntoState(state, req, { level: "verified", checks: two, priv })).toThrow("add key_sha256");
  const c = vec<any>("signed.json");
  c.checks.find((x: Check) => x.id === "entity").key_sha256 = "a".repeat(64);
  c.checks.find((x: Check) => x.id === "mandate_signed").key_sha256 = "XYZ";
  const p = certShapeProblems(c).join(" ");
  expect(p).toContain("key_sha256 only on mandate_signed");
  expect(p).toContain("key_sha256 must be 64 hex");
});

test("G-002: a renew with a mandate signed by another key is material and needs that key confirmed", () => {
  const { op, jane, req, state, priv, checks } = signedSetup();
  const cert = issueIntoState(state, req, { level: "verified", checks: checks(keyFingerprint(jane.publicPem)), priv });
  const mallory = generateEd25519();
  // The key changes with stet person replace (since 0.25; person add refuses another key).
  leavePerson(op, "person:jane@acme.example", planLeave(op, "person:jane@acme.example", mallory.publicPem).confirm, mallory.publicPem);
  signMandate(op, join(op, "mandate.json"), "person:jane@acme.example", privateKeyFromPem(mallory.privatePem));
  const req2 = buildRequest(op, { id: "agent:acme.example/support-bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile: join(op, "mandate.json"), responsible: "person:jane@acme.example" });
  expect(req2.mandate.signature!.key).not.toBe(req.mandate.signature!.key);
  // The old confirmed key does not carry over to the new signature.
  expect(() => renewIntoState(state, cert.serial, req2, { level: "verified", checks: checks(keyFingerprint(jane.publicPem)), priv, reason: "scheduled" } as never)).toThrow("add key_sha256");
  const r = renewIntoState(state, cert.serial, req2, { level: "verified", checks: checks(keyFingerprint(mallory.publicPem)), priv, reason: "scheduled" } as never);
  expect(r.change).toBe("material");
});
