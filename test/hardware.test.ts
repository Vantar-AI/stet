// 0.13 part E: P-256 keys, hardware signers, platform attestation (AGENT-CERT.md, Hardware keys and attestation).
import { afterEach, beforeEach, expect, test } from "bun:test";
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as nodeSign, X509Certificate } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certShapeProblems, issueIntoState, selfDeclare, verifyCert, verifyRequest, type AgentCert, type AgentRequest } from "../src/agentcert";
import { buildManifest } from "../src/build";
import { ALG_EDDSA, ALG_ES256, H, parseSign1, signSign1, verifySign1 } from "../src/cose";
import { createHardwareKey, HARDWARE_BACKENDS, HardwareUnavailable, loadHardwareSigner } from "../src/hwkeys";
import { delegate, loadIssuer, loadRevocations, readLogLines } from "../src/issuer";
import { generateEd25519, generateP256, keyFingerprint, sha, lowS, P256_N, privateKeyFromPem, publicKeyAlg, publicPemOf, sealWith, signBytes, signWith, strictP256, verifyBytes, verifyWith } from "../src/keys";
import { queryHmac } from "../src/privacy";
import { folderPrivateKey, publicKeyPem, readReceipts, verifyLines, verifyReceipts, writeReceipt } from "../src/receipts";
import { exportStatements, verifyStatements } from "../src/scitt";
import { attestBinding, makeAttestation, splitPem, verifyAttestation, verifySevSnp, type Attestation, type AttestPolicy } from "../src/tee";
import { makeChain, makeReport, MEASUREMENT } from "./helpers/snp";

const VEC = join(import.meta.dir, "vectors");
const lines = (f: string) => readFileSync(join(VEC, f), "utf8").split("\n").filter(Boolean);

let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-hw-"));
  process.env.STET_STATE_DIR = join(tmp, "state");
  delete process.env.STET_MANDATE;
  delete process.env.STET_BUILD;
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  delete HARDWARE_BACKENDS["test-fake"];
  delete process.env.STET_TODAY;
});

/** A P-256 signature with s > n/2 for the same message: still valid ECDSA, never accepted by Stet. */
const highS = (sig: Buffer) => {
  const s = BigInt(`0x${sig.subarray(32).toString("hex")}`);
  return Buffer.concat([sig.subarray(0, 32), Buffer.from((P256_N - s).toString(16).padStart(64, "0"), "hex")]);
};

function folderWith(pem: { privatePem: string; publicPem: string }, dir = tmp) {
  mkdirSync(join(dir, ".stet", "keys"), { recursive: true });
  writeFileSync(join(dir, ".stet", "keys", "private.pem"), pem.privatePem);
  writeFileSync(join(dir, ".stet", "keys", "public.pem"), pem.publicPem);
  return dir;
}

// ---------- P-256 keys ----------

test("P-256: canonical sign and verify, always low S, one 64-byte encoding; Ed25519 unchanged", () => {
  const k = generateP256();
  expect(publicKeyAlg(k.publicPem)).toBe("p256");
  expect(publicKeyAlg(generateEd25519().publicPem)).toBe("ed25519");
  const priv = privateKeyFromPem(k.privatePem, { allowP256: true });
  for (let i = 0; i < 40; i++) {
    const sig = signWith(priv, { n: i });
    expect(sig).toMatch(/^[A-Za-z0-9+/]{86}==$/);
    expect(strictP256(Buffer.from(sig, "base64"))).toBe(true);
    expect(verifyWith(k.publicPem, { n: i }, sig)).toBe(true);
    expect(verifyWith(k.publicPem, { n: i + 1 }, sig)).toBe(false);
    // The same signature with s' = n - s is valid ECDSA, but has a second encoding: refused.
    expect(verifyWith(k.publicPem, { n: i }, highS(Buffer.from(sig, "base64")).toString("base64"))).toBe(false);
  }
  // DER-encoded ECDSA (another encoding) is refused.
  const der = nodeSign("sha256", Buffer.from('{"n":1}'), createPrivateKey(k.privatePem)).toString("base64");
  expect(verifyWith(k.publicPem, { n: 1 }, der)).toBe(false);
  // r = 0 or s = 0 never verifies.
  expect(strictP256(Buffer.alloc(64))).toBe(false);
  // Ed25519 keeps working and a P-256 signature does not verify under an Ed25519 key.
  const e = generateEd25519();
  const es = signWith(privateKeyFromPem(e.privatePem), { a: 1 });
  expect(verifyWith(e.publicPem, { a: 1 }, es)).toBe(true);
  expect(verifyWith(e.publicPem, { a: 1 }, signWith(priv, { a: 1 }))).toBe(false);
  // Other keys stay Ed25519 only: P-256 only where the caller allows it; other curves never.
  expect(() => privateKeyFromPem(k.privatePem)).toThrow(/Ed25519/);
  const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  expect(() => privateKeyFromPem(p384, { allowP256: true })).toThrow(/P-256/);
  const p384pub = createPublicKey(p384).export({ type: "spki", format: "pem" }).toString();
  expect(verifyWith(p384pub, { a: 1 }, signWith(priv, { a: 1 }))).toBe(false);
});

test("P-256: lowS turns a high S into n - s and keeps the signature valid", () => {
  const k = generateP256();
  const priv = createPrivateKey(k.privatePem);
  const data = Buffer.from("x");
  const raw = nodeSign("sha256", data, { key: priv, dsaEncoding: "ieee-p1363" });
  const hi = strictP256(raw) ? highS(raw) : raw;
  expect(strictP256(hi)).toBe(false);
  expect(strictP256(lowS(hi))).toBe(true);
  expect(verifyBytes(createPublicKey(k.publicPem), data, lowS(hi))).toBe(true);
  expect(verifyBytes(createPublicKey(k.publicPem), data, hi)).toBe(false);
});

test("P-256 receipt vectors: valid verifies, tampered and high-S fail", () => {
  const pub = readFileSync(join(VEC, "receipts", "p256", "public.pem"), "utf8");
  expect(publicKeyAlg(pub)).toBe("p256");
  expect(verifyLines(lines("receipts/p256/valid.jsonl"), pub)).toMatchObject({ ok: true, count: 2 });
  expect(verifyLines(lines("receipts/p256/tampered.jsonl"), pub).problems.map((p) => p.problem)).toEqual(["bad_signature"]);
  expect(verifyLines(lines("receipts/p256/high-s.jsonl"), pub).problems.map((p) => p.problem)).toEqual(["bad_signature"]);
  // The Ed25519 vectors do not verify under the P-256 key (no algorithm confusion).
  expect(verifyLines(lines("receipts/valid.jsonl"), pub).ok).toBe(false);
});

test("P-256 folder key: receipts, request, self-declared certificate and SCITT (alg -7)", () => {
  const root = folderWith(generateP256());
  writeReceipt(root, { kind: "read", agent: "agent:acme.example/bot", tool: "get", facts: [] });
  writeReceipt(root, { kind: "read", agent: "agent:acme.example/bot", tool: "get", facts: [] });
  expect(verifyReceipts(root)).toMatchObject({ ok: true, count: 2 });
  const mandate = join(root, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", actions: ["answer"] }));
  const req = buildRequest(root, { id: "agent:acme.example/bot", operator: "Acme", domain: "acme.example", mandateFile: mandate });
  expect(verifyRequest(req)).toBe(true);
  const cert = selfDeclare(root, req);
  expect(verifyCert(cert, { roots: [] }).status).toBe("self_declared");
  const ls = readReceipts(root).map((r) => r.line);
  const st = exportStatements(ls, folderPrivateKey(root), "agent:acme.example/bot");
  expect(parseSign1(st[0]!.bytes).protected.get(H.alg)).toBe(ALG_ES256);
  expect(verifyStatements(st.map((s) => ({ name: s.id, bytes: s.bytes })), publicKeyPem(root), ls, true)).toMatchObject({ ok: true, count: 2 });
});

test("COSE: the key decides the alg; a wrong alg or a high-S ES256 signature is refused", () => {
  const p = generateP256();
  const priv = privateKeyFromPem(p.privatePem, { allowP256: true });
  const body = Buffer.from("payload");
  expect(() => signSign1(priv, new Map([[H.alg, ALG_EDDSA]]), body)).toThrow(/alg -7/);
  const good = parseSign1(signSign1(priv, new Map([[H.alg, ALG_ES256]]), body));
  expect(verifySign1(good, p.publicPem)).toBe(true);
  expect(verifySign1({ ...good, signature: highS(Buffer.from(good.signature)) }, p.publicPem)).toBe(false);
  expect(verifySign1(good, generateEd25519().publicPem)).toBe(false);
  const e = generateEd25519();
  const eds = parseSign1(signSign1(privateKeyFromPem(e.privatePem), new Map([[H.alg, ALG_EDDSA]]), body));
  expect(verifySign1(eds, e.publicPem)).toBe(true);
  // An ES256 header on an Ed25519 key never verifies.
  expect(verifySign1({ ...eds, protected: new Map([[H.alg, ALG_ES256]]) }, e.publicPem)).toBe(false);
});

// ---------- hardware signers ----------

/** A file-backed fake for the Signer interface: returns high-S signatures half the time, like real hardware. */
function fakeBackend() {
  const keys = new Map<string, string>();
  HARDWARE_BACKENDS["test-fake"] = {
    create() {
      const k = generateP256();
      const handle = Buffer.from(String(keys.size + 1)).toString("base64");
      keys.set(handle, k.privatePem);
      return { publicPem: k.publicPem, handle };
    },
    sign(handle, data) {
      const sig = nodeSign("sha256", data, { key: createPrivateKey(keys.get(handle)!), dsaEncoding: "ieee-p1363" });
      return strictP256(sig) ? highS(sig) : sig;
    },
  };
  return keys;
}

test("hardware key: hardware.json + public.pem, receipts signed through the Signer are low-S and verify", () => {
  fakeBackend();
  const dir = join(tmp, ".stet", "keys");
  const doc = createHardwareKey(dir, "test-fake", { hasReceipts: false });
  expect(existsSync(join(dir, "private.pem"))).toBe(false);
  expect(doc.key_sha256).toBe(keyFingerprint(readFileSync(join(dir, "public.pem"), "utf8")));
  const signer = folderPrivateKey(tmp);
  expect(publicPemOf(signer)).toBe(publicKeyPem(tmp));
  for (let i = 0; i < 5; i++) writeReceipt(tmp, { kind: "read", agent: "agent:x", tool: "get", facts: [] });
  expect(verifyReceipts(tmp)).toMatchObject({ ok: true, count: 5 });
  for (const r of readReceipts(tmp)) expect(strictP256(Buffer.from(r.receipt.sig!, "base64"))).toBe(true);
  // Private search hashes use a random secret next to a hardware key (it cannot be exported).
  expect(queryHmac(tmp, "q")).toMatch(/^hmac-sha256:[0-9a-f]{64}$/);
  expect(queryHmac(tmp, "q")).toBe(queryHmac(tmp, "q"));
  expect(existsSync(join(dir, "hmac.key"))).toBe(true);
  // A new key in a folder with receipts is refused, with or without --replace.
  expect(() => createHardwareKey(dir, "test-fake", { hasReceipts: true, replace: true })).toThrow(/receipts/);
});

test("hardware key: a signer that returns a wrong signature is caught before anything is written", () => {
  fakeBackend();
  const dir = join(tmp, ".stet", "keys");
  createHardwareKey(dir, "test-fake", { hasReceipts: false });
  HARDWARE_BACKENDS["test-fake"]!.sign = () => Buffer.alloc(64, 1);
  expect(() => signBytes(loadHardwareSigner(dir), Buffer.from("x"))).toThrow(/does not verify/);
  expect(() => writeReceipt(tmp, { kind: "read", agent: "agent:x", tool: "get", facts: [] })).toThrow(/does not verify/);
  expect(readReceipts(tmp)).toEqual([]);
});

test("hardware key: refuses to replace a key without --replace, bad hardware.json, unimplemented kinds", () => {
  fakeBackend();
  const root = folderWith(generateEd25519());
  const dir = join(root, ".stet", "keys");
  expect(() => createHardwareKey(dir, "test-fake", { hasReceipts: false })).toThrow(/--replace/);
  createHardwareKey(dir, "test-fake", { hasReceipts: false, replace: true, now: "2026-12-08T00:00:00.000Z" });
  expect(existsSync(join(dir, "private.pem.replaced-2026-12-08T00-00-00-000Z"))).toBe(true);
  expect(publicKeyAlg(publicKeyPem(root))).toBe("p256");
  const hw = JSON.parse(readFileSync(join(dir, "hardware.json"), "utf8"));
  writeFileSync(join(dir, "hardware.json"), JSON.stringify({ ...hw, public_key: generateP256().publicPem }));
  expect(() => loadHardwareSigner(dir)).toThrow(/key_sha256/);
  writeFileSync(join(dir, "hardware.json"), JSON.stringify({ ...hw, kind: "nope" }));
  expect(() => loadHardwareSigner(dir)).toThrow(/unknown hardware kind/);
  expect(() => createHardwareKey(join(tmp, "k2"), "tpm", { hasReceipts: false })).toThrow(HardwareUnavailable);
  expect(() => createHardwareKey(join(tmp, "k3"), "pkcs11", { hasReceipts: false })).toThrow(/not implemented/);
  expect(() => createHardwareKey(join(tmp, "k4"), "yubikey", { hasReceipts: false })).toThrow(/--kind/);
});

// The real Secure Enclave: only on a Mac with STET_TEST_SECURE_ENCLAVE=1 (compiles the Swift helper once).
test.skipIf(process.platform !== "darwin" || process.env.STET_TEST_SECURE_ENCLAVE !== "1")("secure-enclave: a real key signs receipts that verify", () => {
  process.env.STET_CACHE_DIR = join(tmpdir(), "stet-test-cache");
  const dir = join(tmp, ".stet", "keys");
  createHardwareKey(dir, "secure-enclave", { hasReceipts: false });
  for (let i = 0; i < 3; i++) writeReceipt(tmp, { kind: "read", agent: "agent:x", tool: "get", facts: [] });
  expect(verifyReceipts(tmp)).toMatchObject({ ok: true, count: 3 });
  expect(JSON.parse(readFileSync(join(dir, "hardware.json"), "utf8")).kind).toBe("secure-enclave");
}, 120_000);

// ---------- attestation: real AMD sample ----------

const MILAN = join(VEC, "attestation", "sev-snp-milan");
const MILAN_ARK = "9f056bee44377e29308cb5ffa895bdfb62d18881fa6bed8d6f075b0204089cb9";
const GENOA_ARK = "429a69c9422aa258ee4d8db5fcda9c6470ef15f8cd5a9cebd6cbc7d90b863831";
const MILAN_MEASUREMENT = "b07af9620f3b839b47996422ddec6058338951d984e312115131ea82705eaf5b6bdf8a9ece31a5a608eb0cf2e4872b01";
const milan = () => ({ report: readFileSync(join(MILAN, "report.bin")), certs: [readFileSync(join(MILAN, "vcek.pem"), "utf8"), ...splitPem(readFileSync(join(MILAN, "ask-ark.pem"), "utf8"))] });
const AT = new Date("2026-12-08T00:00:00Z");
const problems = (r: { problems: { problem: string }[] }) => r.problems.map((p) => p.problem);

test("sev-snp, real Milan report: VCEK chain to ARK-Milan (RSA-PSS) and the P-384 report signature verify", () => {
  const m = milan();
  const pol = { ark_sha256: [MILAN_ARK], measurements: [MILAN_MEASUREMENT], allow_debug: true };
  const r = verifySevSnp(m.report, m.certs, Buffer.alloc(32), pol, AT);
  // Everything but the binding passes: the sample carries 0102030405…, not a Stet binding.
  expect(problems(r)).toEqual(["report_data_mismatch"]);
  expect(r.measurement).toBe(MILAN_MEASUREMENT);
  expect(r.root_sha256).toBe(MILAN_ARK);
  // A debuggable guest is refused unless the policy allows it.
  expect(problems(verifySevSnp(m.report, m.certs, Buffer.alloc(32), { ...pol, allow_debug: false }, AT))).toEqual(["debug_allowed", "report_data_mismatch"]);
});

test("sev-snp, real Milan report: reject cases", () => {
  const m = milan();
  const pol = { ark_sha256: [MILAN_ARK], measurements: [MILAN_MEASUREMENT], allow_debug: true };
  const run = (report = m.report, certs = m.certs, p = pol, at = AT) => problems(verifySevSnp(report, certs, Buffer.alloc(32), p, at));
  // Wrong root: the issuer pins only ARK-Genoa.
  expect(run(m.report, m.certs, { ...pol, ark_sha256: [GENOA_ARK] })).toContain("untrusted_root");
  // Bad chain: ASK replaced by ARK, or the order swapped.
  expect(run(m.report, [m.certs[0]!, m.certs[2]!, m.certs[2]!])).toContain("bad_chain");
  expect(run(m.report, [m.certs[1]!, m.certs[0]!, m.certs[2]!])).toContain("bad_chain");
  expect(run(m.report, m.certs.slice(0, 2))).toContain("bad_chain");
  // Expired: the VCEK is valid to 2029-09-24.
  expect(run(m.report, m.certs, pol, new Date("2030-01-01T00:00:00Z"))).toContain("cert_expired");
  // One changed byte in the signed part: the signature fails.
  const t = Buffer.from(m.report);
  t[0x90] = t[0x90]! ^ 1;
  expect(run(t)).toEqual(["bad_signature"]);
  // Measurement not in the allowed list, or an empty list (fail closed).
  expect(run(m.report, m.certs, { ...pol, measurements: ["00".repeat(48)] })).toContain("measurement_not_allowed");
  expect(run(m.report, m.certs, { ...pol, measurements: [] })).toContain("measurement_not_allowed");
  // Not a report.
  expect(run(m.report.subarray(0, 100))).toEqual(["bad_evidence"]);
});

// ---------- attestation: fake chain, full path to the certificate ----------

function operatorWithBuild(dir: string): AgentRequest {
  const mandate = join(dir, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.example/bot", actions: ["answer_questions"], signed_by: "person:jane@acme.example" }));
  const mandateSha = sha(readFileSync(mandate));
  const buildFile = join(dir, "build.json");
  writeFileSync(buildFile, JSON.stringify(buildManifest(dir, { model: { provider: "anthropic", id: "claude-test-20261001" }, tools: [{ name: "search_kb", version: "1.0.0" }] }, mandateSha)));
  return buildRequest(dir, { id: "agent:acme.example/bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile: mandate, buildFile });
}

function attested(dir: string, chain = makeChain(), over: Partial<Parameters<typeof makeReport>[0]> = {}) {
  const req = operatorWithBuild(dir);
  const binding = attestBinding(req.agent.receipt_key, req.agent.build!.sha256);
  const report = makeReport({ reportData: Buffer.concat([binding, Buffer.alloc(32)]), chipId: chain.chipId, tcb: chain.tcb, ...over }, chain.vcek.privateKey);
  const { sig: _s, ...body } = req;
  const attestation = makeAttestation("sev-snp", report, chain.pems, req.agent.receipt_key, req.agent.build!.sha256);
  const signed = sealWith(folderPrivateKey(dir), { ...body, attestation }) as AgentRequest;
  const arkSha = keyFingerprint(new X509Certificate(chain.pems[2]!).publicKey.export({ type: "spki", format: "pem" }).toString());
  const policy: AttestPolicy = { v: 1, type: "stet-attest-policy", "sev-snp": { ark_sha256: [arkSha], measurements: [MEASUREMENT.toString("hex")] } };
  return { req: signed, policy, chain, report, arkSha };
}

const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));

function issuerState() {
  const state = join(tmp, "issuer");
  const root = generateEd25519();
  const k = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: k.publicPem, role: "issuing", keyId: "t-1", validFrom: "2026-12-01", validUntil: "2027-12-31", ts: "2026-12-01T00:00:00.000Z" });
  return { state, root, key: privateKeyFromPem(k.privatePem) };
}

test("attested: the issuer verifies the evidence, sets hardware, and stet agent verify shows attested", () => {
  process.env.STET_TODAY = "2026-12-10";
  const op = join(tmp, "op");
  mkdirSync(op);
  const a = attested(op);
  expect(verifyRequest(a.req)).toBe(true);
  expect(verifyAttestation(a.req.attestation!, a.req.agent.receipt_key, a.req.agent.build!.sha256, a.policy, AT)).toMatchObject({ ok: true, measurement: MEASUREMENT.toString("hex"), root_sha256: a.arkSha });
  const is = issuerState();
  const cert = issueIntoState(is.state, a.req, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: a.policy, issued: "2026-12-10T00:00:00.000Z" });
  expect(cert.hardware).toEqual({ kind: "tee", platform: "sev-snp", measurement: MEASUREMENT.toString("hex"), verified_on: "2026-12-10", evidence_sha256: a.req.attestation!.evidence_sha256, root_sha256: a.arkSha });
  expect(cert.checks.find((c) => c.id === "attestation")?.result).toBe("pass");
  expect((cert as unknown as { attestation?: unknown }).attestation).toBeUndefined(); // the evidence stays out of the certificate
  expect(certShapeProblems(cert)).toEqual([]);
  const v = verifyCert(cert, { roots: [is.root.publicPem], issuer: loadIssuer(is.state), revoked: loadRevocations(is.state), log: readLogLines(is.state), domainSerials: [cert.serial], on: "2026-12-10" });
  expect(v).toMatchObject({ valid: true, attested: true, label: "Stet Certified Agent: Verified, attested (sev-snp)" });
  expect(v.hardware?.platform).toBe("sev-snp");
  // Without --attest-policy the same request gives a plain Verified certificate (no hardware).
  const plain = issueIntoState(is.state, a.req, { level: "verified", checks: CHECKS, priv: is.key, issued: "2026-12-10T00:00:00.000Z" });
  expect(plain.hardware).toBeUndefined();
  // An invalid certificate is never attested.
  const late = verifyCert(cert, { roots: [is.root.publicPem], issuer: loadIssuer(is.state), revoked: loadRevocations(is.state), log: readLogLines(is.state), domainSerials: [cert.serial], on: "2027-12-01" });
  expect(late.valid).toBe(false);
  expect(late.attested).toBeUndefined();
  expect(late.label).toBeNull();
});

test("attested: reject cases on the fake chain (binding, chip, TCB, VLEK, measurement, root, expiry, no policy)", () => {
  const op = join(tmp, "op");
  mkdirSync(op);
  const a = attested(op);
  const v = (att: Attestation, pol: AttestPolicy | undefined = a.policy, key = a.req.agent.receipt_key, build: string | undefined = a.req.agent.build!.sha256, at = AT) => problems(verifyAttestation(att, key, build, pol, at));
  const att = a.req.attestation!;
  // Bound to another receipt key or another build.
  expect(v(att, a.policy, generateEd25519().publicPem)).toEqual(["binding_mismatch"]);
  expect(v(att, a.policy, a.req.agent.receipt_key, "c".repeat(64))).toEqual(["binding_mismatch"]);
  expect(problems(verifyAttestation(att, a.req.agent.receipt_key, undefined, a.policy, AT))).toEqual(["binding_mismatch"]);
  // The report carries another binding, but binding_sha256 claims ours: report_data_mismatch.
  const other = makeReport({ reportData: Buffer.alloc(64, 7), chipId: a.chain.chipId, tcb: a.chain.tcb }, a.chain.vcek.privateKey);
  expect(v({ ...att, evidence: other.toString("base64"), evidence_sha256: sha(other) })).toEqual(["report_data_mismatch"]);
  // evidence_sha256 that does not match the evidence.
  expect(v({ ...att, evidence_sha256: "0".repeat(64) })).toEqual(["bad_evidence"]);
  // A VCEK for another chip or another TCB.
  const swap = (pems: string[]) => ({ ...att, certs: pems });
  const wrongChip = makeChain({ chipId: Buffer.alloc(64, 0xcd) });
  const rep2 = (c: ReturnType<typeof makeChain>, chip: Buffer, tcb = c.tcb, extra: Partial<Parameters<typeof makeReport>[0]> = {}) => {
    const req = a.req;
    const b = attestBinding(req.agent.receipt_key, req.agent.build!.sha256);
    const rep = makeReport({ reportData: Buffer.concat([b, Buffer.alloc(32)]), chipId: chip, tcb, ...extra }, c.vcek.privateKey);
    const arkSha = keyFingerprint(new X509Certificate(c.pems[2]!).publicKey.export({ type: "spki", format: "pem" }).toString());
    return { att: { ...att, evidence: rep.toString("base64"), evidence_sha256: sha(rep), certs: c.pems }, pol: { ...a.policy, "sev-snp": { ...a.policy["sev-snp"]!, ark_sha256: [arkSha] } } as AttestPolicy };
  };
  let x = rep2(wrongChip, a.chain.chipId);
  expect(v(x.att, x.pol)).toEqual(["chip_mismatch"]);
  x = rep2(a.chain, a.chain.chipId, { ...a.chain.tcb, snp: 1 });
  expect(v(x.att, x.pol)).toEqual(["tcb_mismatch"]);
  x = rep2(a.chain, a.chain.chipId, a.chain.tcb, { signingKey: 1 });
  expect(v(x.att, x.pol)).toEqual(["unsupported_product"]);
  x = rep2(a.chain, a.chain.chipId, a.chain.tcb, { policy: 0x30000n | (1n << 19n) });
  expect(v(x.att, x.pol)).toEqual(["debug_allowed"]);
  x = rep2(makeChain({ product: "Turin-C0" }), a.chain.chipId);
  // (another chain: chip differs too) Turin is not supported yet.
  expect(v(x.att, x.pol)).toContain("unsupported_product");
  // Expired VCEK.
  x = rep2(makeChain({ chipId: a.chain.chipId, vcekNotAfter: new Date("2025-01-01T00:00:00Z") }), a.chain.chipId);
  expect(v(x.att, x.pol)).toEqual(["cert_expired"]);
  // A chain the attacker made: its own ARK is not pinned.
  const evil = makeChain({ chipId: a.chain.chipId });
  x = rep2(evil, a.chain.chipId);
  expect(v(x.att)).toEqual(["untrusted_root"]);
  // A valid VCEK from another chain under our ASK: bad chain.
  expect(v(swap([evil.pems[0]!, a.chain.pems[1]!, a.chain.pems[2]!]))).toContain("bad_chain");
  // Measurement not allowed.
  expect(v(att, { ...a.policy, "sev-snp": { ...a.policy["sev-snp"]!, measurements: ["11".repeat(48)] } })).toEqual(["measurement_not_allowed"]);
  // No policy, or no entry for the platform: never attested.
  expect(problems(verifyAttestation(att, a.req.agent.receipt_key, a.req.agent.build!.sha256, undefined, AT))).toEqual(["no_policy"]);
  expect(v(att, { v: 1, type: "stet-attest-policy" })).toEqual(["no_policy"]);
  // Platforms Stet does not verify yet: carried, never attested.
  for (const platform of ["tdx", "nvidia-cc", "tpm"] as const) expect(v({ ...att, platform })).toEqual(["unsupported_platform"]);
  // Unknown fields in the attestation.
  expect(v({ ...att, extra: 1 } as unknown as Attestation)).toEqual(["bad_evidence"]);
});

test("attested: the issuer refuses on a failed attestation, a missing one, or an unverified platform", () => {
  process.env.STET_TODAY = "2026-12-10";
  const op = join(tmp, "op");
  mkdirSync(op);
  const a = attested(op);
  const is = issuerState();
  const issue = (req: AgentRequest, policy: AttestPolicy | undefined = a.policy) => issueIntoState(is.state, req, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: policy, issued: "2026-12-10T00:00:00.000Z" });
  expect(() => issue(a.req, { ...a.policy, "sev-snp": { ...a.policy["sev-snp"]!, measurements: [] } })).toThrow(/measurement_not_allowed/);
  const { attestation: _a, ...noAtt } = a.req;
  const bare = sealWith(folderPrivateKey(op), (({ sig: _s, ...b }) => b)(noAtt as AgentRequest)) as AgentRequest;
  expect(() => issue(bare)).toThrow(/no attestation/);
  const tdx = sealWith(folderPrivateKey(op), (({ sig: _s, ...b }) => b)({ ...a.req, attestation: { ...a.req.attestation!, platform: "tdx" } } as AgentRequest)) as AgentRequest;
  expect(() => issue(tdx)).toThrow(/unsupported_platform/);
  // The attestation is covered by the request signature: changing it breaks key possession.
  expect(() => issue({ ...a.req, attestation: { ...a.req.attestation!, platform: "tdx" } })).toThrow(/key possession/);
});

test("hardware in a certificate: shape rules, never in a self-declared certificate", () => {
  const op = join(tmp, "op");
  mkdirSync(op);
  const req = operatorWithBuild(op);
  const self = selfDeclare(op, req);
  const hw = { kind: "tee", platform: "sev-snp", measurement: "ab".repeat(48), verified_on: "2026-12-10", evidence_sha256: "a".repeat(64), root_sha256: "b".repeat(64) };
  const forged = sealWith(folderPrivateKey(op), (({ sig: _s, ...b }) => b)({ ...self, hardware: hw } as AgentCert)) as AgentCert;
  expect(certShapeProblems(forged)).toContain("a self-declared certificate cannot carry hardware");
  expect(verifyCert(forged, { roots: [] }).status).toBe("invalid");
  const shape = (h: unknown) => certShapeProblems({ ...self, level: "verified", serial: "sac_2026_000001", hardware: h });
  expect(shape(hw)).toEqual([]);
  expect(shape({ ...hw, platform: "tdx" }).join(" ")).toContain("hardware.platform");
  expect(shape({ ...hw, kind: "secure-enclave" }).join(" ")).toContain("hardware.kind");
  expect(shape({ ...hw, extra: 1 }).join(" ")).toContain("unknown field hardware.extra");
  expect(shape({ ...hw, measurement: "XY" }).join(" ")).toContain("hardware.measurement");
});

test("stet agent attest: makeAttestation checks REPORT_DATA and the chain length before it goes into the request", () => {
  const op = join(tmp, "op");
  mkdirSync(op);
  const req = operatorWithBuild(op);
  const chain = makeChain();
  const b = attestBinding(req.agent.receipt_key, req.agent.build!.sha256);
  const good = makeReport({ reportData: Buffer.concat([b, Buffer.alloc(32)]), chipId: chain.chipId, tcb: chain.tcb }, chain.vcek.privateKey);
  expect(makeAttestation("sev-snp", good, chain.pems, req.agent.receipt_key, req.agent.build!.sha256).binding_sha256).toBe(b.toString("hex"));
  const bad = makeReport({ reportData: Buffer.alloc(64), chipId: chain.chipId, tcb: chain.tcb }, chain.vcek.privateKey);
  expect(() => makeAttestation("sev-snp", bad, chain.pems, req.agent.receipt_key, req.agent.build!.sha256)).toThrow(/REPORT_DATA/);
  expect(() => makeAttestation("sev-snp", good, chain.pems.slice(0, 1), req.agent.receipt_key, req.agent.build!.sha256)).toThrow(/3 PEM/);
  // Unverified platforms are carried as they are.
  expect(makeAttestation("tpm", Buffer.from("quote"), undefined, req.agent.receipt_key, req.agent.build!.sha256).platform).toBe("tpm");
});

test("P-256 gateway key: allowed in a certificate, its act receipts verify, other kinds do not", async () => {
  const { gatewayKeyProblem } = await import("../src/agentcert");
  const folder = folderWith(generateEd25519());
  const gw = generateP256();
  expect(gatewayKeyProblem(gw.publicPem, publicKeyPem(folder))).toBeUndefined();
  const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" }).publicKey.export({ type: "spki", format: "pem" }).toString();
  expect(gatewayKeyProblem(p384, publicKeyPem(folder))).toMatch(/P-256/);
  const gk = privateKeyFromPem(gw.privatePem, { allowP256: true });
  writeReceipt(folder, { kind: "read", agent: "agent:x", tool: "get", facts: [] });
  writeReceipt(folder, { kind: "act", agent: "agent:x", tool: "refund", facts: [], action: "refund", outcome: "ok", decision: "allow", checked_by: "gateway" }, gk);
  const ls = readReceipts(folder).map((r) => r.line);
  expect(verifyLines(ls, publicKeyPem(folder), gw.publicPem)).toMatchObject({ ok: true, count: 2 });
  expect(verifyLines(ls, publicKeyPem(folder)).problems.map((p) => p.problem)).toEqual(["bad_signature"]);
  // A gateway-signed receipt of another kind is not accepted.
  writeReceipt(folder, { kind: "read", agent: "agent:x", tool: "get", facts: [] }, gk);
  expect(verifyLines(readReceipts(folder).map((r) => r.line), publicKeyPem(folder), gw.publicPem).problems.map((p) => p.problem)).toEqual(["bad_signature"]);
});
