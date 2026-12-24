// 0.13 part E: P-256 keys, hardware signers, platform attestation (AGENT-CERT.md, Hardware keys and attestation).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as nodeSign, X509Certificate } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certShapeProblems, issueIntoState, makeAttestNonce, renewIntoState, selfDeclare, verifyCert, verifyRequest, type AgentCert, type AgentRequest } from "./helpers/agentcert";
import { buildManifest } from "../src/build";
import { ALG_EDDSA, ALG_ES256, H, parseSign1, signSign1, verifySign1 } from "../src/cose";
import { createHardwareKey, HARDWARE_BACKENDS, HardwareUnavailable, loadHardwareSigner } from "../src/hwkeys";
import { addTester, delegate, loadIssuer, loadRevocations, readLogLines, testerAccredited, trustedKey } from "../src/issuer";
import { addPerson, loadPeople } from "../src/people";
import { generateEd25519, generateP256, isSigner as isSignerKey, keyFingerprint, sha, verifySealed, lowS, P256_N, privateKeyFromPem, publicKeyAlg, publicPemOf, sealWith, signBytes, signWith, strictP256, verifyBytes, verifyWith } from "../src/keys";
import { queryHmac } from "../src/privacy";
import { folderPrivateKey, publicKeyPem, readReceipts, verifyLines, verifyReceipts, writeReceipt } from "../src/receipts";
import { exportStatements, verifyStatements } from "../src/scitt";
import { attestBinding, attestPolicyProblems, evidenceDigest, makeAttestation, minTcbWarning, splitPem, verifyAttestation, verifySevSnp, type Attestation, type AttestNonce, type AttestPolicy } from "../src/tee";
import { makeChain, makeReport, MEASUREMENT } from "./helpers/snp";

const VEC = join(import.meta.dir, "vectors");
const P256 = { allowP256: true };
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
    expect(verifyWith(k.publicPem, { n: i }, sig, P256)).toBe(true);
    // Ed25519 only unless the caller opts in (receipt and gateway keys).
    expect(verifyWith(k.publicPem, { n: i }, sig)).toBe(false);
    expect(verifyWith(k.publicPem, { n: i + 1 }, sig, P256)).toBe(false);
    // The same signature with s' = n - s is valid ECDSA, but has a second encoding: refused.
    expect(verifyWith(k.publicPem, { n: i }, highS(Buffer.from(sig, "base64")).toString("base64"), P256)).toBe(false);
  }
  // DER-encoded ECDSA (another encoding) is refused.
  const der = nodeSign("sha256", Buffer.from('{"n":1}'), createPrivateKey(k.privatePem)).toString("base64");
  expect(verifyWith(k.publicPem, { n: 1 }, der, P256)).toBe(false);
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
  expect(verifyWith(p384pub, { a: 1 }, signWith(priv, { a: 1 }), P256)).toBe(false);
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
  expect(run(m.report, m.certs, { ...pol, measurements: [] })).toEqual(["no_policy"]); // an empty list is not a valid policy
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

function attested(dir: string, chain = makeChain(), over: Partial<Parameters<typeof makeReport>[0]> = {}, nonce?: AttestNonce, req = operatorWithBuild(dir)) {
  const binding = attestBinding(req.agent.receipt_key, req.agent.build!.sha256, nonce?.nonce);
  const report = makeReport({ reportData: Buffer.concat([binding, Buffer.alloc(32)]), chipId: chain.chipId, tcb: chain.tcb, ...over }, chain.vcek.privateKey);
  const { sig: _s, ...body } = req;
  const attestation = makeAttestation("sev-snp", report, chain.pems, req.agent.receipt_key, req.agent.build!.sha256, nonce);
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
  expect(verifyAttestation(a.req.attestation!, a.req.agent.receipt_key, a.req.agent.build!.sha256, a.policy, AT, [a.arkSha])).toMatchObject({ ok: true, measurement: MEASUREMENT.toString("hex"), root_sha256: a.arkSha });
  const is = issuerState();
  const cert = issueIntoState(is.state, a.req, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: a.policy, extraRoot: a.arkSha, issued: "2026-12-10T00:00:00.000Z" });
  expect(cert.hardware).toEqual({ kind: "tee", platform: "sev-snp", measurement: MEASUREMENT.toString("hex"), verified_on: "2026-12-10", evidence_sha256: a.req.attestation!.evidence_sha256, root_sha256: a.arkSha });
  expect(cert.checks.find((c) => c.id === "attestation")?.result).toBe("pass");
  expect((cert as unknown as { attestation?: unknown }).attestation).toBeUndefined(); // the evidence stays out of the certificate
  expect(certShapeProblems(cert)).toEqual([]);
  const v = verifyCert(cert, { roots: [is.root.publicPem], issuer: loadIssuer(is.state), revoked: loadRevocations(is.state), log: readLogLines(is.state), domainSerials: [cert.serial], on: "2026-12-10" });
  // The fake chain's root is not pinned: a verifier shows attested only when it names that root itself (since 0.14).
  expect(v).toMatchObject({ valid: true, label: "Stet Certified Agent: Verified" });
  expect(v.attested).toBeUndefined();
  expect(v.warnings.join()).toContain("not a pinned AMD root");
  const vx = verifyCert(cert, { roots: [is.root.publicPem], issuer: loadIssuer(is.state), revoked: loadRevocations(is.state), log: readLogLines(is.state), domainSerials: [cert.serial], on: "2026-12-10", extraTeeRoots: [a.arkSha] });
  expect(vx).toMatchObject({ valid: true, attested: true, label: "Stet Certified Agent: Verified, attested (sev-snp)" });
  expect(vx.hardware?.platform).toBe("sev-snp");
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
  // The fake chains' roots are not pinned: they are extra roots here (--trust-extra-root), narrowed by each policy.
  const extraRoots = [a.arkSha];
  const v = (att: Attestation, pol: AttestPolicy | undefined = a.policy, key = a.req.agent.receipt_key, build: string | undefined = a.req.agent.build!.sha256, at = AT) => problems(verifyAttestation(att, key, build, pol, at, extraRoots));
  const att = a.req.attestation!;
  // Bound to another receipt key or another build.
  expect(v(att, a.policy, generateEd25519().publicPem)).toEqual(["binding_mismatch"]);
  expect(v(att, a.policy, a.req.agent.receipt_key, "c".repeat(64))).toEqual(["binding_mismatch"]);
  expect(problems(verifyAttestation(att, a.req.agent.receipt_key, undefined, a.policy, AT, extraRoots))).toEqual(["binding_mismatch"]);
  // The report carries another binding, but binding_sha256 claims ours: report_data_mismatch.
  const other = makeReport({ reportData: Buffer.alloc(64, 7), chipId: a.chain.chipId, tcb: a.chain.tcb }, a.chain.vcek.privateKey);
  expect(v({ ...att, evidence: other.toString("base64"), evidence_sha256: evidenceDigest("sev-snp", other) })).toEqual(["report_data_mismatch"]);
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
    extraRoots.push(arkSha);
    return { att: { ...att, evidence: rep.toString("base64"), evidence_sha256: evidenceDigest("sev-snp", rep), certs: c.pems }, pol: { ...a.policy, "sev-snp": { ...a.policy["sev-snp"]!, ark_sha256: [arkSha] } } as AttestPolicy };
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
  for (const platform of ["tdx", "nvidia-cc", "tpm"] as const) expect(v({ ...att, platform, evidence_sha256: evidenceDigest(platform, Buffer.from(att.evidence, "base64")) })).toEqual(["unsupported_platform"]);
  // Unknown fields in the attestation.
  expect(v({ ...att, extra: 1 } as unknown as Attestation)).toEqual(["bad_evidence"]);
});

test("attested: the issuer refuses on a failed attestation, a missing one, or an unverified platform", () => {
  process.env.STET_TODAY = "2026-12-10";
  const op = join(tmp, "op");
  mkdirSync(op);
  const a = attested(op);
  const is = issuerState();
  const issue = (req: AgentRequest, policy: AttestPolicy | undefined = a.policy) => issueIntoState(is.state, req, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: policy, extraRoot: a.arkSha, issued: "2026-12-10T00:00:00.000Z" });
  expect(() => issue(a.req, { ...a.policy, "sev-snp": { ...a.policy["sev-snp"]!, measurements: ["11".repeat(48)] } })).toThrow(/measurement_not_allowed/);
  const { attestation: _a, ...noAtt } = a.req;
  const bare = sealWith(folderPrivateKey(op), (({ sig: _s, ...b }) => b)(noAtt as AgentRequest)) as AgentRequest;
  expect(() => issue(bare)).toThrow(/no attestation/);
  const tdx = sealWith(folderPrivateKey(op), (({ sig: _s, ...b }) => b)({ ...a.req, attestation: { ...a.req.attestation!, platform: "tdx", evidence_sha256: evidenceDigest("tdx", Buffer.from(a.req.attestation!.evidence, "base64")) } } as AgentRequest)) as AgentRequest;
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
  const { gatewayKeyProblem } = await import("./helpers/agentcert");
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

// ---------- review fixes (F-1 … F-7) ----------

test("F-1: a hardware folder never falls back to a file key", () => {
  fakeBackend();
  const dir = join(tmp, ".stet", "keys");
  const doc = createHardwareKey(dir, "test-fake", { hasReceipts: false });
  // A private.pem next to hardware.json (left over, restored, planted): refuse, never sign with it.
  writeFileSync(join(dir, "private.pem"), generateEd25519().privatePem);
  expect(() => folderPrivateKey(tmp)).toThrow(/hardware.json and private.pem/);
  expect(() => writeReceipt(tmp, { kind: "read", agent: "agent:x", tool: "get", facts: [] })).toThrow(/hardware.json and private.pem/);
  rmSync(join(dir, "private.pem"));
  // public.pem missing: restored from hardware.json, no new key is made.
  rmSync(join(dir, "public.pem"));
  const k = folderPrivateKey(tmp);
  expect(isSignerKey(k)).toBe(true);
  expect(keyFingerprint(publicKeyPem(tmp))).toBe(doc.key_sha256);
  expect(existsSync(join(dir, "private.pem"))).toBe(false);
  // public.pem swapped for another key: refuse (verifiers would trust the wrong key).
  writeFileSync(join(dir, "public.pem"), generateP256().publicPem);
  expect(() => folderPrivateKey(tmp)).toThrow(/not the public key in/);
  // A file key whose public.pem is missing keeps its key (public.pem is derived).
  const other = join(tmp, "f");
  const fk = generateEd25519();
  folderWith(fk, other);
  rmSync(join(other, ".stet", "keys", "public.pem"));
  expect(keyFingerprint(publicKeyPem(other))).toBe(keyFingerprint(fk.publicPem));
});

test("F-3: P-256 keys are refused for issuer, root, auditor, person, tester and witness roles", async () => {
  const p = generateP256();
  const pk = privateKeyFromPem(p.privatePem, { allowP256: true });
  // Default verification is Ed25519 only.
  expect(verifySealed(p.publicPem, sealWith(pk, { a: 1 }))).toBe(false);
  expect(verifySealed(p.publicPem, sealWith(pk, { a: 1 }), P256)).toBe(true);
  // Issuer: a P-256 issuing key cannot be delegated, and a root-signed P-256 key document is not trusted.
  const state = join(tmp, "iss");
  const root = generateEd25519();
  const rootKey = privateKeyFromPem(root.privatePem);
  expect(() => delegate(state, rootKey, { publicPem: p.publicPem, role: "issuing", keyId: "p-1", validUntil: "2027-12-31" })).toThrow(/Ed25519/);
  delegate(state, rootKey, { publicPem: generateEd25519().publicPem, role: "issuing", keyId: "e-1", validUntil: "2027-12-31" });
  const iss = loadIssuer(state);
  const forged = sealWith(rootKey, { v: 1 as const, type: "stet-key" as const, key_id: "p-2", role: "issuing" as const, public_key: p.publicPem, not_before: "2026-01-01", not_after: "2027-12-31", root_sha256: keyFingerprint(root.publicPem) });
  const withP = { ...iss, keys: [...iss.keys, forged] };
  expect(trustedKey(withP, "p-2", [root.publicPem]).ok).toBe(false);
  expect(trustedKey(withP, "e-1", [root.publicPem]).ok).toBe(true);
  // A P-256 root: its key documents never verify.
  // Since 0.20 the issuer side refuses it before it signs; a hand-made document must still fail at the verifier.
  const proot = join(tmp, "iss-p");
  expect(() => delegate(proot, pk as never, { publicPem: generateEd25519().publicPem, role: "auditor", keyId: "a-1", validUntil: "2027-12-31", auditor: "auditor:x" })).toThrow(/root key must be Ed25519/);
  const pFp = keyFingerprint(p.publicPem);
  const aDoc = sealWith(pk as never, { v: 1 as const, type: "stet-key" as const, key_id: "a-1", role: "auditor" as const, public_key: generateEd25519().publicPem, not_before: "2026-01-01", not_after: "2027-12-31", auditor: "auditor:x", root_sha256: pFp });
  const tDoc = sealWith(pk as never, { v: 1 as const, type: "stet-tester" as const, domain: "redteam.example", kinds: ["redteam"], not_after: "2027-12-31", root_sha256: pFp });
  const pIssuer = { v: 1 as const, type: "stet-issuer" as const, name: "x", root: p.publicPem, keys: [aDoc], revoked_keys: [], accredited_testers: [tDoc] };
  expect(trustedKey(pIssuer, "a-1", [p.publicPem]).ok).toBe(false);
  // Tester accreditation signed by a P-256 root does not count.
  expect(testerAccredited(pIssuer, [p.publicPem], "redteam.example", "redteam", "2026-12-10").ok).toBe(false);
  // People: a P-256 person key is refused when added and when loaded.
  const folder = folderWith(generateEd25519(), join(tmp, "people"));
  expect(() => addPerson(folder, "person:a@x.example", p.publicPem)).toThrow(/Ed25519/);
  writeFileSync(join(folder, ".stet", "people.yml"), `people:\n  - id: person:a@x.example\n    key: |\n${p.publicPem.trim().split("\n").map((l) => `      ${l}`).join("\n")}\n`);
  expect(() => loadPeople(folder)).toThrow(/Ed25519/);
  // Witness: entries signed by a P-256 witness key never verify.
  const W = await import("../src/witness");
  const { writeCheckpoint } = await import("../src/proofs");
  const rf = folderWith(generateEd25519(), join(tmp, "wit"));
  writeReceipt(rf, { kind: "read", agent: "agent:x", tool: "get", facts: [] });
  const wfile = join(tmp, "witness.jsonl");
  W.appendWitness(wfile, { v: 1, type: "stet-witness-request", agent: "agent:acme.example/bot", key: publicKeyPem(rf), checkpoint: writeCheckpoint(rf) }, pk as never);
  expect(W.checkWitnessLog(W.witnessLines(readFileSync(wfile, "utf8")), p.publicPem).problems.length).toBeGreaterThan(0);
});

test("F-3: stet publish refuses a P-256 folder key", async () => {
  const { buildFactsDoc } = await import("../src/publish");
  const root = folderWith(generateP256());
  expect(() => buildFactsDoc(root, "acme.example")).toThrow(/Ed25519 folder key/);
  expect(buildFactsDoc(folderWith(generateEd25519(), join(tmp, "ed")), "acme.example").doc.sig).toBeDefined();
});

test("F-2/F-5: VMPL, MIGRATE_MA, min_tcb and report versions", () => {
  const ch = makeChain();
  const arkSha = keyFingerprint(new X509Certificate(ch.pems[2]!).publicKey.export({ type: "spki", format: "pem" }).toString());
  const b = Buffer.alloc(32, 9);
  const pol = { ark_sha256: [arkSha], measurements: [MEASUREMENT.toString("hex")] };
  const run = (over: Partial<Parameters<typeof makeReport>[0]> = {}, p: Record<string, unknown> = {}) =>
    problems(verifySevSnp(makeReport({ reportData: Buffer.concat([b, Buffer.alloc(32)]), chipId: ch.chipId, tcb: ch.tcb, ...over }, ch.vcek.privateKey), ch.pems, b, { ...pol, ...p } as never, AT, [arkSha]));
  expect(run()).toEqual([]);
  expect(run({ vmpl: 1 })).toEqual(["vmpl_mismatch"]);
  expect(run({ vmpl: 3 })).toEqual(["vmpl_mismatch"]);
  expect(run({ vmpl: 1 }, { vmpl: 1 })).toEqual([]);
  expect(run({}, { vmpl: 2 })).toEqual(["vmpl_mismatch"]);
  expect(run({ policy: 0x30000n | (1n << 18n) })).toEqual(["migration_agent_allowed"]);
  expect(run({ policy: 0x30000n | (1n << 18n) }, { allow_migrate_ma: true })).toEqual([]);
  expect(run({}, { min_tcb: { bl: 3, tee: 0, snp: 8, ucode: 115 } })).toEqual([]);
  expect(run({}, { min_tcb: { bl: 3, tee: 0, snp: 9, ucode: 115 } })).toEqual(["tcb_too_old"]);
  for (const version of [2, 3, 5]) expect(run({ version })).toEqual([]);
  for (const version of [1, 4, 6]) expect(run({ version })).toEqual(["bad_evidence"]);
});

test("F-5: a renewal needs fresh attestation evidence unless the policy allows reuse", () => {
  process.env.STET_TODAY = "2026-12-10";
  const op = join(tmp, "op");
  mkdirSync(op);
  const a = attested(op);
  const is = issuerState();
  const cert = issueIntoState(is.state, a.req, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: a.policy, extraRoot: a.arkSha, issued: "2026-12-10T00:00:00.000Z" });
  const renew = (policy: AttestPolicy) => renewIntoState(is.state, cert.serial, a.req, { reason: "scheduled", checks: CHECKS, priv: is.key, attestPolicy: policy, extraRoot: a.arkSha, issued: "2026-12-11T00:00:00.000Z" });
  expect(() => renew(a.policy)).toThrow(/evidence_reused.*sac_2026_000001/);
  // The same report with s replaced by n - s and other unsigned bytes has the same evidence_sha256.
  const raw = Buffer.from(a.req.attestation!.evidence, "base64");
  const mal = Buffer.from(raw);
  const N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
  const s = BigInt(`0x${Buffer.from(raw.subarray(0x2a0 + 72, 0x2a0 + 144)).reverse().toString("hex")}`);
  Buffer.from((N - s).toString(16).padStart(144, "0"), "hex").reverse().copy(mal, 0x2a0 + 72);
  mal.fill(0x77, 0x330);
  expect(evidenceDigest("sev-snp", mal)).toBe(evidenceDigest("sev-snp", raw));
  expect(sha(mal)).not.toBe(sha(raw));
  // With allow_evidence_reuse the old report may be used again.
  const ok = renew({ ...a.policy, "sev-snp": { ...a.policy["sev-snp"]!, allow_evidence_reuse: true } });
  expect(ok.cert.hardware?.evidence_sha256).toBe(cert.hardware!.evidence_sha256);
});

test("F-6: the attest policy is checked strictly", () => {
  const ok = { v: 1, type: "stet-attest-policy", "sev-snp": { ark_sha256: [MILAN_ARK], measurements: ["b".repeat(96)] } };
  expect(attestPolicyProblems(ok)).toEqual([]);
  const bad = (sn: Record<string, unknown>, top: Record<string, unknown> = {}) => attestPolicyProblems({ ...ok, ...top, "sev-snp": { ...ok["sev-snp"], ...sn } });
  expect(bad({ ark_sha256: "a".repeat(64) }).join()).toContain("ark_sha256"); // a string matched by substring before
  expect(bad({ ark_sha256: ["a".repeat(63)] }).join()).toContain("ark_sha256");
  expect(bad({ ark_sha256: ["A".repeat(64)] }).join()).toContain("ark_sha256");
  expect(bad({ measurements: ["b".repeat(64)] }).join()).toContain("measurements");
  expect(bad({ measurements: [] }).join()).toContain("measurements");
  expect(bad({ allow_debug: "yes" }).join()).toContain("allow_debug");
  expect(bad({ vmpl: 4 }).join()).toContain("vmpl");
  expect(bad({ min_tcb: { bl: 1, tee: 1, snp: 1 } }).join()).toContain("min_tcb");
  expect(bad({ extra: 1 }).join()).toContain("unknown field sev-snp.extra");
  expect(bad({}, { tdx: {} }).join()).toContain("unknown field tdx");
  expect(bad({}, { v: 2 }).join()).toContain("v1");
  // verifyAttestation and verifySevSnp refuse an invalid policy instead of matching it loosely.
  const m = milan();
  expect(problems(verifySevSnp(m.report, m.certs, Buffer.alloc(32), { ark_sha256: MILAN_ARK as never, measurements: [MILAN_MEASUREMENT], allow_debug: true }, AT))).toEqual(["no_policy"]);
});

test("F-7: DER reader refuses non-minimal and truncated encodings", async () => {
  const D = await import("../src/der");
  expect(D.oidText(Buffer.from([0x2b, 6, 1]))).toBe("1.3.6.1");
  expect(() => D.oidText(Buffer.from([0x2b, 0x80, 6, 1]))).toThrow(/non-minimal/);
  expect(() => D.oidText(Buffer.from([0x2b, 6, 1, 0x81]))).toThrow(/truncated/);
  expect(() => D.oidText(Buffer.from([0x2b, ...Array(10).fill(0xff), 0x7f]))).toThrow(/too large/);
  expect(() => D.intValue(Buffer.from([0, 5]))).toThrow(/non-minimal/);
  expect(D.intValue(Buffer.from([0, 0x80]))).toBe(128);
  expect(() => D.readTlv(Buffer.from([0x04, 0x81, 5, 1, 2, 3, 4, 5]))).toThrow(/non-minimal/);
  // verifySevSnp never throws, also on broken certificates.
  const m = milan();
  const der = Buffer.from(new X509Certificate(m.certs[0]!).raw);
  for (let i = 0; i < der.length; i += 7) {
    const d = Buffer.from(der);
    d[i] = d[i]! ^ 1;
    const pem = `-----BEGIN CERTIFICATE-----\n${d.toString("base64").replace(/.{64}/g, "$&\n")}\n-----END CERTIFICATE-----\n`;
    expect(() => verifySevSnp(m.report, [pem, m.certs[1]!, m.certs[2]!], Buffer.alloc(32), { ark_sha256: [MILAN_ARK], measurements: [MILAN_MEASUREMENT], allow_debug: true }, AT)).not.toThrow();
  }
});

// F-4: the Secure Enclave helper cache must be private (no compile needed for these checks).
test.skipIf(process.platform !== "darwin")("F-4: a shared, planted or changed helper is never run", async () => {
  const H = await import("../src/hwkeys");
  const { chmodSync, symlinkSync } = await import("node:fs");
  const hash = (await import("node:crypto")).createHash("sha256").update(H.SE_HELPER_SOURCE).digest("hex").slice(0, 16);
  const old = process.env.STET_CACHE_DIR;
  try {
    // World-writable cache folder.
    const shared = join(tmp, "shared");
    mkdirSync(join(shared, "bin"), { recursive: true });
    chmodSync(shared, 0o777);
    process.env.STET_CACHE_DIR = shared;
    expect(() => H.seHelperPath()).toThrow(/writable by group or others/);
    // Symlinked helper folder.
    const link = join(tmp, "link");
    mkdirSync(link, { mode: 0o700 });
    mkdirSync(join(tmp, "elsewhere"), { mode: 0o700 });
    symlinkSync(join(tmp, "elsewhere"), join(link, "bin"));
    process.env.STET_CACHE_DIR = link;
    expect(() => H.seHelperPath()).toThrow(/symlink/);
    // A planted helper without, or with a wrong, sha256 file.
    const priv = join(tmp, "priv");
    mkdirSync(join(priv, "bin"), { recursive: true, mode: 0o700 });
    chmodSync(priv, 0o700);
    process.env.STET_CACHE_DIR = priv;
    const bin = join(priv, "bin", `stet-se-${hash}`);
    writeFileSync(bin, "#!/bin/sh\ntouch planted\n", { mode: 0o700 });
    expect(() => H.seHelperPath()).toThrow(/missing/);
    writeFileSync(`${bin}.sha256`, "0".repeat(64) + "\n", { mode: 0o600 });
    expect(() => H.seHelperPath()).toThrow(/does not match/);
    expect(() => HARDWARE_BACKENDS["secure-enclave"]!.sign("aGFuZGxl", Buffer.from("x"))).toThrow(/does not match/);
    // A helper writable by others, even with a matching hash.
    writeFileSync(`${bin}.sha256`, sha(readFileSync(bin)) + "\n", { mode: 0o600 });
    chmodSync(bin, 0o777);
    expect(() => H.seHelperPath()).toThrow(/writable by group or others/);
    expect(existsSync(join(process.cwd(), "planted"))).toBe(false);
  } finally {
    if (old === undefined) delete process.env.STET_CACHE_DIR;
    else process.env.STET_CACHE_DIR = old;
  }
});

// ---------- review N-1, N-2, N-3, min_tcb ----------

const lastLog = (state: string) => JSON.parse(readLogLines(state).at(-1)!) as Record<string, unknown>;

test("N-3: evidence_sha256 normal form is r and low s as 48-byte big-endian (fixed vector: AMD Milan sample)", () => {
  const r = milan().report;
  expect(evidenceDigest("sev-snp", r)).toBe("3c41b795551edb23df7294c645475540455b379c2ff88eacbfff3d4ff3710d72");
  // The same by hand, as AGENT-CERT.md says it.
  const N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
  const be = (b: Buffer) => BigInt(`0x${Buffer.from(b).reverse().toString("hex")}`);
  let sv = be(r.subarray(0x2a0 + 72, 0x2a0 + 144));
  if (sv > N >> 1n) sv = N - sv;
  const b48 = (n: bigint) => Buffer.from(n.toString(16).padStart(96, "0"), "hex");
  expect(b48(sv).length).toBe(48);
  expect(sha(Buffer.concat([r.subarray(0, 0x2a0), b48(be(r.subarray(0x2a0, 0x2a0 + 72))), b48(sv)]))).toBe(evidenceDigest("sev-snp", r));
});

test("N-1: a report is used once in the whole issuer state, on issue and renew, also when only the log has it", () => {
  process.env.STET_TODAY = "2026-12-10";
  const op = join(tmp, "op");
  mkdirSync(op);
  const a = attested(op);
  const is = issuerState();
  const issue = (policy = a.policy, req = a.req) => issueIntoState(is.state, req, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: policy, extraRoot: a.arkSha, issued: "2026-12-10T00:00:00.000Z" });
  const cert = issue();
  const line = lastLog(is.state);
  expect(line).toMatchObject({ event: "issue", evidence_sha256: cert.hardware!.evidence_sha256, min_tcb: "none" });
  expect(line.attest_nonce).toBeUndefined();
  // A second issue with the same report (the reviewer's reuse.ts): refused.
  expect(() => issue()).toThrow(/evidence_reused.*sac_2026_000001/);
  // The certificate file is gone: the log line still refuses it.
  rmSync(join(is.state, "certs", `${cert.serial}.json`));
  expect(() => issue()).toThrow(/evidence_reused.*log line/);
  // Another agent of another operator with the same report bytes (binding differs) never gets past the state check either.
  const op2 = join(tmp, "op2");
  mkdirSync(op2);
  const b = attested(op2);
  const stolen = sealWith(folderPrivateKey(op2), (({ sig: _s, ...x }) => x)({ ...b.req, attestation: a.req.attestation }) as AgentRequest) as AgentRequest;
  expect(() => issue(a.policy, stolen)).toThrow(/evidence_reused/);
  // A new report for the same agent is fine.
  const fresh = attested(op, a.chain, {}, undefined, a.req);
  expect(fresh.req.attestation!.evidence_sha256).not.toBe(a.req.attestation!.evidence_sha256);
  expect(issue({ ...a.policy, "sev-snp": { ...a.policy["sev-snp"]!, ark_sha256: [fresh.arkSha] } }, fresh.req).hardware).toBeDefined();
  // allow_evidence_reuse turns the check off.
  expect(issue({ ...a.policy, "sev-snp": { ...a.policy["sev-snp"]!, allow_evidence_reuse: true } }).hardware).toBeDefined();
});

test("min_tcb: optional, but without it issue warns and the log line records min_tcb none", () => {
  process.env.STET_TODAY = "2026-12-10";
  const op = join(tmp, "op");
  mkdirSync(op);
  const a = attested(op);
  expect(minTcbWarning(a.policy, "p.json")).toMatch(/p.json has no sev-snp.min_tcb.*min_tcb: none/);
  const withTcb: AttestPolicy = { ...a.policy, "sev-snp": { ...a.policy["sev-snp"]!, min_tcb: { bl: 0, tee: 0, snp: 0, ucode: 0 } } };
  expect(minTcbWarning(withTcb, "p.json")).toBeUndefined();
  expect(minTcbWarning({ v: 1, type: "stet-attest-policy" }, "p.json")).toBeUndefined();
  const is = issuerState();
  issueIntoState(is.state, a.req, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: withTcb, extraRoot: a.arkSha, issued: "2026-12-10T00:00:00.000Z" });
  expect(lastLog(is.state).min_tcb).toBeUndefined();
  // A certificate without hardware never gets the attestation fields.
  issueIntoState(is.state, a.req, { level: "verified", checks: CHECKS, priv: is.key, issued: "2026-12-10T00:00:00.000Z" });
  expect(Object.keys(lastLog(is.state)).filter((k) => ["evidence_sha256", "attest_nonce", "min_tcb"].includes(k))).toEqual([]);
});

test("N-1: issuer nonce: requires_nonce, signed by this issuer, max_age_days, used once", () => {
  process.env.STET_TODAY = "2026-12-10";
  const is = issuerState();
  const op = join(tmp, "op");
  mkdirSync(op);
  const req = operatorWithBuild(op);
  const chain = makeChain();
  const nonce = makeAttestNonce(is.state, is.key, "2026-12-09T12:00:00.000Z");
  expect(nonce).toMatchObject({ v: 1, type: "stet-attest-nonce", key_id: "t-1", issued: "2026-12-09T12:00:00.000Z" });
  expect(nonce.nonce).toMatch(/^[0-9a-f]{64}$/);
  expect(makeAttestNonce(is.state, is.key).nonce).not.toBe(nonce.nonce);
  // The nonce is part of the binding.
  expect(attestBinding(req.agent.receipt_key, req.agent.build!.sha256, nonce.nonce).equals(attestBinding(req.agent.receipt_key, req.agent.build!.sha256))).toBe(false);
  const a = attested(op, chain, {}, nonce, req);
  const pol = (extra: Record<string, unknown> = {}): AttestPolicy => ({ ...a.policy, "sev-snp": { ...a.policy["sev-snp"]!, requires_nonce: true, max_age_days: 2, ...extra } });
  const issue = (r: AgentRequest, policy = pol(), issued = "2026-12-10T00:00:00.000Z") => issueIntoState(is.state, r, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: policy, extraRoot: a.arkSha, issued });
  // No nonce but the policy requires one.
  const plain = attested(op, chain, {}, undefined, req);
  expect(() => issue(plain.req)).toThrow(/nonce_missing/);
  // A nonce of another issuer.
  const other = issuerState2();
  const foreign = attested(op, chain, {}, makeAttestNonce(other.state, other.key, "2026-12-09T12:00:00.000Z"), req);
  expect(() => issue(foreign.req)).toThrow(/nonce_invalid.*not a nonce of this issuer/);
  // A nonce whose time was changed after signing.
  const moved = attested(op, chain, {}, { ...nonce, issued: "2026-12-09T23:00:00.000Z" }, req);
  expect(() => issue(moved.req)).toThrow(/nonce_invalid/);
  // A nonce from after the issue time.
  expect(() => issue(a.req, pol(), "2026-12-09T00:00:00.000Z")).toThrow(/nonce_invalid.*after the issue time/);
  // Too old.
  expect(() => issue(a.req, pol(), "2026-12-12T00:00:01.000Z")).toThrow(/nonce_expired/);
  // A report bound without the nonce, but the attestation claims it: the binding does not match.
  const claimed = sealWith(folderPrivateKey(op), (({ sig: _s, ...x }) => x)({ ...req, attestation: { ...plain.req.attestation!, nonce } }) as AgentRequest) as AgentRequest;
  expect(() => issue(claimed)).toThrow(/binding_mismatch/);
  // All good: the certificate is attested and the log line records the nonce.
  const cert = issue(a.req);
  expect(cert.hardware).toBeDefined();
  expect(lastLog(is.state)).toMatchObject({ attest_nonce: nonce.nonce, evidence_sha256: cert.hardware!.evidence_sha256, min_tcb: "none" });
  // The same nonce with a new report: used once.
  const again = attested(op, chain, {}, nonce, req);
  expect(again.req.attestation!.evidence_sha256).not.toBe(a.req.attestation!.evidence_sha256);
  expect(() => issue(again.req)).toThrow(/nonce_reused/);
  // Policy: max_age_days only with requires_nonce.
  expect(attestPolicyProblems({ v: 1, type: "stet-attest-policy", "sev-snp": { ark_sha256: ["a".repeat(64)], measurements: ["b".repeat(96)], max_age_days: 1 } }).join()).toContain("requires_nonce");
  expect(attestPolicyProblems({ v: 1, type: "stet-attest-policy", "sev-snp": { ark_sha256: ["a".repeat(64)], measurements: ["b".repeat(96)], requires_nonce: true, max_age_days: 0 } }).join()).toContain("max_age_days");
  expect(attestPolicyProblems(pol(), [a.arkSha])).toEqual([]);
});

function issuerState2() {
  const state = join(tmp, "issuer2");
  const root = generateEd25519();
  const k = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: k.publicPem, role: "issuing", keyId: "t-1", validFrom: "2026-12-01", validUntil: "2027-12-31", ts: "2026-12-01T00:00:00.000Z" });
  return { state, key: privateKeyFromPem(k.privatePem) };
}

test.skipIf(process.platform !== "darwin")("N-2: every parent of the helper cache must be safe (0777 non-sticky refused, sticky like /tmp allowed)", async () => {
  const H = await import("../src/hwkeys");
  const { chmodSync } = await import("node:fs");
  const { spawnSync } = await import("node:child_process");
  const hash = (await import("node:crypto")).createHash("sha256").update(H.SE_HELPER_SOURCE).digest("hex").slice(0, 16);
  const old = process.env.STET_CACHE_DIR;
  const plant = (parentMode: number) => {
    const parent = join(tmp, `parent-${parentMode.toString(8)}`);
    const base = join(parent, "stet");
    mkdirSync(join(base, "bin"), { recursive: true, mode: 0o700 });
    chmodSync(base, 0o700);
    chmodSync(join(base, "bin"), 0o700);
    const bin = join(base, "bin", `stet-se-${hash}`);
    writeFileSync(bin, "#!/bin/sh\n", { mode: 0o700 });
    writeFileSync(`${bin}.sha256`, sha(readFileSync(bin)) + "\n", { mode: 0o600 });
    // Bun's chmodSync drops the sticky bit: use chmod(1).
    expect(spawnSync("chmod", [parentMode.toString(8), parent]).status).toBe(0);
    process.env.STET_CACHE_DIR = base;
    return bin;
  };
  try {
    plant(0o777);
    expect(() => H.seHelperPath()).toThrow(/group or others can write without the sticky bit/);
    plant(0o775);
    expect(() => H.seHelperPath()).toThrow(/without the sticky bit/);
    const bin = plant(0o1777);
    expect(H.seHelperPath()).toBe(bin);
    // A parent of the parent counts too.
    const deep = join(tmp, "open", "a", "b");
    mkdirSync(join(deep, "stet", "bin"), { recursive: true, mode: 0o700 });
    chmodSync(join(tmp, "open"), 0o777);
    process.env.STET_CACHE_DIR = join(deep, "stet");
    expect(() => H.seHelperPath()).toThrow(/inside .*open/);
    // The path as written also counts: a symlink in an open folder is refused even if its target is private.
    const { symlinkSync } = await import("node:fs");
    mkdirSync(join(tmp, "target", "stet", "bin"), { recursive: true, mode: 0o700 });
    symlinkSync(join(tmp, "target"), join(tmp, "open", "link"));
    process.env.STET_CACHE_DIR = join(tmp, "open", "link", "stet");
    expect(() => H.seHelperPath()).toThrow(/inside .*open/);
    expect(() => H.assertSafeParents(join(tmp, "target", "stet"), "x")).not.toThrow();
  } finally {
    if (old === undefined) delete process.env.STET_CACHE_DIR;
    else process.env.STET_CACHE_DIR = old;
  }
});

// ---------- 0.14: pinned AMD roots; the policy only narrows; --trust-extra-root ----------

test("pinned roots: the real Milan chain passes with no ark_sha256 in the policy; a policy can narrow it", () => {
  const m = milan();
  const pol = { measurements: [MILAN_MEASUREMENT], allow_debug: true };
  const r = verifySevSnp(m.report, m.certs, Buffer.alloc(32), pol, AT);
  // Chain and signature pass against the pinned ARK-Milan; only the binding differs (the sample is not bound to Stet).
  expect(problems(r)).toEqual(["report_data_mismatch"]);
  expect(r.root_sha256).toBe(MILAN_ARK);
  expect(problems(verifySevSnp(m.report, m.certs, Buffer.alloc(32), { ...pol, ark_sha256: [MILAN_ARK] }, AT))).toEqual(["report_data_mismatch"]);
  // Narrowed to Genoa: the Milan chain is refused.
  expect(problems(verifySevSnp(m.report, m.certs, Buffer.alloc(32), { ...pol, ark_sha256: [GENOA_ARK] }, AT))).toEqual(["untrusted_root"]);
});

test("pinned roots: an unknown root fails without --trust-extra-root, on verify and on issue", () => {
  process.env.STET_TODAY = "2026-12-10";
  const op = join(tmp, "op");
  mkdirSync(op);
  const a = attested(op);
  const open: AttestPolicy = { v: 1, type: "stet-attest-policy", "sev-snp": { measurements: [MEASUREMENT.toString("hex")] } };
  const res = verifyAttestation(a.req.attestation!, a.req.agent.receipt_key, a.req.agent.build!.sha256, open, AT);
  expect(problems(res)).toEqual(["untrusted_root"]);
  expect(res.problems[0]!.detail).toContain("not a pinned AMD root");
  // With the root named as an extra root it passes.
  expect(verifyAttestation(a.req.attestation!, a.req.agent.receipt_key, a.req.agent.build!.sha256, open, AT, [a.arkSha]).ok).toBe(true);
  const is = issuerState();
  expect(() => issueIntoState(is.state, a.req, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: open, issued: "2026-12-10T00:00:00.000Z" })).toThrow(/untrusted_root/);
  // A policy that lists the root without the flag is not valid (it would widen trust).
  expect(() => issueIntoState(is.state, a.req, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: a.policy, issued: "2026-12-10T00:00:00.000Z" })).toThrow(/no_policy.*not a pinned AMD root/);
  // An extra root that is not a sha256 is refused, never matched loosely.
  expect(problems(verifyAttestation(a.req.attestation!, a.req.agent.receipt_key, a.req.agent.build!.sha256, open, AT, ["x"]))).toEqual(["no_policy"]);
  expect(problems(verifySevSnp(a.report, a.chain.pems, Buffer.alloc(32), open["sev-snp"]!, AT, ["x"]))).toEqual(["no_policy"]);
});

test("pinned roots: a policy listing a non-pinned root is invalid; pinned subsets are valid", () => {
  const pol = (ark: string[]) => ({ v: 1, type: "stet-attest-policy", "sev-snp": { ark_sha256: ark, measurements: ["b".repeat(96)] } });
  expect(attestPolicyProblems(pol([MILAN_ARK, GENOA_ARK]))).toEqual([]);
  expect(attestPolicyProblems({ v: 1, type: "stet-attest-policy", "sev-snp": { measurements: ["b".repeat(96)] } })).toEqual([]);
  expect(attestPolicyProblems(pol([MILAN_ARK, "c".repeat(64)])).join()).toContain(`ark_sha256 ${"c".repeat(64)} is not a pinned AMD root`);
  expect(attestPolicyProblems(pol(["c".repeat(64)]), ["c".repeat(64)])).toEqual([]);
  expect(attestPolicyProblems(pol([])).join()).toContain("non-empty");
});

test("CLI: --trust-extra-root warns, issues, and the log line records extra_root_sha256; without it the issue fails", () => {
  const CLI = join(import.meta.dir, "..", "src", "cli.ts");
  const op = join(tmp, "op");
  mkdirSync(op);
  const a = attested(op);
  const state = join(tmp, "issuer");
  const root = generateEd25519();
  const k = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: k.publicPem, role: "issuing", keyId: "t-1", validFrom: "2026-01-01", validUntil: "2099-12-31", ts: "2026-01-01T00:00:00.000Z" });
  writeFileSync(join(tmp, "req.json"), JSON.stringify(a.req));
  writeFileSync(join(tmp, "checks.yml"), CHECKS.map((c) => `- id: ${c.id}\n  result: pass\n`).join(""));
  writeFileSync(join(tmp, "ark.pem"), a.chain.pems[2]!);
  writeFileSync(join(tmp, "open.json"), JSON.stringify({ v: 1, type: "stet-attest-policy", "sev-snp": { measurements: [MEASUREMENT.toString("hex")], min_tcb: a.chain.tcb } }));
  writeFileSync(join(tmp, "listed.json"), JSON.stringify(a.policy));
  writeFileSync(join(tmp, "milan-ark.pem"), splitPem(readFileSync(join(MILAN, "ask-ark.pem"), "utf8"))[1]!);
  const run = (...extra: string[]) => {
    const p = Bun.spawnSync(["bun", CLI, "issuer", "issue", join(tmp, "req.json"), "--mandate", join(op, "mandate.json"), "--level", "verified", "--checks", join(tmp, "checks.yml"), "--key", "-", "--state", state, "--json", ...extra], { env: { ...process.env, STET_TODAY: "2026-12-10" }, stdin: Buffer.from(k.privatePem) });
    return { code: p.exitCode, out: p.stdout.toString(), err: p.stderr.toString() };
  };
  // Without the flag: the open policy ends in untrusted_root, the listing policy is not valid.
  const no = run("--attest-policy", join(tmp, "open.json"));
  expect(no.code).not.toBe(0);
  expect(no.out + no.err).toContain("untrusted_root");
  const listed = run("--attest-policy", join(tmp, "listed.json"));
  expect(listed.code).toBe(2);
  expect(listed.out + listed.err).toContain("not a pinned AMD root");
  // A pinned root as an extra root is refused (it adds nothing), and the flag needs --attest-policy.
  expect(run("--attest-policy", join(tmp, "open.json"), "--trust-extra-root", join(tmp, "milan-ark.pem")).code).toBe(2);
  expect(run("--trust-extra-root", join(tmp, "ark.pem")).code).toBe(2);
  // With the flag: a warning, a certificate with hardware, and the log line names the root.
  const ok = run("--attest-policy", join(tmp, "listed.json"), "--trust-extra-root", join(tmp, "ark.pem"));
  expect(ok.code).toBe(0);
  expect(ok.err).toContain("--trust-extra-root");
  expect(ok.err).toContain(a.arkSha);
  expect(JSON.parse(ok.out).hardware.root_sha256).toBe(a.arkSha);
  const line = JSON.parse(readLogLines(state).at(-1)!);
  expect(line).toMatchObject({ event: "issue", extra_root_sha256: a.arkSha });
  // A public-key PEM works the same way.
  writeFileSync(join(tmp, "ark-key.pem"), new X509Certificate(a.chain.pems[2]!).publicKey.export({ type: "spki", format: "pem" }).toString());
  const fresh = attested(op, a.chain, {}, undefined, a.req);
  writeFileSync(join(tmp, "req.json"), JSON.stringify(fresh.req));
  const ok2 = run("--attest-policy", join(tmp, "open.json"), "--trust-extra-root", join(tmp, "ark-key.pem"));
  expect(ok2.code).toBe(0);
  expect(JSON.parse(readLogLines(state).at(-1)!).extra_root_sha256).toBe(a.arkSha);
}, 30_000);

test("extra_root_sha256 only on a certificate whose chain ends in the extra root", () => {
  process.env.STET_TODAY = "2026-12-10";
  const op = join(tmp, "op");
  mkdirSync(op);
  const a = attested(op);
  const is = issuerState();
  // The fake root is extra, but a renewal or issue whose chain ends elsewhere records nothing: check the helper path.
  const cert = issueIntoState(is.state, a.req, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: a.policy, extraRoot: a.arkSha, issued: "2026-12-10T00:00:00.000Z" });
  expect(JSON.parse(readLogLines(is.state).at(-1)!).extra_root_sha256).toBe(a.arkSha);
  const plain = issueIntoState(is.state, a.req, { level: "verified", checks: CHECKS, priv: is.key, extraRoot: a.arkSha, issued: "2026-12-10T00:00:00.000Z" });
  expect(plain.hardware).toBeUndefined();
  expect(JSON.parse(readLogLines(is.state).at(-1)!).extra_root_sha256).toBeUndefined();
  expect(cert.hardware!.root_sha256).toBe(a.arkSha);
});

test("F118: min_tcb holds for the committed and the launch firmware too", () => {
  const ch = makeChain();
  const arkSha = keyFingerprint(new X509Certificate(ch.pems[2]!).publicKey.export({ type: "spki", format: "pem" }).toString());
  const b = Buffer.alloc(32, 9);
  const pol = { ark_sha256: [arkSha], measurements: [MEASUREMENT.toString("hex")] };
  const run = (over: object, p: object) => verifySevSnp(makeReport({ reportData: Buffer.concat([b, Buffer.alloc(32)]), chipId: ch.chipId, tcb: ch.tcb, ...over }, ch.vcek.privateKey), ch.pems, b, { ...pol, ...p } as never, AT, [arkSha]).problems;
  const min = { min_tcb: ch.tcb };
  const old = (k: "bl" | "snp" | "ucode") => ({ ...ch.tcb, [k]: ch.tcb[k] - 1 });
  const zero = { bl: 0, tee: 0, snp: 0, ucode: 0 };
  expect(run({}, min)).toEqual([]);
  for (const k of ["bl", "snp", "ucode"] as const) {
    expect(run({ launchTcb: old(k) }, min)).toEqual([{ problem: "tcb_too_old", detail: expect.stringMatching(new RegExp(`^LAUNCH_TCB ${k} \\d+ < \\d+.*allow_live_update`)) }]);
    expect(run({ committedTcb: old(k) }, min)).toEqual([{ problem: "tcb_too_old", detail: expect.stringMatching(new RegExp(`^COMMITTED_TCB ${k} \\d+ < \\d+$`)) }]);
  }
  // A field that the firmware left empty proves nothing. Without min_tcb nothing is compared, as before.
  expect(run({ launchTcb: zero }, min).map((p) => p.problem)).toEqual(["tcb_too_old"]);
  expect(run({ launchTcb: zero, committedTcb: zero }, {})).toEqual([]);
  // The policy can accept a guest that was live-updated. The committed firmware still counts.
  expect(run({ launchTcb: old("snp") }, { ...min, allow_live_update: true })).toEqual([]);
  expect(run({ committedTcb: old("snp") }, { ...min, allow_live_update: true }).map((p) => p.problem)).toEqual(["tcb_too_old"]);
  const policy = (x: object) => attestPolicyProblems({ v: 1, type: "stet-attest-policy", "sev-snp": { ...pol, ...x } }, [arkSha]);
  expect(policy({ ...min, allow_live_update: true })).toEqual([]);
  expect(policy({ ...min, allow_live_update: "yes" }).join()).toContain("allow_live_update must be true or false");
  expect(policy({ allow_live_update: true }).join()).toContain("needs min_tcb");
});
