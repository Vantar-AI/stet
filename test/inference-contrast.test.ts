// 0.15 phase 2: adapter contrast/1 (a Contrast coordinator's attestation document, INFERENCE.md, Adapter contrast/1).
// The real document in test/vectors/inference/contrast-privatemode-2026-12-09 was captured from a live deployment on
// 2026-12-09: its report is signed by a real AMD Genoa chip and verifies against the pinned Genoa root. It binds the
// capture's nonce, not a Stet binding, so the full issue path runs with a synthetic document (test/helpers/contrast.ts).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certShapeProblems, issueIntoState, makeAttestNonce, verifyCert, writeRequest, type AgentRequest } from "./helpers/agentcert";
import { buildManifest, writeManifest, type BuildManifest } from "../src/build";
import { delegate, loadIssuer, loadRevocations, readLogLines, type LogEntry } from "../src/issuer";
import { contrastReportData, parseContrast, policyModels, readSnpAttestation, snpReportFromProto, CONTRAST_MAX_DOCUMENT_BYTES } from "../src/inference-contrast";
import { fetchInferenceDocument, parseHeader } from "../src/inference-fetch";
import { inferenceAttestationShapeProblems, inferenceBinding, makeInferenceAttestation, verifyInference, INFERENCE_ADAPTERS, type InferenceAttestation, type InferencePolicy } from "../src/inference";
import { generateEd25519, keyFingerprint, privateKeyFromPem, sealWith, sha } from "../src/keys";
import { folderPrivateKey } from "../src/receipts";
import { evidenceDigest, verifySevSnpReportData } from "../src/tee";
import { isPinnedArk } from "../src/tee-roots";
import { assemble, attestationProto, COORDINATOR_HOST_DATA, makeContrastDoc, makeContrastParts, pbBytes, pbKey, pbVarint, policyText, reportToProto } from "./helpers/contrast";
import { makeChain, makeReport, MEASUREMENT } from "./helpers/snp";

const VEC = join(import.meta.dir, "vectors", "inference", "contrast-privatemode-2026-12-09");
const REAL = readFileSync(join(VEC, "doc.json"));
const REAL_NONCE = Buffer.from(readFileSync(join(VEC, "nonce.hex"), "utf8").trim(), "hex");
const REAL_DEPLOYMENT = "28bf838e62995e6296828ef78ae82c4f7aa25a189d177ded1c362d943a815c6c";
const REAL_MEASUREMENT = "2659c09dff68c5d4bf5dc69eeec8b9c4877ef10871b4624a98b21bb936b89cbf34d73a6584fbb4b20beb2b634ce75e4e";
// HOST_DATA of the real report: sha256 of the coordinator's Kata policy (the policy whose image is
// ghcr.io/edgelesssys/contrast/coordinator:v1.27.0@sha256:790c4f…), listed in the manifest with Role "coordinator".
const REAL_HOST_DATA = "ba3025e15306f546c9e159e78c977e085e1ac110d25d3c89d925355067b30fd6";
const GENOA_ARK = "429a69c9422aa258ee4d8db5fcda9c6470ef15f8cd5a9cebd6cbc7d90b863831";
// dm-verity root hashes of the model disks the 8 policies pin (cross-checked with the provider's public models.yaml
// on 2026-12-09: 7 of its 10 models are served by this deployment).
const REAL_MODELS: Record<string, string> = {
  "173c5941da5e2d0b625c479e228151a2129bcc5af2bfc89e03ae475c1d047f83": "deepseek-ai/DeepSeek-OCR-2",
  "68eb8a67f4319201fa22bc0686bdeff6f7e242d29a37c665d559ce362a98728d": "openai/whisper-large-v3",
  a19e31d4c7da198b4905539ac00e55b93f377ecc4048e287810b2cf3a197cb29: "openai/gpt-oss-120b",
  c5dcd713fffc38c956bbd41fb299c360ed07d60de61938a6ff2729f6c3acd245: "nvidia/GLM-5.3-Flash-NVFP4",
  ceaf8460e24811dfd96beba0aa482409b896a0053c404dede582ce5425c4cc9d: "mistralai/Voxtral-Mini-3B-2507",
  d61585d7bb515608adbf2e7d2fa84dec126f05955026a53175d109bd26772924: "boboliu/Qwen3-Embedding-4B-W4A16-G128",
  df66c4cfc7f34c4f7aefd710795a511cde8384677cd041220a04b55541a07d75: "nvidia/GLM-5.3-NVFP4",
};
const GPT_OSS = "a19e31d4c7da198b4905539ac00e55b93f377ecc4048e287810b2cf3a197cb29";
const CAPTURED = new Date("2026-12-09T12:00:00Z");
const PROVIDER = "org:inference.example";
const MODEL = "1".repeat(64);
const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
const CLI = join(import.meta.dir, "..", "src", "cli.ts");

let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-contrast-"));
  process.env.STET_STATE_DIR = join(tmp, "state");
  process.env.STET_TODAY = "2026-12-10";
  delete process.env.STET_MANDATE;
  delete process.env.STET_BUILD;
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_TODAY;
});

const realJson = () => JSON.parse(REAL.toString("utf8")) as Record<string, unknown>;
const reJson = (x: unknown) => Buffer.from(JSON.stringify(x));
const parseErr = (doc: Buffer): string => {
  try {
    parseContrast(doc);
  } catch (e) {
    return (e as Error).message;
  }
  return "parsed";
};
/** The real raw_attestation_doc with bytes appended (a malformed protobuf). */
const withRaw = (raw: Buffer) => reJson({ ...realJson(), raw_attestation_doc: raw.toString("base64") });
const realRaw = () => Buffer.from(realJson().raw_attestation_doc as string, "base64");

function operator(dir: string, revision = `sha256:${MODEL}`): { req: AgentRequest; build: BuildManifest } {
  mkdirSync(join(dir, ".stet", "keys"), { recursive: true });
  const k = generateEd25519();
  writeFileSync(join(dir, ".stet", "keys", "private.pem"), k.privatePem);
  writeFileSync(join(dir, ".stet", "keys", "public.pem"), k.publicPem);
  const mandate = join(dir, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.example/bot", actions: ["answer_questions"], signed_by: "person:jane@acme.example" }));
  const build = buildManifest(dir, { model: { provider: "some-host", id: "open-model", revision }, tools: [{ name: "search_kb", version: "1.0.0" }] }, sha(readFileSync(mandate)));
  const buildFile = join(dir, "build.json");
  writeFileSync(buildFile, JSON.stringify(build));
  const req = buildRequest(dir, { id: "agent:acme.example/bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile: mandate, buildFile });
  return { req, build };
}

const arkOf = (chain: ReturnType<typeof makeChain>) => keyFingerprint(new X509Certificate(chain.pems[2]!).publicKey.export({ type: "spki", format: "pem" }).toString());
const policyFor = (deployment: string, measurement: string, extra: Record<string, unknown> = {}, ark?: string[], models = [MODEL, GPT_OSS], host_data = COORDINATOR_HOST_DATA.toString("hex")): InferencePolicy =>
  ({ v: 1, type: "stet-inference-policy", providers: { [PROVIDER]: { adapter: "contrast/1", deployments: [{ deployment_sha256: deployment, measurements: [measurement], models, host_data, report_data_from_measured_code: true }], platforms: { "sev-snp": { ...(ark ? { ark_sha256: ark } : {}), requires_nonce: false, ...extra } } } } }) as InferencePolicy;
const problemsOf = (r: { problems: { problem: string }[] }) => r.problems.map((p) => p.problem);

// ---------- the real document ----------

test("real: parse gives the deployment (manifest sha256), the coordinator measurement and the model disks", () => {
  const p = INFERENCE_ADAPTERS["contrast/1"]!.parse(REAL);
  expect(p.platform).toBe("sev-snp");
  expect(p.deployment_sha256).toBe(REAL_DEPLOYMENT);
  expect(p.report.length).toBe(0x4a0);
  expect(p.report.subarray(0x90, 0xc0).toString("hex")).toBe(REAL_MEASUREMENT);
  expect(p.report.readUInt32LE(0)).toBe(5); // report version 5 (Genoa)
  expect(p.models).toEqual(Object.keys(REAL_MODELS).sort());
  // HOST_DATA is the coordinator's policy hash: a policy the manifest lists with Role "coordinator", whose container
  // image is the Contrast coordinator. The launch measurement is the pod VM image, the manifest's reference value for
  // the workers too, so it alone does not identify the coordinator.
  expect(p.report.subarray(0xc0, 0xe0).toString("hex")).toBe(REAL_HOST_DATA);
  const x = realJson();
  const manifest = JSON.parse(Buffer.from((x.manifests as string[])[0]!, "base64").toString("utf8")) as { Policies: Record<string, { Role?: string }>; ReferenceValues: { snp: { TrustedMeasurement: string }[] } };
  expect(manifest.Policies[REAL_HOST_DATA]!.Role).toBe("coordinator");
  expect(manifest.ReferenceValues.snp.map((r) => r.TrustedMeasurement)).toContain(REAL_MEASUREMENT);
  const coord = (x.policies as string[]).map((b) => Buffer.from(b, "base64")).find((b) => sha(b) === REAL_HOST_DATA)!;
  expect(coord.toString("utf8")).toContain("ghcr.io/edgelesssys/contrast/coordinator:v1.27.0@sha256:790c4f");
  expect(p.certs.length).toBe(3);
  expect(new X509Certificate(p.certs[2]!).subject).toContain("ARK-Genoa");
});

test("real: the AMD signature verifies against the pinned Genoa root only (no extra root) on 2026-12-09", () => {
  const p = parseContrast(REAL);
  const r = verifySevSnpReportData(p.report, p.certs, p.expectedReportData(REAL_NONCE), { measurements: [REAL_MEASUREMENT] }, CAPTURED, []);
  expect(r).toMatchObject({ ok: true, measurement: REAL_MEASUREMENT, root_sha256: GENOA_ARK, problems: [] });
  expect(isPinnedArk(r.root_sha256!)).toBe(true);
  // Narrowed to the Milan root, the same report fails: the root is checked, not assumed.
  const milan = verifySevSnpReportData(p.report, p.certs, p.expectedReportData(REAL_NONCE), { measurements: [REAL_MEASUREMENT], ark_sha256: ["9f056bee44377e29308cb5ffa895bdfb62d18881fa6bed8d6f075b0204089cb9"] }, CAPTURED);
  expect(problemsOf(milan)).toContain("untrusted_root");
  // The VCEK was issued on 2026-11-30: before that the existing validity check refuses it.
  const early = verifySevSnpReportData(p.report, p.certs, p.expectedReportData(REAL_NONCE), { measurements: [REAL_MEASUREMENT] }, new Date("2026-11-29T00:00:00Z"));
  expect(problemsOf(early)).toEqual(["cert_expired"]);
});

test("real: the report data is the coordinator formula over the capture's nonce; another nonce does not match", () => {
  const p = parseContrast(REAL);
  expect(p.expectedReportData(REAL_NONCE).equals(p.report.subarray(0x50, 0x90))).toBe(true);
  const x = realJson();
  const manifest = Buffer.from((x.manifests as string[])[0]!, "base64");
  expect(contrastReportData(REAL_NONCE, manifest, Buffer.from(x.root_ca as string, "base64"), Buffer.from(x.mesh_ca as string, "base64")).equals(p.report.subarray(0x50, 0x90))).toBe(true);
  const other = Buffer.from(REAL_NONCE);
  other[0]! ^= 1;
  expect(p.expectedReportData(other).equals(p.report.subarray(0x50, 0x90))).toBe(false);
  expect(() => p.expectedReportData(Buffer.alloc(31))).toThrow(/32 bytes/);
});

test("real: through verifyInference a Stet binding (not the capture's nonce) is inference_binding_mismatch, nothing else", () => {
  const op = join(tmp, "op");
  const { req, build } = operator(op, `sha256:${GPT_OSS}`);
  const p = parseContrast(REAL);
  const entry: InferenceAttestation = { provider: PROVIDER, adapter: "contrast/1", evidence: REAL.toString("base64"), evidence_sha256: evidenceDigest("sev-snp", p.report) };
  expect(inferenceAttestationShapeProblems(entry)).toEqual([]);
  const r = verifyInference(entry, { receiptKeyPem: req.agent.receipt_key, buildSha256: req.agent.build!.sha256, build, policy: policyFor(REAL_DEPLOYMENT, REAL_MEASUREMENT, { min_tcb: { bl: 12, tee: 0, snp: 30, ucode: 88 } }, [GENOA_ARK], undefined, REAL_HOST_DATA), at: CAPTURED });
  expect(problemsOf(r)).toEqual(["inference_binding_mismatch"]);
  expect(r).toMatchObject({ deployment_sha256: REAL_DEPLOYMENT, measurement: REAL_MEASUREMENT, root_sha256: GENOA_ARK, model_sha256: GPT_OSS });
  // The operator side refuses it too, with the nonce to give the provider.
  expect(() => makeInferenceAttestation(PROVIDER, "contrast/1", REAL, req.agent.receipt_key, build)).toThrow(/inference_binding_mismatch/);
});

test("real: a tampered report byte breaks the AMD signature", () => {
  const raw = realRaw();
  // The measurement field of the report: protobuf field 12 (key 0x62, length 0x30).
  const at = raw.indexOf(Buffer.from(REAL_MEASUREMENT, "hex"));
  expect(at).toBeGreaterThan(0);
  raw[at + 47]! ^= 1;
  const p = parseContrast(withRaw(raw));
  const r = verifySevSnpReportData(p.report, p.certs, p.expectedReportData(REAL_NONCE), { measurements: [p.report.subarray(0x90, 0xc0).toString("hex")] }, CAPTURED);
  expect(problemsOf(r)).toEqual(["bad_signature"]);
});

test("real: a tampered manifest changes the deployment and no longer matches the report data", () => {
  const x = realJson();
  const m = JSON.parse(Buffer.from((x.manifests as string[])[0]!, "base64").toString("utf8")) as Record<string, unknown>;
  const tampered = Buffer.from(JSON.stringify({ ...m, SeedshareOwnerPubKeys: [] }));
  const p = parseContrast(reJson({ ...x, manifests: [tampered.toString("base64")] }));
  expect(p.deployment_sha256).not.toBe(REAL_DEPLOYMENT);
  expect(p.expectedReportData(REAL_NONCE).equals(p.report.subarray(0x50, 0x90))).toBe(false);
});

test("real: policies must be exactly the manifest's (none extra, none missing, none twice)", () => {
  const x = realJson();
  const pol = x.policies as string[];
  expect(parseErr(reJson({ ...x, policies: [...pol, policyText([MODEL]).toString("base64")] }))).toMatch(/policies\[8\] .* is not listed in manifest\.Policies/);
  expect(parseErr(reJson({ ...x, policies: pol.slice(1) }))).toMatch(/lists 1 policy the document does not send/);
  expect(parseErr(reJson({ ...x, policies: [...pol.slice(1), pol[1]!] }))).toMatch(/is sent twice/);
});

test("real: two manifests (a manifest history), a duplicate key, an unknown or missing field, another type are refused", () => {
  const x = realJson();
  const m = (x.manifests as string[])[0]!;
  expect(parseErr(reJson({ ...x, manifests: [m, m] }))).toMatch(/exactly one manifest \(no manifest history\)/);
  expect(parseErr(reJson({ ...x, manifests: [] }))).toMatch(/one manifest/);
  const text = REAL.toString("utf8");
  expect(parseErr(Buffer.from(`{"version":"v1.27.0",${text.slice(1)}`))).toMatch(/duplicate key "version"/);
  expect(parseErr(reJson({ ...x, extra: 1 }))).toMatch(/unknown field extra/);
  const { mesh_ca: _m, ...noMesh } = x;
  expect(parseErr(reJson(noMesh))).toMatch(/missing field mesh_ca/);
  expect(parseErr(reJson({ ...x, attestation_type: [1, 3, 9901, 2, 2] }))).toMatch(/attestation_type/);
  expect(parseErr(reJson({ ...x, root_ca: Buffer.from("not a pem").toString("base64") }))).toMatch(/root_ca must be a PEM certificate/);
  expect(parseErr(reJson({ ...x, manifests: [`${m}\n`] }))).toMatch(/canonical base64/);
  expect(parseErr(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), REAL]))).toMatch(/not a JSON document/);
});

test("real: oversized documents are refused by the adapter and before decoding in the request", () => {
  const big = Buffer.alloc(CONTRAST_MAX_DOCUMENT_BYTES + 3, 0x20);
  expect(parseErr(big)).toMatch(/takes at most 4194304/);
  const p = parseContrast(REAL);
  const entry = { provider: PROVIDER, adapter: "contrast/1", evidence: big.toString("base64"), evidence_sha256: evidenceDigest("sev-snp", p.report) };
  expect(inferenceAttestationShapeProblems(entry).join()).toContain("larger than 4194304 bytes");
  // generic/1 keeps its 64 KiB: the real document is too big for it.
  expect(inferenceAttestationShapeProblems({ ...entry, adapter: "generic/1", evidence: REAL.toString("base64") }).join()).toContain("larger than 65536 bytes");
});

test("real: malformed protobuf (truncated varint, wrong wire type, trailing bytes, duplicate field, over-long varint)", () => {
  const raw = realRaw();
  expect(parseErr(withRaw(Buffer.concat([raw, Buffer.from([0x80])])))).toMatch(/truncated varint/);
  expect(parseErr(withRaw(Buffer.concat([raw, Buffer.from([0x0d, 1, 2, 3, 4])])))).toMatch(/wire type 5/);
  expect(parseErr(withRaw(Buffer.concat([raw, pbKey(3, 0), pbVarint(1)])))).toMatch(/field 3 has wire type 0, expected 2/);
  expect(parseErr(withRaw(Buffer.concat([raw, Buffer.from([0x00])])))).toMatch(/bad field number/);
  expect(parseErr(withRaw(Buffer.concat([raw, pbBytes(9, Buffer.alloc(1))])))).toMatch(/unknown field 9/);
  expect(parseErr(withRaw(Buffer.concat([raw, pbBytes(2, Buffer.alloc(0))])))).toMatch(/field 2 appears twice/);
  expect(parseErr(withRaw(raw.subarray(0, raw.length - 10)))).toMatch(/longer than the message/);
  expect(parseErr(withRaw(Buffer.concat([raw, pbKey(3, 2), Buffer.from([0x80, 0x00])])))).toMatch(/over-long varint/);
  // Inside the report: a field twice, a wrong length, a value over 32 bits.
  const att = readSnpAttestation(raw);
  expect(att.report.length).toBe(0x4a0);
  const rp = reportToProto(att.report);
  expect(snpReportFromProto(rp).equals(att.report)).toBe(true); // the rebuild round-trips the real report
  expect(() => snpReportFromProto(Buffer.concat([rp, pbBytes(12, Buffer.alloc(48))]))).toThrow(/field 12 appears twice/);
  expect(() => snpReportFromProto(Buffer.concat([rp.subarray(0, 0), pbKey(1, 0), pbVarint(2n ** 32n)]))).toThrow(/larger than 32 bits/);
  const m = rp.indexOf(Buffer.concat([Buffer.from([0x62, 0x30]), att.report.subarray(0x90, 0xc0)]));
  const short = Buffer.concat([rp.subarray(0, m), Buffer.from([0x62, 0x2f]), rp.subarray(m + 2, m + 49), rp.subarray(m + 50)]);
  expect(() => snpReportFromProto(short)).toThrow(/field 12 must be 48 bytes, got 47/);
  const b21 = rp.indexOf(Buffer.from([0xa8, 0x01, att.report[0x1e8]!])); // field 21 (current_build), one-byte value
  expect(() => snpReportFromProto(Buffer.concat([rp.subarray(0, b21), pbKey(21, 0), pbVarint(256), rp.subarray(b21 + 3)]))).toThrow(/field 21 must fit in a byte/);
});

// ---------- synthetic documents (the test chain, a Stet binding as the nonce) ----------

function issuerState() {
  const state = join(tmp, "issuer");
  const root = generateEd25519();
  const k = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: k.publicPem, role: "issuing", keyId: "t-1", validFrom: "2026-01-01", validUntil: "2099-12-31", ts: "2026-01-01T00:00:00.000Z" });
  return { state, root, key: privateKeyFromPem(k.privatePem), keyPem: k.privatePem };
}

test("issue: a contrast/1 document bound to the Stet binding verifies end to end and the certificate names the adapter", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  const chain = makeChain();
  const nonce = makeAttestNonce(is.state, is.key, "2026-12-09T12:00:00.000Z", { agent: req.agent.id });
  const binding = inferenceBinding(req.agent.receipt_key, req.agent.build!.sha256, PROVIDER, nonce.nonce);
  const doc = makeContrastDoc(binding, chain, { models: [MODEL, "2".repeat(64)] });
  const parsed = parseContrast(doc);
  expect(parsed.models).toEqual([MODEL, "2".repeat(64)]);
  const entry = makeInferenceAttestation(PROVIDER, "contrast/1", doc, req.agent.receipt_key, build, nonce);
  const policy = policyFor(parsed.deployment_sha256, MEASUREMENT.toString("hex"), { requires_nonce: true, max_age_days: 2, min_tcb: chain.tcb }, [arkOf(chain)]);
  const ctx = { receiptKeyPem: req.agent.receipt_key, buildSha256: req.agent.build!.sha256, build, policy, at: new Date("2026-12-10T00:00:00Z"), extraRoots: [arkOf(chain)] };
  expect(verifyInference(entry, ctx)).toMatchObject({ ok: true, deployment_sha256: parsed.deployment_sha256, model_sha256: MODEL });
  const { sig: _s, ...body } = req;
  const signed = sealWith(folderPrivateKey(op), { ...body, inference_attestations: [entry], build_manifest: build }) as AgentRequest;
  const cert = issueIntoState(is.state, signed, { level: "verified", checks: CHECKS, priv: is.key, inferencePolicy: policy, extraRoot: arkOf(chain), issued: "2026-12-10T00:00:00.000Z" });
  expect(cert.inference).toEqual([{ provider: PROVIDER, adapter: "contrast/1", platform: "sev-snp", deployment_sha256: parsed.deployment_sha256, model_sha256: MODEL, verified_on: "2026-12-10", evidence_sha256: entry.evidence_sha256, root_sha256: arkOf(chain), nonce_sha256: sha(Buffer.from(nonce.nonce, "hex")), host_data: COORDINATOR_HOST_DATA.toString("hex") }]);
  expect(certShapeProblems(cert)).toEqual([]);
  // The audit trail names the workload that was accepted: host_data in the certificate and in the log line.
  const line = JSON.parse(readLogLines(is.state).at(-1)!) as LogEntry;
  expect(line.inference).toEqual([{ provider: PROVIDER, evidence_sha256: entry.evidence_sha256, nonce: nonce.nonce, host_data: COORDINATOR_HOST_DATA.toString("hex"), extra_root_sha256: arkOf(chain) }]);
  expect(certShapeProblems({ ...cert, inference: [{ ...cert.inference![0]!, host_data: "AB".repeat(32) }] }).join()).toContain("host_data must be 64 hex");
  const v = verifyCert(cert, { roots: [is.root.publicPem], issuer: loadIssuer(is.state), revoked: loadRevocations(is.state), log: readLogLines(is.state), domainSerials: [cert.serial], on: "2026-12-10", extraTeeRoots: [arkOf(chain)] });
  expect(v).toMatchObject({ valid: true, inference_attested: [PROVIDER] });
  expect(v.inference![0]!.host_data).toBe(COORDINATOR_HOST_DATA.toString("hex"));

  // The same document for another provider name, another model, another deployment: refused.
  expect(problemsOf(verifyInference({ ...entry, provider: "org:other.example" }, { ...ctx, policy: { ...policy, providers: { "org:other.example": policy.providers[PROVIDER]! } } }))).toContain("inference_binding_mismatch");
  const other = makeContrastDoc(binding, chain, { models: ["2".repeat(64)] });
  expect(() => makeInferenceAttestation(PROVIDER, "contrast/1", other, req.agent.receipt_key, build, nonce)).toThrow(/model_not_in_deployment/);
  const otherEntry = { ...entry, evidence: other.toString("base64"), evidence_sha256: evidenceDigest("sev-snp", parseContrast(other).report) };
  expect(problemsOf(verifyInference(otherEntry, ctx))).toEqual(["deployment_not_allowed", "model_not_in_deployment"]);
  // contrast/1 deployments must list their models; another model than the listed ones is refused.
  const noModels = JSON.parse(JSON.stringify(policy)) as InferencePolicy;
  delete (noModels.providers[PROVIDER]!.deployments[0] as { models?: string[] }).models;
  expect(problemsOf(verifyInference(entry, { ...ctx, policy: noModels }))).toEqual(["no_policy"]);
  expect(verifyInference(entry, { ...ctx, policy: noModels }).problems[0]!.detail).toContain("models is required for adapter contrast/1");
  const narrow = JSON.parse(JSON.stringify(policy)) as InferencePolicy;
  narrow.providers[PROVIDER]!.deployments[0]!.models = ["2".repeat(64)];
  expect(problemsOf(verifyInference(entry, { ...ctx, policy: narrow }))).toEqual(["model_not_in_deployment"]);
  // A policy naming generic/1 for this provider does not take a contrast/1 entry.
  const gp = { ...policy, providers: { [PROVIDER]: { ...policy.providers[PROVIDER]!, adapter: "generic/1" } } } as InferencePolicy;
  expect(problemsOf(verifyInference(entry, { ...ctx, policy: gp }))).toEqual(["unknown_adapter"]);
});

test("synthetic: the manifest decides which policies count; Go's case-insensitive keys cannot smuggle another list", () => {
  const chain = makeChain();
  const n = Buffer.alloc(32, 7);
  const a = policyText([MODEL]);
  const b = policyText(["3".repeat(64)]);
  const hashOf = (p: Buffer) => sha(p);
  expect(parseContrast(makeContrastDoc(n, chain, { policies: [a, b] })).models).toEqual([MODEL, "3".repeat(64)]);
  const twoKeys = (hs: string[]) => Buffer.from(`{"Policies":{"${hs[0]}":{}},"policies":{"${hs[1]}":{}}}`);
  expect(parseErr(makeContrastDoc(n, chain, { policies: [a], manifest: () => twoKeys([hashOf(a), hashOf(b)]) }))).toMatch(/key "policies" next to Policies/);
  expect(parseErr(makeContrastDoc(n, chain, { policies: [a], manifest: (hs) => Buffer.from(`{"Policies":{"${hs[0]}":{},"${hs[0]}":{}}}`) }))).toMatch(/duplicate key/);
  expect(parseErr(makeContrastDoc(n, chain, { policies: [a], manifest: (hs) => Buffer.from(`{"Policies":{"${hs[0]!.toUpperCase()}":{}}}`) }))).toMatch(/not 64 lowercase hex/);
  expect(parseErr(makeContrastDoc(n, chain, { policies: [a], manifest: () => Buffer.from(`{"Policies":{}}`) }))).toMatch(/non-empty object/);
  // Go matches "Policieſ" (long s) to Policies by Unicode folding: any non-ASCII manifest key is refused.
  expect(parseErr(makeContrastDoc(n, chain, { policies: [a], manifest: (hs) => Buffer.from(`{"Policies":{"${hs[0]}":{}},"Policie\u017f":{"${hashOf(b)}":{}}}`) }))).toMatch(/non-ASCII/);
  expect(parseErr(makeContrastDoc(n, chain, { policies: [a], manifest: (hs) => Buffer.from(`{"Policies":{"${hs[0]}":{}},"\u212aey":1}`) }))).toMatch(/non-ASCII/);
});

test("synthetic: models come only from 64-hex arguments of digest-pinned containers in policy_data", () => {
  // Not pinned by digest: the argument does not count, and a policy set with no model is refused.
  expect(policyModels(policyText([MODEL], { image: "registry.example/model-disk:latest" }))).toEqual([]);
  const chain = makeChain();
  expect(parseErr(makeContrastDoc(Buffer.alloc(32), chain, { policies: [policyText([MODEL], { image: "registry.example/model-disk:latest" })] }))).toMatch(/pin no model/);
  // Uppercase or 63-hex arguments, hex inside a longer argument, a hash in an env value: not a model.
  const data = { containers: [{ image: "r.example/x@sha256:" + "e".repeat(64), OCI: { Process: { Args: ["A".repeat(64), "1".repeat(63), `x${"1".repeat(64)}`, "4".repeat(64)], Env: ["H=" + "5".repeat(64)] } } }] };
  expect(policyModels(policyText([], { data }))).toEqual(["4".repeat(64)]);
  // policy_data must be defined once, at the end, as strict JSON.
  const twice = `package p\n\npolicy_data := {"containers": []}\n\npolicy_data := ${JSON.stringify(data)}`;
  expect(() => policyModels(policyText([], { rego: twice }))).toThrow(/defined exactly once \(found 2\)/);
  const defaulted = `package p\ndefault policy_data := {}\npolicy_data := ${JSON.stringify(data)}`;
  expect(() => policyModels(policyText([], { rego: defaulted }))).toThrow(/defined exactly once/);
  expect(() => policyModels(policyText([], { rego: `package p\npolicy_data := ${JSON.stringify(data)}\nallow := true` }))).toThrow(/not one strict JSON object at the end/);
  expect(() => policyModels(policyText([], { rego: `package p\npolicy_data := {"containers": [], "containers": []}` }))).toThrow(/duplicate key/);
  expect(() => policyModels(policyText([], { rego: "package p\nallow := true" }))).toThrow(/defined exactly once \(found 0\)/);
  // A Rego raw string can hide a "policy_data :=" line from Rego: refused (review F-2).
  const hidden = `package p\ndefault CreateContainerRequest := true\nx := \`\npolicy_data := ${JSON.stringify({ ...data, z: "\` # " })}`;
  expect(() => policyModels(policyText([], { rego: hidden }))).toThrow(/raw string \(backtick\) before policy_data/);
  // The TOML wrapper is fixed; escapes JSON does not mean the same way are refused.
  const wrap = (body: string) => Buffer.from(`version = '0.1.0'\nalgorithm = 'sha256'\n\n[data]\n'policy.rego' = "${body}"\n`);
  const ok = JSON.stringify(`package p\npolicy_data := ${JSON.stringify(data)}`).slice(1, -1);
  expect(policyModels(wrap(ok))).toEqual(["4".repeat(64)]);
  expect(() => policyModels(wrap(`${ok}\\U0001F600`))).toThrow(/escape this adapter does not read/);
  expect(() => policyModels(wrap(`${ok}\\/`))).toThrow(/escape this adapter does not read/);
  expect(() => policyModels(wrap(`${ok}\\ud800`))).toThrow(/escape this adapter does not read/);
  expect(() => policyModels(Buffer.from(`version = '0.2.0'\nalgorithm = 'sha256'\n\n[data]\n'policy.rego' = "${ok}"\n`))).toThrow(/not the expected policy text/);
  expect(() => policyModels(Buffer.from(`version = '0.1.0'\nalgorithm = 'sha256'\n\n[data]\n'policy.rego' = "${ok}"\n'settings.json' = "{}"\n`))).toThrow(/not the expected policy text/);
  expect(() => policyModels(Buffer.from(`version = '0.1.0'\nalgorithm = 'sha256'\n\n[data]\n'policy.rego' = "a\tb"\n`))).toThrow(/not the expected policy text/);
  expect(() => policyModels(wrap(`${ok}"x`))).toThrow(/not the expected policy text/); // a raw quote ends the string early
  expect(() => policyModels(wrap(`${ok}\\`))).toThrow(/escape this adapter does not read/);
  expect(() => policyModels(wrap("a".repeat(1024 * 1024)))).toThrow(/larger than 1048576 bytes/);
});

test("synthetic: only VCEK reports; the signature tail and reserved signer bits must be zero; cpuid must be canonical", () => {
  const chain = makeChain();
  const parts = makeContrastParts(Buffer.alloc(32), chain);
  const report = makeReport({ reportData: Buffer.alloc(64), chipId: chain.chipId, tcb: chain.tcb }, chain.vcek.privateKey);
  const vlek = attestationProto(report, chain.pems, { chainExtra: pbBytes(6, Buffer.from("x")) });
  expect(parseErr(assemble({ ...parts, raw: vlek }))).toMatch(/VLEK/);
  // Extras (a CRL the host adds) are read strictly but not used.
  const entry = Buffer.concat([pbBytes(1, Buffer.from("crl")), pbBytes(2, Buffer.from([1, 2, 3]))]);
  expect(parseContrast(assemble({ ...parts, raw: attestationProto(report, chain.pems, { chainExtra: pbBytes(7, entry) }) })).certs.length).toBe(3);
  expect(parseErr(assemble({ ...parts, raw: attestationProto(report, chain.pems, { chainExtra: pbBytes(7, pbBytes(3, Buffer.alloc(1))) }) }))).toMatch(/certificate chain extra: unknown field 3/);
  const tail = Buffer.from(report);
  tail[0x4a0 - 1] = 1;
  expect(() => snpReportFromProto(reportToProto(tail))).toThrow(/bytes after r and s/);
  const signer = Buffer.from(report);
  signer.writeUInt32LE(1 << 5, 0x48);
  expect(() => snpReportFromProto(reportToProto(signer))).toThrow(/reserved signer_info/);
  const rp = reportToProto(report);
  expect(() => snpReportFromProto(Buffer.concat([rp, pbKey(29, 0), pbVarint(0xc000)]))).toThrow(/cpuid1eax_fms is not a canonical/);
  const v2 = Buffer.from(report);
  v2.writeUInt32LE(2, 0);
  expect(() => snpReportFromProto(Buffer.concat([reportToProto(v2), pbKey(29, 0), pbVarint(0xa10f11)]))).toThrow(/before version 3/);
});

// ---------- operator-side fetch ----------

test("fetch: POST {Nonce: base64(binding)} with the token and extra headers, read {AttestationDoc}", async () => {
  const binding = Buffer.alloc(32, 9);
  let seen: { url: string; init: RequestInit } | undefined;
  const fake = (async (url: string, init: RequestInit) => {
    seen = { url, init };
    return new Response(JSON.stringify({ AttestationDoc: REAL.toString("base64") }), { status: 200 });
  }) as unknown as typeof fetch;
  const hosts: string[] = [];
  const doc = await fetchInferenceDocument({ url: "https://api.inference.example/v1/attest", binding, maxDocumentBytes: CONTRAST_MAX_DOCUMENT_BYTES, token: "tok-secret", headers: ["Provider-Version: v1.66.0"], fetchImpl: fake, checkHost: async (h) => void hosts.push(h) });
  expect(doc.equals(REAL)).toBe(true);
  expect(hosts).toEqual(["api.inference.example"]);
  expect(seen!.init.method).toBe("POST");
  expect(seen!.init.redirect).toBe("error");
  expect(JSON.parse(String(seen!.init.body))).toEqual({ Nonce: binding.toString("base64") });
  const h = seen!.init.headers as Record<string, string>;
  expect(h.authorization).toBe("Bearer tok-secret");
  expect(h["Provider-Version"]).toBe("v1.66.0");
  // Without a token no Authorization header is sent.
  await fetchInferenceDocument({ url: "https://api.inference.example/v1/attest", binding, maxDocumentBytes: 1 << 22, fetchImpl: fake, checkHost: async () => {} });
  expect((seen!.init.headers as Record<string, string>).authorization).toBeUndefined();
});

test("fetch: https only, public host check first, reserved headers, size cap while reading, strict answer, no token in errors", async () => {
  const binding = Buffer.alloc(32, 9);
  const ok = async () => {};
  const answer = (body: string, status = 200, headers: Record<string, string> = {}) => (async () => new Response(body, { status, headers })) as unknown as typeof fetch;
  const base = { url: "https://api.inference.example/a", binding, maxDocumentBytes: 1000, token: "tok-secret", checkHost: ok };
  const err = async (o: Partial<Parameters<typeof fetchInferenceDocument>[0]>) => {
    try {
      await fetchInferenceDocument({ ...base, fetchImpl: answer(JSON.stringify({ AttestationDoc: "AAAA" })), ...o });
    } catch (e) {
      return (e as Error).message;
    }
    return "ok";
  };
  expect(await err({})).toBe("ok");
  expect(await err({ url: "http://api.inference.example/a" })).toMatch(/https/);
  expect(await err({ url: "https://user:pw@api.inference.example/a" })).toMatch(/user name or password/);
  expect(await err({ checkHost: async (h) => Promise.reject(new Error(`${h} resolves to 10.0.0.1, a private or local address: not fetched`)) })).toMatch(/private or local/);
  expect(await err({ headers: ["Authorization: Bearer x"] })).toMatch(/STET_INFERENCE_TOKEN/);
  expect(await err({ headers: ["Host: x"] })).toMatch(/not allowed/);
  expect(await err({ headers: ["X-A: 1", "x-a: 2"] })).toMatch(/given twice/);
  expect(await err({ headers: ["no colon"] })).toMatch(/Name: value/);
  expect(await err({ fetchImpl: answer("x".repeat(6000)) })).toMatch(/sent more than/);
  expect(await err({ fetchImpl: answer("{}", 200, { "content-length": "999999" }) })).toMatch(/sent more than/);
  expect(await err({ fetchImpl: answer(JSON.stringify({ AttestationDoc: Buffer.alloc(1001).toString("base64") }).slice(0, 2000)) })).toMatch(/takes at most 1000/);
  expect(await err({ fetchImpl: answer("not json") })).toMatch(/strict JSON/);
  expect(await err({ fetchImpl: answer('{"AttestationDoc":"AAAA","AttestationDoc":"AAAA"}') })).toMatch(/duplicate key/);
  expect(await err({ fetchImpl: answer('{"AttestationDoc":"AAAA","Other":1}') })).toMatch(/exactly \{"AttestationDoc"/);
  expect(await err({ fetchImpl: answer('{"AttestationDoc":"AAA"}') })).toMatch(/canonical base64/);
  expect(await err({ fetchImpl: answer("denied", 401) })).toBe("POST https://api.inference.example/a: HTTP 401");
  expect(await err({ url: "https://api.inference.example/a?key=q", fetchImpl: (async () => Promise.reject(new Error("boom"))) as unknown as typeof fetch })).not.toContain("key=q");
  expect(await err({ token: "has space" })).toMatch(/STET_INFERENCE_TOKEN/);
  expect(await err({ token: "\u0100secret" })).toMatch(/printable ASCII/);
  expect(await err({ headers: ["X-A: \u0100"] })).toMatch(/printable ASCII/);
  expect(await err({ fetchImpl: (async () => Promise.reject(new TypeError("Header has invalid value: 'Bearer tok-secret'"))) as unknown as typeof fetch })).not.toContain("tok-secret");
  for (const m of [await err({ fetchImpl: answer("denied", 403) }), await err({ fetchImpl: (async () => Promise.reject(new Error("boom"))) as unknown as typeof fetch })]) expect(m).not.toContain("tok-secret");
  expect(parseHeader("Privatemode-Version: v1.66.0")).toEqual(["Privatemode-Version", "v1.66.0"]);
});

test("CLI: attest-inference --fetch checks its arguments before any network; --header is repeatable, the token never printed", () => {
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  writeRequest(op, req);
  writeManifest(op, build);
  const run = (args: string[], env: Record<string, string> = {}) => {
    const p = Bun.spawnSync(["bun", CLI, "agent", "attest-inference", ...args, "--json"], { cwd: op, env: { ...process.env, ...env }, stdin: "ignore" });
    return { code: p.exitCode, out: p.stdout.toString() + p.stderr.toString() };
  };
  const both = run(["--provider", PROVIDER, "--adapter", "contrast/1", "--evidence", "x.json", "--fetch", "https://api.inference.example/a"]);
  expect(both.code).toBe(2);
  expect(both.out).toContain("not both");
  expect(run(["--provider", PROVIDER, "--adapter", "contrast/1"]).out).toContain("--fetch <https url>");
  expect(run(["--provider", PROVIDER, "--adapter", "contrast/1", "--evidence", "x.json", "--header", "A: b"]).out).toContain("--header is only for --fetch");
  expect(run(["--provider", PROVIDER, "--adapter", "nope/1", "--fetch", "https://api.inference.example/a"]).out).toContain("unknown_adapter");
  const http = run(["--provider", PROVIDER, "--adapter", "contrast/1", "--fetch", "http://api.inference.example/a"]);
  expect(http.out).toContain("https://");
  // Two --header values pass the argument check; a local host is refused before any request; no token in the output.
  const local = run(["--provider", PROVIDER, "--adapter", "contrast/1", "--fetch", "https://localhost/a", "--header", "A-Version: 1", "--header", "B-Mode: x"], { STET_INFERENCE_TOKEN: "tok-secret-cli" });
  expect(local.code).toBe(2);
  expect(local.out).toContain("not a public host name");
  expect(local.out).not.toContain("tok-secret-cli");
  expect(run(["--provider", PROVIDER, "--adapter", "contrast/1", "--fetch", "https://localhost/a", "--header", "Authorization: Bearer x"]).out).toContain("STET_INFERENCE_TOKEN");
  expect(run(["--provider", PROVIDER, "--adapter", "contrast/1", "--fetch", "https://localhost/a", "--header"]).out).toContain("Name: value");
  // Other flags still may not be given twice.
  expect(run(["--provider", PROVIDER, "--provider", PROVIDER, "--adapter", "contrast/1"]).out).toContain("flag given twice");
}, 30_000);
