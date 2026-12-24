// 0.15 phase 1: attested inference, the provider-neutral core (INFERENCE.md, AGENT-CERT.md Attested inference).
// Fake SEV-SNP chains (test/helpers/snp.ts) stand in for a provider's confidential deployment; their roots are not
// pinned, so the issuer names them with --trust-extra-root (extraRoot), as in the hardware tests.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certShapeProblems, issueIntoState, makeAttestNonce, renewIntoState, selfDeclare, verifyCert, writeRequest, type AgentCert, type AgentRequest } from "./helpers/agentcert";
import { buildManifest, writeManifest, type BuildManifest } from "../src/build";
import { delegate, loadIssuer, loadRevocations, readLogLines, type LogEntry } from "../src/issuer";
import { canonical, generateEd25519, keyFingerprint, privateKeyFromPem, sealWith, sha } from "../src/keys";
import { folderPrivateKey } from "../src/receipts";
import { attestBinding, evidenceDigest, makeAttestation, type AttestNonce } from "../src/tee";
import {
  buildModelSha256,
  genericReportData,
  inferenceBinding,
  inferencePolicyProblems,
  inferenceShapeProblems,
  makeGenericEvidence,
  makeInferenceAttestation,
  verifyInference,
  INFERENCE_ADAPTERS,
  inferenceIssueText,
  inferenceMinTcbWarnings,
  parseStrictJson,
  MAX_REQUEST_BYTES,
  type InferenceAttestation,
  type InferencePolicy,
} from "../src/inference";
import { makeChain, makeReport, MEASUREMENT } from "./helpers/snp";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
const ISSUED = "2026-12-10T00:00:00.000Z";
const AT = new Date(ISSUED);
const MODEL = "1".repeat(64);
const OTHER_MODEL = "2".repeat(64);
const DEPLOY_A = "a".repeat(64);
const DEPLOY_B = "b".repeat(64);
const A = "org:prov-a.example";
const B = "org:prov-b.example";

let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-inf-"));
  process.env.STET_STATE_DIR = join(tmp, "state");
  process.env.STET_TODAY = "2026-12-10";
  delete process.env.STET_MANDATE;
  delete process.env.STET_BUILD;
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_TODAY;
});

/** An operator folder with a build that pins the model by digest, and its signed request. */
function operator(dir: string, revision = `sha256:${MODEL}`): { req: AgentRequest; build: BuildManifest } {
  mkdirSync(join(dir, ".stet", "keys"), { recursive: true });
  const k = generateEd25519();
  writeFileSync(join(dir, ".stet", "keys", "private.pem"), k.privatePem);
  writeFileSync(join(dir, ".stet", "keys", "public.pem"), k.publicPem);
  const mandate = join(dir, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.example/bot", actions: ["answer_questions"], signed_by: "person:jane@acme.example" }));
  const build = buildManifest(dir, { model: { provider: "some-host", id: "open-model-20261001", revision }, tools: [{ name: "search_kb", version: "1.0.0" }] }, sha(readFileSync(mandate)));
  const buildFile = join(dir, "build.json");
  writeFileSync(buildFile, JSON.stringify(build));
  const req = buildRequest(dir, { id: "agent:acme.example/bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile: mandate, buildFile });
  return { req, build };
}

const arkOf = (chain: ReturnType<typeof makeChain>) => keyFingerprint(new X509Certificate(chain.pems[2]!).publicKey.export({ type: "spki", format: "pem" }).toString());

interface DocOpts {
  provider?: string;
  deployment?: string;
  models?: string[];
  nonce?: AttestNonce;
  platform?: "sev-snp" | "tdx";
  measurement?: Buffer;
  bindingFor?: string; // receipt key PEM to bind instead of the request's (a report for another agent)
}

/** A provider's generic/1 document for this request: a fake SEV-SNP report whose report data carries the binding. */
function providerDoc(req: AgentRequest, chain: ReturnType<typeof makeChain>, o: DocOpts = {}): Buffer {
  const provider = o.provider ?? A;
  const deployment = o.deployment ?? DEPLOY_A;
  const models = o.models ?? [OTHER_MODEL, MODEL];
  const binding = inferenceBinding(o.bindingFor ?? req.agent.receipt_key, req.agent.build!.sha256, provider, o.nonce?.nonce);
  const report = makeReport({ reportData: genericReportData(binding, deployment, models), chipId: chain.chipId, tcb: chain.tcb, measurement: o.measurement }, chain.vcek.privateKey);
  return makeGenericEvidence({ platform: o.platform ?? "sev-snp", report, certs: chain.pems, deployment_sha256: deployment, models });
}

/** The raw request entry (no operator-side checks), for reject cases the operator side would refuse. */
function rawEntry(doc: Buffer, provider = A, adapter = "generic/1", nonce?: AttestNonce): InferenceAttestation {
  const parsed = INFERENCE_ADAPTERS["generic/1"]!.parse(doc);
  return { provider, adapter, evidence: doc.toString("base64"), ...(nonce ? { nonce } : {}), evidence_sha256: evidenceDigest("sev-snp", parsed.report) };
}

function withInference(dir: string, req: AgentRequest, build: BuildManifest | undefined, entries: InferenceAttestation[]): AgentRequest {
  const { sig: _s, ...body } = req;
  return sealWith(folderPrivateKey(dir), { ...body, inference_attestations: entries, ...(build ? { build_manifest: build } : {}) }) as AgentRequest;
}

/** One deployment tuple: (measurement, deployment, models?) with the issuer's report-data finding. */
const dep = (deployment_sha256: string, measurements = [MEASUREMENT.toString("hex")], models?: string[]) => ({ deployment_sha256, measurements, ...(models ? { models } : {}), report_data_from_measured_code: true as const });

/** A provider entry. requires_nonce is false here unless a test sets it (the policy default is true, tested below). */
function providerPolicy(chain: ReturnType<typeof makeChain>, deployments: (string | ReturnType<typeof dep>)[] = [DEPLOY_A], extra: Record<string, unknown> = {}) {
  return { adapter: "generic/1", deployments: deployments.map((d) => (typeof d === "string" ? dep(d) : d)), platforms: { "sev-snp": { ark_sha256: [arkOf(chain)], min_tcb: chain.tcb, requires_nonce: false, ...extra } as Record<string, unknown> } };
}

function policyOf(providers: Record<string, ReturnType<typeof providerPolicy>>): InferencePolicy {
  return { v: 1, type: "stet-inference-policy", providers } as InferencePolicy;
}

function issuerState() {
  const state = join(tmp, "issuer");
  const root = generateEd25519();
  const k = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: k.publicPem, role: "issuing", keyId: "t-1", validFrom: "2026-01-01", validUntil: "2099-12-31", ts: "2026-01-01T00:00:00.000Z" });
  return { state, root, key: privateKeyFromPem(k.privatePem), keyPem: k.privatePem };
}

const problemsOf = (r: { problems: { problem: string }[] }) => r.problems.map((p) => p.problem);
const verifyOpts = (is: ReturnType<typeof issuerState>, cert: AgentCert, extra: Record<string, unknown> = {}) => ({ roots: [is.root.publicPem], issuer: loadIssuer(is.state), revoked: loadRevocations(is.state), log: readLogLines(is.state), domainSerials: [cert.serial], on: "2026-12-10", ...extra });

// ---------- binding and generic/1 ----------

test("binding: sha256 of canonical {type, v, build_sha256, receipt_key_sha256, provider, nonce?}; generic/1 report data", () => {
  const op = join(tmp, "op");
  const { req } = operator(op);
  const b = inferenceBinding(req.agent.receipt_key, req.agent.build!.sha256, A);
  const want = sha(canonical({ type: "stet-inference-binding", v: 1, build_sha256: req.agent.build!.sha256, receipt_key_sha256: keyFingerprint(req.agent.receipt_key), provider: A }));
  expect(b.toString("hex")).toBe(want);
  // Another provider, nonce or build gives another binding; never the hardware binding.
  expect(inferenceBinding(req.agent.receipt_key, req.agent.build!.sha256, B).equals(b)).toBe(false);
  expect(inferenceBinding(req.agent.receipt_key, req.agent.build!.sha256, A, "c".repeat(64)).equals(b)).toBe(false);
  expect(attestBinding(req.agent.receipt_key, req.agent.build!.sha256).equals(b)).toBe(false);
  expect(() => inferenceBinding(req.agent.receipt_key, req.agent.build!.sha256, "privatemode")).toThrow(/org:/);
  // generic/1: the models are hashed sorted, so the provider's order does not matter.
  const rd = genericReportData(b, DEPLOY_A, [OTHER_MODEL, MODEL]);
  expect(rd.length).toBe(64);
  expect(rd.subarray(32).equals(Buffer.alloc(32))).toBe(true);
  expect(rd.equals(genericReportData(b, DEPLOY_A, [MODEL, OTHER_MODEL]))).toBe(true);
  expect(rd.subarray(0, 32).toString("hex")).toBe(sha(canonical({ type: "stet-inference-report-data", v: 1, nonce: b.toString("hex"), deployment_sha256: DEPLOY_A, models: [MODEL, OTHER_MODEL] })));
  // The model a build binds: sha256:<hex> or 64 hex; a short commit or a date binds nothing.
  expect(buildModelSha256({ model: { revision: `sha256:${MODEL}` } } as BuildManifest)).toBe(MODEL);
  // Plain 64 hex may be a SHA-256 git commit (review 8): only the sha256: prefix binds.
  expect(buildModelSha256({ model: { revision: MODEL } } as BuildManifest)).toBeUndefined();
  expect(buildModelSha256({ model: { revision: "abc1234" } } as BuildManifest)).toBeUndefined();
  expect(buildModelSha256({ model: { revision: "2026-10-01" } } as BuildManifest)).toBeUndefined();
});

test("generic/1 parse is strict: unknown fields, bad hex, duplicate models, non-canonical base64 fail", () => {
  const g = INFERENCE_ADAPTERS["generic/1"]!;
  const ok = { v: 1, type: "stet-inference-evidence", platform: "sev-snp", report: Buffer.alloc(8).toString("base64"), certs: [], deployment_sha256: DEPLOY_A, models: [MODEL] };
  expect(g.parse(Buffer.from(JSON.stringify(ok))).models).toEqual([MODEL]);
  const bad = (x: Record<string, unknown>) => () => g.parse(Buffer.from(JSON.stringify({ ...ok, ...x })));
  expect(bad({ extra: 1 })).toThrow(/unknown field extra/);
  expect(bad({ type: "other" })).toThrow(/stet-inference-evidence v1/);
  expect(bad({ deployment_sha256: "A".repeat(64) })).toThrow(/deployment_sha256/);
  expect(bad({ models: [] })).toThrow(/models/);
  expect(bad({ models: [MODEL, MODEL] })).toThrow(/twice/);
  expect(bad({ report: "AA=" })).toThrow(/base64/);
  expect(bad({ platform: "sgx" })).toThrow(/platform/);
  expect(() => g.parse(Buffer.from("not json"))).toThrow(/JSON/);
  // The adapter table is frozen: no adapter can be added at run time.
  expect(Object.isFrozen(INFERENCE_ADAPTERS)).toBe(true);
  expect(INFERENCE_ADAPTERS["toString"]).toBeUndefined();
});

// ---------- happy path ----------

test("issue: generic/1 evidence verifies, the certificate carries inference, the log records evidence + nonce, verify shows the label", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  const chain = makeChain();
  const nonce = makeAttestNonce(is.state, is.key, "2026-12-09T12:00:00.000Z", { agent: req.agent.id });
  const entry = makeInferenceAttestation(A, "generic/1", providerDoc(req, chain, { nonce }), req.agent.receipt_key, build, nonce);
  const signed = withInference(op, req, build, [entry]);
  const policy = policyOf({ [A]: providerPolicy(chain, [DEPLOY_A], { requires_nonce: true, max_age_days: 2 }) });
  const r = verifyInference(entry, { receiptKeyPem: req.agent.receipt_key, buildSha256: req.agent.build!.sha256, build, policy, at: AT, extraRoots: [arkOf(chain)] });
  expect(r).toMatchObject({ ok: true, provider: A, platform: "sev-snp", deployment_sha256: DEPLOY_A, model_sha256: MODEL, root_sha256: arkOf(chain) });

  const cert = issueIntoState(is.state, signed, { level: "verified", checks: CHECKS, priv: is.key, inferencePolicy: policy, extraRoot: arkOf(chain), issued: ISSUED });
  expect(cert.level).toBe("verified");
  expect(cert.hardware).toBeUndefined();
  expect(cert.inference).toEqual([{ provider: A, adapter: "generic/1", platform: "sev-snp", deployment_sha256: DEPLOY_A, model_sha256: MODEL, verified_on: "2026-12-10", evidence_sha256: entry.evidence_sha256, root_sha256: arkOf(chain), nonce_sha256: sha(Buffer.from(nonce.nonce, "hex")) }]);
  expect(cert.checks.find((c) => c.id === "inference")).toMatchObject({ result: "pass", evidence_sha256: entry.evidence_sha256 });
  // The provider's document and the build manifest stay out of the certificate.
  expect(JSON.stringify(cert)).not.toContain(entry.evidence.slice(0, 40));
  expect((cert as unknown as Record<string, unknown>).build_manifest).toBeUndefined();
  expect((cert as unknown as Record<string, unknown>).inference_attestations).toBeUndefined();
  expect(certShapeProblems(cert)).toEqual([]);

  const line = JSON.parse(readLogLines(is.state).at(-1)!) as LogEntry;
  expect(line.inference).toEqual([{ provider: A, evidence_sha256: entry.evidence_sha256, nonce: nonce.nonce, extra_root_sha256: arkOf(chain) }]);

  // The fake root is not pinned: valid, but not shown as attested inference unless the verifier names the root.
  const v = verifyCert(cert, verifyOpts(is, cert));
  expect(v).toMatchObject({ valid: true, label: "Stet Certified Agent: Verified", level: "verified" });
  expect(v.inference_attested).toBeUndefined();
  expect(v.inference).toEqual(cert.inference);
  expect(v.warnings.join()).toContain(`inference ${A}: root_sha256`);
  const vx = verifyCert(cert, verifyOpts(is, cert, { extraTeeRoots: [arkOf(chain)] }));
  expect(vx).toMatchObject({ valid: true, level: "verified", label: "Stet Certified Agent: Verified, attested inference (deployment listed for prov-a.example)", inference_attested: [A] });
  expect(vx.attested).toBeUndefined(); // attested inference never sets `attested` (the agent's own VM)
  // An invalid certificate shows no attested inference.
  const late = verifyCert(cert, verifyOpts(is, cert, { extraTeeRoots: [arkOf(chain)], on: "2027-12-01" }));
  expect(late.valid).toBe(false);
  expect(late.label).toBeNull();
  expect(late.inference_attested).toBeUndefined();
});

test("neutral: a second provider (other domain, other chain, generic/1) passes the same core with only a policy entry", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  const chainA = makeChain();
  const chainB = makeChain({ product: "Milan-B0" });
  const eA = makeInferenceAttestation(A, "generic/1", providerDoc(req, chainA), req.agent.receipt_key, build);
  const eB = makeInferenceAttestation(B, "generic/1", providerDoc(req, chainB, { provider: B, deployment: DEPLOY_B, models: [MODEL] }), req.agent.receipt_key, build);
  const both = withInference(op, req, build, [eA, eB]);
  // Without an entry for B the issuer refuses: provider_not_in_policy.
  const onlyA = policyOf({ [A]: providerPolicy(chainA) });
  expect(() => issueIntoState(is.state, both, { level: "verified", checks: CHECKS, priv: is.key, inferencePolicy: onlyA, extraRoot: arkOf(chainA), issued: ISSUED })).toThrow(/org:prov-b\.example does not verify: provider_not_in_policy/);
  // One policy entry is all B needs. (Two fake roots: the policy narrows to each; both are extra roots here.)
  const policy = policyOf({ [A]: providerPolicy(chainA), [B]: providerPolicy(chainB, [DEPLOY_B]) });
  const extra = [arkOf(chainA), arkOf(chainB)];
  for (const e of [eA, eB]) expect(verifyInference(e, { receiptKeyPem: req.agent.receipt_key, buildSha256: req.agent.build!.sha256, build, policy, at: AT, extraRoots: extra }).ok).toBe(true);
  // Through issue: the CLI takes one --trust-extra-root, so this issuer's policy lists B only (a policy that names a
  // root that is neither pinned nor the extra root is not valid as a whole: fail closed).
  const cert = issueIntoState(is.state, withInference(op, req, build, [eB]), { level: "verified", checks: CHECKS, priv: is.key, inferencePolicy: policyOf({ [B]: providerPolicy(chainB, [DEPLOY_B]) }), extraRoot: arkOf(chainB), issued: ISSUED });
  expect(cert.inference?.map((e) => [e.provider, e.deployment_sha256])).toEqual([[B, DEPLOY_B]]);
  const v = verifyCert(cert, verifyOpts(is, cert, { extraTeeRoots: [arkOf(chainB)] }));
  expect(v.label).toBe("Stet Certified Agent: Verified, attested inference (deployment listed for prov-b.example)");
});

test("verify: two providers in one certificate give one label with both domains", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  // Both providers on the SAME fake chain (one extra root), different domains and deployments.
  const chain = makeChain();
  const eA = makeInferenceAttestation(A, "generic/1", providerDoc(req, chain), req.agent.receipt_key, build);
  const eB = makeInferenceAttestation(B, "generic/1", providerDoc(req, chain, { provider: B, deployment: DEPLOY_B }), req.agent.receipt_key, build);
  const policy = policyOf({ [A]: providerPolicy(chain), [B]: providerPolicy(chain, [DEPLOY_B]) });
  const cert = issueIntoState(is.state, withInference(op, req, build, [eA, eB]), { level: "verified", checks: CHECKS, priv: is.key, inferencePolicy: policy, extraRoot: arkOf(chain), issued: ISSUED });
  expect(cert.inference?.map((e) => e.provider)).toEqual([A, B]);
  expect(cert.checks.filter((c) => c.id === "inference").length).toBe(2);
  const v = verifyCert(cert, verifyOpts(is, cert, { extraTeeRoots: [arkOf(chain)] }));
  expect(v.label).toBe("Stet Certified Agent: Verified, attested inference (deployment listed for prov-a.example, prov-b.example)");
  const line = JSON.parse(readLogLines(is.state).at(-1)!) as LogEntry;
  expect(line.inference?.map((i) => i.provider)).toEqual([A, B]);
});

// ---------- reason codes ----------

test("reason codes: each new code and the reused chain/TCB/nonce codes", () => {
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  const chain = makeChain();
  const policy = policyOf({ [A]: providerPolicy(chain) });
  const ctx = (o: Record<string, unknown> = {}) => ({ receiptKeyPem: req.agent.receipt_key, buildSha256: req.agent.build!.sha256, build, policy, at: AT, extraRoots: [arkOf(chain)], ...o });
  const v = (e: InferenceAttestation, o: Record<string, unknown> = {}) => problemsOf(verifyInference(e, ctx(o)));
  const good = rawEntry(providerDoc(req, chain));
  expect(v(good)).toEqual([]);

  // inference_binding_mismatch: a report bound to another agent's key, to another provider, or no build.
  expect(v(rawEntry(providerDoc(req, chain, { bindingFor: generateEd25519().publicPem })))).toEqual(["inference_binding_mismatch"]);
  expect(v(rawEntry(providerDoc(req, chain, { provider: B })))).toEqual(["inference_binding_mismatch"]);
  expect(v(good, { buildSha256: undefined })).toEqual(["inference_binding_mismatch"]);
  // deployment_not_allowed
  expect(v(rawEntry(providerDoc(req, chain, { deployment: DEPLOY_B })))).toEqual(["deployment_not_allowed"]);
  // model_not_in_deployment
  expect(v(rawEntry(providerDoc(req, chain, { models: [OTHER_MODEL] })))).toEqual(["model_not_in_deployment"]);
  // model_not_in_build: no manifest, a manifest that is not agent.build, a revision that is no digest.
  expect(v(good, { build: undefined })).toEqual(["model_not_in_build"]);
  expect(v(good, { build: { ...build, sha256: "f".repeat(64) } })).toEqual(["model_not_in_build"]);
  const op2 = join(tmp, "op2");
  const short = operator(op2, "abc1234");
  const shortEntry = rawEntry(providerDoc(short.req, chain));
  expect(problemsOf(verifyInference(shortEntry, ctx({ receiptKeyPem: short.req.agent.receipt_key, buildSha256: short.req.agent.build!.sha256, build: short.build })))).toEqual(["model_not_in_build"]);
  // unknown_adapter: no such adapter, or not the one the policy names.
  expect(v({ ...good, adapter: "other/1" })).toEqual(["unknown_adapter"]);
  const otherAdapter = policyOf({ [A]: { ...providerPolicy(chain), adapter: "vendor-x/1" } });
  expect(v(good, { policy: otherAdapter })).toEqual(["unknown_adapter"]);
  // provider_not_in_policy (also for a name like __proto__ or toString)
  expect(v({ ...good, provider: B })).toEqual(["provider_not_in_policy"]);
  expect(v({ ...good, provider: "org:tostring.example" })).toEqual(["provider_not_in_policy"]);
  // no_policy, unsupported_platform, bad_evidence
  expect(v(good, { policy: undefined })).toEqual(["no_policy"]);
  expect(v(good, { policy: { ...policy, extra: 1 } })).toEqual(["no_policy"]);
  expect(v(rawEntry(providerDoc(req, chain, { platform: "tdx" })))).toEqual(["unsupported_platform"]);
  expect(v({ ...good, evidence_sha256: "0".repeat(64) })).toEqual(["bad_evidence"]);
  expect(v({ ...good, evidence: Buffer.from("{}").toString("base64") })).toEqual(["bad_evidence"]);
  expect(v({ ...good, extra: 1 } as unknown as InferenceAttestation)).toEqual(["bad_evidence"]);
  // The reused SEV-SNP checks: root, chain, TCB, measurement.
  expect(v(good, { extraRoots: [] })).toEqual(["no_policy"]); // the policy names a root that is not pinned or extra
  const open = policyOf({ [A]: { ...providerPolicy(chain), platforms: { "sev-snp": { requires_nonce: false } } } } as never);
  expect(v(good, { policy: open, extraRoots: [] })).toEqual(["untrusted_root"]);
  expect(v(rawEntry(providerDoc(req, chain, { measurement: Buffer.alloc(48, 1) })))).toEqual(["measurement_not_allowed"]);
  const newer = policyOf({ [A]: providerPolicy(chain, [DEPLOY_A], { min_tcb: { ...chain.tcb, snp: chain.tcb.snp + 1 } }) });
  expect(v(good, { policy: newer })).toEqual(["tcb_too_old"]);
  expect(v(good, { at: new Date("2041-01-01T00:00:00Z") })).toContain("cert_expired");
  const other = makeChain();
  const forged = INFERENCE_ADAPTERS["generic/1"]!.parse(providerDoc(req, chain));
  const swapped = rawEntry(makeGenericEvidence({ platform: "sev-snp", report: forged.report, certs: other.pems, deployment_sha256: DEPLOY_A, models: forged.models }));
  expect(v(swapped)).toContain("untrusted_root");
  // nonce_missing
  const needsNonce = policyOf({ [A]: providerPolicy(chain, [DEPLOY_A], { requires_nonce: true }) });
  expect(v(good, { policy: needsNonce })).toEqual(["nonce_missing"]);
});

test("issue refuses: too_many_inference, duplicate provider, no entries, a self-declared certificate never carries inference", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  const chain = makeChain();
  const providers = ["org:p1.example", "org:p2.example", "org:p3.example", "org:p4.example", "org:p5.example"];
  const entries = providers.map((p) => makeInferenceAttestation(p, "generic/1", providerDoc(req, chain, { provider: p }), req.agent.receipt_key, build));
  const policy = policyOf(Object.fromEntries(providers.map((p) => [p, providerPolicy(chain)])));
  const issue = (r: AgentRequest) => issueIntoState(is.state, r, { level: "verified", checks: CHECKS, priv: is.key, inferencePolicy: policy, extraRoot: arkOf(chain), issued: ISSUED });
  expect(() => issue(withInference(op, req, build, entries))).toThrow(/too_many_inference/);
  expect(() => issue(withInference(op, req, build, [entries[0]!, { ...entries[1]!, provider: providers[0]! }]))).toThrow(/listed twice/);
  expect(() => issue(withInference(op, req, build, []))).toThrow(/non-empty/);
  expect(() => issue(req)).toThrow(/no inference attestations/);
  // Four is the limit and passes.
  const four = issue(withInference(op, req, build, entries.slice(0, 4)));
  expect(four.inference?.length).toBe(4);
  // Without --inference-policy the entries are ignored: a plain certificate, as in 0.14.
  const plain = issueIntoState(is.state, withInference(op, req, build, entries.slice(0, 1)), { level: "verified", checks: CHECKS, priv: is.key, issued: ISSUED });
  expect(plain.inference).toBeUndefined();
  expect(Object.keys(plain)).not.toContain("inference");
  // Self-declared: the field is never copied, and a forged one is bad_format.
  const self = selfDeclare(op, withInference(op, req, build, entries.slice(0, 1)));
  expect(self.inference).toBeUndefined();
  expect(certShapeProblems({ ...self, inference: four.inference })).toContain("a self-declared certificate cannot carry inference");
});

test("one use per report and per nonce, across issue and renew; renew needs a fresh report", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  const chain = makeChain();
  const policy = policyOf({ [A]: providerPolicy(chain, [DEPLOY_A], { requires_nonce: true, max_age_days: 3 }) });
  const opts = (issued = ISSUED) => ({ level: "verified" as const, checks: CHECKS, priv: is.key, inferencePolicy: policy, extraRoot: arkOf(chain), issued });
  const entryWith = (n: AttestNonce) => makeInferenceAttestation(A, "generic/1", providerDoc(req, chain, { nonce: n }), req.agent.receipt_key, build, n);
  const n1 = makeAttestNonce(is.state, is.key, "2026-12-09T12:00:00.000Z");
  const r1 = withInference(op, req, build, [entryWith(n1)]);
  const cert = issueIntoState(is.state, r1, opts());
  // Same request again: the report is used (the certificate is found first).
  expect(() => issueIntoState(is.state, r1, opts())).toThrow(new RegExp(`evidence_reused \\(this report was used already for ${cert.serial}`));
  // Same nonce, new report: nonce_reused (log line).
  const again = makeInferenceAttestation(A, "generic/1", providerDoc(req, chain, { nonce: n1, deployment: DEPLOY_A, models: [MODEL] }), req.agent.receipt_key, build, n1);
  expect(() => issueIntoState(is.state, withInference(op, req, build, [again]), opts())).toThrow(/nonce_reused \(log line/);
  // A nonce from the future, an expired nonce, a nonce for another agent, a nonce not from this issuer.
  const future = makeAttestNonce(is.state, is.key, "2026-12-11T00:00:00.000Z");
  expect(() => issueIntoState(is.state, withInference(op, req, build, [entryWith(future)]), opts())).toThrow(/nonce_invalid/);
  const old = makeAttestNonce(is.state, is.key, "2026-12-01T00:00:00.000Z");
  expect(() => issueIntoState(is.state, withInference(op, req, build, [entryWith(old)]), opts())).toThrow(/nonce_expired/);
  const forOther = makeAttestNonce(is.state, is.key, "2026-12-09T12:00:00.000Z", { agent: "agent:other.example/bot" });
  expect(() => issueIntoState(is.state, withInference(op, req, build, [entryWith(forOther)]), opts())).toThrow(/nonce_wrong_subject/);
  const strangerKey = generateEd25519();
  const stranger = sealWith(privateKeyFromPem(strangerKey.privatePem), { v: 1 as const, type: "stet-attest-nonce" as const, nonce: "d".repeat(64), issued: "2026-12-09T12:00:00.000Z", key_id: "t-1" }) as AttestNonce;
  expect(() => issueIntoState(is.state, withInference(op, req, build, [entryWith(stranger)]), opts())).toThrow(/nonce_invalid \(not a nonce of this issuer/);
  // Renew with the same report: refused. With a fresh report and nonce: a new certificate with new inference.
  expect(() => renewIntoState(is.state, cert.serial, r1, { reason: "scheduled", ...opts("2026-12-11T00:00:00.000Z") })).toThrow(/evidence_reused/);
  const n2 = makeAttestNonce(is.state, is.key, "2026-12-10T12:00:00.000Z");
  const r2 = withInference(op, req, build, [entryWith(n2)]);
  const renewed = renewIntoState(is.state, cert.serial, r2, { reason: "scheduled", ...opts("2026-12-11T00:00:00.000Z") });
  expect(renewed.cert.inference?.[0]?.verified_on).toBe("2026-12-11");
  expect(renewed.cert.inference?.[0]?.nonce_sha256).toBe(sha(Buffer.from(n2.nonce, "hex")));
  const line = JSON.parse(readLogLines(is.state).at(-1)!) as LogEntry;
  expect(line).toMatchObject({ event: "renew", renews: cert.serial });
  expect(line.inference?.[0]).toMatchObject({ provider: A, nonce: n2.nonce });
  // Renew without --inference-policy: the new certificate has no inference (true on verified_on only).
  const n3 = makeAttestNonce(is.state, is.key, "2026-12-10T12:00:00.000Z");
  const r3 = withInference(op, req, build, [entryWith(n3)]);
  const bare = renewIntoState(is.state, renewed.cert.serial, r3, { reason: "scheduled", level: "verified", checks: CHECKS, priv: is.key, issued: "2026-12-12T00:00:00.000Z" });
  expect(bare.cert.inference).toBeUndefined();
});

test("a report or nonce is never shared between hardware and inference, nor used twice in one request", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  const chain = makeChain();
  const policy = policyOf({ [A]: providerPolicy(chain), [B]: providerPolicy(chain) });
  const n = makeAttestNonce(is.state, is.key, "2026-12-09T12:00:00.000Z");
  const eA = makeInferenceAttestation(A, "generic/1", providerDoc(req, chain, { nonce: n }), req.agent.receipt_key, build, n);
  const eB = makeInferenceAttestation(B, "generic/1", providerDoc(req, chain, { provider: B, nonce: n }), req.agent.receipt_key, build, n);
  expect(() => issueIntoState(is.state, withInference(op, req, build, [eA, eB]), { level: "verified", checks: CHECKS, priv: is.key, inferencePolicy: policy, extraRoot: arkOf(chain), issued: ISSUED })).toThrow(/nonce_reused \(the same nonce is in this request twice/);
  // The hardware attestation and an inference entry with one nonce: refused.
  const hwBinding = attestBinding(req.agent.receipt_key, req.agent.build!.sha256, n.nonce);
  const hwReport = makeReport({ reportData: Buffer.concat([hwBinding, Buffer.alloc(32)]), chipId: chain.chipId, tcb: chain.tcb }, chain.vcek.privateKey);
  const { sig: _s, ...body } = req;
  const both = sealWith(folderPrivateKey(op), { ...body, attestation: makeAttestation("sev-snp", hwReport, chain.pems, req.agent.receipt_key, req.agent.build!.sha256, n), inference_attestations: [eA], build_manifest: build }) as AgentRequest;
  const attestPolicy = { v: 1 as const, type: "stet-attest-policy" as const, "sev-snp": { ark_sha256: [arkOf(chain)], measurements: [MEASUREMENT.toString("hex")], min_tcb: chain.tcb } };
  expect(() => issueIntoState(is.state, both, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy, inferencePolicy: policy, extraRoot: arkOf(chain), issued: ISSUED })).toThrow(/nonce_reused \(the same nonce is in this request twice/);
  // A hardware report already used as hardware cannot come back (the shared one-use check sees both parts).
  const hwOnly = sealWith(folderPrivateKey(op), { ...body, attestation: makeAttestation("sev-snp", hwReport, chain.pems, req.agent.receipt_key, req.agent.build!.sha256, n) }) as AgentRequest;
  const hwCert = issueIntoState(is.state, hwOnly, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy, extraRoot: arkOf(chain), issued: ISSUED });
  expect(hwCert.hardware).toBeDefined();
  // That nonce is now used: an inference entry with it is refused.
  expect(() => issueIntoState(is.state, withInference(op, req, build, [eA]), { level: "verified", checks: CHECKS, priv: is.key, inferencePolicy: policy, extraRoot: arkOf(chain), issued: ISSUED })).toThrow(/nonce_reused/);
  // And a hardware nonce already used by inference is refused for hardware too.
  const n2 = makeAttestNonce(is.state, is.key, "2026-12-09T13:00:00.000Z");
  const eA2 = makeInferenceAttestation(A, "generic/1", providerDoc(req, chain, { nonce: n2 }), req.agent.receipt_key, build, n2);
  issueIntoState(is.state, withInference(op, req, build, [eA2]), { level: "verified", checks: CHECKS, priv: is.key, inferencePolicy: policy, extraRoot: arkOf(chain), issued: ISSUED });
  const hw2Binding = attestBinding(req.agent.receipt_key, req.agent.build!.sha256, n2.nonce);
  const hw2 = makeReport({ reportData: Buffer.concat([hw2Binding, Buffer.alloc(32)]), chipId: chain.chipId, tcb: chain.tcb }, chain.vcek.privateKey);
  const hwReq = sealWith(folderPrivateKey(op), { ...body, attestation: makeAttestation("sev-snp", hw2, chain.pems, req.agent.receipt_key, req.agent.build!.sha256, n2) }) as AgentRequest;
  expect(() => issueIntoState(is.state, hwReq, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy, extraRoot: arkOf(chain), issued: ISSUED })).toThrow(/nonce_reused/);
});

// ---------- policy, shapes, operator side ----------

test("policy: strict, narrows trust only, sev-snp only", () => {
  const chain = makeChain();
  const ok = policyOf({ [A]: providerPolicy(chain) });
  expect(inferencePolicyProblems(ok, [arkOf(chain)])).toEqual([]);
  // The fake root is not pinned: without --trust-extra-root the policy is not valid.
  expect(inferencePolicyProblems(ok).join()).toContain("not a pinned AMD root");
  const bad = (x: unknown) => inferencePolicyProblems(x, [arkOf(chain)]).join("; ");
  expect(bad({ ...ok, extra: 1 })).toContain("unknown field extra");
  expect(bad({ ...ok, providers: {} })).toContain("non-empty");
  expect(bad({ ...ok, providers: { "inference.example": providerPolicy(chain) } })).toContain("org:<domain>");
  expect(bad({ ...ok, providers: { [A]: { ...providerPolicy(chain), extra: 1 } } })).toContain(`unknown field providers.${A}.extra`);
  expect(bad({ ...ok, providers: { [A]: { ...providerPolicy(chain), deployments: [] } } })).toContain("deployments");
  expect(bad({ ...ok, providers: { [A]: { ...providerPolicy(chain), adapter: "Generic" } } })).toContain("adapter");
  expect(bad({ ...ok, providers: { [A]: { ...providerPolicy(chain), platforms: { tdx: {} } } } })).toContain("does not verify tdx");
  expect(bad({ ...ok, providers: { [A]: { ...providerPolicy(chain), platforms: {} } } })).toContain("platforms must be a non-empty object");
  expect(bad({ ...ok, providers: { [A]: providerPolicy(chain, [DEPLOY_A], { bogus: true }) } })).toContain("unknown field sev-snp.bogus");
  expect(bad({ ...ok, providers: { [A]: providerPolicy(chain, [DEPLOY_A], { max_age_days: 2 }) } })).toContain("requires_nonce");
  // Default requires_nonce (left out) is true, so max_age_days alone is valid.
  const { requires_nonce: _r, ...noFlag } = providerPolicy(chain).platforms["sev-snp"];
  expect(bad({ ...ok, providers: { [A]: { ...providerPolicy(chain), platforms: { "sev-snp": { ...noFlag, max_age_days: 2 } } } } })).toBe("");
  // Measurements live in each deployment, not in the platform entry.
  expect(bad({ ...ok, providers: { [A]: providerPolicy(chain, [DEPLOY_A], { measurements: [MEASUREMENT.toString("hex")] }) } })).toContain("measurements belong to each deployment");
  expect(bad({ ...ok, providers: { [A]: { ...providerPolicy(chain), deployments: [DEPLOY_A] } } })).toContain("deployments[0] must be an object");
  expect(bad({ ...ok, providers: { [A]: { ...providerPolicy(chain), deployments: [dep(DEPLOY_A, ["x"])] } } })).toContain("measurements must be a non-empty list of 96");
  expect(bad({ ...ok, providers: { [A]: { ...providerPolicy(chain), deployments: [dep(DEPLOY_A), dep(DEPLOY_A)] } } })).toContain("listed twice");
  expect(bad({ ...ok, v: 2 })).toContain("stet-inference-policy v1");
});

test("certificate shape: inference list is strict (max 4, known fields, verified platform, one per provider)", () => {
  const e = { provider: A, adapter: "generic/1", platform: "sev-snp", deployment_sha256: DEPLOY_A, model_sha256: MODEL, verified_on: "2026-12-10", evidence_sha256: "c".repeat(64), root_sha256: "d".repeat(64) };
  expect(inferenceShapeProblems([e])).toEqual([]);
  expect(inferenceShapeProblems([])).toEqual(["inference must be a non-empty list"]);
  expect(inferenceShapeProblems([1, 2, 3, 4, 5].map((i) => ({ ...e, provider: `org:p${i}.example` }))).join()).toContain("at most 4");
  expect(inferenceShapeProblems([{ ...e, extra: 1 }]).join()).toContain("unknown field inference[0].extra");
  expect(inferenceShapeProblems([{ ...e, platform: "tdx" }]).join()).toContain("platform");
  expect(inferenceShapeProblems([e, e]).join()).toContain("twice");
  expect(inferenceShapeProblems([{ ...e, model_sha256: "sha256:" + MODEL }]).join()).toContain("model_sha256");
});

test("operator side: makeInferenceAttestation refuses a report for another binding, a model the deployment lacks, an unpinned revision", () => {
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  const chain = makeChain();
  expect(() => makeInferenceAttestation(A, "generic/1", providerDoc(req, chain, { provider: B }), req.agent.receipt_key, build)).toThrow(/inference_binding_mismatch.*--binding --provider org:prov-a\.example/);
  expect(() => makeInferenceAttestation(A, "generic/1", providerDoc(req, chain, { models: [OTHER_MODEL] }), req.agent.receipt_key, build)).toThrow(/model_not_in_deployment/);
  expect(() => makeInferenceAttestation(A, "nope/1", providerDoc(req, chain), req.agent.receipt_key, build)).toThrow(/unknown_adapter/);
  const op2 = join(tmp, "op2");
  const s = operator(op2, "2026-10-01");
  expect(() => makeInferenceAttestation(A, "generic/1", providerDoc(s.req, chain), s.req.agent.receipt_key, s.build)).toThrow(/model_not_in_build/);
});

test("a certificate without inference behaves as in 0.14", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const { req } = operator(op);
  const cert = issueIntoState(is.state, req, { level: "verified", checks: CHECKS, priv: is.key, issued: ISSUED });
  expect(Object.keys(cert)).not.toContain("inference");
  expect(cert.checks.some((c) => c.id === "inference")).toBe(false);
  const line = JSON.parse(readLogLines(is.state).at(-1)!) as Record<string, unknown>;
  expect(Object.keys(line).sort()).toEqual(["cert_sha256", "event", "key_id", "prev", "seq", "serial", "sig", "ts", "v"]);
  const v = verifyCert(cert, verifyOpts(is, cert));
  expect(v).toMatchObject({ valid: true, label: "Stet Certified Agent: Verified" });
  expect(Object.keys(v)).not.toContain("inference");
  expect(Object.keys(v)).not.toContain("inference_attested");
  // A certificate with an unknown inference field is refused (fail closed), as a 0.14 verifier refuses `inference`.
  expect(certShapeProblems({ ...cert, inference: [{ provider: A }] }).length).toBeGreaterThan(0);
});

// ---------- CLI ----------

test("CLI: agent attest-inference --binding, add the document, issuer issue --inference-policy, agent verify text", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  writeRequest(op, req);
  writeManifest(op, build);
  const chain = makeChain();
  const run = (args: string[], cwd = tmp, stdin?: string) => {
    const p = Bun.spawnSync(["bun", CLI, ...args], { cwd, env: { ...process.env }, stdin: stdin === undefined ? "ignore" : Buffer.from(stdin) });
    return { code: p.exitCode, out: p.stdout.toString(), err: p.stderr.toString() };
  };
  const n = run(["issuer", "attest-nonce", "--key", "-", "--state", is.state, "--agent", req.agent.id, "--out", join(tmp, "n.json"), "--json"], tmp, is.keyPem);
  expect(n.code).toBe(0);
  const nonce = JSON.parse(readFileSync(join(tmp, "n.json"), "utf8")) as AttestNonce;
  const b = run(["agent", "attest-inference", "--binding", "--provider", A, "--nonce", join(tmp, "n.json"), "--json"], op);
  expect(b.code).toBe(0);
  expect(JSON.parse(b.out).binding).toBe(inferenceBinding(req.agent.receipt_key, req.agent.build!.sha256, A, nonce.nonce).toString("hex"));
  expect(run(["agent", "attest-inference", "--binding", "--provider", "privatemode", "--json"], op).code).not.toBe(0);
  // The provider makes the document with that nonce (no network in Stet).
  writeFileSync(join(tmp, "doc.json"), providerDoc(req, chain, { nonce }));
  const add = run(["agent", "attest-inference", "--provider", A, "--adapter", "generic/1", "--evidence", join(tmp, "doc.json"), "--nonce", join(tmp, "n.json"), "--json"], op);
  expect(add.code).toBe(0);
  const signed = JSON.parse(readFileSync(join(op, ".stet", "agent", "request.json"), "utf8")) as AgentRequest;
  expect(signed.inference_attestations?.map((e) => e.provider)).toEqual([A]);
  expect(signed.build_manifest?.sha256).toBe(build.sha256);
  // A document without the nonce is refused on the operator's side.
  writeFileSync(join(tmp, "doc2.json"), providerDoc(req, chain));
  const wrong = run(["agent", "attest-inference", "--provider", A, "--adapter", "generic/1", "--evidence", join(tmp, "doc2.json"), "--nonce", join(tmp, "n.json"), "--json"], op);
  expect(wrong.code).not.toBe(0);
  expect(wrong.out + wrong.err).toContain("inference_binding_mismatch");

  writeFileSync(join(tmp, "policy.json"), JSON.stringify(policyOf({ [A]: providerPolicy(chain, [DEPLOY_A], { requires_nonce: true }) })));
  writeFileSync(join(tmp, "ark.pem"), chain.pems[2]!);
  writeFileSync(join(tmp, "checks.yml"), CHECKS.map((c) => `- id: ${c.id}\n  result: pass`).join("\n"));
  const issued = run(["issuer", "issue", join(op, ".stet", "agent", "request.json"), "--mandate", join(op, "mandate.json"), "--level", "verified", "--checks", join(tmp, "checks.yml"), "--key", "-", "--state", is.state, "--inference-policy", join(tmp, "policy.json"), "--trust-extra-root", join(tmp, "ark.pem"), "--json"], tmp, is.keyPem);
  expect(issued.code).toBe(0);
  const out = JSON.parse(issued.out);
  expect(out.inference[0]).toMatchObject({ provider: A, deployment_sha256: DEPLOY_A, model_sha256: MODEL });
  // stet agent verify: the entry is shown; with a fake (not pinned) root it is not counted.
  writeFileSync(join(tmp, "root.pub.pem"), is.root.publicPem);
  const certFile = join(is.state, "certs", `${out.serial}.json`);
  const vr = Bun.spawnSync(["bun", CLI, "agent", "verify", certFile, "--offline", "--issuer", join(is.state, "issuer.json"), "--revoked", join(is.state, "revoked.json"), "--log", join(is.state, "log.jsonl")], { cwd: tmp, env: { ...process.env, STET_TRUST_ROOTS: join(tmp, "root.pub.pem"), STET_TEST: "1", STET_TODAY: "2026-12-10" }, stdin: "ignore" });
  expect(vr.exitCode).toBe(0);
  const res = JSON.parse(vr.stdout.toString()).results[0];
  expect(res).toMatchObject({ valid: true, label: "Stet Certified Agent: Verified", inference: [{ provider: A, deployment_sha256: DEPLOY_A, model_sha256: MODEL }] });
  expect(res.inference_attested).toBeUndefined();
  expect(res.warnings.join()).toContain("not shown as attested inference");
  // A bad policy file is refused before anything is signed.
  writeFileSync(join(tmp, "bad.json"), JSON.stringify({ v: 1, type: "stet-inference-policy", providers: { [A]: { adapter: "generic/1" } } }));
  const badPol = run(["issuer", "issue", join(op, ".stet", "agent", "request.json"), "--mandate", join(op, "mandate.json"), "--level", "verified", "--checks", join(tmp, "checks.yml"), "--key", "-", "--state", is.state, "--inference-policy", join(tmp, "bad.json"), "--json"], tmp, is.keyPem);
  expect(badPol.code).not.toBe(0);
  expect(badPol.out + badPol.err).toContain("not a valid stet-inference-policy");
  // A key twice in the policy file (review 5) is refused, never "last one wins".
  const pol = JSON.stringify(providerPolicy(chain, [DEPLOY_A], { requires_nonce: true }));
  writeFileSync(join(tmp, "dup.json"), `{"v":1,"type":"stet-inference-policy","providers":{"${A}":${pol},"${A}":${pol}}}`);
  const dupPol = run(["issuer", "issue", join(op, ".stet", "agent", "request.json"), "--mandate", join(op, "mandate.json"), "--level", "verified", "--checks", join(tmp, "checks.yml"), "--key", "-", "--state", is.state, "--inference-policy", join(tmp, "dup.json"), "--json"], tmp, is.keyPem);
  expect(dupPol.code).not.toBe(0);
  expect(dupPol.out + dupPol.err).toContain("duplicate key");
}, 30_000);

// ---------- review of PR #42 ----------

test("review 1: a deployment is accepted only with report_data_from_measured_code: true", () => {
  const chain = makeChain();
  const ok = policyOf({ [A]: providerPolicy(chain) });
  expect(inferencePolicyProblems(ok, [arkOf(chain)])).toEqual([]);
  const { report_data_from_measured_code: _x, ...noFinding } = dep(DEPLOY_A);
  for (const d of [noFinding, { ...noFinding, report_data_from_measured_code: false }, { ...noFinding, report_data_from_measured_code: "true" }]) {
    const p = policyOf({ [A]: { ...providerPolicy(chain), deployments: [d] } } as never);
    expect(inferencePolicyProblems(p, [arkOf(chain)]).join()).toContain("report_data_from_measured_code must be true");
  }
});

test("review 2: provider identity is not proven; the label names a deployment the issuer lists, not the provider", () => {
  // The reviewer's probe: a report from A's deployment (same measurement, same deployment hash) with B's binding
  // passes for B when the issuer lists that deployment for B. This is a documented limit (INFERENCE.md, Provider
  // identity); the label says exactly that.
  const is = issuerState();
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  const chain = makeChain();
  const e = makeInferenceAttestation(B, "generic/1", providerDoc(req, chain, { provider: B, deployment: DEPLOY_A }), req.agent.receipt_key, build);
  const cert = issueIntoState(is.state, withInference(op, req, build, [e]), { level: "verified", checks: CHECKS, priv: is.key, inferencePolicy: policyOf({ [B]: providerPolicy(chain, [DEPLOY_A]) }), extraRoot: arkOf(chain), issued: ISSUED });
  expect(cert.inference?.[0]?.provider).toBe(B);
  const v = verifyCert(cert, verifyOpts(is, cert, { extraTeeRoots: [arkOf(chain)] }));
  expect(v.label).toBe("Stet Certified Agent: Verified, attested inference (deployment listed for prov-b.example)");
  expect(v.label).not.toContain("attested inference (prov-b");
});

test("review 3: (measurement, deployment, model) is one tuple: M1 with D2 fails, M2 with D2 passes, models narrow per deployment", () => {
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  const chain = makeChain();
  const M1 = MEASUREMENT.toString("hex");
  const M2 = "5b".repeat(48);
  const policy = policyOf({ [A]: providerPolicy(chain, [dep(DEPLOY_A, [M1]), dep(DEPLOY_B, [M2])]) });
  const ctx = (o: Record<string, unknown> = {}) => ({ receiptKeyPem: req.agent.receipt_key, buildSha256: req.agent.build!.sha256, build, policy, at: AT, extraRoots: [arkOf(chain)], ...o });
  const v = (e: InferenceAttestation, o: Record<string, unknown> = {}) => problemsOf(verifyInference(e, ctx(o)));
  expect(v(rawEntry(providerDoc(req, chain, { deployment: DEPLOY_A })))).toEqual([]); // M1 + D1
  expect(v(rawEntry(providerDoc(req, chain, { deployment: DEPLOY_B })))).toEqual(["measurement_not_allowed"]); // M1 + D2
  expect(v(rawEntry(providerDoc(req, chain, { deployment: DEPLOY_B, measurement: Buffer.from(M2, "hex") })))).toEqual([]); // M2 + D2
  expect(v(rawEntry(providerDoc(req, chain, { deployment: DEPLOY_A, measurement: Buffer.from(M2, "hex") })))).toEqual(["measurement_not_allowed"]); // M2 + D1
  const detail = verifyInference(rawEntry(providerDoc(req, chain, { deployment: DEPLOY_B })), ctx()).problems[0]!.detail;
  expect(detail).toContain(`for deployment ${DEPLOY_B}`);
  // An unknown deployment: deployment_not_allowed (the chain is still checked against all the provider's measurements).
  expect(v(rawEntry(providerDoc(req, chain, { deployment: "c".repeat(64) })))).toEqual(["deployment_not_allowed"]);
  // models on a deployment narrow what the issuer accepts there.
  const narrow = policyOf({ [A]: providerPolicy(chain, [dep(DEPLOY_A, [M1], [OTHER_MODEL])]) });
  expect(v(rawEntry(providerDoc(req, chain)), { policy: narrow })).toEqual(["model_not_in_deployment"]);
  const wide = policyOf({ [A]: providerPolicy(chain, [dep(DEPLOY_A, [M1], [MODEL])]) });
  expect(v(rawEntry(providerDoc(req, chain)), { policy: wide })).toEqual([]);
});

test("review 5: a key twice in the policy file or the generic/1 document is refused (any depth, escaped keys too)", () => {
  const chain = makeChain();
  const pA = JSON.stringify(providerPolicy(chain, [DEPLOY_A]));
  const pB = JSON.stringify(providerPolicy(chain, [DEPLOY_B]));
  expect(() => parseStrictJson(`{"v":1,"type":"stet-inference-policy","providers":{"${A}":${pA},"${A}":${pB}}}`)).toThrow(/duplicate key/);
  expect(() => parseStrictJson(`{"a":{"b":[{"c":1,"c":2}]}}`)).toThrow(/duplicate key "c"/);
  expect(() => parseStrictJson(`{"a":1,"\\u0061":2}`)).toThrow(/duplicate key "a"/);
  expect(parseStrictJson(`{"a":{"x":1},"b":{"x":1},"s":"{\\"a\\":1,\\"a\\":2}","l":[{"x":1},{"x":1}]}`)).toBeDefined();
  expect(() => parseStrictJson("{bad")).toThrow();
  // __proto__ as a provider or a platform name is a plain unknown name, never a prototype.
  const proto = JSON.parse(`{"v":1,"type":"stet-inference-policy","providers":{"__proto__":{"adapter":"generic/1"},"${A}":${pA}}}`);
  expect(inferencePolicyProblems(proto, [arkOf(chain)]).join()).toContain('provider "__proto__" must be org:<domain>');
  // The generic/1 document.
  const op = join(tmp, "op");
  const { req } = operator(op);
  const text = providerDoc(req, chain).toString();
  const dup = Buffer.from(text.replace(/^\{/, `{"deployment_sha256":"${DEPLOY_B}",`));
  expect(() => INFERENCE_ADAPTERS["generic/1"]!.parse(dup)).toThrow(/duplicate key "deployment_sha256"/);
  const evil = Buffer.from(text.replace(/^\{/, '{"__proto__":{"x":1},'));
  expect(() => INFERENCE_ADAPTERS["generic/1"]!.parse(evil)).toThrow(/unknown field __proto__/);
});

test("review 6: with --trust-extra-root every provider entry must name ark_sha256", () => {
  const chain = makeChain();
  const { ark_sha256: _a, ...noArk } = providerPolicy(chain).platforms["sev-snp"];
  const p = policyOf({ [A]: { ...providerPolicy(chain), platforms: { "sev-snp": noArk } } });
  expect(inferencePolicyProblems(p, [arkOf(chain)]).join()).toContain("ark_sha256 is required with --trust-extra-root");
  // Without an extra root the pinned roots are the default, as for the attest policy.
  expect(inferencePolicyProblems(p)).toEqual([]);
});

test("review 7: requires_nonce defaults to true for inference; false only explicitly, with a warning", () => {
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  const chain = makeChain();
  const { requires_nonce: _r, ...dflt } = providerPolicy(chain).platforms["sev-snp"];
  const policy = policyOf({ [A]: { ...providerPolicy(chain), platforms: { "sev-snp": dflt } } });
  expect(inferencePolicyProblems(policy, [arkOf(chain)])).toEqual([]);
  const r = verifyInference(rawEntry(providerDoc(req, chain)), { receiptKeyPem: req.agent.receipt_key, buildSha256: req.agent.build!.sha256, build, policy, at: AT, extraRoots: [arkOf(chain)] });
  expect(problemsOf(r)).toEqual(["nonce_missing"]);
  expect(inferenceMinTcbWarnings(policy, "p.json")).toEqual([]);
  const off = policyOf({ [A]: providerPolicy(chain) }); // requires_nonce: false
  expect(inferenceMinTcbWarnings(off, "p.json").join()).toContain(`sets requires_nonce: false for ${A}`);
});

test("review 8: a plain 64-hex model.revision does not bind (could be a git commit); sha256:<hex> does", () => {
  const op = join(tmp, "op");
  const { req, build } = operator(op, MODEL);
  const chain = makeChain();
  expect(() => makeInferenceAttestation(A, "generic/1", providerDoc(req, chain), req.agent.receipt_key, build)).toThrow(/model_not_in_build: .*plain hex: it could be a git commit/);
  const r = verifyInference(rawEntry(providerDoc(req, chain)), { receiptKeyPem: req.agent.receipt_key, buildSha256: req.agent.build!.sha256, build, policy: policyOf({ [A]: providerPolicy(chain) }), at: AT, extraRoots: [arkOf(chain)] });
  expect(problemsOf(r)).toEqual(["model_not_in_build"]);
  expect(r.problems[0]!.detail).toContain(`sha256:${MODEL}`);
});

test("review 9: size caps per adapter (generic/1 64 KiB), on certificate PEMs and on the whole request", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  const chain = makeChain();
  expect(INFERENCE_ADAPTERS["generic/1"]!.maxDocumentBytes).toBe(64 * 1024);
  const policy = policyOf({ [A]: providerPolicy(chain) });
  const ctx = { receiptKeyPem: req.agent.receipt_key, buildSha256: req.agent.build!.sha256, build, policy, at: AT, extraRoots: [arkOf(chain)] };
  const good = rawEntry(providerDoc(req, chain));
  // A document over 64 KiB (valid JSON with whitespace padding) is refused before it is parsed.
  const big = Buffer.concat([providerDoc(req, chain), Buffer.alloc(64 * 1024, 0x20)]);
  expect(problemsOf(verifyInference({ ...good, evidence: big.toString("base64") }, ctx))).toEqual(["bad_evidence"]);
  expect(verifyInference({ ...good, evidence: big.toString("base64") }, ctx).problems[0]!.detail).toContain("65536");
  expect(() => makeInferenceAttestation(A, "generic/1", big, req.agent.receipt_key, build)).toThrow(/at most 65536/);
  // A certificate PEM over the cap.
  const d = JSON.parse(providerDoc(req, chain).toString());
  const longPem = Buffer.from(JSON.stringify({ ...d, certs: [d.certs[0], d.certs[1], d.certs[2] + " ".repeat(20_000)] }));
  expect(verifyInference(rawEntry(longPem), ctx).problems[0]!.detail).toContain("characters each");
  // The whole request (issuer side).
  const { sig: _s, ...body } = req;
  const huge = sealWith(folderPrivateKey(op), { ...body, links: [{ kind: "pad", ref: "x".repeat(MAX_REQUEST_BYTES) }], inference_attestations: [makeInferenceAttestation(A, "generic/1", providerDoc(req, chain), req.agent.receipt_key, build)], build_manifest: build }) as AgentRequest;
  expect(() => issueIntoState(is.state, huge, { level: "verified", checks: CHECKS, priv: is.key, inferencePolicy: policy, extraRoot: arkOf(chain), issued: ISSUED })).toThrow(/larger than/);
});

test("review 10: INFERENCE.md ships in the package; the issue text never labels an extra-root entry", () => {
  const pkg = JSON.parse(readFileSync(join(import.meta.dir, "..", "package.json"), "utf8")) as { files: string[] };
  expect(pkg.files).toContain("INFERENCE.md");
  const e = { provider: A, adapter: "generic/1", platform: "sev-snp" as const, deployment_sha256: DEPLOY_A, model_sha256: MODEL, verified_on: "2026-12-10", evidence_sha256: "c".repeat(64), root_sha256: "d".repeat(64) };
  expect(inferenceIssueText([e])).toBe(", inference prov-a.example: extra root, not labelled by verifiers");
  const genoa = "429a69c9422aa258ee4d8db5fcda9c6470ef15f8cd5a9cebd6cbc7d90b863831";
  expect(inferenceIssueText([{ ...e, provider: B, root_sha256: genoa }, e])).toBe(", attested inference (deployment listed for prov-b.example), inference prov-a.example: extra root, not labelled by verifiers");
});

test("review probe: another byte form of a used report (high s, unsigned tail) is the same evidence and refused", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const { req, build } = operator(op);
  const chain = makeChain();
  const policy = policyOf({ [A]: providerPolicy(chain) });
  const doc = providerDoc(req, chain);
  const e = makeInferenceAttestation(A, "generic/1", doc, req.agent.receipt_key, build);
  issueIntoState(is.state, withInference(op, req, build, [e]), { level: "verified", checks: CHECKS, priv: is.key, inferencePolicy: policy, extraRoot: arkOf(chain), issued: ISSUED });
  const d = JSON.parse(doc.toString());
  const rep = Buffer.from(d.report, "base64");
  const N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
  const s = BigInt("0x" + Buffer.from(rep.subarray(0x2a0 + 72, 0x2a0 + 144)).reverse().toString("hex"));
  Buffer.from(Buffer.from((N - s).toString(16).padStart(144, "0"), "hex")).reverse().copy(rep, 0x2a0 + 72);
  rep[0x400] = 0x77;
  const e2 = rawEntry(Buffer.from(JSON.stringify({ ...d, report: rep.toString("base64") }, null, 2)));
  expect(e2.evidence_sha256).toBe(e.evidence_sha256);
  expect(() => issueIntoState(is.state, withInference(op, req, build, [e2]), { level: "verified", checks: CHECKS, priv: is.key, inferencePolicy: policy, extraRoot: arkOf(chain), issued: ISSUED })).toThrow(/evidence_reused/);
});
