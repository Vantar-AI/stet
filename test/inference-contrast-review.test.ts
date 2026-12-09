// Review of PR #45 (contrast/1): the reviewer's proof tests, kept as regression tests with the fixed behaviour.
import { expect, test } from "bun:test";
import { createHash, sign, X509Certificate } from "node:crypto";
import { contrastReportData, parseContrast, policyModels } from "../src/inference-contrast";
import { inferenceBinding, verifyInference, type InferencePolicy } from "../src/inference";
import { evidenceDigest } from "../src/tee";
import { generateEd25519, keyFingerprint } from "../src/keys";
import { assemble, attestationProto, caPem, COORDINATOR_HOST_DATA, policyText } from "./helpers/contrast";
import { makeChain, MEASUREMENT } from "./helpers/snp";

const sha256 = (b: Buffer) => createHash("sha256").update(b).digest();
const MODEL = "1".repeat(64);
const PROVIDER = "org:inference.example";

// A report with an attacker-chosen HOST_DATA (the Kata policy hash of the pod that asked for the report).
function reportWithHostData(reportData: Buffer, hostData: Buffer, chain: ReturnType<typeof makeChain>): Buffer {
  const b = Buffer.alloc(0x4a0);
  b.writeUInt32LE(3, 0); b.writeBigUInt64LE(0x30000n, 0x08); b.writeUInt32LE(1, 0x34);
  reportData.copy(b, 0x50); MEASUREMENT.copy(b, 0x90); hostData.copy(b, 0xc0);
  b[0x180] = chain.tcb.bl; b[0x181] = chain.tcb.tee; b[0x186] = chain.tcb.snp; b[0x187] = chain.tcb.ucode;
  chain.chipId.copy(b, 0x1a0);
  const sig = sign("sha384", b.subarray(0, 0x2a0), { key: chain.vcek.privateKey, dsaEncoding: "ieee-p1363" });
  const le = (x: Buffer) => Buffer.concat([Buffer.from(x).reverse(), Buffer.alloc(24)]);
  le(sig.subarray(0, 48)).copy(b, 0x2a0); le(sig.subarray(48)).copy(b, 0x2a0 + 72);
  return b;
}

test("F-1: HOST_DATA is checked: a pod with the same runtime measurement but its own policy is host_data_mismatch", () => {
  const chain = makeChain();
  const ark = keyFingerprint(new X509Certificate(chain.pems[2]!).publicKey.export({ type: "spki", format: "pem" }).toString());
  // The genuine deployment (public bytes: anyone who fetched the provider's document has them).
  const policies = [policyText([MODEL])];
  const manifest = Buffer.from(JSON.stringify({ Policies: { [sha256(policies[0]!).toString("hex")]: {} }, ReferenceValues: { snp: [] } }));
  const root_ca = caPem("root"), mesh_ca = caPem("mesh");
  const deployment = sha256(manifest).toString("hex");
  const k = generateEd25519();
  const build = "a".repeat(64);
  const binding = inferenceBinding(k.publicPem, build, PROVIDER);
  // Attacker pod: same runtime image (same launch MEASUREMENT), its OWN policy (HOST_DATA = sha256 of attacker policy,
  // not listed anywhere), computes the coordinator formula over the provider's public manifest/CAs.
  const attackerPolicyHash = sha256(Buffer.from("attacker policy: anything goes"));
  const report = reportWithHostData(contrastReportData(binding, manifest, root_ca, mesh_ca), attackerPolicyHash, chain);
  const doc = assemble({ version: "v1.27.0", raw: attestationProto(report, chain.pems), attestation_type: [1, 3, 9901, 2, 1], manifests: [manifest], policies, root_ca, mesh_ca });
  const p = parseContrast(doc);
  expect(p.report.subarray(0xc0, 0xe0).equals(attackerPolicyHash)).toBe(true);
  const policy = { v: 1, type: "stet-inference-policy", providers: { [PROVIDER]: { adapter: "contrast/1", deployments: [{ deployment_sha256: deployment, measurements: [MEASUREMENT.toString("hex")], models: [MODEL], host_data: COORDINATOR_HOST_DATA.toString("hex"), report_data_from_measured_code: true }], platforms: { "sev-snp": { ark_sha256: [ark], requires_nonce: false } } } } } as InferencePolicy;
  const r = verifyInference({ provider: PROVIDER, adapter: "contrast/1", evidence: doc.toString("base64"), evidence_sha256: evidenceDigest("sev-snp", p.report) }, {
    receiptKeyPem: k.publicPem, buildSha256: build, build: { sha256: build, model: { revision: `sha256:${MODEL}` } } as never, policy, at: new Date(), extraRoots: [ark],
  });
  // The build-manifest check fails (fake build object) and, the point here, HOST_DATA is not the coordinator's.
  expect(r.problems.map((x) => x.problem)).toEqual(["host_data_mismatch", "model_not_in_build"]);
  expect(r.problems[0]!.detail).toContain(attackerPolicyHash.toString("hex"));
  expect(r.deployment_sha256).toBe(deployment);
  // Without host_data the contrast/1 policy is not valid at all.
  const noHost = JSON.parse(JSON.stringify(policy)) as InferencePolicy;
  delete (noHost.providers[PROVIDER]!.deployments[0] as { host_data?: string }).host_data;
  const r2 = verifyInference({ provider: PROVIDER, adapter: "contrast/1", evidence: doc.toString("base64"), evidence_sha256: evidenceDigest("sev-snp", p.report) }, { receiptKeyPem: k.publicPem, buildSha256: build, build: { sha256: build, model: { revision: `sha256:${MODEL}` } } as never, policy: noHost, at: new Date(), extraRoots: [ark] });
  expect(r2.problems.map((x) => x.problem)).toEqual(["no_policy"]);
  expect(r2.problems[0]!.detail).toContain("host_data is required for adapter contrast/1");
});

// F-3 (no code change, documented in INFERENCE.md): the adapter reads policy_data, not the rules; the issuer's
// reviewed deployments[].models list (required for contrast/1) is what counts.
test("F-3: a 64-hex argument the Rego never compares (container with a regex/ignored Args rule) still counts as a model", () => {
  const rego = `package agent_policy\n\ndefault CreateContainerRequest := true\n\npolicy_data := ${JSON.stringify({ containers: [{ image: "x@sha256:" + "e".repeat(64), OCI: { Process: { Args: ["2".repeat(64)] } } }] })}`;
  expect(policyModels(policyText([], { rego }))).toEqual(["2".repeat(64)]);
});

test("F-2: a CR (or U+2028) inside a Rego comment starts a 'line' for the JS reader only; a ref-head rule escapes the count", () => {
  const real = "a".repeat(64), fake = "f".repeat(64);
  const img = "x@sha256:" + "e".repeat(64);
  const c = (m: string) => JSON.stringify([{ image: img, OCI: { Process: { Args: ["/mount", m] } } }]);
  for (const sep of ["\r", "\u2028", "\u2029"]) {
    // What Rego sees: one rule policy_data.containers := [real] (a ref head, not counted by the reader), then a comment.
    const rego = `package agent_policy\n\ndefault CreateContainerRequest := false\n\nCreateContainerRequest if {\n    some x in policy_data.containers\n}\n\npolicy_data.containers := ${c(real)}\n\n# reviewed${sep}policy_data := {"containers": ${c(fake)}}`;
    expect(() => policyModels(policyText([], { rego }))).toThrow(/character other than printable ASCII/);
    // The same text with a plain newline: the column-0 ref head now counts as a second definition.
    expect(() => policyModels(policyText([], { rego: rego.replace(sep, "\n") }))).toThrow(/defined exactly once \(found 2\)/);
  }
  // A ref head alone (policy_data.containers := …, policy_data[…]) is a definition at column 0, not a reference.
  for (const head of ["policy_data.containers := []", 'policy_data["containers"] := []']) {
    const rego = `package p\n${head}\npolicy_data := {"containers": ${c(real)}}`;
    expect(() => policyModels(policyText([], { rego }))).toThrow(/defined exactly once \(found 2\)/);
  }
  // Indented references in a rule body are not definitions.
  expect(policyModels(policyText([], { rego: `package p\nallow if {\n    policy_data.containers[0]\n}\npolicy_data := {"containers": ${c(real)}}` }))).toEqual([real]);
});

test("host_data: optional for generic/1, checked when set; required and 64 hex for contrast/1", async () => {
  const { genericReportData, makeGenericEvidence, inferencePolicyProblems } = await import("../src/inference");
  const { makeReport } = await import("./helpers/snp");
  const chain = makeChain();
  const ark = keyFingerprint(new X509Certificate(chain.pems[2]!).publicKey.export({ type: "spki", format: "pem" }).toString());
  const k = generateEd25519();
  const build = "b".repeat(64);
  const binding = inferenceBinding(k.publicPem, build, PROVIDER);
  const dep = "d".repeat(64);
  const report = makeReport({ reportData: genericReportData(binding, dep, [MODEL]), chipId: chain.chipId, tcb: chain.tcb, hostData: Buffer.alloc(32, 0x11) }, chain.vcek.privateKey);
  const doc = makeGenericEvidence({ platform: "sev-snp", report, certs: chain.pems, deployment_sha256: dep, models: [MODEL] });
  const pol = (host_data?: string, adapter = "generic/1") => ({ v: 1, type: "stet-inference-policy", providers: { [PROVIDER]: { adapter, deployments: [{ deployment_sha256: dep, measurements: [MEASUREMENT.toString("hex")], models: [MODEL], ...(host_data !== undefined ? { host_data } : {}), report_data_from_measured_code: true }], platforms: { "sev-snp": { ark_sha256: [ark], requires_nonce: false } } } } }) as InferencePolicy;
  const v = (policy: InferencePolicy) => verifyInference({ provider: PROVIDER, adapter: "generic/1", evidence: doc.toString("base64"), evidence_sha256: evidenceDigest("sev-snp", report) }, { receiptKeyPem: k.publicPem, buildSha256: build, build: { sha256: build, model: { revision: `sha256:${MODEL}` } } as never, policy, at: new Date(), extraRoots: [ark] }).problems.map((x) => x.problem);
  expect(v(pol())).toEqual(["model_not_in_build"]); // fake build object only
  expect(v(pol("11".repeat(32)))).toEqual(["model_not_in_build"]);
  expect(v(pol("22".repeat(32)))).toEqual(["host_data_mismatch", "model_not_in_build"]);
  expect(inferencePolicyProblems(pol("AB".repeat(32))).join()).toContain("host_data must be 64 lowercase hex");
  expect(inferencePolicyProblems(pol(undefined, "contrast/1")).join()).toContain("host_data is required for adapter contrast/1");
  expect(inferencePolicyProblems(pol("11".repeat(32), "contrast/1"), [ark])).toEqual([]);
});
