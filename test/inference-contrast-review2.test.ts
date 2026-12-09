// Review of PR #45, round 2: the reviewer's probes, kept as regression tests with the fixed behaviour.
import { expect, test } from "bun:test";
import { createHash, sign, X509Certificate } from "node:crypto";
import { contrastReportData, parseContrast, policyModels } from "../src/inference-contrast";
import { inferenceBinding, inferencePolicyProblems, verifyInference, type InferencePolicy } from "../src/inference";
import { evidenceDigest } from "../src/tee";
import { generateEd25519, keyFingerprint } from "../src/keys";
import { assemble, attestationProto, caPem, policyText } from "./helpers/contrast";
import { makeChain, MEASUREMENT } from "./helpers/snp";

const sha256 = (b: Buffer) => createHash("sha256").update(b).digest();
const MODEL = "1".repeat(64);
const PROVIDER = "org:inference.example";
const COORD = sha256(Buffer.from("genuine coordinator policy")).toString("hex");

function report(reportData: Buffer, hostData: Buffer, chain: ReturnType<typeof makeChain>): Buffer {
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
function setup(hostData: Buffer) {
  const chain = makeChain();
  const ark = keyFingerprint(new X509Certificate(chain.pems[2]!).publicKey.export({ type: "spki", format: "pem" }).toString());
  const policies = [policyText([MODEL])];
  const manifest = Buffer.from(JSON.stringify({ Policies: { [sha256(policies[0]!).toString("hex")]: {} }, ReferenceValues: { snp: [] } }));
  const root_ca = caPem("root"), mesh_ca = caPem("mesh");
  const k = generateEd25519();
  const build = "a".repeat(64);
  const binding = inferenceBinding(k.publicPem, build, PROVIDER);
  const doc = assemble({ version: "v1.27.0", raw: attestationProto(report(contrastReportData(binding, manifest, root_ca, mesh_ca), hostData, chain), chain.pems), attestation_type: [1, 3, 9901, 2, 1], manifests: [manifest], policies, root_ca, mesh_ca });
  const p = parseContrast(doc);
  const pol = (dep: Record<string, unknown>, adapter = "contrast/1") => ({ v: 1, type: "stet-inference-policy", providers: { [PROVIDER]: { adapter, deployments: [{ deployment_sha256: sha256(manifest).toString("hex"), measurements: [MEASUREMENT.toString("hex")], models: [MODEL], report_data_from_measured_code: true, ...dep }], platforms: { "sev-snp": { ark_sha256: [ark], requires_nonce: false } } } } }) as unknown as InferencePolicy;
  const run = (policy: InferencePolicy) => verifyInference({ provider: PROVIDER, adapter: "contrast/1", evidence: doc.toString("base64"), evidence_sha256: evidenceDigest("sev-snp", p.report) }, { receiptKeyPem: k.publicPem, buildSha256: build, build: { sha256: build, model: { revision: `sha256:${MODEL}` } } as never, policy, at: new Date(), extraRoots: [ark] }).problems.map((x) => x.problem);
  return { pol, run };
}

test("F-1 re-probe: attacker HOST_DATA now host_data_mismatch; genuine passes the host_data step", () => {
  const atk = setup(sha256(Buffer.from("attacker policy")));
  expect(atk.run(atk.pol({ host_data: COORD }))).toEqual(["host_data_mismatch", "model_not_in_build"]);
  const ok = setup(Buffer.from(COORD, "hex"));
  expect(ok.run(ok.pol({ host_data: COORD }))).toEqual(["model_not_in_build"]); // fake build object only
});
test("F-1 bypass probes: absent, null, uppercase, short, long, number, zero host_data", () => {
  const atk = setup(Buffer.alloc(32));
  for (const hd of [undefined, null, COORD.toUpperCase(), COORD.slice(2), COORD + "00", 1, ""]) {
    expect(atk.run(atk.pol(hd === undefined ? {} : { host_data: hd }))).toEqual(["no_policy"]);
  }
  // all-zero host_data on a zero-HOST_DATA report is accepted if the issuer writes it: issuer choice, not a bypass
  expect(atk.run(atk.pol({ host_data: "0".repeat(64) }))).toEqual(["model_not_in_build"]);
});
test("F-2 re-probe: CR / U+2028 comment trick and indented / column-0 ref heads refused", () => {
  const c = (m: string) => JSON.stringify([{ image: "x@sha256:" + "e".repeat(64), OCI: { Process: { Args: ["/m", m] } } }]);
  for (const sep of ["\r", " ", " ", "\u0085", "\f", "\v"]) {
    const rego = `package agent_policy\n\npolicy_data.containers := ${c("a".repeat(64))}\n\n# r${sep}policy_data := {"containers": ${c("f".repeat(64))}}`;
    expect(() => policyModels(policyText([], { rego }))).toThrow();
  }
  // column-0 ref head next to the real definition: counted
  expect(() => policyModels(policyText([], { rego: `package p\npolicy_data["containers"] := []\npolicy_data := {"containers": []}` }))).toThrow(/exactly once/);
  // R2-1: an indented top-level ref head counts too (Rego ignores indentation): two definitions, refused.
  expect(() => policyModels(policyText([], { rego: `package p\n  policy_data.containers := ${c("a".repeat(64))}\npolicy_data := {"containers": ${c("f".repeat(64))}}` }))).toThrow(/exactly once \(found 2\)/);
  for (const head of ["\tpolicy_data[\"containers\"] = []", "  policy_data.containers if { true }", "  policy_data.x contains 1", "  default policy_data.y := 1"]) {
    expect(() => policyModels(policyText([], { rego: `package p\n${head}\npolicy_data := {"containers": []}` }))).toThrow(/exactly once \(found 2\)/);
  }
  // Indented reads in rule bodies are not definitions.
  const body = `package p\nallow if {\n    policy_data.request_defaults.X == true\n    policy_data.cluster_config.guest_pull\n    x := policy_data.containers\n}\npolicy_data := {"containers": ${c("f".repeat(64))}}`;
  expect(policyModels(policyText([], { rego: body }))).toEqual(["f".repeat(64)]);
});

test("R2-2: issue and renew warn for every deployment without host_data", async () => {
  const { inferenceHostDataWarnings } = await import("../src/inference");
  const dep = (host_data?: string) => ({ deployment_sha256: "d".repeat(64), measurements: [MEASUREMENT.toString("hex")], models: [MODEL], ...(host_data ? { host_data } : {}), report_data_from_measured_code: true as const });
  const policy = { v: 1, type: "stet-inference-policy", providers: { [PROVIDER]: { adapter: "generic/1", deployments: [dep(), { ...dep(COORD), deployment_sha256: "e".repeat(64) }], platforms: { "sev-snp": {} } } } } as InferencePolicy;
  const w = inferenceHostDataWarnings(policy, "p.json");
  expect(w.length).toBe(1);
  expect(w[0]).toContain(`no host_data for ${PROVIDER} deployment ${"d".repeat(64)}`);
  expect(w[0]).toContain("confidential-container");
});
