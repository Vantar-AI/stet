// Test-only: a synthetic Contrast coordinator document (adapter contrast/1) around a fake SEV-SNP chain
// (test/helpers/snp.ts). The report is encoded as a go-sev-guest sevsnp.Attestation protobuf (field numbers from
// go-sev-guest proto/sevsnp.proto, Apache-2.0), the way a coordinator sends it.
import { createHash, X509Certificate } from "node:crypto";
import { contrastReportData } from "../../src/inference-contrast";
import { makeChain, makeReport } from "./snp";

const sha256 = (b: Buffer) => createHash("sha256").update(b).digest();

export function pbVarint(n: bigint | number): Buffer {
  let v = BigInt(n);
  const out: number[] = [];
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v) b |= 0x80;
    out.push(b);
  } while (v);
  return Buffer.from(out);
}
export const pbKey = (field: number, wire: number) => pbVarint((field << 3) | wire);
export const pbUint = (field: number, v: bigint | number) => (BigInt(v) === 0n ? Buffer.alloc(0) : Buffer.concat([pbKey(field, 0), pbVarint(v)]));
export const pbBytes = (field: number, b: Buffer) => Buffer.concat([pbKey(field, 2), pbVarint(b.length), b]);

/** go-sev-guest ReportToProto, as protobuf bytes (proto3: zero scalars left out). */
export function reportToProto(r: Buffer): Buffer {
  const u32 = (at: number) => r.readUInt32LE(at);
  const u64 = (at: number) => r.readBigUInt64LE(at);
  const sl = (a: number, b: number) => Buffer.from(r.subarray(a, b));
  const version = u32(0);
  let cpuid = 0;
  if (version >= 3) {
    const [family, model, stepping] = [r[0x188]!, r[0x189]!, r[0x18a]!];
    let ef = 0;
    let fid = family;
    if (family >= 0xf) {
      ef = family - 0xf;
      fid = 0xf;
    }
    cpuid = ((ef << 20) | ((model >> 4) << 16) | (fid << 8) | ((model & 0xf) << 4) | (stepping & 0xf)) >>> 0;
  }
  return Buffer.concat([
    pbUint(1, version), pbUint(2, u32(0x04)), pbUint(3, u64(0x08)), pbBytes(4, sl(0x10, 0x20)), pbBytes(5, sl(0x20, 0x30)),
    pbUint(6, u32(0x30)), pbUint(7, u32(0x34)), pbUint(8, u64(0x38)), pbUint(9, u64(0x40)), pbUint(10, u32(0x48)),
    pbBytes(11, sl(0x50, 0x90)), pbBytes(12, sl(0x90, 0xc0)), pbBytes(13, sl(0xc0, 0xe0)), pbBytes(14, sl(0xe0, 0x110)),
    pbBytes(15, sl(0x110, 0x140)), pbBytes(16, sl(0x140, 0x160)), pbBytes(17, sl(0x160, 0x180)), pbUint(18, u64(0x180)),
    pbBytes(19, sl(0x1a0, 0x1e0)), pbUint(20, u64(0x1e0)), pbUint(21, r[0x1e8]!), pbUint(22, r[0x1e9]!), pbUint(23, r[0x1ea]!),
    pbUint(24, r[0x1ec]!), pbUint(25, r[0x1ed]!), pbUint(26, r[0x1ee]!), pbUint(27, u64(0x1f0)), pbBytes(28, sl(0x2a0, 0x4a0)),
    pbUint(29, cpuid), pbUint(30, u64(0x1f8)), pbUint(31, u64(0x200)),
  ]);
}

const der = (pem: string) => Buffer.from(new X509Certificate(pem).raw);

/** sevsnp.Attestation {report, certificate_chain {vcek, ask, ark, extras?}}. */
export function attestationProto(report: Buffer, pems: string[], o: { chainExtra?: Buffer; extra?: Buffer } = {}): Buffer {
  const chain = Buffer.concat([pbBytes(1, der(pems[0]!)), pbBytes(2, der(pems[1]!)), pbBytes(3, der(pems[2]!)), o.chainExtra ?? Buffer.alloc(0)]);
  return Buffer.concat([pbBytes(1, reportToProto(report)), pbBytes(2, chain), o.extra ?? Buffer.alloc(0)]);
}

export const IMAGE = "registry.example/model-disk@sha256:" + "e".repeat(64);

/** A Kata agent policy text as a Contrast workload carries it: TOML wrapper, Rego, policy_data JSON at the end. */
export function policyText(models: string[], o: { image?: string; rego?: string; data?: unknown } = {}): Buffer {
  const data = o.data ?? { containers: [{ image: "registry.example/pause:3.6", OCI: { Process: { Args: ["/pause"] } } }, ...models.map((m, i) => ({ image: o.image ?? IMAGE, OCI: { Process: { Args: ["/bin/sh", "-ec", "exec /bin/mount-disk \"$@\"", "_", `model-${i}`, "0", m] } } }))], common: {} };
  const rego = o.rego ?? `package agent_policy\n\ndefault CreateContainerRequest := false\n\nCreateContainerRequest if {\n    some c in policy_data.containers\n}\n\npolicy_data := ${JSON.stringify(data, null, 2)}`;
  return Buffer.from(`version = '0.1.0'\nalgorithm = 'sha256'\n\n[data]\n'policy.rego' = ${JSON.stringify(rego)}\n`);
}

export interface ContrastParts {
  version: string;
  raw: Buffer;
  attestation_type: number[];
  manifests: Buffer[];
  policies: Buffer[];
  root_ca: Buffer;
  mesh_ca: Buffer;
  extra?: Record<string, unknown>;
}

export const caPem = (cn: string) => Buffer.from(`-----BEGIN CERTIFICATE-----\nTUlJQ${cn}\n-----END CERTIFICATE-----\n`);

/** The document JSON from its parts (what the coordinator sends, decoded from AttestationDoc). */
export function assemble(p: ContrastParts): Buffer {
  return Buffer.from(JSON.stringify({ version: p.version, raw_attestation_doc: p.raw.toString("base64"), attestation_type: p.attestation_type, manifests: p.manifests.map((m) => m.toString("base64")), policies: p.policies.map((x) => x.toString("base64")), root_ca: p.root_ca.toString("base64"), mesh_ca: p.mesh_ca.toString("base64"), ...(p.extra ?? {}) }));
}

/** HOST_DATA of the synthetic coordinator: the hash of its (here stand-in) Kata policy. */
export const COORDINATOR_HOST_DATA = sha256(Buffer.from("synthetic coordinator policy"));

export interface ContrastDocOpts {
  hostData?: Buffer; // default COORDINATOR_HOST_DATA
  models?: string[];
  measurement?: Buffer;
  policies?: Buffer[]; // default: one policy with the models
  manifest?: (policyHashes: string[]) => Buffer; // default {"Policies": {...}, "ReferenceValues": {}}
}

/** A coordinator document whose report carries contrastReportData(nonce32, ...), signed by the fake chain. */
export function makeContrastParts(nonce32: Buffer, chain: ReturnType<typeof makeChain>, o: ContrastDocOpts = {}): ContrastParts {
  const policies = o.policies ?? [policyText(o.models ?? ["1".repeat(64)])];
  const hashes = policies.map((p) => sha256(p).toString("hex"));
  const manifest = o.manifest ? o.manifest(hashes) : Buffer.from(JSON.stringify({ Policies: Object.fromEntries(hashes.map((h, i) => [h, { SANs: [`w${i}`], WorkloadSecretID: `w${i}` }])), ReferenceValues: { snp: [] } }));
  const root_ca = caPem("root");
  const mesh_ca = caPem("mesh");
  const report = makeReport({ reportData: contrastReportData(nonce32, manifest, root_ca, mesh_ca), chipId: chain.chipId, tcb: chain.tcb, measurement: o.measurement, hostData: o.hostData ?? COORDINATOR_HOST_DATA }, chain.vcek.privateKey);
  return { version: "v1.27.0", raw: attestationProto(report, chain.pems), attestation_type: [1, 3, 9901, 2, 1], manifests: [manifest], policies, root_ca, mesh_ca };
}

export const makeContrastDoc = (nonce32: Buffer, chain: ReturnType<typeof makeChain>, o: ContrastDocOpts = {}) => assemble(makeContrastParts(nonce32, chain, o));
