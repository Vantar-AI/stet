// Platform attestation for a certificate request (since 0.13): evidence that the receipt key lives in a measured
// confidential VM, bound to the receipt key and the build. Format and limits: AGENT-CERT.md, Hardware keys and attestation.
// SECURITY CODE (rope 1): the issuer sets `hardware` in a certificate only when verifyAttestation passes.
//
// Verified here: AMD SEV-SNP (attestation report v2+, VCEK chain ARK -> ASK -> VCEK, VCEK only).
// Carried but not verified (never "attested"): Intel TDX, NVIDIA confidential computing, TPM 2.0 quotes.
import { createPublicKey, verify, X509Certificate } from "node:crypto";
import { certExtensions, intValue, readTlv } from "./der";
import { canonical, keyFingerprint, sha } from "./keys";

export const TEE_PLATFORMS = ["sev-snp", "tdx", "nvidia-cc", "tpm"] as const;
export type TeePlatform = (typeof TEE_PLATFORMS)[number];
export const VERIFIED_PLATFORMS: readonly TeePlatform[] = ["sev-snp"];

/** Where each platform carries the binding. The binding is 32 bytes; 64-byte fields get 32 zero bytes after it. */
export const BINDING_FIELD: Record<TeePlatform, string> = {
  "sev-snp": "REPORT_DATA (64 bytes, report offset 0x50): binding || 32 zero bytes",
  tdx: "REPORTDATA in the TD report (64 bytes): binding || 32 zero bytes",
  "nvidia-cc": "the 32-byte nonce of the GPU attestation report",
  tpm: "qualifyingData (extraData) of TPM2_Quote: the 32-byte binding",
};

/** In the request (signed by the receipt key with the rest of it). */
export interface Attestation {
  platform: TeePlatform;
  evidence: string; // base64 of the raw report, quote or token
  certs?: string[]; // PEM certificates the platform needs, leaf first (sev-snp: VCEK, ASK, ARK)
  binding_sha256: string; // hex of the 32-byte binding the evidence must carry
  evidence_sha256: string; // sha256 hex of the evidence bytes
}

/** In the certificate (signed by the issuer), only after the evidence verified. */
export interface HardwarePart {
  kind: "tee"; // the receipt key is held inside a confidential VM
  platform: TeePlatform;
  measurement: string; // hex, the launch measurement the issuer allowed
  verified_on: string; // YYYY-MM-DD, the day the issuer checked the evidence
  evidence_sha256: string;
  root_sha256: string; // sha256 of the vendor root key (SPKI DER) the chain ends in
}

/** The issuer's attestation policy: vendor roots it trusts and the measurements it accepts. Fail closed. */
export interface AttestPolicy {
  v: 1;
  type: "stet-attest-policy";
  "sev-snp"?: { ark_sha256: string[]; measurements: string[]; allow_debug?: boolean };
}

export type AttestProblem =
  | "unsupported_platform"
  | "bad_evidence"
  | "binding_mismatch" // binding_sha256 is not the binding of this receipt key and build
  | "report_data_mismatch" // the evidence does not carry the binding
  | "bad_signature"
  | "bad_chain"
  | "untrusted_root"
  | "cert_expired"
  | "chip_mismatch"
  | "tcb_mismatch"
  | "debug_allowed"
  | "measurement_not_allowed"
  | "unsupported_product"
  | "no_policy";

export interface AttestResult {
  ok: boolean;
  platform: string;
  measurement?: string;
  root_sha256?: string;
  problems: { problem: AttestProblem; detail: string }[];
}

const HEX64 = /^[0-9a-f]{64}$/;

/** The 32-byte binding of a receipt key and a build: sha256 of canonical JSON. Goes into the platform's report data. */
export function attestBinding(receiptKeyPem: string, buildSha256: string): Buffer {
  if (!HEX64.test(buildSha256)) throw new Error("the build sha256 must be 64 hex characters");
  return Buffer.from(sha(canonical({ v: 1, type: "stet-attest-binding", receipt_key_sha256: keyFingerprint(receiptKeyPem), build_sha256: buildSha256 })), "hex");
}

/** Shape problems of an attestation in a request. */
export function attestationShapeProblems(a: unknown): string[] {
  const x = a as Partial<Attestation> | null;
  if (!x || typeof x !== "object" || Array.isArray(x)) return ["attestation must be an object"];
  const p: string[] = [];
  for (const k of Object.keys(x)) if (!["platform", "evidence", "certs", "binding_sha256", "evidence_sha256"].includes(k)) p.push(`unknown field attestation.${k}`);
  if (!TEE_PLATFORMS.includes(x.platform as TeePlatform)) p.push(`attestation.platform must be one of ${TEE_PLATFORMS.join(", ")}`);
  if (typeof x.evidence !== "string" || !x.evidence || Buffer.from(x.evidence, "base64").toString("base64") !== x.evidence) p.push("attestation.evidence must be canonical base64");
  if (x.certs !== undefined && (!Array.isArray(x.certs) || !x.certs.every((c) => typeof c === "string"))) p.push("attestation.certs must be a list of PEM strings");
  if (!HEX64.test(String(x.binding_sha256))) p.push("attestation.binding_sha256 must be 64 hex characters");
  if (!HEX64.test(String(x.evidence_sha256))) p.push("attestation.evidence_sha256 must be 64 hex characters");
  else if (typeof x.evidence === "string" && sha(Buffer.from(x.evidence, "base64")) !== x.evidence_sha256) p.push("attestation.evidence_sha256 does not match the evidence");
  return p;
}

/** Shape problems of `hardware` in a certificate. */
export function hardwareShapeProblems(h: unknown): string[] {
  const x = h as Partial<HardwarePart> | null;
  if (!x || typeof x !== "object" || Array.isArray(x)) return ["hardware must be an object"];
  const p: string[] = [];
  for (const k of Object.keys(x)) if (!["kind", "platform", "measurement", "verified_on", "evidence_sha256", "root_sha256"].includes(k)) p.push(`unknown field hardware.${k}`);
  if (x.kind !== "tee") p.push("hardware.kind must be tee");
  if (!VERIFIED_PLATFORMS.includes(x.platform as TeePlatform)) p.push(`hardware.platform must be one Stet verifies: ${VERIFIED_PLATFORMS.join(", ")}`);
  if (typeof x.measurement !== "string" || !/^[0-9a-f]{2,256}$/.test(x.measurement)) p.push("hardware.measurement must be lowercase hex");
  if (typeof x.verified_on !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(x.verified_on)) p.push("hardware.verified_on must be YYYY-MM-DD");
  if (!HEX64.test(String(x.evidence_sha256))) p.push("hardware.evidence_sha256 must be 64 hex characters");
  if (!HEX64.test(String(x.root_sha256))) p.push("hardware.root_sha256 must be 64 hex characters");
  return p;
}

/** Make the attestation part of a request. Checks what can be checked without the vendor chain (report data). */
export function makeAttestation(platform: TeePlatform, evidence: Buffer, certs: string[] | undefined, receiptKeyPem: string, buildSha256: string): Attestation {
  if (!TEE_PLATFORMS.includes(platform)) throw new Error(`--tee must be one of ${TEE_PLATFORMS.join(", ")}`);
  const binding = attestBinding(receiptKeyPem, buildSha256);
  if (platform === "sev-snp") {
    if (evidence.length !== SNP_REPORT_LEN) throw new Error(`a SEV-SNP report is ${SNP_REPORT_LEN} bytes, this file has ${evidence.length}`);
    if (!evidence.subarray(SNP.reportData, SNP.reportData + 64).equals(reportData64(binding))) throw new Error(`REPORT_DATA is not the binding of this receipt key and build: put ${reportData64(binding).toString("hex")} into REPORT_DATA (stet agent attest --binding)`);
    if (!certs || certs.length !== 3) throw new Error("sev-snp needs --certs with 3 PEM certificates: VCEK, ASK, ARK (from the AMD KDS)");
  }
  return { platform, evidence: evidence.toString("base64"), ...(certs?.length ? { certs } : {}), binding_sha256: binding.toString("hex"), evidence_sha256: sha(evidence) };
}

const reportData64 = (binding: Buffer) => Buffer.concat([binding, Buffer.alloc(32)]);

/** Split a PEM bundle into certificates, in order. */
export function splitPem(text: string): string[] {
  return text.match(/-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/g) ?? [];
}

/**
 * Verify an attestation for a receipt key and build, under the issuer's policy, at time `at`.
 * Unsupported platforms never pass. Never throws.
 */
export function verifyAttestation(a: Attestation, receiptKeyPem: string, buildSha256: string | undefined, policy: AttestPolicy | undefined, at: Date): AttestResult {
  const platform = String((a as Partial<Attestation>)?.platform);
  const fail = (problem: AttestProblem, detail: string): AttestResult => ({ ok: false, platform, problems: [{ problem, detail }] });
  const shape = attestationShapeProblems(a);
  if (shape.length) return fail("bad_evidence", shape.join("; "));
  if (!buildSha256) return fail("binding_mismatch", "attestation needs agent.build: the binding covers the receipt key and the build");
  let binding: Buffer;
  try {
    binding = attestBinding(receiptKeyPem, buildSha256);
  } catch (e) {
    return fail("binding_mismatch", (e as Error).message);
  }
  if (a.binding_sha256 !== binding.toString("hex")) return fail("binding_mismatch", "binding_sha256 is not the binding of agent.receipt_key and agent.build.sha256");
  if (!VERIFIED_PLATFORMS.includes(a.platform)) return fail("unsupported_platform", `${a.platform} evidence is carried but not verified by this Stet version`);
  if (!policy || policy.type !== "stet-attest-policy" || policy.v !== 1 || !policy["sev-snp"]) return fail("no_policy", "no sev-snp entry in the issuer's attestation policy");
  try {
    return verifySevSnp(Buffer.from(a.evidence, "base64"), a.certs ?? [], binding, policy["sev-snp"], at);
  } catch (e) {
    return fail("bad_evidence", (e as Error).message);
  }
}

// ---------- AMD SEV-SNP ----------
// Report layout: AMD SEV-SNP ABI specification (publication 56860), Table "ATTESTATION_REPORT Structure".
export const SNP_REPORT_LEN = 0x4a0; // 1184
const SNP = {
  version: 0x00,
  policy: 0x08,
  signingKey: 0x48, // bits 4:2 SIGNING_KEY: 0 VCEK, 1 VLEK
  sigAlgo: 0x34, // 1 = ECDSA P-384 with SHA-384
  reportData: 0x50,
  measurement: 0x90,
  reportedTcb: 0x180,
  chipId: 0x1a0,
  signature: 0x2a0, // r (72 bytes LE), s (72 bytes LE), over bytes 0..0x29f
} as const;
const POLICY_DEBUG = 1n << 19n;
// VCEK extensions (AMD "Versioned Chip Endorsement Key (VCEK) Certificate and KDS Interface Specification", 57230).
const OID = { product: "1.3.6.1.4.1.3704.1.2", bl: "1.3.6.1.4.1.3704.1.3.1", tee: "1.3.6.1.4.1.3704.1.3.2", snp: "1.3.6.1.4.1.3704.1.3.3", ucode: "1.3.6.1.4.1.3704.1.3.8", hwid: "1.3.6.1.4.1.3704.1.4" } as const;

/** Little-endian fixed-width integer bytes to a 48-byte big-endian scalar; the 24 high bytes must be zero. */
function p384Scalar(le72: Buffer): Buffer | undefined {
  const be = Buffer.from(le72).reverse();
  if (!be.subarray(0, 24).equals(Buffer.alloc(24))) return undefined;
  return be.subarray(24);
}

function hwIdOf(v: Buffer): Buffer {
  if (v.length === 64) return v;
  const t = readTlv(v);
  if (t.tag === 0x04 && t.end === v.length && t.value.length === 64) return t.value;
  throw new Error("VCEK hwID extension is not 64 bytes");
}

function extInt(ext: Map<string, Buffer>, oid: string): number {
  const v = ext.get(oid);
  if (!v) throw new Error(`VCEK has no extension ${oid}`);
  const t = readTlv(v);
  if (t.tag !== 0x02 || t.end !== v.length) throw new Error(`VCEK extension ${oid} is not an INTEGER`);
  return intValue(t.value);
}

export function verifySevSnp(report: Buffer, certPems: string[], binding: Buffer, policy: NonNullable<AttestPolicy["sev-snp"]>, at: Date): AttestResult {
  const problems: AttestResult["problems"] = [];
  const add = (problem: AttestProblem, detail: string) => problems.push({ problem, detail });
  const done = (extra: Partial<AttestResult> = {}): AttestResult => ({ ok: problems.length === 0, platform: "sev-snp", ...extra, problems });
  if (report.length !== SNP_REPORT_LEN) {
    add("bad_evidence", `a SEV-SNP report is ${SNP_REPORT_LEN} bytes, got ${report.length}`);
    return done();
  }
  const version = report.readUInt32LE(SNP.version);
  if (version < 2) add("bad_evidence", `report version ${version}: 2 or later needed`);
  if (report.readUInt32LE(SNP.sigAlgo) !== 1) add("bad_evidence", "SIGNATURE_ALGO must be 1 (ECDSA P-384 with SHA-384)");
  if (((report.readUInt32LE(SNP.signingKey) >> 2) & 0x7) !== 0) add("unsupported_product", "the report is signed by a VLEK or no key: only VCEK is supported");
  if (problems.length) return done();

  // 1. The chain: VCEK <- ASK <- ARK, ARK pinned by the issuer's policy.
  if (certPems.length !== 3) {
    add("bad_chain", "need 3 certificates: VCEK, ASK, ARK");
    return done();
  }
  let vcek: X509Certificate, ask: X509Certificate, ark: X509Certificate;
  try {
    [vcek, ask, ark] = certPems.map((p) => new X509Certificate(p)) as [X509Certificate, X509Certificate, X509Certificate];
  } catch (e) {
    add("bad_chain", `a certificate does not parse: ${(e as Error).message}`);
    return done();
  }
  const rootSha = keyFingerprint(ark.publicKey.export({ type: "spki", format: "pem" }).toString());
  if (!policy.ark_sha256.includes(rootSha)) add("untrusted_root", `ARK key ${rootSha} is not in the issuer's policy`);
  if (!ark.ca || !ask.ca) add("bad_chain", "ARK and ASK must be CA certificates");
  if (!ark.checkIssued(ark) || !ark.verify(ark.publicKey)) add("bad_chain", "ARK is not self-signed");
  if (!ask.checkIssued(ark) || !ask.verify(ark.publicKey)) add("bad_chain", "ASK is not signed by ARK");
  if (!vcek.checkIssued(ask) || !vcek.verify(ask.publicKey)) add("bad_chain", "VCEK is not signed by ASK");
  for (const [name, c] of [["VCEK", vcek], ["ASK", ask], ["ARK", ark]] as const) {
    if (at.getTime() < Date.parse(c.validFrom) || at.getTime() > Date.parse(c.validTo)) add("cert_expired", `${name} is valid ${c.validFrom} to ${c.validTo}`);
  }
  const vk = vcek.publicKey;
  if (vk.asymmetricKeyType !== "ec" || vk.asymmetricKeyDetails?.namedCurve !== "secp384r1") add("bad_chain", "the VCEK key must be ECDSA P-384");
  if (problems.length) return done({ root_sha256: rootSha });

  // 2. The report signature by the VCEK.
  const r = p384Scalar(report.subarray(SNP.signature, SNP.signature + 72));
  const s = p384Scalar(report.subarray(SNP.signature + 72, SNP.signature + 144));
  const sigOk = !!r && !!s && verify("sha384", report.subarray(0, SNP.signature), { key: createPublicKey(vk.export({ type: "spki", format: "pem" })), dsaEncoding: "ieee-p1363" }, Buffer.concat([r, s]));
  if (!sigOk) {
    add("bad_signature", "the report signature does not verify with the VCEK");
    return done({ root_sha256: rootSha });
  }

  // 3. The VCEK is for this chip and this TCB.
  try {
    const ext = certExtensions(Buffer.from(vcek.raw));
    const product = ext.get(OID.product);
    const productName = product ? readTlv(product).value.toString("latin1") : "";
    if (/^Turin/i.test(productName)) add("unsupported_product", "Turin reports use another TCB layout: not supported yet");
    if (!hwIdOf(ext.get(OID.hwid) ?? Buffer.alloc(0)).equals(report.subarray(SNP.chipId, SNP.chipId + 64))) add("chip_mismatch", "the VCEK hwID is not the report's CHIP_ID");
    const tcb = report.subarray(SNP.reportedTcb, SNP.reportedTcb + 8);
    const want = [extInt(ext, OID.bl), extInt(ext, OID.tee), extInt(ext, OID.snp), extInt(ext, OID.ucode)];
    const got = [tcb[0]!, tcb[1]!, tcb[6]!, tcb[7]!];
    if (!/^Turin/i.test(productName) && want.join(",") !== got.join(",")) add("tcb_mismatch", `VCEK TCB ${want.join(",")} is not the report's REPORTED_TCB ${got.join(",")}`);
  } catch (e) {
    add("bad_chain", `VCEK extensions: ${(e as Error).message}`);
  }

  // 4. Guest policy, binding, measurement.
  if ((report.readBigUInt64LE(SNP.policy) & POLICY_DEBUG) !== 0n && policy.allow_debug !== true) add("debug_allowed", "the guest policy allows debugging: the host can read the guest's memory and keys");
  const rd = report.subarray(SNP.reportData, SNP.reportData + 64);
  if (!rd.equals(reportData64(binding))) add("report_data_mismatch", "REPORT_DATA is not binding || 32 zero bytes for this receipt key and build");
  const measurement = report.subarray(SNP.measurement, SNP.measurement + 48).toString("hex");
  const allowed = (policy.measurements ?? []).map((m) => m.toLowerCase());
  if (!allowed.includes(measurement)) add("measurement_not_allowed", `measurement ${measurement} is not in the issuer's allowed list${allowed.length ? "" : " (the list is empty)"}`);
  return done({ measurement, root_sha256: rootSha });
}
