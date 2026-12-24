// Platform attestation for a certificate request (since 0.13): evidence that the receipt key lives in a measured
// confidential VM, bound to the receipt key and the build. Format and limits: AGENT-CERT.md, Hardware keys and attestation.
// SECURITY CODE (rope 1): the issuer sets `hardware` in a certificate only when verifyAttestation passes.
//
// Verified here: AMD SEV-SNP (attestation report v2+, VCEK chain ARK -> ASK -> VCEK, VCEK only). Since 0.14 the ARK
// must be a pinned AMD root (tee-roots.ts) or an extra root the issuer named with --trust-extra-root.
// Carried but not verified (never "attested"): Intel TDX, NVIDIA confidential computing, TPM 2.0 quotes.
import { createPublicKey, verify, X509Certificate } from "node:crypto";
import { certExtensions, intValue, readTlv } from "./der";
import { canonical, keyFingerprint, sha } from "./keys";
import { PINNED_ARK_SHA256 } from "./tee-roots";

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
  nonce?: AttestNonce; // since 0.13: the issuer's signed nonce, part of the binding (stet issuer attest-nonce)
}

/**
 * A fresh value from the issuer (stet issuer attest-nonce), signed by its issuing or auditor key. The report has no
 * time of its own: a report that carries this nonce in its binding was made after `issued`.
 */
export interface AttestNonce {
  v: 1;
  type: "stet-attest-nonce";
  nonce: string; // 64 hex, random
  issued: string; // ISO time
  key_id: string; // the issuer key that signed it
  agent?: string; // since 0.14: only for this agent id (stet issuer attest-nonce --agent)
  receipt_key_sha256?: string; // since 0.14: only for this receipt key, sha256 of its SPKI DER (--receipt-key)
  sig: string;
}

/** The warning for a policy without min_tcb (issue and renew print it; the log line records min_tcb: "none"). */
export function minTcbWarning(policy: AttestPolicy, file: string): string | undefined {
  if (!policy["sev-snp"] || policy["sev-snp"].min_tcb) return undefined;
  return `warning: ${file} has no sev-snp.min_tcb: any SEV-SNP firmware version passes, also one with known flaws. The log line records min_tcb: none. Set min_tcb to the oldest firmware you accept.`;
}

/** hardware.nonce_sha256: sha256 of the 32 nonce bytes (not of the hex text). */
export const nonceSha256 = (nonce: string): string => sha(Buffer.from(nonce, "hex"));

/** Shape problems of a signed nonce (the signature is checked by the issuer against its own keys). */
export function nonceShapeProblems(n: unknown): string[] {
  const x = n as Partial<AttestNonce> | null;
  if (!x || typeof x !== "object" || Array.isArray(x)) return ["nonce must be an object"];
  const p: string[] = [];
  for (const k of Object.keys(x)) if (!["v", "type", "nonce", "issued", "key_id", "agent", "receipt_key_sha256", "sig"].includes(k)) p.push(`unknown field nonce.${k}`);
  if (x.v !== 1 || x.type !== "stet-attest-nonce") p.push("nonce is not a stet-attest-nonce v1");
  if (!HEX64.test(String(x.nonce))) p.push("nonce.nonce must be 64 hex characters");
  if (typeof x.issued !== "string" || !/^\d{4}-\d{2}-\d{2}T/.test(x.issued) || Number.isNaN(Date.parse(x.issued))) p.push("nonce.issued must be an ISO time");
  if (typeof x.key_id !== "string" || !x.key_id) p.push("nonce.key_id must be a string");
  if (x.agent !== undefined && (typeof x.agent !== "string" || !/^agent:[a-z0-9.-]+\/[a-z0-9][a-z0-9._-]*$/.test(x.agent))) p.push("nonce.agent must be an agent id (agent:<domain>/<name>)");
  if (x.receipt_key_sha256 !== undefined && !HEX64.test(String(x.receipt_key_sha256))) p.push("nonce.receipt_key_sha256 must be 64 hex characters");
  if (typeof x.sig !== "string") p.push("nonce.sig must be a string");
  return p;
}

/** In the certificate (signed by the issuer), only after the evidence verified. */
export interface HardwarePart {
  kind: "tee"; // the receipt key is held inside a confidential VM
  platform: TeePlatform;
  measurement: string; // hex, the launch measurement the issuer allowed
  verified_on: string; // YYYY-MM-DD, the day the issuer checked the evidence
  evidence_sha256: string;
  root_sha256: string; // sha256 of the vendor root key (SPKI DER) the chain ends in
  nonce_sha256?: string; // since 0.14: sha256 of the 32 bytes of the issuer nonce in the binding, when there was one
}

export interface SnpTcb {
  bl: number;
  tee: number;
  snp: number;
  ucode: number;
}

export interface SnpPolicy {
  ark_sha256?: string[]; // since 0.14 optional: narrows the pinned AMD ARK keys (SPKI DER sha256); default all pinned
  measurements: string[]; // 96 hex: the launch measurements the issuer accepts
  vmpl?: number; // the VMPL the report must come from; default 0 (the most privileged level)
  min_tcb?: SnpTcb; // the oldest firmware the issuer accepts (strongly recommended)
  allow_live_update?: boolean; // since 0.24: accept a guest that started on firmware below min_tcb (LAUNCH_TCB is not compared)
  allow_debug?: boolean; // tests only
  allow_migrate_ma?: boolean; // accept a guest policy with MIGRATE_MA (bit 18)
  allow_evidence_reuse?: boolean; // the issuer may take a report (or nonce) it took before
  requires_nonce?: boolean; // the binding must carry a nonce this issuer signed, used once
  max_age_days?: number; // with requires_nonce: the nonce must be at most this many days old at issue time
}

/** The issuer's attestation policy: vendor roots it trusts and the measurements it accepts. Fail closed. */
export interface AttestPolicy {
  v: 1;
  type: "stet-attest-policy";
  "sev-snp"?: SnpPolicy;
}

const isHexList = (v: unknown, len: number) => Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === "string" && x.length === len && /^[0-9a-f]+$/.test(x));
const isByte = (v: unknown) => Number.isInteger(v) && (v as number) >= 0 && (v as number) <= 255;

/**
 * The ARK keys a check may end in: the pinned AMD roots, plus `extraRoots` (sha256 hex) that the issuer named with
 * --trust-extra-root. Throws on an extra root that is not 64 lowercase hex.
 */
export function trustedArks(extraRoots: readonly string[] = []): string[] {
  for (const r of extraRoots) if (!HEX64.test(r)) throw new Error(`an extra root must be the sha256 of an SPKI key (64 lowercase hex), got ${JSON.stringify(r)}`);
  return [...new Set([...PINNED_ARK_SHA256, ...extraRoots])];
}

/**
 * Strict check of a stet-attest-policy (schema/attest-policy.v1.schema.json). Empty list = valid. Since 0.14 the
 * policy can only narrow trust: each ark_sha256 must be a pinned AMD root or one of `extraRoots`.
 */
export function attestPolicyProblems(p: unknown, extraRoots: readonly string[] = []): string[] {
  const x = p as Record<string, unknown> | null;
  if (!x || typeof x !== "object" || Array.isArray(x)) return ["the policy must be a JSON object"];
  const out: string[] = [];
  for (const r of extraRoots) if (!HEX64.test(r)) out.push(`an extra root must be the sha256 of an SPKI key (64 lowercase hex), got ${JSON.stringify(r)}`);
  if (out.length) return out;
  for (const k of Object.keys(x)) if (!["v", "type", "sev-snp"].includes(k)) out.push(`unknown field ${k}`);
  if (x.v !== 1 || x.type !== "stet-attest-policy") out.push("not a stet-attest-policy v1");
  const s = x["sev-snp"] as Record<string, unknown> | undefined;
  if (s === undefined) return out;
  if (!s || typeof s !== "object" || Array.isArray(s)) return [...out, "sev-snp must be an object"];
  for (const k of Object.keys(s)) if (!["ark_sha256", "measurements", "vmpl", "min_tcb", "allow_live_update", "allow_debug", "allow_migrate_ma", "allow_evidence_reuse", "requires_nonce", "max_age_days"].includes(k)) out.push(`unknown field sev-snp.${k}`);
  if (s.ark_sha256 !== undefined) {
    if (!isHexList(s.ark_sha256, 64)) out.push("sev-snp.ark_sha256 must be a non-empty list of 64 lowercase hex characters");
    else {
      const trusted = trustedArks(extraRoots);
      for (const r of s.ark_sha256 as string[]) if (!trusted.includes(r)) out.push(`sev-snp.ark_sha256 ${r} is not a pinned AMD root: the policy can only narrow the pinned roots (another root needs --trust-extra-root)`);
    }
  }
  if (!isHexList(s.measurements, 96)) out.push("sev-snp.measurements must be a non-empty list of 96 lowercase hex characters");
  if (s.vmpl !== undefined && !(Number.isInteger(s.vmpl) && (s.vmpl as number) >= 0 && (s.vmpl as number) <= 3)) out.push("sev-snp.vmpl must be 0, 1, 2 or 3");
  if (s.max_age_days !== undefined) {
    if (!(Number.isInteger(s.max_age_days) && (s.max_age_days as number) >= 1 && (s.max_age_days as number) <= 366)) out.push("sev-snp.max_age_days must be a whole number of days, 1 to 366");
    // The report has no time of its own: only the issuer's nonce gives one (AGENT-CERT.md, Freshness).
    if (s.requires_nonce !== true) out.push("sev-snp.max_age_days needs requires_nonce: true (the SEV-SNP report carries no time; only the nonce does)");
  }
  for (const k of ["allow_live_update", "allow_debug", "allow_migrate_ma", "allow_evidence_reuse", "requires_nonce"]) if (s[k] !== undefined && typeof s[k] !== "boolean") out.push(`sev-snp.${k} must be true or false`);
  if (s.allow_live_update === true && s.min_tcb === undefined) out.push("sev-snp.allow_live_update needs min_tcb: without it no firmware version is compared");
  if (s.min_tcb !== undefined) {
    const t = s.min_tcb as Record<string, unknown> | null;
    if (!t || typeof t !== "object" || Array.isArray(t) || Object.keys(t).sort().join(",") !== "bl,snp,tee,ucode" || !["bl", "tee", "snp", "ucode"].every((k) => isByte(t[k]))) out.push("sev-snp.min_tcb must be {bl, tee, snp, ucode}, each 0..255");
  }
  return out;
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
  | "vmpl_mismatch"
  | "tcb_too_old"
  | "migration_agent_allowed"
  | "evidence_reused"
  | "nonce_missing" // the policy requires a nonce and the attestation has none
  | "nonce_invalid" // not a nonce this issuer signed, or not valid at issue time
  | "nonce_expired" // older than max_age_days
  | "nonce_reused"
  | "nonce_wrong_subject" // since 0.14: the nonce names another agent or receipt key
  | "no_policy";

export interface AttestResult {
  ok: boolean;
  platform: string;
  measurement?: string;
  root_sha256?: string;
  problems: { problem: AttestProblem; detail: string }[];
}

const HEX64 = /^[0-9a-f]{64}$/;

/**
 * The 32-byte binding of a receipt key, a build and (optional) the issuer's nonce: sha256 of canonical JSON.
 * Goes into the platform's report data.
 */
export function attestBinding(receiptKeyPem: string, buildSha256: string, nonce?: string): Buffer {
  if (!HEX64.test(buildSha256)) throw new Error("the build sha256 must be 64 hex characters");
  if (nonce !== undefined && !HEX64.test(nonce)) throw new Error("the nonce must be 64 hex characters");
  return Buffer.from(sha(canonical({ v: 1, type: "stet-attest-binding", receipt_key_sha256: keyFingerprint(receiptKeyPem), build_sha256: buildSha256, ...(nonce !== undefined ? { nonce } : {}) })), "hex");
}

/** Shape problems of an attestation in a request. */
export function attestationShapeProblems(a: unknown): string[] {
  const x = a as Partial<Attestation> | null;
  if (!x || typeof x !== "object" || Array.isArray(x)) return ["attestation must be an object"];
  const p: string[] = [];
  for (const k of Object.keys(x)) if (!["platform", "evidence", "certs", "binding_sha256", "evidence_sha256", "nonce"].includes(k)) p.push(`unknown field attestation.${k}`);
  if (!TEE_PLATFORMS.includes(x.platform as TeePlatform)) p.push(`attestation.platform must be one of ${TEE_PLATFORMS.join(", ")}`);
  if (typeof x.evidence !== "string" || !x.evidence || Buffer.from(x.evidence, "base64").toString("base64") !== x.evidence) p.push("attestation.evidence must be canonical base64");
  if (x.certs !== undefined && (!Array.isArray(x.certs) || !x.certs.every((c) => typeof c === "string"))) p.push("attestation.certs must be a list of PEM strings");
  if (x.nonce !== undefined) p.push(...nonceShapeProblems(x.nonce).map((m) => `attestation.${m}`));
  if (!HEX64.test(String(x.binding_sha256))) p.push("attestation.binding_sha256 must be 64 hex characters");
  if (!HEX64.test(String(x.evidence_sha256))) p.push("attestation.evidence_sha256 must be 64 hex characters");
  else if (typeof x.evidence === "string" && TEE_PLATFORMS.includes(x.platform as TeePlatform) && evidenceDigest(x.platform as TeePlatform, Buffer.from(x.evidence, "base64")) !== x.evidence_sha256) p.push("attestation.evidence_sha256 does not match the evidence");
  return p;
}

/** Shape problems of `hardware` in a certificate. */
export function hardwareShapeProblems(h: unknown): string[] {
  const x = h as Partial<HardwarePart> | null;
  if (!x || typeof x !== "object" || Array.isArray(x)) return ["hardware must be an object"];
  const p: string[] = [];
  for (const k of Object.keys(x)) if (!["kind", "platform", "measurement", "verified_on", "evidence_sha256", "root_sha256", "nonce_sha256"].includes(k)) p.push(`unknown field hardware.${k}`);
  if (x.kind !== "tee") p.push("hardware.kind must be tee");
  if (!VERIFIED_PLATFORMS.includes(x.platform as TeePlatform)) p.push(`hardware.platform must be one Stet verifies: ${VERIFIED_PLATFORMS.join(", ")}`);
  if (typeof x.measurement !== "string" || !/^[0-9a-f]{2,256}$/.test(x.measurement)) p.push("hardware.measurement must be lowercase hex");
  if (typeof x.verified_on !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(x.verified_on)) p.push("hardware.verified_on must be YYYY-MM-DD");
  if (!HEX64.test(String(x.evidence_sha256))) p.push("hardware.evidence_sha256 must be 64 hex characters");
  if (!HEX64.test(String(x.root_sha256))) p.push("hardware.root_sha256 must be 64 hex characters");
  if (x.nonce_sha256 !== undefined && !HEX64.test(String(x.nonce_sha256))) p.push("hardware.nonce_sha256 must be 64 hex characters");
  return p;
}

/** Make the attestation part of a request. Checks what can be checked without the vendor chain (report data). */
export function makeAttestation(platform: TeePlatform, evidence: Buffer, certs: string[] | undefined, receiptKeyPem: string, buildSha256: string, nonce?: AttestNonce): Attestation {
  if (!TEE_PLATFORMS.includes(platform)) throw new Error(`--tee must be one of ${TEE_PLATFORMS.join(", ")}`);
  if (nonce !== undefined) {
    const np = nonceShapeProblems(nonce);
    if (np.length) throw new Error(`the nonce file is not valid: ${np.join("; ")}`);
  }
  const binding = attestBinding(receiptKeyPem, buildSha256, nonce?.nonce);
  if (platform === "sev-snp") {
    if (evidence.length !== SNP_REPORT_LEN) throw new Error(`a SEV-SNP report is ${SNP_REPORT_LEN} bytes, this file has ${evidence.length}`);
    if (!evidence.subarray(SNP.reportData, SNP.reportData + 64).equals(reportData64(binding))) throw new Error(`REPORT_DATA is not the binding of this receipt key and build: put ${reportData64(binding).toString("hex")} into REPORT_DATA (stet agent attest --binding)`);
    if (!certs || certs.length !== 3) throw new Error("sev-snp needs --certs with 3 PEM certificates: VCEK, ASK, ARK (from the AMD KDS)");
  }
  return { platform, evidence: evidence.toString("base64"), ...(certs?.length ? { certs } : {}), binding_sha256: binding.toString("hex"), evidence_sha256: evidenceDigest(platform, evidence), ...(nonce ? { nonce } : {}) };
}

const P384_N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;

/**
 * evidence_sha256. The raw bytes are not unique for SEV-SNP: bytes after the signature (0x330..0x49f) are not
 * signed, and (r, s) and (r, n - s) are both valid. So for a 1184-byte SNP report the digest is
 * sha256(signed part 0x000..0x29f || r || low s), r and s as 48-byte big-endian; reports that differ only there
 * get the same digest (review F-7). Other platforms: sha256 of the raw bytes.
 */
export function evidenceDigest(platform: TeePlatform, evidence: Buffer): string {
  if (platform !== "sev-snp" || evidence.length !== SNP_REPORT_LEN) return sha(evidence);
  const be = (le: Buffer) => BigInt(`0x${Buffer.from(le).reverse().toString("hex") || "0"}`);
  const r = be(evidence.subarray(SNP.signature, SNP.signature + 72));
  let s = be(evidence.subarray(SNP.signature + 72, SNP.signature + 144));
  if (s > P384_N >> 1n) s = P384_N - s;
  const hex = (n: bigint) => Buffer.from(n.toString(16).padStart(96, "0"), "hex");
  return sha(Buffer.concat([evidence.subarray(0, SNP.signature), hex(r), hex(s)]));
}

const reportData64 = (binding: Buffer) => Buffer.concat([binding, Buffer.alloc(32)]);

/** Split a PEM bundle into certificates, in order. */
export function splitPem(text: string): string[] {
  return text.match(/-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/g) ?? [];
}

/**
 * Verify an attestation for a receipt key and build, under the issuer's policy, at time `at`.
 * Unsupported platforms never pass. Never throws: anything unexpected is bad_evidence.
 */
export function verifyAttestation(a: Attestation, receiptKeyPem: string, buildSha256: string | undefined, policy: AttestPolicy | undefined, at: Date, extraRoots: readonly string[] = []): AttestResult {
  try {
    return verifyAttestationInner(a, receiptKeyPem, buildSha256, policy, at, extraRoots);
  } catch (e) {
    return { ok: false, platform: String((a as Partial<Attestation> | undefined)?.platform), problems: [{ problem: "bad_evidence", detail: (e as Error).message }] };
  }
}

function verifyAttestationInner(a: Attestation, receiptKeyPem: string, buildSha256: string | undefined, policy: AttestPolicy | undefined, at: Date, extraRoots: readonly string[]): AttestResult {
  const platform = String((a as Partial<Attestation>)?.platform);
  const fail = (problem: AttestProblem, detail: string): AttestResult => ({ ok: false, platform, problems: [{ problem, detail }] });
  const shape = attestationShapeProblems(a);
  if (shape.length) return fail("bad_evidence", shape.join("; "));
  if (!buildSha256) return fail("binding_mismatch", "attestation needs agent.build: the binding covers the receipt key and the build");
  let binding: Buffer;
  try {
    binding = attestBinding(receiptKeyPem, buildSha256, a.nonce?.nonce);
  } catch (e) {
    return fail("binding_mismatch", (e as Error).message);
  }
  if (a.binding_sha256 !== binding.toString("hex")) return fail("binding_mismatch", "binding_sha256 is not the binding of agent.receipt_key and agent.build.sha256");
  if (!VERIFIED_PLATFORMS.includes(a.platform)) return fail("unsupported_platform", `${a.platform} evidence is carried but not verified by this Stet version`);
  if (!policy) return fail("no_policy", "no attestation policy");
  const pp = attestPolicyProblems(policy, extraRoots);
  if (pp.length) return fail("no_policy", `the attestation policy is not valid: ${pp.join("; ")}`);
  if (!policy["sev-snp"]) return fail("no_policy", "no sev-snp entry in the issuer's attestation policy");
  // The signature, age and single use of the nonce are checked by the issuer against its state (agentcert.ts).
  if (policy["sev-snp"].requires_nonce && !a.nonce) return fail("nonce_missing", "the policy requires an issuer nonce: get one with stet issuer attest-nonce, then attest with --nonce");
  return verifySevSnp(Buffer.from(a.evidence, "base64"), a.certs ?? [], binding, policy["sev-snp"], at, extraRoots);
}

// ---------- AMD SEV-SNP ----------
// Report layout: AMD SEV-SNP ABI specification (publication 56860), Table "ATTESTATION_REPORT Structure".
export const SNP_REPORT_LEN = 0x4a0; // 1184
const SNP = {
  version: 0x00,
  policy: 0x08,
  vmpl: 0x30,
  signingKey: 0x48, // bits 4:2 SIGNING_KEY: 0 VCEK, 1 VLEK
  sigAlgo: 0x34, // 1 = ECDSA P-384 with SHA-384
  reportData: 0x50,
  measurement: 0x90,
  reportedTcb: 0x180,
  committedTcb: 0x1e0,
  launchTcb: 0x1f0,
  chipId: 0x1a0,
  signature: 0x2a0, // r (72 bytes LE), s (72 bytes LE), over bytes 0..0x29f
} as const;
const POLICY_DEBUG = 1n << 19n;
const POLICY_MIGRATE_MA = 1n << 18n;
// Report versions whose offsets used here (0x00-0x50 header, REPORT_DATA, MEASUREMENT, REPORTED_TCB 0x180,
// CHIP_ID 0x1A0, SIGNATURE 0x2A0) were checked against the ABI spec: 2 (Milan), 3 (adds CPUID at 0x188),
// 5 (adds launch mitigation fields after 0x1E0). Others are refused.
export const SNP_VERSIONS = [2, 3, 5];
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

/**
 * Verify one SEV-SNP report under a policy entry. The ARK must be in the policy's ark_sha256, or (without it) a pinned
 * AMD root or one of `extraRoots`. Never throws: anything unexpected is bad_evidence.
 */
export function verifySevSnp(report: Buffer, certPems: string[], binding: Buffer, policy: SnpPolicy, at: Date, extraRoots: readonly string[] = []): AttestResult {
  return verifySevSnpReportData(report, certPems, reportData64(binding), policy, at, extraRoots, "REPORT_DATA is not binding || 32 zero bytes for this receipt key and build");
}

/**
 * Since 0.15: the same check with the full 64-byte REPORT_DATA the caller expects (attested inference: the provider's
 * adapter computes it from the inference binding, INFERENCE.md). `mismatch` is the detail of report_data_mismatch.
 * Never throws: anything unexpected is bad_evidence.
 */
export function verifySevSnpReportData(report: Buffer, certPems: string[], expectedReportData: Buffer, policy: SnpPolicy, at: Date, extraRoots: readonly string[] = [], mismatch = "REPORT_DATA is not the expected report data"): AttestResult {
  const pp = attestPolicyProblems({ v: 1, type: "stet-attest-policy", "sev-snp": policy }, extraRoots);
  if (pp.length) return { ok: false, platform: "sev-snp", problems: [{ problem: "no_policy", detail: `the attestation policy is not valid: ${pp.join("; ")}` }] };
  if (!Buffer.isBuffer(expectedReportData) || expectedReportData.length !== 64) return { ok: false, platform: "sev-snp", problems: [{ problem: "bad_evidence", detail: "the expected REPORT_DATA must be 64 bytes" }] };
  try {
    return verifySevSnpInner(report, certPems, expectedReportData, mismatch, policy, at, trustedArks(extraRoots));
  } catch (e) {
    return { ok: false, platform: "sev-snp", problems: [{ problem: "bad_evidence", detail: (e as Error).message }] };
  }
}

function verifySevSnpInner(report: Buffer, certPems: string[], expectedReportData: Buffer, mismatch: string, policy: SnpPolicy, at: Date, trusted: string[]): AttestResult {
  const problems: AttestResult["problems"] = [];
  const add = (problem: AttestProblem, detail: string) => problems.push({ problem, detail });
  const done = (extra: Partial<AttestResult> = {}): AttestResult => ({ ok: problems.length === 0, platform: "sev-snp", ...extra, problems });
  if (report.length !== SNP_REPORT_LEN) {
    add("bad_evidence", `a SEV-SNP report is ${SNP_REPORT_LEN} bytes, got ${report.length}`);
    return done();
  }
  const version = report.readUInt32LE(SNP.version);
  if (!SNP_VERSIONS.includes(version)) add("bad_evidence", `report version ${version}: only ${SNP_VERSIONS.join(", ")} are supported`);
  if (report.readUInt32LE(SNP.sigAlgo) !== 1) add("bad_evidence", "SIGNATURE_ALGO must be 1 (ECDSA P-384 with SHA-384)");
  if (((report.readUInt32LE(SNP.signingKey) >> 2) & 0x7) !== 0) add("unsupported_product", "the report is signed by a VLEK or no key: only VCEK is supported");
  if (problems.length) return done();

  // 1. The chain: VCEK <- ASK <- ARK. The ARK is a pinned AMD root (or an extra root), narrowed by the policy.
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
  const allowedRoots = policy.ark_sha256 ?? trusted;
  if (!allowedRoots.includes(rootSha) || !trusted.includes(rootSha)) add("untrusted_root", `ARK key ${rootSha} is not ${policy.ark_sha256 ? "in the policy's ark_sha256" : "a pinned AMD root"}`);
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
  const guestPolicy = report.readBigUInt64LE(SNP.policy);
  if ((guestPolicy & POLICY_DEBUG) !== 0n && policy.allow_debug !== true) add("debug_allowed", "the guest policy allows debugging: the host can read the guest's memory and keys");
  if ((guestPolicy & POLICY_MIGRATE_MA) !== 0n && policy.allow_migrate_ma !== true) add("migration_agent_allowed", "the guest policy allows a migration agent (MIGRATE_MA): the guest can move to a host the report does not name");
  // VMPL (review F-2): a report from a less privileged VMPL can come from code below the guest kernel's control.
  const vmpl = report.readUInt32LE(SNP.vmpl);
  const wantVmpl = policy.vmpl ?? 0;
  if (vmpl !== wantVmpl) add("vmpl_mismatch", `the report comes from VMPL ${vmpl}, the policy needs VMPL ${wantVmpl}`);
  if (policy.min_tcb) {
    // REPORTED_TCB is only what the host lets the firmware report. COMMITTED_TCB is the oldest firmware that the host can
    // go back to, LAUNCH_TCB what ran when the guest started or was imported (AMD SEV-SNP Firmware ABI, 56860).
    const old: string[] = [];
    for (const [name, at, hint] of [
      ["REPORTED_TCB", SNP.reportedTcb, ""],
      ["COMMITTED_TCB", SNP.committedTcb, ""],
      ["LAUNCH_TCB", SNP.launchTcb, ": the guest started on older firmware. Start it again, or set allow_live_update: true in the policy"],
    ] as const) {
      if (name === "LAUNCH_TCB" && policy.allow_live_update === true) continue;
      const got = { bl: report[at]!, tee: report[at + 1]!, snp: report[at + 6]!, ucode: report[at + 7]! };
      const low = (["bl", "tee", "snp", "ucode"] as const).filter((k) => got[k] < policy.min_tcb![k]);
      if (low.length) old.push(`${name} ${low.map((k) => `${k} ${got[k]} < ${policy.min_tcb![k]}`).join(", ")}${hint}`);
    }
    if (old.length) add("tcb_too_old", old.join("; "));
  }
  const rd = report.subarray(SNP.reportData, SNP.reportData + 64);
  if (!rd.equals(expectedReportData)) add("report_data_mismatch", mismatch);
  const measurement = report.subarray(SNP.measurement, SNP.measurement + 48).toString("hex");
  const allowed = (policy.measurements ?? []).map((m) => m.toLowerCase());
  if (!allowed.includes(measurement)) add("measurement_not_allowed", `measurement ${measurement} is not in the issuer's allowed list${allowed.length ? "" : " (the list is empty)"}`);
  return done({ measurement, root_sha256: rootSha });
}
