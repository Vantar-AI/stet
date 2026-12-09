// NVIDIA GPU confidential computing attestation (since 0.17): the raw SPDM report of one GPU, checked locally against
// the pinned NVIDIA Device Identity CA (tee-roots.ts). Plan: plan-nvidia-cc.md, option A (raw report, no NRAS).
// SECURITY CODE (rope 1): a person reviews every change.
//
// Pure: no network, no clock (the time is passed in), no keys. Never throws from verifyNvidiaGpu: anything unexpected
// is a problem. Not wired to any command yet: `nvidia-cc` stays refused at the certificate level (tee.ts) until the
// composite proof (a CPU report that commits to the GPU reports, INFERENCE.md) exists. A GPU report alone says
// nothing about the code on the CPU that drives the GPU.
//
// What is checked, all of it, fail closed:
// 1. The report: an SPDM 1.1 GET_MEASUREMENTS request (37 bytes) followed by the MEASUREMENTS response, parsed
//    strictly (exact lengths, known opaque fields only, no trailing bytes). Layout: DMTF DSP0274 1.1 and NVIDIA nvtrust
//    local_gpu_verifier attestation/spdm_msrt_req_msg.py, spdm_msrt_resp_msg.py.
// 2. The 32-byte requester nonce (request offset 4) equals the nonce the caller expects.
// 3. The 96-byte ECDSA P-384 / SHA-384 signature (r || s, big-endian) over request || response without the signature,
//    by the leaf certificate's key.
// 4. The 5-certificate chain (leaf first) ends in a pinned NVIDIA root (narrowed by the policy, or an extra root the
//    caller names for tests): each certificate signed by the next, the root self-signed, every certificate valid at
//    `at`, P-384 keys, CA flag and key usage per position, path length, no unknown critical extension, Hopper names.
// 5. The leaf FWID (TCG DICE extension 2.23.133.5.4.1) equals the report's FWID opaque field.
// 6. One stapled OCSP answer (RFC 6960) for each of the 3 certificates between the leaf and the root (as nvtrust: the
//    leaf is made by the GPU itself and has no OCSP status): for exactly that certificate (CertID, SHA-384), status
//    good, signed by a responder certificate that the certificate's issuer issued for OCSP signing, the nonce
//    extension equal to the expected nonce, `at` inside thisUpdate..nextUpdate and at most ocsp_max_age_hours after
//    thisUpdate. Missing, stale or unknown answers fail.
// 7. Driver version and VBIOS version are in the issuer's lists. The policy accounts for every measurement block:
//    the report has exactly measurement_count blocks, each block's RIM index is listed, and its value is in the list
//    or the list is the explicit "any" marker. A block the policy does not list fails, so does a listed one that is
//    missing.
// Refused before anything else: NRAS tokens and nvtrust local-verifier JWTs (the local verifier signs its result with
// HS256 and the literal key "secret", so such a token proves nothing). PPCIe (NVSwitch, protected PCIe) evidence is
// refused in v1. Blackwell is refused until a real Blackwell report is in the test vectors.
import { createHash, createPublicKey, verify, X509Certificate } from "node:crypto";
import { children, oidText, readTlv, type Tlv } from "./der";
import { keyFingerprint, sha } from "./keys";
import { PINNED_NVIDIA_ROOT_SHA256 } from "./tee-roots";

export const NVIDIA_ARCHS = ["hopper"] as const;
export type NvidiaArch = (typeof NVIDIA_ARCHS)[number];

/** One GPU's evidence, as the measured CVM code collects it (NVML) and the operator staples OCSP to it. */
export interface NvidiaGpuEvidence {
  arch: NvidiaArch;
  report: Buffer; // raw bytes: SPDM GET_MEASUREMENTS request || MEASUREMENTS response
  certs: string[]; // 5 PEM certificates, leaf first, root last
  ocsp: Buffer[]; // 3 DER OCSP responses, for certs[1], certs[2], certs[3] in this order
}

/** The issuer's reference values for one GPU deployment. */
export interface NvidiaGpuPolicy {
  root_sha256?: string[]; // narrows the pinned NVIDIA roots (SPKI DER sha256); default all pinned
  measurement_count: number; // the number of measurement blocks the report must have (Hopper sample: 64)
  // RIM index (decimal, 0-based = SPDM block index - 1) -> allowed 96-hex values, or "any" for a block whose value the
  // issuer does not check (as an inactive RIM entry). Must list every block of the report, measurement_count keys.
  measurements: Record<string, string[] | typeof NVIDIA_ANY>;
  driver_versions: string[]; // e.g. "550.90.07"
  vbios_versions: string[]; // as nvtrust prints them, lowercase, e.g. "96.00.9f.00.01"
  ocsp_max_age_hours?: number; // 1..24, default 24
}

/** The explicit marker for a measurement block whose value the issuer does not check. */
export const NVIDIA_ANY = "any" as const;

export type NvidiaProblem =
  | "bad_evidence"
  | "token_not_accepted" // an NRAS token or a local-verifier JWT instead of the raw report
  | "unsupported_arch"
  | "ppcie_not_supported"
  | "nonce_mismatch"
  | "bad_signature"
  | "bad_chain"
  | "untrusted_root"
  | "cert_expired"
  | "fwid_mismatch"
  | "ocsp_missing"
  | "ocsp_invalid"
  | "ocsp_stale"
  | "ocsp_nonce_mismatch"
  | "ocsp_revoked"
  | "ocsp_unknown" // the responder does not know the certificate
  | "driver_not_allowed"
  | "vbios_not_allowed"
  | "measurement_not_allowed"
  | "no_policy";

export interface NvidiaGpuResult {
  ok: boolean;
  arch?: NvidiaArch;
  root_sha256?: string;
  evidence_sha256?: string; // nvidiaEvidenceDigest of the report
  driver_version?: string;
  vbios_version?: string;
  fwid?: string; // hex, 48 bytes
  measurements_unchecked?: number[]; // RIM indexes the policy sets to "any": their values were not checked
  problems: { problem: NvidiaProblem; detail: string }[];
}

const HEX64 = /^[0-9a-f]{64}$/;
const HEX96 = /^[0-9a-f]{96}$/;
export const NVIDIA_NONCE_LEN = 32;
export const NVIDIA_SIG_LEN = 96; // ECDSA P-384 r || s
export const NVIDIA_CHAIN_LEN = 5;
export const NVIDIA_MAX_REPORT = 0x10000; // a Hopper report is about 4 KiB
const OCSP_MAX_AGE_DEFAULT = 24;
const P384_N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;

/** The text of a caught value, also when it is not an Error (review R2-006). */
const errText = (e: unknown): string => String((e as Error | undefined)?.message ?? e);

// ---------- SPDM 1.1 report ----------

const SPDM_11 = 0x11;
const GET_MEASUREMENTS = 0xe0;
const MEASUREMENTS = 0x60;
const REQ_LEN = 37;

/** Opaque data field ids (nvtrust spdm_msrt_resp_msg.py OpaqueData.OPAQUE_DATA_TYPES). Anything else is refused. */
export const OPAQUE = {
  CERT_ISSUER_NAME: 1,
  CERT_AUTHORITY_KEY_IDENTIFIER: 2,
  DRIVER_VERSION: 3,
  GPU_INFO: 4,
  SKU: 5,
  VBIOS_VERSION: 6,
  MANUFACTURER_ID: 7,
  TAMPER_DETECTION: 8,
  SMC: 9,
  VPR: 10,
  NVDEC0_STATUS: 11,
  MSRSCNT: 12,
  CPRINFO: 13,
  BOARD_ID: 14,
  CHIP_SKU: 15,
  CHIP_SKU_MOD: 16,
  PROJECT: 17,
  PROJECT_SKU: 18,
  PROJECT_SKU_MOD: 19,
  FWID: 20,
  PROTECTED_PCIE_STATUS: 21,
  SWITCH_PDI: 22,
  FLOORSWEPT_PORTS: 23,
  POSITION_ID: 24,
  LOCK_SWITCH_STATUS: 25,
  GPU_LINK_CONN: 32,
  SYS_ENABLE_STATUS: 33,
  OPAQUE_DATA_VERSION: 34,
  CHIP_INFO: 35,
  FEATURE_FLAG: 36,
} as const;
const KNOWN_OPAQUE = new Set<number>(Object.values(OPAQUE));
// NVSwitch / protected PCIe fields: a GPU in single-GPU passthrough does not send them. Refused in v1.
const SWITCH_OPAQUE = new Set<number>([OPAQUE.SWITCH_PDI, OPAQUE.FLOORSWEPT_PORTS, OPAQUE.POSITION_ID, OPAQUE.LOCK_SWITCH_STATUS, OPAQUE.GPU_LINK_CONN, OPAQUE.SYS_ENABLE_STATUS]);
const STATUS_DISABLED = 0x55; // nvtrust config.py NVDEC_STATUS: ENABLED 0xAA, DISABLED 0x55

export interface SpdmReport {
  nonce: Buffer; // the requester nonce (request offset 4)
  responderNonce: Buffer;
  measurements: Map<number, Buffer>; // SPDM block index (1-based) -> 48-byte digest
  opaque: Map<number, Buffer>;
  signed: Buffer; // request || response without the signature
  signature: Buffer; // 96 bytes r || s
}

const u16 = (b: Buffer, at: number) => b.readUInt16LE(at);
const u24 = (b: Buffer, at: number) => b[at]! | (b[at + 1]! << 8) | (b[at + 2]! << 16);

/** Parse the raw report strictly. Throws with a reason on anything it does not expect. */
export function parseSpdmReport(report: Buffer): SpdmReport {
  if (!Buffer.isBuffer(report)) throw new Error("the report must be raw bytes");
  if (report.length > NVIDIA_MAX_REPORT) throw new Error(`the report is ${report.length} bytes, more than ${NVIDIA_MAX_REPORT}`);
  if (report.length < REQ_LEN + 8 + 32 + 2 + NVIDIA_SIG_LEN) throw new Error(`the report is truncated (${report.length} bytes)`);
  // Request: version, code, param1 (bit 0: signature requested), param2 (0xFF: all measurements), nonce, slot.
  if (report[0] !== SPDM_11) throw new Error(`request SPDM version 0x${report[0]!.toString(16)}: only 1.1 (0x11) is supported`);
  if (report[1] !== GET_MEASUREMENTS) throw new Error("the request is not GET_MEASUREMENTS (0xE0)");
  if (report[2] !== 0x01) throw new Error("the request must ask for a signature (param1 = 0x01)");
  if (report[3] !== 0xff) throw new Error("the request must ask for all measurements (param2 = 0xFF)");
  if (report[36] !== 0x00) throw new Error("the request must use certificate slot 0");
  const nonce = report.subarray(4, 4 + NVIDIA_NONCE_LEN);
  const r = report.subarray(REQ_LEN);
  if (r[0] !== SPDM_11) throw new Error(`response SPDM version 0x${r[0]!.toString(16)}: only 1.1 (0x11) is supported`);
  if (r[1] !== MEASUREMENTS) throw new Error("the response is not MEASUREMENTS (0x60)");
  if (r[2] !== 0x00 || r[3] !== 0x00) throw new Error("response param1 and param2 must be 0 (slot 0)");
  const blocks = r[4]!;
  if (blocks === 0) throw new Error("the response has no measurement blocks");
  const recLen = u24(r, 5);
  let p = 8;
  if (p + recLen + 32 + 2 > r.length) throw new Error("the measurement record runs past the report");
  const rec = r.subarray(p, p + recLen);
  p += recLen;
  const measurements = new Map<number, Buffer>();
  let q = 0;
  let last = 0;
  for (let i = 0; i < blocks; i++) {
    if (q + 4 > rec.length) throw new Error("a measurement block header runs past the record");
    const index = rec[q]!;
    const spec = rec[q + 1]!;
    const size = u16(rec, q + 2);
    q += 4;
    if (index === 0 || index === 0xff) throw new Error(`measurement block index ${index} is reserved`);
    if (index <= last) throw new Error(`measurement block index ${index} is out of order or twice`);
    last = index;
    if (spec !== 0x01) throw new Error(`measurement block ${index} is not in DMTF format`);
    if (q + size > rec.length) throw new Error(`measurement block ${index} runs past the record`);
    const block = rec.subarray(q, q + size);
    q += size;
    if (block.length < 3) throw new Error(`measurement block ${index} is truncated`);
    const type = block[0]!;
    const vsize = u16(block, 1);
    if (vsize + 3 !== block.length) throw new Error(`measurement block ${index}: value size ${vsize} does not fit the block size ${size}`);
    if (type & 0x80) throw new Error(`measurement block ${index} is a raw bit stream, not a digest`);
    if (vsize !== 48) throw new Error(`measurement block ${index} is ${vsize} bytes, not a SHA-384 digest`);
    measurements.set(index, block.subarray(3));
  }
  if (q !== rec.length) throw new Error("the measurement record has bytes after the last block");
  const responderNonce = r.subarray(p, p + 32);
  p += 32;
  const opaqueLen = u16(r, p);
  p += 2;
  if (opaqueLen > 1024) throw new Error("the opaque data is longer than 1024 bytes (SPDM 1.1)");
  if (p + opaqueLen + NVIDIA_SIG_LEN !== r.length) throw new Error(`the report is not request || response || ${NVIDIA_SIG_LEN}-byte signature (length mismatch)`);
  const opaque = parseOpaque(r.subarray(p, p + opaqueLen));
  p += opaqueLen;
  return { nonce, responderNonce, measurements, opaque, signed: report.subarray(0, report.length - NVIDIA_SIG_LEN), signature: r.subarray(p) };
}

function parseOpaque(b: Buffer): Map<number, Buffer> {
  const out = new Map<number, Buffer>();
  let at = 0;
  while (at < b.length) {
    if (at + 4 > b.length) throw new Error("an opaque data field header runs past the opaque data");
    const type = u16(b, at);
    const size = u16(b, at + 2);
    at += 4;
    if (!KNOWN_OPAQUE.has(type)) throw new Error(`unknown opaque data field ${type}`);
    if (out.has(type)) throw new Error(`opaque data field ${type} twice`);
    if (at + size > b.length) throw new Error(`opaque data field ${type} runs past the opaque data`);
    out.set(type, b.subarray(at, at + size));
    at += size;
  }
  return out;
}

/** The driver version text: ASCII, trailing NUL bytes removed. */
export function driverVersion(v: Buffer): string {
  let end = v.length;
  while (end > 0 && v[end - 1] === 0) end--;
  const s = v.subarray(0, end).toString("latin1");
  if (!/^[0-9A-Za-z._-]{1,32}$/.test(s)) throw new Error("the driver version is not printable text");
  return s;
}

/** The VBIOS version as nvtrust formats it (utils.format_vbios_version), lowercase: 8 bytes -> "96.00.9f.00.01". */
export function vbiosVersion(v: Buffer): string {
  if (v.length !== 8) throw new Error("the VBIOS version field must be 8 bytes");
  const value = Buffer.from(v).reverse().toString("hex");
  const half = value.length / 2;
  const t = value.slice(half) + value.slice(half - 2, half);
  return (t.match(/../g) ?? []).join(".");
}

/**
 * evidence_sha256 of a report. (r, s) and (r, n - s) are both valid ECDSA signatures, so the digest is
 * sha256(signed part || r || low s); two reports that differ only there get the same digest (as for SEV-SNP, tee.ts).
 * Bytes too short for a signature, or r or s outside 1..n-1 (such a signature never verifies): sha256 of the raw bytes.
 */
export function nvidiaEvidenceDigest(report: Buffer): string {
  if (!Buffer.isBuffer(report) || report.length <= NVIDIA_SIG_LEN) return sha(Buffer.isBuffer(report) ? report : Buffer.alloc(0));
  const sig = report.subarray(report.length - NVIDIA_SIG_LEN);
  const r = BigInt(`0x${sig.subarray(0, 48).toString("hex")}`);
  let s = BigInt(`0x${sig.subarray(48).toString("hex")}`);
  // Only a signature with 0 < r < n and 0 < s < n can verify; anything else is hashed as raw bytes (review R2-004).
  if (r <= 0n || r >= P384_N || s <= 0n || s >= P384_N) return sha(report);
  if (s > P384_N >> 1n) s = P384_N - s;
  return sha(Buffer.concat([report.subarray(0, report.length - NVIDIA_SIG_LEN), sig.subarray(0, 48), Buffer.from(s.toString(16).padStart(96, "0"), "hex")]));
}

// ---------- tokens that are not evidence ----------

/**
 * A reason when the bytes are a JWT (NRAS token, nvtrust local-verifier token) or a JSON wrapper of such tokens
 * (nvtrust's detached EAT list ["JWT", "<token>", {...}]) instead of a raw report. Undefined otherwise.
 */
export function tokenRefusal(b: Buffer): string | undefined {
  const head = b.subarray(0, 4096).toString("latin1").trimStart();
  const jwt = head.match(/eyJ[A-Za-z0-9_-]*/);
  if (!(head.startsWith("[") || head.startsWith("{") || head.startsWith("eyJ") || (head.startsWith('"') && jwt))) return undefined;
  let alg = "";
  if (jwt) {
    try {
      alg = String((JSON.parse(Buffer.from(jwt[0], "base64url").toString("utf8")) as { alg?: unknown }).alg ?? "");
    } catch {
      alg = "";
    }
  }
  if (alg.startsWith("HS")) return `this is a JWT signed with ${alg}: the nvtrust local verifier signs its result with HS256 and the literal key "secret", so it proves nothing. Send the raw SPDM report, the certificate chain and the OCSP answers`;
  return "this is a token or JSON, not the raw SPDM report: NRAS tokens (NVIDIA's online verdict) are not accepted. Send the raw SPDM report, the certificate chain and the OCSP answers";
}

// ---------- X.509 helpers (DER, der.ts) ----------

const OID_BC = "2.5.29.19";
const OID_KU = "2.5.29.15";
const OID_EKU = "2.5.29.37";
const OID_FWID = "2.23.133.5.4.1"; // TCG DICE; Hopper: SEQUENCE { INTEGER 1, SubjectPublicKeyInfo, FWID { hashAlg, digest } }
const OID_SHA384 = "2.16.840.1.101.3.4.2.2";
const OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3";
const OID_OCSP_SIGNING = "1.3.6.1.5.5.7.3.9";
const OID_OCSP_BASIC = "1.3.6.1.5.5.7.48.1.1";
const OID_OCSP_NONCE = "1.3.6.1.5.5.7.48.1.2";
// Extensions a GPU, CA or responder certificate may mark critical. Anything else critical is refused.
const KNOWN_CRITICAL = new Set([OID_BC, OID_KU, OID_EKU]);

interface CertInfo {
  cert: X509Certificate;
  der: Buffer;
  tbs: Tlv[];
  subjectDer: Buffer;
  spkiBits: Buffer; // the subjectPublicKey BIT STRING content without the unused-bits byte
  serial: Buffer;
  ext: Map<string, { critical: boolean; value: Buffer }>;
}

const whole = (t: Tlv, src: Buffer, at: number) => src.subarray(at, t.end);

function certInfo(pem: string): CertInfo {
  const cert = new X509Certificate(pem);
  const der = Buffer.from(cert.raw);
  const outer = readTlv(der);
  if (outer.tag !== 0x30 || outer.end !== der.length) throw new Error("not a DER certificate");
  const parts = children(outer.value);
  if (parts.length !== 3 || parts[0]!.tag !== 0x30) throw new Error("not a certificate");
  const tbs = children(parts[0]!.value);
  const o = tbs[0]?.tag === 0xa0 ? 1 : 0;
  const serial = tbs[o];
  const subject = tbs[o + 4];
  const spki = tbs[o + 5];
  if (!serial || serial.tag !== 0x02 || !subject || subject.tag !== 0x30 || !spki || spki.tag !== 0x30) throw new Error("certificate fields are missing");
  // Re-encode the subject TLV from the tbs bytes: find its offset.
  const tbsVal = parts[0]!.value;
  let at = 0;
  const offsets: number[] = [];
  for (const t of tbs) {
    offsets.push(at);
    at = t.end;
  }
  const subjectDer = whole(subject, tbsVal, offsets[o + 4]!);
  const bits = children(spki.value)[1];
  if (!bits || bits.tag !== 0x03 || bits.value[0] !== 0) throw new Error("bad subjectPublicKey");
  const ext = new Map<string, { critical: boolean; value: Buffer }>();
  const e = tbs.find((t) => t.tag === 0xa3);
  if (e) {
    const seq = readTlv(e.value);
    if (seq.tag !== 0x30 || seq.end !== e.value.length) throw new Error("bad extensions");
    for (const x of children(seq.value)) {
      const f = children(x.value);
      if (f.length < 2 || f.length > 3 || f[0]!.tag !== 0x06 || f[f.length - 1]!.tag !== 0x04) throw new Error("bad extension");
      let critical = false;
      if (f.length === 3) {
        if (f[1]!.tag !== 0x01 || f[1]!.value.length !== 1 || f[1]!.value[0] !== 0xff) throw new Error("bad extension critical flag (DER: only TRUE is encoded)");
        critical = true;
      }
      const id = oidText(f[0]!.value);
      if (ext.has(id)) throw new Error(`extension ${id} twice`);
      ext.set(id, { critical, value: f[f.length - 1]!.value });
    }
  }
  return { cert, der, tbs, subjectDer, spkiBits: bits.value.subarray(1), serial: serial.value, ext };
}

/** basicConstraints: { ca, pathLen }. Absent = not a CA. */
function basicConstraints(c: CertInfo): { ca: boolean; pathLen?: number } {
  const e = c.ext.get(OID_BC);
  if (!e) return { ca: false };
  const seq = readTlv(e.value);
  if (seq.tag !== 0x30 || seq.end !== e.value.length) throw new Error("bad basicConstraints");
  const f = children(seq.value);
  let i = 0;
  let ca = false;
  if (f[i]?.tag === 0x01) {
    if (f[i]!.value.length !== 1 || f[i]!.value[0] !== 0xff) throw new Error("bad basicConstraints cA (DER: only TRUE is encoded)");
    ca = true;
    i++;
  }
  let pathLen: number | undefined;
  if (f[i]?.tag === 0x02) {
    const v = f[i]!.value;
    if (!v.length || v.length > 2 || v[0]! & 0x80) throw new Error("bad basicConstraints pathLen");
    pathLen = v.length === 2 ? v[0]! * 256 + v[1]! : v[0]!;
    i++;
  }
  if (i !== f.length) throw new Error("bad basicConstraints");
  return { ca, ...(pathLen !== undefined ? { pathLen } : {}) };
}

/** keyUsage bits: digitalSignature (bit 0) and keyCertSign (bit 5). Undefined when absent. */
function keyUsage(c: CertInfo): { digitalSignature: boolean; keyCertSign: boolean } | undefined {
  const e = c.ext.get(OID_KU);
  if (!e) return undefined;
  const t = readTlv(e.value);
  if (t.tag !== 0x03 || t.end !== e.value.length || t.value.length < 2 || t.value[0]! > 7) throw new Error("bad keyUsage");
  return { digitalSignature: (t.value[1]! & 0x80) !== 0, keyCertSign: (t.value[1]! & 0x04) !== 0 };
}

function extKeyUsage(c: CertInfo): string[] | undefined {
  const e = c.ext.get(OID_EKU);
  if (!e) return undefined;
  const t = readTlv(e.value);
  if (t.tag !== 0x30 || t.end !== e.value.length) throw new Error("bad extKeyUsage");
  return children(t.value).map((o) => {
    if (o.tag !== 0x06) throw new Error("bad extKeyUsage");
    return oidText(o.value);
  });
}

/** The Hopper leaf FWID: the 48-byte SHA-384 digest in the TCG DICE extension, parsed strictly. */
export function hopperFwid(c: { ext: Map<string, { critical: boolean; value: Buffer }> }): Buffer {
  const e = c.ext.get(OID_FWID);
  if (!e) throw new Error("the leaf has no FWID extension (2.23.133.5.4.1)");
  const seq = readTlv(e.value);
  if (seq.tag !== 0x30 || seq.end !== e.value.length) throw new Error("bad FWID extension");
  const f = children(seq.value);
  if (f.length !== 3 || f[0]!.tag !== 0x02 || f[0]!.value.length !== 1 || f[0]!.value[0] !== 1 || f[1]!.tag !== 0x30 || f[2]!.tag !== 0x30) throw new Error("FWID extension is not { 1, key, FWID }");
  const fwid = children(f[2]!.value);
  if (fwid.length !== 2 || fwid[0]!.tag !== 0x06 || oidText(fwid[0]!.value) !== OID_SHA384 || fwid[1]!.tag !== 0x04 || fwid[1]!.value.length !== 48) throw new Error("FWID is not a SHA-384 digest");
  return fwid[1]!.value;
}

const isP384 = (c: X509Certificate) => c.publicKey.asymmetricKeyType === "ec" && c.publicKey.asymmetricKeyDetails?.namedCurve === "secp384r1";
const cn = (c: X509Certificate) => (c.subject.split("\n").find((l) => l.startsWith("CN=")) ?? "").slice(3);
const validAt = (c: X509Certificate, at: Date) => at.getTime() >= Date.parse(c.validFrom) && at.getTime() <= Date.parse(c.validTo);
const rootSha = (c: X509Certificate) => keyFingerprint(c.publicKey.export({ type: "spki", format: "pem" }).toString());

// ---------- OCSP (RFC 6960), stapled ----------

export interface OcspAnswer {
  status: "good" | "revoked" | "unknown";
  certId: { hashAlg: string; nameHash: Buffer; keyHash: Buffer; serial: Buffer };
  thisUpdate: Date;
  nextUpdate?: Date;
  producedAt: Date;
  nonce?: Buffer; // the nonce extension's inner OCTET STRING
  responderId: { byKey?: Buffer; byName?: Buffer };
  tbs: Buffer; // the signed ResponseData, DER
  sigAlg: string;
  signature: Buffer; // DER ECDSA-Sig-Value
  certs: string[]; // PEM certificates in the answer
}

function genTime(t: Tlv | undefined): Date {
  if (!t || t.tag !== 0x18) throw new Error("expected a GeneralizedTime");
  const m = t.value.toString("latin1").match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/);
  if (!m) throw new Error("GeneralizedTime must be YYYYMMDDHHMMSSZ");
  const d = new Date(Date.UTC(+m[1]!, +m[2]! - 1, +m[3]!, +m[4]!, +m[5]!, +m[6]!));
  if (d.getUTCMonth() !== +m[2]! - 1 || d.getUTCDate() !== +m[3]! || d.getUTCHours() !== +m[4]! || d.getUTCMinutes() !== +m[5]! || d.getUTCSeconds() !== +m[6]!) throw new Error("GeneralizedTime is not a real time");
  return d;
}

const pem = (der: Buffer) => `-----BEGIN CERTIFICATE-----\n${(der.toString("base64").match(/.{1,64}/g) ?? []).join("\n")}\n-----END CERTIFICATE-----\n`;

/** Parse one DER OCSP response strictly (a basic response with exactly one single response). Throws on anything else. */
export function parseOcspResponse(der: Buffer): OcspAnswer {
  if (!Buffer.isBuffer(der) || der.length > 0x4000) throw new Error("an OCSP answer must be DER bytes, at most 16 KiB");
  const outer = readTlv(der);
  if (outer.tag !== 0x30 || outer.end !== der.length) throw new Error("not a DER OCSPResponse");
  const o = children(outer.value);
  if (o[0]?.tag !== 0x0a || o[0].value.length !== 1) throw new Error("bad responseStatus");
  if (o[0].value[0] !== 0) throw new Error(`responseStatus ${o[0].value[0]} (not successful)`);
  if (o.length !== 2 || o[1]!.tag !== 0xa0) throw new Error("no responseBytes");
  const rbSeq = readTlv(o[1]!.value);
  if (rbSeq.tag !== 0x30 || rbSeq.end !== o[1]!.value.length) throw new Error("bad responseBytes");
  const rb = children(rbSeq.value);
  if (rb.length !== 2 || rb[0]!.tag !== 0x06 || oidText(rb[0]!.value) !== OID_OCSP_BASIC || rb[1]!.tag !== 0x04) throw new Error("not a basic OCSP response");
  const basicTlv = readTlv(rb[1]!.value);
  if (basicTlv.tag !== 0x30 || basicTlv.end !== rb[1]!.value.length) throw new Error("bad BasicOCSPResponse");
  const basic = children(basicTlv.value);
  if (basic.length < 3 || basic.length > 4 || basic[0]!.tag !== 0x30 || basic[1]!.tag !== 0x30 || basic[2]!.tag !== 0x03) throw new Error("bad BasicOCSPResponse fields");
  const tbs = basicTlv.value.subarray(0, basic[0]!.end);
  const alg = children(basic[1]!.value);
  if (alg.length !== 1 || alg[0]!.tag !== 0x06) throw new Error("bad signatureAlgorithm (ECDSA has no parameters)");
  const sigAlg = oidText(alg[0]!.value);
  if (basic[2]!.value[0] !== 0) throw new Error("bad signature BIT STRING");
  const signature = basic[2]!.value.subarray(1);
  const certs: string[] = [];
  if (basic[3]) {
    if (basic[3].tag !== 0xa0) throw new Error("bad certs");
    const cs = readTlv(basic[3].value);
    if (cs.tag !== 0x30 || cs.end !== basic[3].value.length) throw new Error("bad certs");
    let at = 0;
    for (const c of children(cs.value)) {
      certs.push(pem(cs.value.subarray(at, c.end)));
      at = c.end;
    }
  }
  // ResponseData
  const rd = children(basic[0]!.value);
  let i = 0;
  if (rd[i]?.tag === 0xa0) throw new Error("ResponseData version must be the default v1 (not encoded in DER)");
  const rid = rd[i++];
  const responderId: OcspAnswer["responderId"] = {};
  if (rid?.tag === 0xa1) {
    const n = readTlv(rid.value);
    if (n.tag !== 0x30 || n.end !== rid.value.length) throw new Error("bad responderID byName");
    responderId.byName = rid.value;
  } else if (rid?.tag === 0xa2) {
    const k = readTlv(rid.value);
    if (k.tag !== 0x04 || k.end !== rid.value.length || k.value.length !== 20) throw new Error("bad responderID byKey");
    responderId.byKey = k.value;
  } else throw new Error("bad responderID");
  const producedAt = genTime(rd[i++]);
  const responses = rd[i++];
  if (responses?.tag !== 0x30) throw new Error("bad responses");
  const list = children(responses.value);
  if (list.length !== 1) throw new Error(`the answer has ${list.length} single responses, need exactly 1`);
  let nonce: Buffer | undefined;
  if (rd[i]) {
    if (rd[i]!.tag !== 0xa1) throw new Error("bad responseExtensions");
    const es = readTlv(rd[i]!.value);
    if (es.tag !== 0x30 || es.end !== rd[i]!.value.length) throw new Error("bad responseExtensions");
    for (const e of children(es.value)) {
      const f = children(e.value);
      if (f.length < 2 || f[0]!.tag !== 0x06) throw new Error("bad response extension");
      const id = oidText(f[0]!.value);
      // Only the nonce: any other response extension is refused (fail closed).
      if (id !== OID_OCSP_NONCE) throw new Error(`unknown response extension ${id}`);
      if (nonce) throw new Error("two nonce extensions");
      if (f.length === 3 && (f[1]!.tag !== 0x01 || f[1]!.value.length !== 1 || f[1]!.value[0] !== 0xff)) throw new Error("bad nonce extension critical flag");
      if (f.length > 3 || f[f.length - 1]!.tag !== 0x04) throw new Error("bad nonce extension");
      const inner = readTlv(f[f.length - 1]!.value);
      if (inner.tag !== 0x04 || inner.end !== f[f.length - 1]!.value.length) throw new Error("the nonce extension is not an OCTET STRING (RFC 8954)");
      nonce = inner.value;
    }
    i++;
  }
  if (i !== rd.length) throw new Error("ResponseData has unknown fields");
  // SingleResponse
  const sr = children(list[0]!.value);
  const cid = children(sr[0]?.tag === 0x30 ? sr[0].value : Buffer.alloc(0));
  if (cid.length !== 4 || cid[0]!.tag !== 0x30 || cid[1]!.tag !== 0x04 || cid[2]!.tag !== 0x04 || cid[3]!.tag !== 0x02) throw new Error("bad CertID");
  const ha = children(cid[0]!.value);
  if (!ha.length || ha.length > 2 || ha[0]!.tag !== 0x06 || (ha[1] && (ha[1].tag !== 0x05 || ha[1].value.length !== 0))) throw new Error("bad CertID hashAlgorithm");
  const st = sr[1];
  let status: OcspAnswer["status"];
  if (st?.tag === 0x80 && st.value.length === 0) status = "good";
  else if (st?.tag === 0xa1) status = "revoked";
  else if (st?.tag === 0x82 && st.value.length === 0) status = "unknown";
  else throw new Error("bad certStatus");
  const thisUpdate = genTime(sr[2]);
  let j = 3;
  let nextUpdate: Date | undefined;
  if (sr[j]?.tag === 0xa0) {
    const t = readTlv(sr[j]!.value);
    if (t.end !== sr[j]!.value.length) throw new Error("bad nextUpdate");
    nextUpdate = genTime(t);
    j++;
  }
  if (sr[j]) throw new Error("single response extensions are not accepted");
  return { status, certId: { hashAlg: oidText(ha[0]!.value), nameHash: cid[1]!.value, keyHash: cid[2]!.value, serial: cid[3]!.value }, thisUpdate, ...(nextUpdate ? { nextUpdate } : {}), producedAt, ...(nonce ? { nonce } : {}), responderId, tbs, sigAlg, signature, certs };
}

type Add = (problem: NvidiaProblem, detail: string) => void;

/** Check one stapled OCSP answer for `subject` (issued by `issuer`). Adds problems; returns nothing. */
function checkOcsp(der: Buffer | undefined, subject: CertInfo, issuer: CertInfo, nonce: Buffer, at: Date, maxAgeHours: number, add: Add): void {
  const name = cn(subject.cert);
  if (!Buffer.isBuffer(der) || der.length === 0) return add("ocsp_missing", `no OCSP answer for ${name}`);
  let a: OcspAnswer;
  try {
    a = parseOcspResponse(der);
  } catch (e) {
    return add("ocsp_invalid", `OCSP answer for ${name}: ${errText(e)}`);
  }
  // 1. For exactly this certificate.
  const h = (b: Buffer) => createHash("sha384").update(b).digest();
  if (a.certId.hashAlg !== OID_SHA384) return add("ocsp_invalid", `OCSP answer for ${name}: CertID must use SHA-384`);
  if (!a.certId.serial.equals(subject.serial) || !a.certId.nameHash.equals(h(issuer.subjectDer)) || !a.certId.keyHash.equals(h(issuer.spkiBits))) return add("ocsp_invalid", `the OCSP answer in the place of ${name} is for another certificate`);
  // 2. Signed by a responder that the certificate's issuer made for OCSP signing.
  if (a.certs.length !== 1) return add("ocsp_invalid", `OCSP answer for ${name}: need exactly 1 responder certificate, got ${a.certs.length}`);
  let resp: CertInfo;
  try {
    resp = certInfo(a.certs[0]!);
    if (!resp.cert.checkIssued(issuer.cert) || !resp.cert.verify(issuer.cert.publicKey)) return add("ocsp_invalid", `the OCSP responder for ${name} is not issued by ${cn(issuer.cert)}`);
    if (!isP384(resp.cert)) return add("ocsp_invalid", `the OCSP responder key for ${name} is not P-384`);
    if (basicConstraints(resp).ca) return add("ocsp_invalid", `the OCSP responder for ${name} is a CA`);
    if (!(extKeyUsage(resp) ?? []).includes(OID_OCSP_SIGNING)) return add("ocsp_invalid", `the OCSP responder for ${name} is not for OCSP signing`);
    const ku = keyUsage(resp);
    if (ku && !ku.digitalSignature) return add("ocsp_invalid", `the OCSP responder key for ${name} may not sign`);
    for (const [id, e] of resp.ext) if (e.critical && !KNOWN_CRITICAL.has(id)) return add("ocsp_invalid", `the OCSP responder for ${name} has an unknown critical extension ${id}`);
    if (!validAt(resp.cert, at)) return add("ocsp_stale", `the OCSP responder for ${name} is valid ${resp.cert.validFrom} to ${resp.cert.validTo}`);
  } catch (e) {
    return add("ocsp_invalid", `OCSP responder for ${name}: ${errText(e)}`);
  }
  if (a.responderId.byKey && !a.responderId.byKey.equals(createHash("sha1").update(resp.spkiBits).digest())) return add("ocsp_invalid", `OCSP answer for ${name}: responderID is not the responder's key`);
  if (a.responderId.byName && !a.responderId.byName.equals(resp.subjectDer)) return add("ocsp_invalid", `OCSP answer for ${name}: responderID is not the responder's name`);
  if (a.sigAlg !== OID_ECDSA_SHA384) return add("ocsp_invalid", `OCSP answer for ${name}: signature must be ECDSA with SHA-384`);
  if (!verify("sha384", a.tbs, { key: createPublicKey(resp.cert.publicKey.export({ type: "spki", format: "pem" })), dsaEncoding: "der" }, a.signature)) return add("ocsp_invalid", `OCSP answer for ${name}: the signature does not verify`);
  // 3. Nonce, status, time.
  if (!a.nonce) return add("ocsp_nonce_mismatch", `OCSP answer for ${name} has no nonce`);
  if (!a.nonce.equals(nonce)) return add("ocsp_nonce_mismatch", `OCSP answer for ${name}: the nonce is not the expected nonce`);
  if (a.status === "revoked") return add("ocsp_revoked", `OCSP status of ${name} is revoked`);
  if (a.status !== "good") return add("ocsp_unknown", `OCSP status of ${name} is ${a.status}`);
  if (!a.nextUpdate) return add("ocsp_stale", `OCSP answer for ${name} has no nextUpdate`);
  const t = at.getTime();
  if (t < a.thisUpdate.getTime()) return add("ocsp_stale", `OCSP answer for ${name}: thisUpdate ${a.thisUpdate.toISOString()} is after the check time`);
  if (t < a.producedAt.getTime()) return add("ocsp_stale", `OCSP answer for ${name}: producedAt ${a.producedAt.toISOString()} is after the check time`);
  if (t > a.nextUpdate.getTime()) return add("ocsp_stale", `OCSP answer for ${name} expired ${a.nextUpdate.toISOString()}`);
  if (t - a.thisUpdate.getTime() > maxAgeHours * 3600_000) return add("ocsp_stale", `OCSP answer for ${name} is older than ${maxAgeHours} hours`);
}

// ---------- policy ----------

/** Strict check of an NVIDIA GPU policy. Empty list = valid. `extraRoots`: test roots the caller trusts as well. */
export function nvidiaGpuPolicyProblems(p: unknown, extraRoots: readonly string[] = []): string[] {
  const x = p as Record<string, unknown> | null;
  if (!x || typeof x !== "object" || Array.isArray(x)) return ["the GPU policy must be an object"];
  const out: string[] = [];
  for (const k of Object.keys(x)) if (!["root_sha256", "measurement_count", "measurements", "driver_versions", "vbios_versions", "ocsp_max_age_hours"].includes(k)) out.push(`unknown field ${k}`);
  for (const r of extraRoots) if (!HEX64.test(r)) out.push(`an extra root must be 64 lowercase hex, got ${JSON.stringify(r)}`);
  if (x.root_sha256 !== undefined) {
    if (!Array.isArray(x.root_sha256) || !x.root_sha256.length || !x.root_sha256.every((r) => typeof r === "string" && HEX64.test(r))) out.push("root_sha256 must be a non-empty list of 64 lowercase hex characters");
    else for (const r of x.root_sha256 as string[]) if (!PINNED_NVIDIA_ROOT_SHA256.includes(r) && !extraRoots.includes(r)) out.push(`root_sha256 ${r} is not a pinned NVIDIA root: the policy can only narrow the pinned roots`);
  }
  const m = x.measurements as Record<string, unknown> | null;
  if (!m || typeof m !== "object" || Array.isArray(m) || !Object.keys(m).length) out.push("measurements must be an object with at least one RIM index");
  else
    for (const k of Object.keys(m)) {
      const v = m[k];
      if (!/^(0|[1-9]\d{0,2})$/.test(k) || +k > 253) out.push(`measurements index ${JSON.stringify(k)} must be a RIM index 0..253 (decimal, no leading zeros)`);
      if (v !== NVIDIA_ANY && (!Array.isArray(v) || !v.length || !v.every((h) => typeof h === "string" && HEX96.test(h)))) out.push(`measurements.${k} must be "any" or a non-empty list of 96 lowercase hex characters`);
    }
  const mObj = m && typeof m === "object" && !Array.isArray(m) ? Object.keys(m) : [];
  // Review R2-001: at least one concrete value list, or the policy checks no measurement at all.
  if (mObj.length && mObj.every((k) => m![k] === NVIDIA_ANY)) out.push('measurements must give a value list for at least one index: a policy where every index is "any" checks no measurement');
  const countOk = Number.isInteger(x.measurement_count) && (x.measurement_count as number) >= 1 && (x.measurement_count as number) <= 254;
  if (!countOk) out.push("measurement_count must be a whole number, 1 to 254");
  else if (mObj.length && mObj.length !== x.measurement_count) out.push(`measurements must list every block: ${mObj.length} indexes for measurement_count ${x.measurement_count as number}`);
  for (const f of ["driver_versions", "vbios_versions"]) {
    const v = x[f];
    if (!Array.isArray(v) || !v.length || !v.every((s) => typeof s === "string" && /^[0-9a-z._-]{1,32}$/i.test(s))) out.push(`${f} must be a non-empty list of version texts`);
  }
  if (x.vbios_versions !== undefined && Array.isArray(x.vbios_versions) && (x.vbios_versions as unknown[]).some((s) => typeof s === "string" && s !== s.toLowerCase())) out.push("vbios_versions must be lowercase (as nvtrust prints them)");
  if (x.ocsp_max_age_hours !== undefined && !(Number.isInteger(x.ocsp_max_age_hours) && (x.ocsp_max_age_hours as number) >= 1 && (x.ocsp_max_age_hours as number) <= 24)) out.push("ocsp_max_age_hours must be a whole number of hours, 1 to 24");
  return out;
}

// ---------- the check ----------

/**
 * Verify one GPU's evidence for `nonce` (32 bytes: the requester nonce of the report and the nonce of every OCSP
 * answer) under `policy`, at time `at`. `extraRoots` (sha256 of SPKI DER) are trusted besides the pinned NVIDIA roots;
 * only for tests. Never throws.
 */
export function verifyNvidiaGpu(ev: NvidiaGpuEvidence, nonce: Buffer, policy: NvidiaGpuPolicy, at: Date, extraRoots: readonly string[] = []): NvidiaGpuResult {
  try {
    return verifyInner(ev, nonce, policy, at, extraRoots);
  } catch (e) {
    return { ok: false, problems: [{ problem: "bad_evidence", detail: errText(e) }] };
  }
}

function verifyInner(ev: NvidiaGpuEvidence, nonce: Buffer, policy: NvidiaGpuPolicy, at: Date, extraRoots: readonly string[]): NvidiaGpuResult {
  const problems: NvidiaGpuResult["problems"] = [];
  const add: Add = (problem, detail) => problems.push({ problem, detail });
  const res: Omit<NvidiaGpuResult, "ok" | "problems"> = {};
  const done = (): NvidiaGpuResult => ({ ok: problems.length === 0, ...res, problems });

  const pp = nvidiaGpuPolicyProblems(policy, extraRoots);
  if (pp.length) {
    add("no_policy", `the GPU policy is not valid: ${pp.join("; ")}`);
    return done();
  }
  if (!Buffer.isBuffer(nonce) || nonce.length !== NVIDIA_NONCE_LEN) {
    add("bad_evidence", "the expected nonce must be 32 bytes");
    return done();
  }
  if (!(at instanceof Date) || Number.isNaN(at.getTime())) {
    add("bad_evidence", "the check time is not a time");
    return done();
  }
  const e = ev as unknown as Record<string, unknown> | null;
  if (!e || typeof e !== "object" || Array.isArray(e)) {
    add("bad_evidence", "the GPU evidence must be an object");
    return done();
  }
  for (const k of Object.keys(e)) if (!["arch", "report", "certs", "ocsp"].includes(k)) add("bad_evidence", `unknown field ${k} in the GPU evidence`);
  if (!Buffer.isBuffer(ev.report)) add("bad_evidence", "report must be raw bytes");
  else {
    const t = tokenRefusal(ev.report);
    if (t) add("token_not_accepted", t);
  }
  if (problems.length) return done();
  if (!(NVIDIA_ARCHS as readonly string[]).includes(ev.arch as string)) {
    add("unsupported_arch", `GPU architecture ${JSON.stringify(ev.arch)}: this Stet version verifies ${NVIDIA_ARCHS.join(", ")} only${(ev.arch as string) === "blackwell" ? " (no real Blackwell report in the test vectors yet)" : ""}`);
    return done();
  }
  res.arch = ev.arch;
  res.evidence_sha256 = nvidiaEvidenceDigest(ev.report);

  // 1. Parse.
  let rep: SpdmReport;
  try {
    rep = parseSpdmReport(ev.report);
  } catch (err) {
    add("bad_evidence", errText(err));
    return done();
  }
  const op = rep.opaque;
  for (const id of SWITCH_OPAQUE) if (op.has(id)) add("ppcie_not_supported", `the report carries NVSwitch field ${id}: PPCIe / NVSwitch evidence is not supported`);
  const ppcie = op.get(OPAQUE.PROTECTED_PCIE_STATUS);
  if (ppcie && !(ppcie.length === 1 && ppcie[0] === STATUS_DISABLED)) add("ppcie_not_supported", "protected PCIe is not off (PROTECTED_PCIE_STATUS is not 0x55)");
  const ff = op.get(OPAQUE.FEATURE_FLAG);
  if (ff) {
    const v = ff.length >= 1 && ff.length <= 4 ? ff.readUIntLE(0, ff.length) : -1;
    if (v === 2) add("ppcie_not_supported", "FEATURE_FLAG is PPCIE");
    else if (v !== 0 && v !== 1) add("bad_evidence", "unknown FEATURE_FLAG value");
  }
  const odv = op.get(OPAQUE.OPAQUE_DATA_VERSION);
  if (odv && !(odv.length >= 1 && odv.length <= 4 && odv.readUIntLE(0, odv.length) <= 1)) add("bad_evidence", "unknown OPAQUE_DATA_VERSION (newer than 1)");
  const chip = op.get(OPAQUE.CHIP_INFO);
  if (chip && chip.toString("latin1").split("\0")[0] !== "GH100") add("unsupported_arch", "CHIP_INFO is not GH100");
  let driver = "";
  let vbios = "";
  let fwid: Buffer = Buffer.alloc(0);
  try {
    const d = op.get(OPAQUE.DRIVER_VERSION);
    const v = op.get(OPAQUE.VBIOS_VERSION);
    const f = op.get(OPAQUE.FWID);
    if (!d || !v || !f) throw new Error("the report lacks DRIVER_VERSION, VBIOS_VERSION or FWID");
    if (f.length !== 48) throw new Error("the report FWID is not 48 bytes");
    driver = driverVersion(d);
    vbios = vbiosVersion(v);
    fwid = f;
    res.driver_version = driver;
    res.vbios_version = vbios;
    res.fwid = f.toString("hex");
  } catch (err) {
    add("bad_evidence", errText(err));
  }
  if (problems.length) return done();

  // 2. Nonce.
  if (!rep.nonce.equals(nonce)) add("nonce_mismatch", "the report's requester nonce is not the expected nonce");

  // 3. Chain.
  if (!Array.isArray(ev.certs) || ev.certs.length !== NVIDIA_CHAIN_LEN || !ev.certs.every((c) => typeof c === "string")) {
    add("bad_chain", `need ${NVIDIA_CHAIN_LEN} PEM certificates, leaf first`);
    return done();
  }
  let chain: CertInfo[];
  try {
    chain = ev.certs.map(certInfo);
  } catch (err) {
    add("bad_chain", `a certificate does not parse: ${errText(err)}`);
    return done();
  }
  const root = chain[NVIDIA_CHAIN_LEN - 1]!;
  const rs = rootSha(root.cert);
  res.root_sha256 = rs;
  const trusted = [...new Set([...PINNED_NVIDIA_ROOT_SHA256, ...extraRoots])];
  const allowed = policy.root_sha256 ?? trusted;
  if (!trusted.includes(rs) || !allowed.includes(rs)) add("untrusted_root", `root key ${rs} is not ${policy.root_sha256 ? "in the policy's root_sha256" : "a pinned NVIDIA root"}`);
  if (!root.cert.checkIssued(root.cert) || !root.cert.verify(root.cert.publicKey)) add("bad_chain", "the root is not self-signed");
  try {
    for (let k = 0; k < NVIDIA_CHAIN_LEN; k++) {
      const c = chain[k]!;
      const label = k === 0 ? "the leaf" : `certificate ${k} (${cn(c.cert)})`;
      if (!isP384(c.cert)) add("bad_chain", `${label} key is not ECDSA P-384`);
      if (k < NVIDIA_CHAIN_LEN - 1) {
        const up = chain[k + 1]!;
        if (!c.cert.checkIssued(up.cert) || !c.cert.verify(up.cert.publicKey)) add("bad_chain", `${label} is not signed by ${cn(up.cert)}`);
      }
      // Signature algorithm ecdsa-with-SHA384 (the certificate's outer AlgorithmIdentifier).
      const sigAlg = children(readTlv(c.der).value)[1]!;
      const algOid = children(sigAlg.value)[0];
      if (!algOid || algOid.tag !== 0x06 || oidText(algOid.value) !== OID_ECDSA_SHA384) add("bad_chain", `${label} is not signed with ECDSA SHA-384`);
      for (const [id, x] of c.ext) if (x.critical && !KNOWN_CRITICAL.has(id)) add("bad_chain", `${label} has an unknown critical extension ${id}`);
      const bc = basicConstraints(c);
      const ku = keyUsage(c);
      if (k === 0) {
        if (bc.ca) add("bad_chain", "the leaf is a CA certificate");
        if (!ku || !ku.digitalSignature || ku.keyCertSign) add("bad_chain", "the leaf key usage must be digitalSignature and not keyCertSign");
        // NVIDIA's Hopper leaf has no extKeyUsage (checked on the nvtrust sample, 2026-12-09). Its key signs SPDM
        // reports only and no EKU purpose names that, so a leaf with any EKU is not the shape we know: refused.
        if (c.ext.has(OID_EKU)) add("bad_chain", "the leaf has an extKeyUsage: NVIDIA GPU leaves have none");
      } else {
        if (!bc.ca) add("bad_chain", `${label} is not a CA certificate`);
        if (!ku || !ku.keyCertSign) add("bad_chain", `${label} key usage lacks keyCertSign`);
        // CAs below this one, not counting the leaf: k - 1.
        if (bc.pathLen !== undefined && bc.pathLen < k - 1) add("bad_chain", `${label} path length ${bc.pathLen} is too short for this chain`);
      }
      if (!validAt(c.cert, at)) add("cert_expired", `${label} is valid ${c.cert.validFrom} to ${c.cert.validTo}`);
    }
    // Hopper: the device identity CA is "NVIDIA GH100 Identity" and the leaf is a GH100 GSP certificate.
    if (cn(chain[3]!.cert) !== "NVIDIA GH100 Identity" || !/^GH100 /.test(cn(chain[0]!.cert)) || !/^GH100 /.test(cn(chain[1]!.cert))) add("unsupported_arch", "the chain is not a Hopper (GH100) chain");
  } catch (err) {
    add("bad_chain", errText(err));
  }
  if (problems.some((p) => ["bad_chain", "untrusted_root"].includes(p.problem))) return done();

  // 4. Report signature by the leaf.
  const leafKey = createPublicKey(chain[0]!.cert.publicKey.export({ type: "spki", format: "pem" }));
  if (!verify("sha384", rep.signed, { key: leafKey, dsaEncoding: "ieee-p1363" }, rep.signature)) {
    add("bad_signature", "the report signature does not verify with the leaf key");
    return done();
  }

  // 5. FWID.
  try {
    if (!hopperFwid(chain[0]!).equals(fwid)) add("fwid_mismatch", "the leaf FWID is not the report's FWID");
  } catch (err) {
    add("fwid_mismatch", errText(err));
  }

  // 6. OCSP for certs[1..3].
  if (!Array.isArray(ev.ocsp) || ev.ocsp.length !== NVIDIA_CHAIN_LEN - 2) add("ocsp_missing", `need ${NVIDIA_CHAIN_LEN - 2} OCSP answers (for ${chain.slice(1, -1).map((c) => cn(c.cert)).join(", ")}), got ${Array.isArray(ev.ocsp) ? ev.ocsp.length : 0}`);
  else for (let k = 1; k < NVIDIA_CHAIN_LEN - 1; k++) checkOcsp(ev.ocsp[k - 1], chain[k]!, chain[k + 1]!, nonce, at, policy.ocsp_max_age_hours ?? OCSP_MAX_AGE_DEFAULT, add);

  // 7. Reference values.
  if (!policy.driver_versions.includes(driver)) add("driver_not_allowed", `driver ${driver} is not in the issuer's list`);
  if (!policy.vbios_versions.includes(vbios)) add("vbios_not_allowed", `VBIOS ${vbios} is not in the issuer's list`);
  if (rep.measurements.size !== policy.measurement_count) add("measurement_not_allowed", `the report has ${rep.measurements.size} measurement blocks, the policy expects ${policy.measurement_count}`);
  const listed = Object.keys(policy.measurements);
  for (const block of rep.measurements.keys()) if (!listed.includes(String(block - 1))) add("measurement_not_allowed", `the report has a measurement at RIM index ${block - 1} that the policy does not list`);
  res.measurements_unchecked = listed.filter((k) => policy.measurements[k] === NVIDIA_ANY).map(Number).sort((a, b) => a - b);
  for (const k of listed) {
    const values = policy.measurements[k]!;
    const got = rep.measurements.get(Number(k) + 1);
    if (!got) add("measurement_not_allowed", `the report has no measurement at RIM index ${k}`);
    else if (values !== NVIDIA_ANY && !values.includes(got.toString("hex"))) add("measurement_not_allowed", `measurement at RIM index ${k} is ${got.toString("hex")}, not in the issuer's list`);
  }
  return done();
}
