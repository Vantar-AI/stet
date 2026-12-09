// Attested inference adapter contrast/1 (since 0.15): the attestation document of a Contrast coordinator.
// Format and rules: INFERENCE.md, Adapter contrast/1. SECURITY CODE (rope 1): its output feeds certificate signing.
//
// Contrast runs confidential containers. Its coordinator is a measured SEV-SNP VM: it holds a manifest (the allowed
// workload policies and the reference values of the worker VMs) and attests the workers against it. Any Contrast-based
// deployment can emit this document; an inference provider is only one user (for example Privatemode, see
// INFERENCE.md). This file implements the documented data format only: no code is taken from Contrast (BUSL-1.1).
//
// The SEV-SNP report comes as a go-sev-guest `sevsnp.Attestation` protobuf. The field numbers and the rebuild of the
// raw 1184-byte report are ported from go-sev-guest (Copyright 2022 Google LLC, Apache-2.0,
// https://github.com/google/go-sev-guest: proto/sevsnp.proto, abi/abi.go ReportToAbiBytes, ParseSignerInfo,
// FmsToCpuid1Eax, FmsFromCpuid1Eax). The rebuilt report goes through the unchanged tee.ts checks.
//
// Pure: no network, no clock, no keys. It never decides trust; inference.ts checks what it returns.
import { createHash } from "node:crypto";
import type { InferenceAdapter, ParsedInference } from "./inference";
import { parseStrictJson } from "./strict-json";
import { SNP_REPORT_LEN } from "./tee";

export const CONTRAST_ADAPTER_ID = "contrast/1";
/** The largest document contrast/1 takes (decoded bytes). A real coordinator document with 8 policies is about 2 MB. */
export const CONTRAST_MAX_DOCUMENT_BYTES = 4 * 1024 * 1024;
/** The only attestation type this adapter reads: SEV-SNP (the value a Contrast coordinator on SEV-SNP sends). */
export const CONTRAST_SNP_ATTESTATION_TYPE = [1, 3, 9901, 2, 1] as const;

const TOP_KEYS = ["version", "raw_attestation_doc", "attestation_type", "manifests", "policies", "root_ca", "mesh_ca"];
const HEX64 = /^[0-9a-f]{64}$/;
const MAX_MODELS = 64; // the core's cap (inference.ts)
const MAX_POLICIES = 256;
const MAX_RAW_ATTESTATION_BYTES = 64 * 1024;
const MAX_CA_BYTES = 16 * 1024;
const MAX_CERT_DER_BYTES = 12 * 1024; // PEM of it stays under the core's 16384 characters
const MAX_EXTRAS = 16;

const sha256 = (b: Buffer): Buffer => createHash("sha256").update(b).digest();
const utf8 = (b: Buffer, what: string): string => {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(b);
  } catch {
    throw new Error(`${what} is not valid UTF-8`);
  }
};
const isCanonicalBase64 = (s: unknown): s is string => typeof s === "string" && s.length > 0 && Buffer.from(s, "base64").toString("base64") === s;
const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

// ---------- strict protobuf reader ----------

type FieldKind = "u32" | "u64" | "bytes" | "repeated";
type FieldValue = bigint | Buffer | Buffer[];

/** One varint: at most 10 bytes, at most 64 bits, minimal (no over-long form). */
function readVarint(buf: Buffer, pos: number, what: string): [bigint, number] {
  let value = 0n;
  for (let i = 0; i < 10; i++) {
    if (pos >= buf.length) throw new Error(`${what}: truncated varint`);
    const c = buf[pos++]!;
    value |= BigInt(c & 0x7f) << BigInt(7 * i);
    if (c < 0x80) {
      if (i > 0 && c === 0) throw new Error(`${what}: over-long varint`);
      if (i === 9 && c > 1) throw new Error(`${what}: varint over 64 bits`);
      return [value, pos];
    }
  }
  throw new Error(`${what}: varint longer than 10 bytes`);
}

/**
 * Read one protobuf message strictly: only the fields in `spec`, varint (wire type 0) and length-delimited (wire
 * type 2) only, each field at most once unless "repeated", lengths inside the buffer. Absent fields are left out.
 */
function readMessage(buf: Buffer, spec: Record<number, FieldKind>, what: string): Map<number, FieldValue> {
  const out = new Map<number, FieldValue>();
  let pos = 0;
  while (pos < buf.length) {
    const [key, p1] = readVarint(buf, pos, what);
    pos = p1;
    const field = Number(key >> 3n);
    const wire = Number(key & 7n);
    if (key >> 3n > 0x1fffffffn || field === 0) throw new Error(`${what}: bad field number`);
    const kind = spec[field];
    if (kind === undefined) throw new Error(`${what}: unknown field ${field}`);
    if (wire !== 0 && wire !== 2) throw new Error(`${what}: field ${field} has wire type ${wire} (only varint and length-delimited are read)`);
    const wantWire = kind === "u32" || kind === "u64" ? 0 : 2;
    if (wire !== wantWire) throw new Error(`${what}: field ${field} has wire type ${wire}, expected ${wantWire}`);
    if (kind !== "repeated" && out.has(field)) throw new Error(`${what}: field ${field} appears twice`);
    if (wire === 0) {
      const [v, p2] = readVarint(buf, pos, what);
      pos = p2;
      if (kind === "u32" && v > 0xffffffffn) throw new Error(`${what}: field ${field} is larger than 32 bits`);
      out.set(field, v);
    } else {
      const [len, p2] = readVarint(buf, pos, what);
      pos = p2;
      if (len > BigInt(buf.length - pos)) throw new Error(`${what}: field ${field} is longer than the message`);
      const v = buf.subarray(pos, pos + Number(len));
      pos += Number(len);
      if (kind === "repeated") {
        const list = (out.get(field) as Buffer[] | undefined) ?? [];
        list.push(v);
        out.set(field, list);
      } else out.set(field, v);
    }
  }
  return out;
}

// ---------- go-sev-guest Report -> raw SEV-SNP report (ABI) ----------

// sevsnp.Report field numbers (go-sev-guest proto/sevsnp.proto) and their ABI place (abi.go ReportToAbiBytes).
const U32_AT: Record<number, number> = { 1: 0x00, 2: 0x04, 6: 0x30, 7: 0x34, 10: 0x48 }; // version, guest_svn, vmpl, signature_algo, signer_info
const U64_AT: Record<number, number> = { 3: 0x08, 8: 0x38, 9: 0x40, 18: 0x180, 20: 0x1e0, 27: 0x1f0, 30: 0x1f8, 31: 0x200 }; // policy, current_tcb, platform_info, reported_tcb, committed_tcb, launch_tcb, launch/current_mit_vector
const BYTE_AT: Record<number, number> = { 21: 0x1e8, 22: 0x1e9, 23: 0x1ea, 24: 0x1ec, 25: 0x1ed, 26: 0x1ee }; // current/committed build, minor, major
// bytes fields: [ABI offset, exact length] (family_id, image_id, report_data, measurement, host_data, id_key_digest,
// author_key_digest, report_id, report_id_ma, chip_id, signature). All are required: proto3 drops an empty field,
// and every one of them has a fixed length in the report.
const BYTES_AT: Record<number, [number, number]> = { 4: [0x10, 16], 5: [0x20, 16], 11: [0x50, 64], 12: [0x90, 48], 13: [0xc0, 32], 14: [0xe0, 48], 15: [0x110, 48], 16: [0x140, 32], 17: [0x160, 32], 19: [0x1a0, 64], 28: [0x2a0, 512] };
const REPORT_SPEC: Record<number, FieldKind> = Object.fromEntries([
  ...Object.keys(U32_AT).map((k) => [k, "u32"]),
  ...Object.keys(BYTE_AT).map((k) => [k, "u32"]),
  [29, "u32"], // cpuid1eax_fms
  ...Object.keys(U64_AT).map((k) => [k, "u64"]),
  ...Object.keys(BYTES_AT).map((k) => [k, "bytes"]),
]) as Record<number, FieldKind>;

// CPUID(1).EAX family/model/stepping (go-sev-guest abi.go).
function fmsFromCpuid1Eax(eax: number): [number, number, number] {
  const extendedFamily = (eax >>> 20) & 0xff;
  const extendedModel = (eax >>> 16) & 0xf;
  const familyId = (eax >>> 8) & 0xf;
  const modelId = (eax >>> 4) & 0xf;
  return [(extendedFamily + familyId) & 0xff, ((extendedModel << 4) | modelId) & 0xff, eax & 0xf];
}
function fmsToCpuid1Eax(family: number, model: number, stepping: number): number {
  let extendedFamily = 0;
  let familyId = family;
  if (family >= 0xf) {
    extendedFamily = family - 0xf;
    familyId = 0xf;
  }
  return ((extendedFamily << 20) | ((model >> 4) << 16) | (familyId << 8) | ((model & 0xf) << 4) | (stepping & 0xf)) >>> 0;
}

/** The raw 1184-byte SEV-SNP report from a go-sev-guest Report message. Reserved bytes stay zero (as in the ABI). */
export function snpReportFromProto(msg: Buffer): Buffer {
  const f = readMessage(msg, REPORT_SPEC, "report");
  const u = (n: number): bigint => (f.get(n) as bigint | undefined) ?? 0n;
  const out = Buffer.alloc(SNP_REPORT_LEN);
  for (const [n, at] of Object.entries(U32_AT)) out.writeUInt32LE(Number(u(Number(n))), at);
  for (const [n, at] of Object.entries(U64_AT)) out.writeBigUInt64LE(u(Number(n)), at);
  for (const [n, at] of Object.entries(BYTE_AT)) {
    const v = u(Number(n));
    if (v > 0xffn) throw new Error(`report: field ${n} must fit in a byte`);
    out[at] = Number(v);
  }
  for (const [n, [at, len]] of Object.entries(BYTES_AT)) {
    const v = f.get(Number(n)) as Buffer | undefined;
    if (!v || v.length !== len) throw new Error(`report: field ${n} must be ${len} bytes, got ${v?.length ?? 0}`);
    v.copy(out, at);
  }
  // signer_info: bits 5..31 must be zero, SIGNING_KEY values 2..6 are reserved (go-sev-guest ParseSignerInfo).
  const signer = Number(u(10));
  if (signer >>> 5 !== 0) throw new Error("report: reserved signer_info bits are set");
  const signingKey = (signer >>> 2) & 7;
  if (signingKey >= 2 && signingKey <= 6) throw new Error(`report: signing key ${signingKey} is reserved`);
  // CPUID family/model/stepping (0x188..0x18a) exists from report version 3; the value must be the canonical form.
  const version = Number(u(1));
  const cpuid = Number(u(29));
  if (version >= 3) {
    const [family, model, stepping] = fmsFromCpuid1Eax(cpuid);
    if (fmsToCpuid1Eax(family, model, stepping) !== cpuid) throw new Error("report: cpuid1eax_fms is not a canonical family/model/stepping value");
    out[0x188] = family;
    out[0x189] = model;
    out[0x18a] = stepping;
  } else if (cpuid !== 0) throw new Error("report: cpuid1eax_fms is set in a report before version 3");
  // ECDSA P-384: r and s fill the first 144 bytes of the 512-byte signature field; the rest must be zero.
  if (!out.subarray(0x2a0 + 144).equals(Buffer.alloc(SNP_REPORT_LEN - 0x2a0 - 144))) throw new Error("report: the signature field has bytes after r and s");
  return out;
}

const derToPem = (der: Buffer): string => `-----BEGIN CERTIFICATE-----\n${der.toString("base64").replace(/.{64}/g, "$&\n").replace(/\n?$/, "\n")}-----END CERTIFICATE-----\n`;

/**
 * The report and the VCEK chain from a go-sev-guest `sevsnp.Attestation`. Only VCEK reports: a VLEK certificate or
 * the deprecated firmware certificate is refused. `extras` (certificates or a CRL the host adds) are read strictly
 * and not used: tee.ts decides what is checked.
 */
export function readSnpAttestation(raw: Buffer): { report: Buffer; certs: string[] } {
  const a = readMessage(raw, { 1: "bytes", 2: "bytes", 3: "bytes" }, "attestation");
  const report = a.get(1) as Buffer | undefined;
  const chain = a.get(2) as Buffer | undefined;
  if (!report) throw new Error("attestation: no report");
  if (!chain) throw new Error("attestation: no certificate chain");
  const product = a.get(3) as Buffer | undefined;
  if (product) {
    // SevProduct {name, stepping (deprecated), machine_stepping (UInt32Value)}: read strictly, not used.
    const pr = readMessage(product, { 1: "u32", 2: "u32", 3: "bytes" }, "product");
    const ms = pr.get(3) as Buffer | undefined;
    if (ms) readMessage(ms, { 1: "u32" }, "product machine_stepping");
  }
  const c = readMessage(chain, { 1: "bytes", 2: "bytes", 3: "bytes", 4: "bytes", 6: "bytes", 7: "repeated" }, "certificate chain");
  if (c.has(6)) throw new Error("certificate chain: a VLEK certificate: only VCEK-signed reports are supported");
  if (c.has(4)) throw new Error("certificate chain: the deprecated firmware certificate is not read");
  const extras = (c.get(7) as Buffer[] | undefined) ?? [];
  if (extras.length > MAX_EXTRAS) throw new Error(`certificate chain: more than ${MAX_EXTRAS} extra entries`);
  for (const e of extras) {
    const m = readMessage(e, { 1: "bytes", 2: "bytes" }, "certificate chain extra");
    utf8((m.get(1) as Buffer | undefined) ?? Buffer.alloc(0), "certificate chain extra key");
  }
  const certs = [1, 2, 3].map((n, i) => {
    const der = c.get(n) as Buffer | undefined;
    const name = ["VCEK", "ASK", "ARK"][i];
    if (!der || der.length === 0) throw new Error(`certificate chain: no ${name} certificate`);
    if (der.length > MAX_CERT_DER_BYTES) throw new Error(`certificate chain: the ${name} certificate is larger than ${MAX_CERT_DER_BYTES} bytes`);
    return derToPem(der);
  });
  return { report: snpReportFromProto(report), certs };
}

// ---------- policies -> models ----------

// The policy text of a Contrast workload (a Kata agent policy): a fixed TOML wrapper around one Rego file, read by
// hand (no regular expression over the body: a regex engine can give up on a multi-MB string).
const POLICY_HEAD = "version = '0.1.0'\nalgorithm = 'sha256'\n\n[data]\n'policy.rego' = \"";
const POLICY_TAIL = '"\n';
const MAX_POLICY_BYTES = 1024 * 1024; // the largest real policy seen is about 360 KB
const IMAGE_PINNED = /@sha256:[0-9a-f]{64}$/;

/**
 * The Rego text of one policy, from the TOML wrapper. The body is a TOML basic string; only the escapes that mean the
 * same in JSON are read: \" \\ \b \f \n \r \t and \uXXXX outside the surrogates (not \U, \e, \/ or a surrogate).
 */
function policyRego(policy: Buffer, at: string): string {
  if (policy.length > MAX_POLICY_BYTES) throw new Error(`${at} is larger than ${MAX_POLICY_BYTES} bytes`);
  const text = utf8(policy, at);
  const wrong = `${at} is not the expected policy text (version 0.1.0, sha256, one policy.rego)`;
  if (!text.startsWith(POLICY_HEAD) || !text.endsWith(POLICY_TAIL) || text.length < POLICY_HEAD.length + POLICY_TAIL.length) throw new Error(wrong);
  const body = text.slice(POLICY_HEAD.length, text.length - POLICY_TAIL.length);
  for (let i = 0; i < body.length; i++) {
    const c = body.charCodeAt(i);
    if (c === 0x22 || c < 0x20 || c === 0x7f) throw new Error(wrong); // a raw quote ends the string early; raw control characters are not allowed
    if (c !== 0x5c) continue;
    const n = body[i + 1];
    if (n !== undefined && '"\\bfnrt'.includes(n)) i += 1;
    else if (n === "u" && /^[0-9a-fA-F]{4}$/.test(body.slice(i + 2, i + 6)) && !/^[dD][89a-fA-F]/.test(body.slice(i + 2, i + 6))) i += 5;
    else throw new Error(`${at}: policy.rego has an escape this adapter does not read`);
  }
  const rego = JSON.parse(`"${body}"`) as string;
  // Rego ends a line (and a comment) only at \n; JavaScript's multiline ^ also starts a line after \r, U+2028 and
  // U+2029. Allow only printable ASCII, \n and \t, so both read the same lines (the real policies use only these).
  if (!/^[\x20-\x7e\n\t]*$/.test(rego)) throw new Error(`${at}: policy.rego has a character other than printable ASCII, newline or tab`);
  return rego;
}

/**
 * The model hashes one policy pins: every container argument that is exactly 64 lowercase hex, in a container whose
 * image is pinned by digest, in `policy_data.containers`. `policy_data := {…}` must be defined once, at the end of
 * the Rego text, as strict JSON. (In a Privatemode policy these arguments are the dm-verity root hashes of the model
 * disks; the adapter cannot tell what a 64-hex argument means, so the issuer narrows with deployments[].models.)
 */
export function policyModels(policy: Buffer, at = "policy"): string[] {
  const rego = policyRego(policy, at);
  // Every line that assigns to policy_data or a ref of it counts, at any indent (Rego ignores indentation): also
  // policy_data.containers := …, policy_data[…] = …, policy_data.x if / contains / {. A rule body only reads it
  // (policy_data.x == y), which does not match.
  const defs = rego.match(/^[ \t]*(?:default[ \t]+)?policy_data(?:\.[A-Za-z_]\w*|\[[^\]\n]*\])*[ \t]*(?::=|=(?!=)|if\b|contains\b|\{)/gm) ?? [];
  if (defs.length !== 1) throw new Error(`${at}: policy_data must be defined exactly once (found ${defs.length})`);
  const m = /^policy_data := \{/m.exec(rego);
  if (!m) throw new Error(`${at}: policy_data must be defined as "policy_data := {" at the start of a line`);
  // The line count above does not know Rego raw strings: a raw string (backticks) before the definition could hide a
  // "policy_data :=" line from Rego while this reader takes it. Real policies have none; refuse them.
  if (rego.slice(0, m.index).includes("`")) throw new Error(`${at}: a raw string (backtick) before policy_data is not read`);
  let data: unknown;
  try {
    data = parseStrictJson(rego.slice(m.index + "policy_data := ".length));
  } catch (e) {
    throw new Error(`${at}: policy_data is not one strict JSON object at the end of the policy: ${(e as Error).message}`);
  }
  if (!isObject(data) || !Array.isArray(data.containers)) throw new Error(`${at}: policy_data.containers must be a list`);
  const out: string[] = [];
  for (const [i, c] of data.containers.entries()) {
    if (!isObject(c) || typeof c.image !== "string") throw new Error(`${at}: policy_data.containers[${i}] must have an image`);
    const oci = c.OCI;
    const proc = isObject(oci) ? oci.Process : undefined;
    const args = isObject(proc) ? proc.Args : undefined;
    if (!Array.isArray(args) || !args.every((x) => typeof x === "string")) throw new Error(`${at}: policy_data.containers[${i}].OCI.Process.Args must be a list of strings`);
    if (!IMAGE_PINNED.test(c.image)) continue; // an image not pinned by digest proves nothing about its arguments
    for (const x of args as string[]) if (HEX64.test(x)) out.push(x);
  }
  return out;
}

// ---------- the document ----------

/** The parts of a coordinator document, checked. Exported for tests and the fetch path. */
export interface ContrastDocument {
  version: string;
  report: Buffer;
  certs: string[];
  manifest: Buffer;
  policies: Buffer[];
  rootCa: Buffer;
  meshCa: Buffer;
}

function readDocument(doc: Buffer): ContrastDocument {
  if (doc.length > CONTRAST_MAX_DOCUMENT_BYTES) throw new Error(`the document is ${doc.length} bytes: ${CONTRAST_ADAPTER_ID} takes at most ${CONTRAST_MAX_DOCUMENT_BYTES}`);
  let x: unknown;
  try {
    x = parseStrictJson(utf8(doc, "the document"));
  } catch (e) {
    throw new Error(`not a JSON document: ${(e as Error).message}`);
  }
  if (!isObject(x)) throw new Error("the document must be a JSON object");
  const p: string[] = [];
  for (const k of Object.keys(x)) if (!TOP_KEYS.includes(k)) p.push(`unknown field ${k}`);
  for (const k of TOP_KEYS) if (!(k in x)) p.push(`missing field ${k}`);
  if (typeof x.version !== "string" || !/^v\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[0-9A-Za-z.-]{1,64})?$/.test(x.version)) p.push("version must be a version like v1.27.0");
  const type = x.attestation_type;
  if (!Array.isArray(type) || type.length !== CONTRAST_SNP_ATTESTATION_TYPE.length || !CONTRAST_SNP_ATTESTATION_TYPE.every((v, i) => type[i] === v)) p.push(`attestation_type must be ${JSON.stringify(CONTRAST_SNP_ATTESTATION_TYPE)} (SEV-SNP): other types are not read`);
  if (!isCanonicalBase64(x.raw_attestation_doc) || x.raw_attestation_doc.length > Math.ceil(MAX_RAW_ATTESTATION_BYTES / 3) * 4) p.push(`raw_attestation_doc must be canonical base64 of at most ${MAX_RAW_ATTESTATION_BYTES} bytes`);
  if (!Array.isArray(x.manifests) || x.manifests.length === 0) p.push("manifests must be a list with one manifest");
  // A coordinator that was given a new manifest sends the whole history. Its report data then chains the transitions;
  // this adapter reads only the first-manifest form (previous transition = 32 zero bytes) and refuses a history.
  else if (x.manifests.length > 1) p.push(`manifests has ${x.manifests.length} entries: ${CONTRAST_ADAPTER_ID} reads a coordinator with exactly one manifest (no manifest history)`);
  else if (!isCanonicalBase64(x.manifests[0])) p.push("manifests[0] must be canonical base64");
  if (!Array.isArray(x.policies) || x.policies.length === 0 || x.policies.length > MAX_POLICIES || !x.policies.every(isCanonicalBase64)) p.push(`policies must be a list of 1 to ${MAX_POLICIES} canonical base64 strings`);
  for (const k of ["root_ca", "mesh_ca"] as const) {
    const v = x[k];
    if (!isCanonicalBase64(v) || v.length > Math.ceil(MAX_CA_BYTES / 3) * 4) p.push(`${k} must be canonical base64 of at most ${MAX_CA_BYTES} bytes`);
    else if (!Buffer.from(v, "base64").toString("latin1").startsWith("-----BEGIN CERTIFICATE-----\n")) p.push(`${k} must be a PEM certificate`);
  }
  if (p.length) throw new Error(`${CONTRAST_ADAPTER_ID}: ${p.join("; ")}`);
  const { report, certs } = readSnpAttestation(Buffer.from(x.raw_attestation_doc as string, "base64"));
  return {
    version: x.version as string,
    report,
    certs,
    manifest: Buffer.from((x.manifests as string[])[0]!, "base64"),
    policies: (x.policies as string[]).map((s) => Buffer.from(s, "base64")),
    rootCa: Buffer.from(x.root_ca as string, "base64"),
    meshCa: Buffer.from(x.mesh_ca as string, "base64"),
  };
}

/** The policy hashes a manifest lists (manifest.Policies keys), strictly. Other manifest fields are not read. */
function manifestPolicyHashes(manifest: Buffer): Set<string> {
  let m: unknown;
  try {
    m = parseStrictJson(utf8(manifest, "the manifest"));
  } catch (e) {
    throw new Error(`the manifest is not strict JSON: ${(e as Error).message}`);
  }
  if (!isObject(m)) throw new Error("the manifest must be a JSON object");
  // The coordinator reads the manifest with Go encoding/json, which matches keys without regard to case: a
  // "policies" next to "Policies" could be read differently there than here. Refuse it.
  // Go folds keys with Unicode simple folding ("Policieſ" matches Policies there): refuse any non-ASCII key, so the
  // ASCII check below is complete.
  for (const k of Object.keys(m)) if (!/^[\x20-\x7e]*$/.test(k)) throw new Error(`the manifest has a key with non-ASCII characters: ${JSON.stringify(k.slice(0, 80))}`);
  for (const k of Object.keys(m)) if (k !== "Policies" && k.toLowerCase() === "policies") throw new Error(`the manifest has a key ${JSON.stringify(k)} next to Policies`);
  const pol = m.Policies;
  if (!isObject(pol) || Object.keys(pol).length === 0) throw new Error("manifest.Policies must be a non-empty object");
  if (Object.keys(pol).length > MAX_POLICIES) throw new Error(`manifest.Policies lists more than ${MAX_POLICIES} policies`);
  for (const k of Object.keys(pol)) if (!HEX64.test(k)) throw new Error(`manifest.Policies key ${JSON.stringify(k.slice(0, 80))} is not 64 lowercase hex`);
  return new Set(Object.keys(pol));
}

/**
 * The report data a coordinator with this state writes for a 32-byte nonce (one manifest, no history):
 * transition = sha256(sha256(manifest) || 32 zero bytes);
 * report_data = sha256(nonce || transition || sha256(root_ca) || sha256(mesh_ca)) || 32 zero bytes.
 */
export function contrastReportData(nonce32: Buffer, manifest: Buffer, rootCa: Buffer, meshCa: Buffer): Buffer {
  if (!Buffer.isBuffer(nonce32) || nonce32.length !== 32) throw new Error("the nonce must be 32 bytes");
  const transition = sha256(Buffer.concat([sha256(manifest), Buffer.alloc(32)]));
  return Buffer.concat([sha256(Buffer.concat([nonce32, transition, sha256(rootCa), sha256(meshCa)])), Buffer.alloc(32)]);
}

/** Parse a coordinator document (contrast/1). Throws with the reason on anything it does not read. */
export function parseContrast(doc: Buffer): ParsedInference {
  const d = readDocument(doc);
  const listed = manifestPolicyHashes(d.manifest);
  const seen = new Set<string>();
  const models = new Set<string>();
  for (const [i, pol] of d.policies.entries()) {
    const h = sha256(pol).toString("hex");
    if (!listed.has(h)) throw new Error(`policies[${i}] (sha256 ${h}) is not listed in manifest.Policies`);
    if (seen.has(h)) throw new Error(`policies[${i}] (sha256 ${h}) is sent twice`);
    seen.add(h);
    for (const m of policyModels(pol, `policies[${i}]`)) models.add(m);
  }
  const missing = [...listed].filter((h) => !seen.has(h));
  if (missing.length) throw new Error(`manifest.Policies lists ${missing.length} polic${missing.length === 1 ? "y" : "ies"} the document does not send: ${missing.join(", ")}`);
  if (models.size === 0) throw new Error("the policies pin no model (no 64-hex argument of a digest-pinned container)");
  if (models.size > MAX_MODELS) throw new Error(`the policies pin ${models.size} models: at most ${MAX_MODELS}`);
  const manifest = Buffer.from(d.manifest);
  const rootCa = Buffer.from(d.rootCa);
  const meshCa = Buffer.from(d.meshCa);
  return {
    platform: "sev-snp",
    report: d.report,
    certs: d.certs,
    expectedReportData: (nonce32: Buffer) => contrastReportData(nonce32, manifest, rootCa, meshCa),
    deployment_sha256: sha256(manifest).toString("hex"),
    models: [...models].sort(),
  };
}

export const contrastAdapter: InferenceAdapter = Object.freeze({
  id: CONTRAST_ADAPTER_ID,
  maxDocumentBytes: CONTRAST_MAX_DOCUMENT_BYTES,
  parse: parseContrast,
});
