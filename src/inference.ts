// Attested inference (since 0.15): evidence that the agent's model runs at an inference provider inside a
// hardware-attested confidential deployment, bound to the agent's receipt key and build. Format: INFERENCE.md,
// limits: AGENT-CERT.md, Attested inference.
// SECURITY CODE (rope 1): the issuer sets `inference` in a certificate only when verifyInference passes.
//
// Neutral core: no provider names and no provider types here. A provider either emits the generic
// `stet-inference-evidence` document (adapter "generic/1", below) or has a thin adapter that only parses its own
// document. Hardware verification stays in tee.ts against the pinned vendor roots. No network in this file.
import { command, failure, say, shellFlag } from "./show";
import { manifestProblems, type BuildManifest } from "./build";
import { canonical, keyFingerprint, sha } from "./keys";
import { isPinnedArk } from "./tee-roots";
import { parseStrictJson } from "./strict-json";
import { CONTRAST_ADAPTER_ID, contrastAdapter } from "./inference-contrast";
import { attestPolicyProblems, evidenceDigest, nonceShapeProblems, TEE_PLATFORMS, VERIFIED_PLATFORMS, verifySevSnpReportData, type AttestNonce, type AttestProblem, type SnpPolicy, type TeePlatform } from "./tee";

// parseStrictJson lives in strict-json.ts (adapters use it without importing this file); re-exported here.
export { parseStrictJson };

/** At most this many `inference` entries in a request and in a certificate. */
export const MAX_INFERENCE = 4;
/** org:<domain>, lowercase. */
export const PROVIDER_RE = /^org:([a-z0-9-]+(?:\.[a-z0-9-]+)+)$/;
/** <name>/<major>, for example generic/1. */
export const ADAPTER_RE = /^[a-z0-9][a-z0-9-]{0,31}\/[1-9][0-9]{0,3}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX96 = /^[0-9a-f]{96}$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
/** A certificate PEM in a provider document: at most this many characters, at most this many certificates. */
export const MAX_CERT_PEM_CHARS = 16_384;
export const MAX_CERTS = 8;
/** The whole request at the issuer, when it carries inference attestations (all documents together, base64). */
export const MAX_REQUEST_BYTES = 16 * 1024 * 1024;

/** The provider's domain ("org:x.example" -> "x.example"). */
export const providerDomain = (provider: string): string => PROVIDER_RE.exec(provider)?.[1] ?? provider;

/** In the certificate (signed by the issuer), one per provider, only after the evidence verified. */
export interface InferencePart {
  provider: string; // org:<domain>
  adapter: string; // the adapter that parsed the provider's document, for example generic/1
  platform: TeePlatform; // only platforms Stet verifies (sev-snp)
  deployment_sha256: string; // the provider deployment the report proves, on the issuer's allowlist
  model_sha256: string; // the model the deployment proves, equal to the build's model.revision
  verified_on: string; // YYYY-MM-DD
  evidence_sha256: string; // normal form of the hardware report (tee.ts evidenceDigest)
  root_sha256: string; // the vendor root key (SPKI DER sha256) the chain ends in
  nonce_sha256?: string; // sha256 of the 32 bytes of the issuer nonce in the binding, when there was one
  host_data?: string; // the report's HOST_DATA the issuer checked (the deployment's host_data), when the deployment has one
}

/** In the request (signed by the receipt key with the rest of it). */
export interface InferenceAttestation {
  provider: string; // org:<domain>
  adapter: string;
  evidence: string; // base64 of the provider's document as it came
  nonce?: AttestNonce; // the issuer's signed nonce (stet issuer attest-nonce), part of the binding
  evidence_sha256: string; // normal form of the hardware report inside the document (not of the document bytes)
}

/** What an adapter gets out of a provider's document. Pure: no network, no clock. */
export interface ParsedInference {
  platform: TeePlatform;
  report: Buffer; // the raw platform report (sev-snp: the 1184-byte attestation report)
  certs: string[]; // PEM, leaf first (sev-snp: VCEK, ASK, ARK)
  /** The 64-byte report data the report must carry when the provider was given `nonce32` (the inference binding). */
  expectedReportData(nonce32: Buffer): Buffer;
  deployment_sha256: string; // 64 hex: the deployment the report proves
  models: string[]; // 64 hex each: the model hashes the attested deployment proves
}

export interface InferenceAdapter {
  readonly id: string;
  /** The largest document (decoded bytes) this adapter takes. Per adapter: formats differ a lot in size. */
  readonly maxDocumentBytes: number;
  parse(doc: Buffer): ParsedInference;
}

/**
 * One deployment the issuer accepts, as a tuple: the report's launch measurement must be one of `measurements`, and
 * (when set) the build's model one of `models`. `report_data_from_measured_code: true` records the issuer's finding
 * that the measured code computes REPORT_DATA itself and takes only the 32-byte binding from the caller (INFERENCE.md).
 */
export interface InferenceDeployment {
  deployment_sha256: string;
  measurements: string[]; // 96 hex (sev-snp launch measurements)
  /**
   * 64 hex: the report's HOST_DATA (sev-snp bytes 0xC0..0xDF) must be exactly this. On confidential-container stacks
   * (Kata/CoCo, Contrast) the launch measurement covers only the pod VM image, the same for every pod; HOST_DATA (the
   * hash of the pod's policy) identifies the workload. Required for contrast/1, optional otherwise (INFERENCE.md).
   */
  host_data?: string;
  models?: string[]; // 64 hex
  report_data_from_measured_code: true;
}

/** A sev-snp platform policy without measurements (they belong to each deployment). requires_nonce defaults to true. */
export type InferenceSnpPolicy = Omit<SnpPolicy, "measurements">;

export interface InferenceProviderPolicy {
  adapter: string;
  deployments: InferenceDeployment[];
  platforms: { "sev-snp"?: InferenceSnpPolicy };
}

/** The issuer's inference policy (stet issuer issue|renew --inference-policy). Fail closed. */
export interface InferencePolicy {
  v: 1;
  type: "stet-inference-policy";
  providers: Record<string, InferenceProviderPolicy>;
}

export type InferenceProblem =
  | AttestProblem
  | "inference_binding_mismatch" // the report data does not carry the inference binding of this agent and provider
  | "deployment_not_allowed" // the deployment is not on the issuer's allowlist for this provider
  | "host_data_mismatch" // the report's HOST_DATA is not the deployment's host_data (another workload on the same VM image)
  | "model_not_in_deployment" // the build's model is not one the attested deployment proves
  | "model_not_in_build" // the build manifest is missing, not the request's build, or its model.revision is no sha256
  | "unknown_adapter" // no adapter with this id, or not the adapter the policy names for the provider
  | "provider_not_in_policy"
  | "too_many_inference";

export interface InferenceResult {
  ok: boolean;
  provider: string;
  platform?: string;
  deployment_sha256?: string;
  model_sha256?: string;
  measurement?: string;
  root_sha256?: string;
  host_data?: string; // the deployment's host_data, checked against the report's HOST_DATA (only when it passed)
  problems: { problem: InferenceProblem; detail: string }[];
}

/**
 * The 32-byte inference binding: sha256 of canonical JSON {type: "stet-inference-binding", v: 1, build_sha256,
 * receipt_key_sha256, provider, nonce?}. The operator gives it to the provider as the attestation nonce.
 */
export function inferenceBinding(receiptKeyPem: string, buildSha256: string, provider: string, nonce?: string): Buffer {
  if (!HEX64.test(buildSha256)) throw new Error("the build sha256 must be 64 hex characters");
  if (!PROVIDER_RE.test(provider)) throw new Error("the provider must be org:<domain>, lowercase");
  if (nonce !== undefined && !HEX64.test(nonce)) throw new Error("the nonce must be 64 hex characters");
  return Buffer.from(sha(canonical({ type: "stet-inference-binding", v: 1, build_sha256: buildSha256, receipt_key_sha256: keyFingerprint(receiptKeyPem), provider, ...(nonce !== undefined ? { nonce } : {}) })), "hex");
}

/**
 * The model hash a build binds: model.revision "sha256:<64 hex>", as 64 lowercase hex. Only with the prefix: a plain
 * 64-hex revision can be a SHA-256 git commit, not a model digest. Any other revision binds nothing.
 */
export function buildModelSha256(build: BuildManifest | undefined): string | undefined {
  const r = build?.model?.revision;
  if (typeof r !== "string") return undefined;
  return /^sha256:([0-9a-f]{64})$/.exec(r)?.[1];
}

/** Why a build binds no model, for model_not_in_build. */
function modelNotBoundWhy(build: BuildManifest): string {
  const r = build.model?.revision;
  if (typeof r === "string" && /^[0-9a-f]{64}$/.test(r)) return `agent.build model.revision is plain hex: it could be a git commit. Write it as sha256:${r} if it is the model digest`;
  return "agent.build model.revision must be a model digest sha256:<64 hex> to bind attested inference";
}

// ---------- generic/1: the provider-neutral document ----------

export const GENERIC_ADAPTER_ID = "generic/1";
const MAX_MODELS = 64;

/** report_data for generic/1: sha256(canonical {type, v, nonce, deployment_sha256, models sorted}) || 32 zero bytes. */
export function genericReportData(nonce32: Buffer, deployment_sha256: string, models: string[]): Buffer {
  if (!Buffer.isBuffer(nonce32) || nonce32.length !== 32) throw new Error("the nonce must be 32 bytes");
  const digest = sha(canonical({ type: "stet-inference-report-data", v: 1, nonce: nonce32.toString("hex"), deployment_sha256, models: [...models].sort() }));
  return Buffer.concat([Buffer.from(digest, "hex"), Buffer.alloc(32)]);
}

/** A stet-inference-evidence v1 document (for providers and tests). The report must already carry genericReportData. */
export function makeGenericEvidence(d: { platform: TeePlatform; report: Buffer; certs: string[]; deployment_sha256: string; models: string[] }): Buffer {
  return Buffer.from(JSON.stringify({ v: 1, type: "stet-inference-evidence", platform: d.platform, report: d.report.toString("base64"), certs: d.certs, deployment_sha256: d.deployment_sha256, models: d.models }));
}

const isCanonicalBase64 = (s: unknown): s is string => typeof s === "string" && s.length > 0 && Buffer.from(s, "base64").toString("base64") === s;

/** Shape problems of a model hash list (adapter output and the generic document). */
function modelListProblems(models: unknown, where: string): string[] {
  if (!Array.isArray(models) || models.length < 1 || models.length > MAX_MODELS) return [`${where} must be a list of 1 to ${MAX_MODELS} model hashes`];
  if (!models.every((m) => typeof m === "string" && HEX64.test(m))) return [`${where} must be 64 lowercase hex each`];
  if (new Set(models).size !== models.length) return [`${where} lists a model twice`];
  return [];
}

const genericAdapter: InferenceAdapter = Object.freeze({
  id: GENERIC_ADAPTER_ID,
  maxDocumentBytes: 64 * 1024,
  parse(doc: Buffer): ParsedInference {
    if (doc.length > 64 * 1024) throw new Error(`the document is ${doc.length} bytes: generic/1 takes at most 65536`);
    let x: Record<string, unknown>;
    try {
      x = parseStrictJson(doc.toString("utf8")) as Record<string, unknown>;
    } catch (e) {
      throw new Error(`not a JSON document: ${(e as Error).message}`);
    }
    if (!x || typeof x !== "object" || Array.isArray(x)) throw new Error("the document must be a JSON object");
    const p: string[] = [];
    for (const k of Object.keys(x)) if (!["v", "type", "platform", "report", "certs", "deployment_sha256", "models"].includes(k)) p.push(`unknown field ${k}`);
    if (x.v !== 1 || x.type !== "stet-inference-evidence") p.push("not a stet-inference-evidence v1");
    if (!TEE_PLATFORMS.includes(x.platform as TeePlatform)) p.push(`platform must be one of ${TEE_PLATFORMS.join(", ")}`);
    if (!isCanonicalBase64(x.report)) p.push("report must be canonical base64");
    if (!Array.isArray(x.certs) || !x.certs.every((c) => typeof c === "string")) p.push("certs must be a list of PEM strings");
    if (typeof x.deployment_sha256 !== "string" || !HEX64.test(x.deployment_sha256)) p.push("deployment_sha256 must be 64 lowercase hex");
    p.push(...modelListProblems(x.models, "models"));
    if (p.length) throw new Error(`stet-inference-evidence: ${p.join("; ")}`);
    const deployment = x.deployment_sha256 as string;
    const models = [...(x.models as string[])];
    return {
      platform: x.platform as TeePlatform,
      report: Buffer.from(x.report as string, "base64"),
      certs: [...(x.certs as string[])],
      expectedReportData: (nonce32: Buffer) => genericReportData(nonce32, deployment, models),
      deployment_sha256: deployment,
      models,
    };
  },
});

/** The adapters this Stet version knows. Frozen: an adapter is code, added by a release, never at run time. */
export const INFERENCE_ADAPTERS: Readonly<Record<string, InferenceAdapter>> = Object.freeze(Object.assign(Object.create(null) as Record<string, InferenceAdapter>, { [GENERIC_ADAPTER_ID]: genericAdapter, [CONTRAST_ADAPTER_ID]: contrastAdapter }));

/** The adapter for an id, or undefined. Own keys only. */
export function inferenceAdapter(id: string, adapters: Readonly<Record<string, InferenceAdapter>> = INFERENCE_ADAPTERS): InferenceAdapter | undefined {
  return typeof id === "string" && Object.prototype.hasOwnProperty.call(adapters, id) ? adapters[id] : undefined;
}

/** Check what an adapter returned before the core uses it (an adapter bug must not widen trust). */
function parsedProblems(p: ParsedInference): string[] {
  const out: string[] = [];
  if (!p || typeof p !== "object") return ["the adapter returned nothing"];
  if (!TEE_PLATFORMS.includes(p.platform)) out.push(`platform must be one of ${TEE_PLATFORMS.join(", ")}`);
  if (!Buffer.isBuffer(p.report) || p.report.length === 0) out.push("report must be bytes");
  if (!Array.isArray(p.certs) || !p.certs.every((c) => typeof c === "string")) out.push("certs must be a list of PEM strings");
  else if (p.certs.length > MAX_CERTS || p.certs.some((c) => c.length > MAX_CERT_PEM_CHARS)) out.push(`certs: at most ${MAX_CERTS} certificates of at most ${MAX_CERT_PEM_CHARS} characters each`);
  if (typeof p.expectedReportData !== "function") out.push("expectedReportData must be a function");
  if (typeof p.deployment_sha256 !== "string" || !HEX64.test(p.deployment_sha256)) out.push("deployment_sha256 must be 64 lowercase hex");
  out.push(...modelListProblems(p.models, "models"));
  return out;
}

// ---------- policy ----------

const PROVIDER_KEYS = ["adapter", "deployments", "platforms"];
const DEPLOYMENT_KEYS = ["deployment_sha256", "measurements", "models", "host_data", "report_data_from_measured_code"];
/** Adapters whose deployments must name host_data: their launch measurement does not identify the workload. */
const HOST_DATA_REQUIRED = ["contrast/1"];
const DUMMY_MEASUREMENT = "0".repeat(96);

/** The sev-snp policy for one deployment: the provider's platform settings, the deployment's measurements, requires_nonce default true. */
export function effectiveSnpPolicy(platform: InferenceSnpPolicy, d: Pick<InferenceDeployment, "measurements">): SnpPolicy {
  return { ...platform, requires_nonce: platform.requires_nonce !== false, measurements: d.measurements };
}

/**
 * Strict check of a stet-inference-policy (schema/inference-policy.v1.schema.json). Empty list = valid. Each platform
 * entry is checked as a stet-attest-policy sev-snp entry (without measurements, which belong to each deployment): it
 * can only narrow the pinned roots. With an extra root (--trust-extra-root), every provider must name ark_sha256.
 */
export function inferencePolicyProblems(p: unknown, extraRoots: readonly string[] = []): string[] {
  const x = p as Record<string, unknown> | null;
  if (!x || typeof x !== "object" || Array.isArray(x)) return ["the policy must be a JSON object"];
  const out: string[] = [];
  for (const k of Object.keys(x)) if (!["v", "type", "providers"].includes(k)) out.push(`unknown field ${k}`);
  if (x.v !== 1 || x.type !== "stet-inference-policy") out.push("not a stet-inference-policy v1");
  const providers = x.providers as Record<string, unknown> | null;
  if (!providers || typeof providers !== "object" || Array.isArray(providers) || Object.keys(providers).length === 0) return [...out, "providers must be a non-empty object keyed by org:<domain>"];
  for (const [name, raw] of Object.entries(providers)) {
    if (!PROVIDER_RE.test(name)) out.push(`provider ${JSON.stringify(name)} must be org:<domain>, lowercase`);
    const e = raw as Record<string, unknown> | null;
    if (!e || typeof e !== "object" || Array.isArray(e)) {
      out.push(`providers.${name} must be an object`);
      continue;
    }
    for (const k of Object.keys(e)) if (!PROVIDER_KEYS.includes(k)) out.push(`unknown field providers.${name}.${k}`);
    if (typeof e.adapter !== "string" || !ADAPTER_RE.test(e.adapter)) out.push(`providers.${name}.adapter must be an adapter id like generic/1`);
    const d = e.deployments;
    if (!Array.isArray(d) || d.length === 0) out.push(`providers.${name}.deployments must be a non-empty list of {deployment_sha256, measurements, models?, report_data_from_measured_code: true}`);
    else {
      const seen = new Set<string>();
      for (const [i, raw2] of d.entries()) {
        const at = `providers.${name}.deployments[${i}]`;
        const de = raw2 as Record<string, unknown> | null;
        if (!de || typeof de !== "object" || Array.isArray(de)) {
          out.push(`${at} must be an object`);
          continue;
        }
        for (const k of Object.keys(de)) if (!DEPLOYMENT_KEYS.includes(k)) out.push(`unknown field ${at}.${k}`);
        if (typeof de.deployment_sha256 !== "string" || !HEX64.test(de.deployment_sha256)) out.push(`${at}.deployment_sha256 must be 64 lowercase hex characters`);
        else if (seen.has(de.deployment_sha256)) out.push(`${at}: deployment ${de.deployment_sha256} is listed twice`);
        else seen.add(de.deployment_sha256);
        if (!Array.isArray(de.measurements) || de.measurements.length === 0 || !de.measurements.every((m) => typeof m === "string" && HEX96.test(m))) out.push(`${at}.measurements must be a non-empty list of 96 lowercase hex characters`);
        if (de.models !== undefined) out.push(...modelListProblems(de.models, `${at}.models`));
        // contrast/1 takes its models from container arguments in the policies (INFERENCE.md, Adapter contrast/1): the
        // issuer must name the models it checked for the deployment.
        else if (e.adapter === "contrast/1") out.push(`${at}.models is required for adapter contrast/1: list the model hashes you checked in the deployment's policies`);
        if (de.host_data !== undefined && (typeof de.host_data !== "string" || !HEX64.test(de.host_data))) out.push(`${at}.host_data must be 64 lowercase hex characters`);
        else if (de.host_data === undefined && typeof e.adapter === "string" && HOST_DATA_REQUIRED.includes(e.adapter)) out.push(`${at}.host_data is required for adapter ${e.adapter}: the launch measurement only proves the pod VM image; host_data (the coordinator's policy hash) proves which workload made the report`);
        // The issuer's finding that the measured code fills REPORT_DATA itself (INFERENCE.md, Report data rule).
        if (de.report_data_from_measured_code !== true) out.push(`${at}.report_data_from_measured_code must be true: list a deployment only after checking that its measured code computes REPORT_DATA itself and takes only the 32-byte binding from the caller`);
      }
    }
    const pl = e.platforms as Record<string, unknown> | null;
    if (!pl || typeof pl !== "object" || Array.isArray(pl) || Object.keys(pl).length === 0) {
      out.push(`providers.${name}.platforms must be a non-empty object`);
      continue;
    }
    for (const [plat, sp] of Object.entries(pl)) {
      if (plat !== "sev-snp") {
        out.push(TEE_PLATFORMS.includes(plat as TeePlatform) ? `providers.${name}.platforms.${plat}: this Stet version does not verify ${plat}` : `unknown field providers.${name}.platforms.${plat}`);
        continue;
      }
      const spo = sp as Record<string, unknown> | null;
      if (!spo || typeof spo !== "object" || Array.isArray(spo)) {
        out.push(`providers.${name}.platforms.sev-snp must be an object`);
        continue;
      }
      if (spo.measurements !== undefined) out.push(`providers.${name}.platforms.sev-snp.measurements: measurements belong to each deployment (deployments[].measurements)`);
      if (extraRoots.length && spo.ark_sha256 === undefined) out.push(`providers.${name}.platforms.sev-snp.ark_sha256 is required with --trust-extra-root: without it the extra root would count for this provider too`);
      // Shape check of the platform settings with a stand-in measurement and the inference default requires_nonce: true.
      const { measurements: _m, ...rest } = spo;
      const eff = effectiveSnpPolicy(rest as InferenceSnpPolicy, { measurements: [DUMMY_MEASUREMENT] });
      out.push(...attestPolicyProblems({ v: 1, type: "stet-attest-policy", "sev-snp": eff }, extraRoots).map((m) => `providers.${name}.platforms.${m}`));
    }
  }
  return out;
}

/** Warnings for weak platform entries: no min_tcb, or requires_nonce: false (issue and renew print them). */
export function inferenceMinTcbWarnings(policy: InferencePolicy, file: string): string[] {
  const out: string[] = [];
  for (const [name, e] of Object.entries(policy.providers)) {
    const sp = e.platforms["sev-snp"];
    if (!sp) continue;
    if (!sp.min_tcb) out.push(`warning: ${file} has no min_tcb for ${name} sev-snp: any SEV-SNP firmware version passes, also one with known flaws. The log line records min_tcb: none.`);
    if (sp.requires_nonce === false) out.push(`warning: ${file} sets requires_nonce: false for ${name}: a provider report can be old (its age is not known). Leave it out (default true) unless you accept that.`);
  }
  return out;
}

/**
 * Warnings for deployments without host_data (issue and renew print them). contrast/1 requires it; for other adapters
 * it is optional, but on a confidential-container stack (Kata/CoCo) the launch measurement does not identify the
 * workload, so a deployment there without host_data accepts any pod on the same VM image (INFERENCE.md).
 */
export function inferenceHostDataWarnings(policy: InferencePolicy, file: string): string[] {
  const out: string[] = [];
  for (const [name, e] of Object.entries(policy.providers)) for (const d of e.deployments) if (d.host_data === undefined) out.push(`warning: ${file} has no host_data for ${name} deployment ${d.deployment_sha256}: the launch measurement alone is checked. On a confidential-container stack (Kata, CoCo) it covers only the pod VM image, so any pod on that image passes. Set host_data (the workload's policy hash) unless the measurement covers the whole workload.`);
  return out;
}

/**
 * The `stet issuer issue|renew` text for `inference`: the verifier label only for entries whose chain ends in a pinned
 * root; an entry on the --trust-extra-root key is named as such (verifiers do not label it).
 */
export function inferenceIssueText(parts: readonly InferencePart[]): string {
  const name = (e: InferencePart) => providerDomain(e.provider);
  const pinned = parts.filter((e) => isPinnedArk(e.root_sha256)).map(name);
  const extra = parts.filter((e) => !isPinnedArk(e.root_sha256)).map(name);
  return `${pinned.length ? `, attested inference (deployment listed for ${pinned.join(", ")})` : ""}${extra.length ? `, inference ${extra.join(", ")}: extra root, not labelled by verifiers` : ""}`;
}

// ---------- shapes ----------

/** Shape problems of one inference attestation in a request. */
export function inferenceAttestationShapeProblems(a: unknown): string[] {
  const x = a as Partial<InferenceAttestation> | null;
  if (!x || typeof x !== "object" || Array.isArray(x)) return ["inference attestation must be an object"];
  const p: string[] = [];
  for (const k of Object.keys(x)) if (!["provider", "adapter", "evidence", "nonce", "evidence_sha256"].includes(k)) p.push(`unknown field inference_attestations.${k}`);
  if (typeof x.provider !== "string" || !PROVIDER_RE.test(x.provider)) p.push("provider must be org:<domain>, lowercase");
  if (typeof x.adapter !== "string" || !ADAPTER_RE.test(x.adapter)) p.push("adapter must be an adapter id like generic/1");
  // Size first, before any base64 decoding (review #42 round 2, R2-3): the adapter's limit. An adapter this version
  // does not know gets the smallest limit (since contrast/1, 4 MiB, it is no longer the largest): it is refused anyway.
  const known = typeof x.adapter === "string" && Object.hasOwn(INFERENCE_ADAPTERS, x.adapter);
  const limit = known ? INFERENCE_ADAPTERS[x.adapter as string]!.maxDocumentBytes : Math.min(...Object.values(INFERENCE_ADAPTERS).map((d) => d.maxDocumentBytes));
  if (typeof x.evidence === "string" && x.evidence.length > Math.ceil(limit / 3) * 4) p.push(`evidence is larger than ${limit} bytes, the limit of ${known ? x.adapter : "an adapter this version does not know (the smallest limit)"}`);
  else if (!isCanonicalBase64(x.evidence)) p.push("evidence must be canonical base64");
  if (x.nonce !== undefined) p.push(...nonceShapeProblems(x.nonce));
  if (typeof x.evidence_sha256 !== "string" || !HEX64.test(x.evidence_sha256)) p.push("evidence_sha256 must be 64 hex characters");
  return p;
}

/** Shape problems of the list in a request: at most MAX_INFERENCE, one entry per provider. */
export function inferenceListProblems(list: unknown): { problem: "bad_evidence" | "too_many_inference"; detail: string }[] {
  if (!Array.isArray(list) || list.length === 0) return [{ problem: "bad_evidence", detail: "inference_attestations must be a non-empty list" }];
  if (list.length > MAX_INFERENCE) return [{ problem: "too_many_inference", detail: `${list.length} inference attestations: at most ${MAX_INFERENCE}` }];
  const providers = list.map((a) => (a as { provider?: unknown })?.provider);
  const dup = providers.find((v, i) => providers.indexOf(v) !== i);
  if (dup !== undefined) return [{ problem: "bad_evidence", detail: `provider ${String(dup)} is listed twice` }];
  const ev = list.map((a) => (a as { evidence_sha256?: unknown })?.evidence_sha256);
  if (ev.some((v, i) => ev.indexOf(v) !== i)) return [{ problem: "bad_evidence", detail: "the same report is listed twice" }];
  return [];
}

const PART_KEYS = ["provider", "adapter", "platform", "deployment_sha256", "model_sha256", "verified_on", "evidence_sha256", "root_sha256", "nonce_sha256", "host_data"];

/** Shape problems of `inference` in a certificate. */
export function inferenceShapeProblems(v: unknown): string[] {
  if (!Array.isArray(v) || v.length === 0) return ["inference must be a non-empty list"];
  const p: string[] = [];
  if (v.length > MAX_INFERENCE) p.push(`inference has ${v.length} entries: at most ${MAX_INFERENCE}`);
  for (const [i, e] of v.entries()) {
    const x = e as Partial<InferencePart> | null;
    const at = `inference[${i}]`;
    if (!x || typeof x !== "object" || Array.isArray(x)) {
      p.push(`${at} must be an object`);
      continue;
    }
    for (const k of Object.keys(x)) if (!PART_KEYS.includes(k)) p.push(`unknown field ${at}.${k}`);
    if (typeof x.provider !== "string" || !PROVIDER_RE.test(x.provider)) p.push(`${at}.provider must be org:<domain>`);
    if (typeof x.adapter !== "string" || !ADAPTER_RE.test(x.adapter)) p.push(`${at}.adapter must be an adapter id like generic/1`);
    if (!VERIFIED_PLATFORMS.includes(x.platform as TeePlatform)) p.push(`${at}.platform must be one Stet verifies: ${VERIFIED_PLATFORMS.join(", ")}`);
    for (const k of ["deployment_sha256", "model_sha256", "evidence_sha256", "root_sha256"] as const) if (typeof x[k] !== "string" || !HEX64.test(x[k] as string)) p.push(`${at}.${k} must be 64 hex characters`);
    if (x.nonce_sha256 !== undefined && (typeof x.nonce_sha256 !== "string" || !HEX64.test(x.nonce_sha256))) p.push(`${at}.nonce_sha256 must be 64 hex characters`);
    if (x.host_data !== undefined && (typeof x.host_data !== "string" || !HEX64.test(x.host_data))) p.push(`${at}.host_data must be 64 hex characters`);
    if (typeof x.verified_on !== "string" || !DATE.test(x.verified_on)) p.push(`${at}.verified_on must be YYYY-MM-DD`);
  }
  const providers = v.map((e) => (e as { provider?: unknown })?.provider);
  if (providers.some((x, i) => providers.indexOf(x) !== i)) p.push("inference lists a provider twice");
  return p;
}

// ---------- operator side ----------

/**
 * The inference attestation for a request: parse the provider's document with the adapter and check what can be
 * checked without the vendor chain (report data, model). Throws with the fix on a problem.
 */
export function makeInferenceAttestation(provider: string, adapterId: string, doc: Buffer, receiptKeyPem: string, build: BuildManifest, nonce?: AttestNonce): InferenceAttestation {
  if (!PROVIDER_RE.test(provider)) throw new Error("--provider must be org:<domain>, lowercase");
  const adapter = inferenceAdapter(adapterId);
  if (!adapter) throw new Error(`unknown_adapter: this Stet version has no adapter ${adapterId} (known: ${Object.keys(INFERENCE_ADAPTERS).join(", ")})`);
  if (nonce !== undefined) {
    const np = nonceShapeProblems(nonce);
    if (np.length) throw new Error(`the nonce file is not valid: ${np.join("; ")}`);
  }
  const mp = manifestProblems(build);
  if (mp.length) throw new Error(`the build manifest does not match its hashes: ${mp.join("; ")}`);
  if (doc.length > adapter.maxDocumentBytes) throw new Error(`the document is ${doc.length} bytes: ${adapterId} takes at most ${adapter.maxDocumentBytes}`);
  const parsed = adapter.parse(doc);
  const pp = parsedProblems(parsed);
  if (pp.length) throw new Error(`${adapterId}: ${pp.join("; ")}`);
  const binding = inferenceBinding(receiptKeyPem, build.sha256, provider, nonce?.nonce);
  const want = parsed.expectedReportData(binding);
  if (parsed.platform === "sev-snp" && (parsed.report.length !== 0x4a0 || !parsed.report.subarray(0x50, 0x90).equals(want))) throw failure(say`inference_binding_mismatch: the report does not carry the inference binding of this agent and provider: give the provider the nonce ${binding.toString("hex")} (${command(`stet agent attest-inference --binding ${shellFlag("provider", provider) ?? "--provider <provider>"}`)})`);
  const model = buildModelSha256(build);
  if (!model) throw new Error(`model_not_in_build: ${modelNotBoundWhy(build)}`);
  if (!parsed.models.includes(model)) throw new Error(`model_not_in_deployment: the attested deployment does not prove model ${model} (it proves ${parsed.models.join(", ")})`);
  return { provider, adapter: adapterId, evidence: doc.toString("base64"), ...(nonce ? { nonce } : {}), evidence_sha256: evidenceDigest(parsed.platform, parsed.report) };
}

// ---------- issuer side ----------

export interface InferenceContext {
  receiptKeyPem: string;
  buildSha256: string | undefined; // agent.build.sha256 of the request
  build: BuildManifest | undefined; // the request's build manifest (build_manifest)
  policy: InferencePolicy | undefined;
  at: Date;
  extraRoots?: readonly string[];
  adapters?: Readonly<Record<string, InferenceAdapter>>; // tests only; default the built-in adapters
}

/**
 * Verify one inference attestation under the issuer's inference policy. All must pass: the report chains to a pinned
 * vendor root and passes the provider's platform policy, the report data carries the inference binding, the deployment
 * is on the allowlist, and the build's model is one the deployment proves. Nonce signature, age and single use are
 * checked by the issuer against its state (agentcert.ts). Never throws: anything unexpected is bad_evidence.
 */
export function verifyInference(a: InferenceAttestation, ctx: InferenceContext): InferenceResult {
  const provider = String((a as Partial<InferenceAttestation> | undefined)?.provider);
  try {
    return verifyInferenceInner(a, ctx, provider);
  } catch (e) {
    return { ok: false, provider, problems: [{ problem: "bad_evidence", detail: (e as Error).message }] };
  }
}

function verifyInferenceInner(a: InferenceAttestation, ctx: InferenceContext, provider: string): InferenceResult {
  const fail = (problem: InferenceProblem, detail: string): InferenceResult => ({ ok: false, provider, problems: [{ problem, detail }] });
  const shape = inferenceAttestationShapeProblems(a);
  if (shape.length) return fail("bad_evidence", shape.join("; "));
  if (!ctx.policy) return fail("no_policy", "no inference policy");
  const pp = inferencePolicyProblems(ctx.policy, ctx.extraRoots ?? []);
  if (pp.length) return fail("no_policy", `the inference policy is not valid: ${pp.join("; ")}`);
  if (!Object.prototype.hasOwnProperty.call(ctx.policy.providers, a.provider)) return fail("provider_not_in_policy", `${a.provider} is not in the issuer's inference policy`);
  const entry = ctx.policy.providers[a.provider]!;
  const adapter = inferenceAdapter(a.adapter, ctx.adapters);
  if (!adapter) return fail("unknown_adapter", `this Stet version has no adapter ${a.adapter}`);
  if (entry.adapter !== a.adapter) return fail("unknown_adapter", `the policy names adapter ${entry.adapter} for ${a.provider}, the request ${a.adapter}`);
  if (!ctx.buildSha256 || !HEX64.test(ctx.buildSha256)) return fail("inference_binding_mismatch", "attested inference needs agent.build: the binding covers the receipt key, the build and the provider");
  let binding: Buffer;
  try {
    binding = inferenceBinding(ctx.receiptKeyPem, ctx.buildSha256, a.provider, a.nonce?.nonce);
  } catch (e) {
    return fail("inference_binding_mismatch", (e as Error).message);
  }
  // Size before decoding: base64 is 4 characters per 3 bytes.
  if (Math.floor((a.evidence.length * 3) / 4) > adapter.maxDocumentBytes + 2) return fail("bad_evidence", `the document is larger than ${adapter.maxDocumentBytes} bytes, the limit of ${a.adapter}`);
  let parsed: ParsedInference;
  try {
    const doc = Buffer.from(a.evidence, "base64");
    if (doc.length > adapter.maxDocumentBytes) return fail("bad_evidence", `the document is ${doc.length} bytes, the limit of ${a.adapter} is ${adapter.maxDocumentBytes}`);
    parsed = adapter.parse(doc);
  } catch (e) {
    return fail("bad_evidence", `${a.adapter}: ${(e as Error).message}`);
  }
  const shapeP = parsedProblems(parsed);
  if (shapeP.length) return fail("bad_evidence", `${a.adapter}: ${shapeP.join("; ")}`);
  if (!VERIFIED_PLATFORMS.includes(parsed.platform)) return fail("unsupported_platform", `${parsed.platform} evidence is not verified by this Stet version`);
  const platform = entry.platforms["sev-snp"];
  if (parsed.platform !== "sev-snp" || !platform) return fail("no_policy", `no ${parsed.platform} entry for ${a.provider} in the inference policy`);
  if (evidenceDigest(parsed.platform, parsed.report) !== a.evidence_sha256) return fail("bad_evidence", "evidence_sha256 is not the normal-form hash of the report in the document");
  if (platform.requires_nonce !== false && !a.nonce) return fail("nonce_missing", "the policy requires an issuer nonce (the default for inference): get one with stet issuer attest-nonce, then stet agent attest-inference --nonce");
  const expected = parsed.expectedReportData(binding);
  if (!Buffer.isBuffer(expected) || expected.length !== 64) return fail("bad_evidence", `${a.adapter}: the expected report data must be 64 bytes`);

  // (measurement, deployment, model) is checked as one tuple: the report's measurement must be one this deployment
  // lists. An unknown deployment is still checked against all the provider's measurements, to report chain problems too.
  const deployment = entry.deployments.find((d) => d.deployment_sha256 === parsed.deployment_sha256);
  const measurements = deployment ? deployment.measurements : [...new Set(entry.deployments.flatMap((d) => d.measurements))];
  const snp = effectiveSnpPolicy(platform, { measurements });
  const hw = verifySevSnpReportData(parsed.report, parsed.certs, expected, snp, ctx.at, ctx.extraRoots ?? [], `REPORT_DATA is not the inference binding of this receipt key, build and provider (adapter ${a.adapter})`);
  const problems: InferenceResult["problems"] = hw.problems.map((x) => (x.problem === "report_data_mismatch" ? { problem: "inference_binding_mismatch" as const, detail: x.detail } : x.problem === "measurement_not_allowed" && deployment ? { problem: x.problem, detail: `${x.detail.replace(/ in the issuer's allowed list.*$/, "")} for deployment ${deployment.deployment_sha256}` } : x));
  if (!deployment) problems.push({ problem: "deployment_not_allowed", detail: `deployment ${parsed.deployment_sha256} is not in the issuer's allowlist for ${a.provider}` });
  // HOST_DATA (0xC0..0xDF): the workload inside the measured VM image. Checked whenever the deployment names it.
  else if (deployment.host_data !== undefined) {
    const hostData = parsed.report.length === 0x4a0 ? parsed.report.subarray(0xc0, 0xe0).toString("hex") : "";
    if (hostData !== deployment.host_data) problems.push({ problem: "host_data_mismatch", detail: `the report's HOST_DATA ${hostData || "(none)"} is not ${deployment.host_data}, the host_data of deployment ${deployment.deployment_sha256}: another workload made this report` });
  }
  let model: string | undefined;
  const b = ctx.build;
  if (!b) problems.push({ problem: "model_not_in_build", detail: "the request has no build manifest (build_manifest): run stet agent attest-inference again" });
  else if (manifestProblems(b).length || b.sha256 !== ctx.buildSha256) problems.push({ problem: "model_not_in_build", detail: "the request's build manifest is not agent.build (its hashes do not match)" });
  else if (!(model = buildModelSha256(b))) problems.push({ problem: "model_not_in_build", detail: modelNotBoundWhy(b) });
  else if (!parsed.models.includes(model)) problems.push({ problem: "model_not_in_deployment", detail: `the attested deployment does not prove model ${model}` });
  else if (deployment?.models && !deployment.models.includes(model)) problems.push({ problem: "model_not_in_deployment", detail: `model ${model} is not in the issuer's models for deployment ${deployment.deployment_sha256}` });
  return { ok: problems.length === 0, provider, platform: parsed.platform, deployment_sha256: parsed.deployment_sha256, ...(model ? { model_sha256: model } : {}), ...(hw.measurement ? { measurement: hw.measurement } : {}), ...(hw.root_sha256 ? { root_sha256: hw.root_sha256 } : {}), ...(deployment?.host_data !== undefined && !problems.some((x) => x.problem === "host_data_mismatch") ? { host_data: deployment.host_data } : {}), problems };
}
