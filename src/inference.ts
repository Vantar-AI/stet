// Attested inference (since 0.15): evidence that the agent's model runs at an inference provider inside a
// hardware-attested confidential deployment, bound to the agent's receipt key and build. Format: INFERENCE.md,
// limits: AGENT-CERT.md, Attested inference.
// SECURITY CODE (rope 1): the issuer sets `inference` in a certificate only when verifyInference passes.
//
// Neutral core: no provider names and no provider types here. A provider either emits the generic
// `stet-inference-evidence` document (adapter "generic/1", below) or has a thin adapter that only parses its own
// document. Hardware verification stays in tee.ts against the pinned vendor roots. No network in this file.
import { manifestProblems, type BuildManifest } from "./build";
import { canonical, keyFingerprint, sha } from "./keys";
import { attestPolicyProblems, evidenceDigest, nonceShapeProblems, TEE_PLATFORMS, VERIFIED_PLATFORMS, verifySevSnpReportData, type AttestNonce, type AttestProblem, type SnpPolicy, type TeePlatform } from "./tee";

/** At most this many `inference` entries in a request and in a certificate. */
export const MAX_INFERENCE = 4;
/** org:<domain>, lowercase. */
export const PROVIDER_RE = /^org:([a-z0-9-]+(?:\.[a-z0-9-]+)+)$/;
/** <name>/<major>, for example generic/1. */
export const ADAPTER_RE = /^[a-z0-9][a-z0-9-]{0,31}\/[1-9][0-9]{0,3}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;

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
  parse(doc: Buffer): ParsedInference;
}

export interface InferenceProviderPolicy {
  adapter: string;
  deployments: string[]; // 64 hex: the deployments the issuer accepts for this provider
  platforms: { "sev-snp"?: SnpPolicy };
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
 * The model hash a build binds: model.revision when it is a sha256 digest, as 64 lowercase hex.
 * "sha256:<64 hex>" and "<64 hex>" are the same digest; any other revision (short commit, date) binds nothing.
 */
export function buildModelSha256(build: BuildManifest | undefined): string | undefined {
  const r = build?.model?.revision;
  if (typeof r !== "string") return undefined;
  return /^(?:sha256:)?([0-9a-f]{64})$/.exec(r)?.[1];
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
  parse(doc: Buffer): ParsedInference {
    let x: Record<string, unknown>;
    try {
      x = JSON.parse(doc.toString("utf8")) as Record<string, unknown>;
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
export const INFERENCE_ADAPTERS: Readonly<Record<string, InferenceAdapter>> = Object.freeze(Object.assign(Object.create(null) as Record<string, InferenceAdapter>, { [GENERIC_ADAPTER_ID]: genericAdapter }));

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
  if (typeof p.expectedReportData !== "function") out.push("expectedReportData must be a function");
  if (typeof p.deployment_sha256 !== "string" || !HEX64.test(p.deployment_sha256)) out.push("deployment_sha256 must be 64 lowercase hex");
  out.push(...modelListProblems(p.models, "models"));
  return out;
}

// ---------- policy ----------

const PROVIDER_KEYS = ["adapter", "deployments", "platforms"];

/**
 * Strict check of a stet-inference-policy (schema/inference-policy.v1.schema.json). Empty list = valid. Each platform
 * entry is a stet-attest-policy sev-snp entry, checked the same way: it can only narrow the pinned roots.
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
    if (!Array.isArray(d) || d.length === 0 || !d.every((h) => typeof h === "string" && HEX64.test(h))) out.push(`providers.${name}.deployments must be a non-empty list of 64 lowercase hex characters`);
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
      out.push(...attestPolicyProblems({ v: 1, type: "stet-attest-policy", "sev-snp": sp }, extraRoots).map((m) => `providers.${name}.platforms.${m}`));
    }
  }
  return out;
}

/** The warnings for platform entries without min_tcb (issue and renew print them; the log line records min_tcb none). */
export function inferenceMinTcbWarnings(policy: InferencePolicy, file: string): string[] {
  return Object.entries(policy.providers)
    .filter(([, e]) => e.platforms["sev-snp"] && !e.platforms["sev-snp"].min_tcb)
    .map(([name]) => `warning: ${file} has no min_tcb for ${name} sev-snp: any SEV-SNP firmware version passes, also one with known flaws. The log line records min_tcb: none.`);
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
  if (!isCanonicalBase64(x.evidence)) p.push("evidence must be canonical base64");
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

const PART_KEYS = ["provider", "adapter", "platform", "deployment_sha256", "model_sha256", "verified_on", "evidence_sha256", "root_sha256", "nonce_sha256"];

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
  const parsed = adapter.parse(doc);
  const pp = parsedProblems(parsed);
  if (pp.length) throw new Error(`${adapterId}: ${pp.join("; ")}`);
  const binding = inferenceBinding(receiptKeyPem, build.sha256, provider, nonce?.nonce);
  const want = parsed.expectedReportData(binding);
  if (parsed.platform === "sev-snp" && (parsed.report.length !== 0x4a0 || !parsed.report.subarray(0x50, 0x90).equals(want))) throw new Error(`inference_binding_mismatch: the report does not carry the inference binding of this agent and provider: give the provider the nonce ${binding.toString("hex")} (stet agent attest-inference --binding --provider ${provider})`);
  const model = buildModelSha256(build);
  if (!model) throw new Error("model_not_in_build: agent.build model.revision must be a sha256 digest (sha256:<64 hex> or 64 hex) to bind attested inference");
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
  let parsed: ParsedInference;
  try {
    parsed = adapter.parse(Buffer.from(a.evidence, "base64"));
  } catch (e) {
    return fail("bad_evidence", `${a.adapter}: ${(e as Error).message}`);
  }
  const shapeP = parsedProblems(parsed);
  if (shapeP.length) return fail("bad_evidence", `${a.adapter}: ${shapeP.join("; ")}`);
  if (!VERIFIED_PLATFORMS.includes(parsed.platform)) return fail("unsupported_platform", `${parsed.platform} evidence is not verified by this Stet version`);
  const snp = entry.platforms["sev-snp"];
  if (parsed.platform !== "sev-snp" || !snp) return fail("no_policy", `no ${parsed.platform} entry for ${a.provider} in the inference policy`);
  if (evidenceDigest(parsed.platform, parsed.report) !== a.evidence_sha256) return fail("bad_evidence", "evidence_sha256 is not the normal-form hash of the report in the document");
  if (snp.requires_nonce && !a.nonce) return fail("nonce_missing", "the policy requires an issuer nonce: get one with stet issuer attest-nonce, then stet agent attest-inference --nonce");
  const expected = parsed.expectedReportData(binding);
  if (!Buffer.isBuffer(expected) || expected.length !== 64) return fail("bad_evidence", `${a.adapter}: the expected report data must be 64 bytes`);

  const hw = verifySevSnpReportData(parsed.report, parsed.certs, expected, snp, ctx.at, ctx.extraRoots ?? [], `REPORT_DATA is not the inference binding of this receipt key, build and provider (adapter ${a.adapter})`);
  const problems: InferenceResult["problems"] = hw.problems.map((x) => (x.problem === "report_data_mismatch" ? { problem: "inference_binding_mismatch" as const, detail: x.detail } : x));
  if (!entry.deployments.includes(parsed.deployment_sha256)) problems.push({ problem: "deployment_not_allowed", detail: `deployment ${parsed.deployment_sha256} is not in the issuer's allowlist for ${a.provider}` });
  let model: string | undefined;
  const b = ctx.build;
  if (!b) problems.push({ problem: "model_not_in_build", detail: "the request has no build manifest (build_manifest): run stet agent attest-inference again" });
  else if (manifestProblems(b).length || b.sha256 !== ctx.buildSha256) problems.push({ problem: "model_not_in_build", detail: "the request's build manifest is not agent.build (its hashes do not match)" });
  else if (!(model = buildModelSha256(b))) problems.push({ problem: "model_not_in_build", detail: "agent.build model.revision is not a sha256 digest (sha256:<64 hex> or 64 hex)" });
  else if (!parsed.models.includes(model)) problems.push({ problem: "model_not_in_deployment", detail: `the attested deployment does not prove model ${model}` });
  return { ok: problems.length === 0, provider, platform: parsed.platform, deployment_sha256: parsed.deployment_sha256, ...(model ? { model_sha256: model } : {}), ...(hw.measurement ? { measurement: hw.measurement } : {}), ...(hw.root_sha256 ? { root_sha256: hw.root_sha256 } : {}), problems };
}
