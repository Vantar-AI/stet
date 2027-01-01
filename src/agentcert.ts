// Stet Certified Agent certificates: request, self-declare, issue, verify. Format: AGENT-CERT.md.
import { existsSync, mkdirSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { randomBytes, type KeyObject } from "node:crypto";
import { parse as parseYaml } from "yaml";
import { ignoreLines, stetDir } from "./config";
import { createPublicKey } from "node:crypto";
import { certMandateSignature } from "./mandatesig";
import { claimsStetMandate, mandatePartProblems, parseMandate, thresholdWarning } from "./mandate";
import { canonical, keyAlgOf, keyFingerprint, publicKeyAlg, publicPemOf, samePublicKey, sealWith, sha, verifySealed, verifyWith } from "./keys";
import { folderPrivateKey, publicKeyPem, readReceipts, verifyLines, type Receipt } from "./receipts";
import { buildManifest, buildPath, loadBuildInput, manifestProblems, type BuildManifest } from "./build";
import { writeSecret } from "./safefs";
import { command, failure, say } from "./show";
import { addDays, today } from "./spec";
import { jwkFromPem, jwkThumbprint, KEYID_RE, wbaDirectoryUrl } from "./wba";
import { hideable, hideFields, newlyShown } from "./disclose";
import { actProblemsAll, type RequesterView } from "./act";
import { checkAct, pickActs, problemsById, type ActCheck } from "./actcheck";
import { parseOnBehalf, type ActionMode, type OnBehalfMode } from "./onbehalf";
import { approversShapeProblems, parseApprovers, type ApprovalBind, type Approver } from "./approval";
import { parseArgRules } from "./argrules";
import { isPinnedArk } from "./tee-roots";
import { hardwarePath, readHardwareKeyFile } from "./hwkeys";
import { hardwareShapeProblems, nonceSha256, nonceShapeProblems, verifyAttestation, type Attestation, type AttestNonce, type AttestPolicy, type HardwarePart, type SnpPolicy } from "./tee";
import { inferenceListProblems, inferenceShapeProblems, MAX_REQUEST_BYTES, providerDomain, verifyInference, type InferenceAttestation, type InferencePart, type InferencePolicy } from "./inference";
import { certEvidenceProblems, checkIssueEvidence, evidenceDir, requestEvidence, type Accredited, type CertEvidence, type EvidenceResult, type IssueEvidence } from "./evidence";
import {
  CERT_ROLES,
  logHeadProblem,
  loadIssuer,
  loadRevocations,
  logKeyStops,
  type KeyStops,
  isStopped,
  refuseLater,
  revokeLineCounts,
  MAX_NEXT_UPDATE_HOURS,
  NEXT_UPDATE_SKEW_MS,
  appendLog,
  withStateLock,
  nowIso,
  SERIAL_RE,
  signerFor,
  statePaths,
  testerAccredited,
  trustedKey,
  verifyLog,
  verifyRevocations,
  signRevocations,
  signedByTrusted,
  writeJson,
  readJson,
  type IssuerDoc,
  type KeyDoc,
  type LogEntry,
  type RevocationList,
} from "./issuer";
import type { Seen } from "./seen";

export type Level = "self_declared" | "verified" | "audited";
export type Autonomy = "acts_alone" | "human_approves_over_limit" | "human_in_loop";
export const AUTONOMY: Autonomy[] = ["acts_alone", "human_approves_over_limit", "human_in_loop"];
export const MANDATE_FORMATS = ["stet-mandate-v1", "ap2-intent-mandate", "other"] as const;
export const DEFAULT_DAYS = 90;

/** agent:<domain>/<name>. Lowercase, so it is safe as a path in the registry. */
export const AGENT_ID_RE = /^(?=.{1,324}$)agent:([a-z0-9-]+(?:\.[a-z0-9-]+)+)\/([a-z0-9][a-z0-9._-]{0,63})$/;
const DOMAIN_RE = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/;

export interface MandateLimit {
  action: string;
  max_per_action?: string;
  max_per_day?: string;
  currency: string;
  approval_over?: string; // since 0.28: over this amount (in `currency`) a person must approve a call of this action
  approval_sum_by?: string[]; // since 0.28: argument names; today's calls with the same value count together for approval_over
  once_by?: string[]; // since 0.28: argument names; a second call with the same values of all of them waits for a person
}

export interface MandateSummary {
  actions: string[];
  limits?: MandateLimit[];
  counterparties?: string;
  human_approval_over?: string;
  approvers?: Approver[]; // since 0.13: who may sign approvals (RECEIPTS.md, Signed approvals)
  history?: unknown[]; // since 0.32: rules about earlier calls, as written (historyrules.ts)
  arg_rules?: Record<string, unknown>; // since 0.15: copied from the mandate as written (RECEIPTS.md, Argument rules)
  // since 0.15: may this agent act for another agent (RECEIPTS.md, On behalf of another agent). Only when set.
  on_behalf?: OnBehalfMode;
  on_behalf_actions?: Record<string, ActionMode>; // signed_only (0.15): see onbehalf.ts
  on_behalf_requires_signature?: true;
  amount_actions?: string[]; // since 0.24: actions that need an amount (RECEIPTS.md). Only when set.
  approval_binds?: ApprovalBind[]; // since 0.24: what a signed approval must name (RECEIPTS.md, Signed approvals). Only when set.
}

export interface AgentPart {
  id: string;
  name?: string;
  purpose?: string; // declared by the operator
  receipt_key: string; // Ed25519 SPKI PEM that signs this agent's receipts
  gateway_key?: string; // since 0.13: Ed25519 SPKI PEM of the stet gateway that checks the agent's calls (GATEWAY.md)
  runtime?: { model?: string; host?: string }; // declared
  autonomy: Autonomy;
  // Web Bot Auth: the key this agent signs its HTTP requests with (RFC 7638 thumbprint) and where it is published.
  web_bot_auth?: { keyid: string; directory: string };
  // Build fingerprint (AGENT-CERT.md): hashes of the stet-build manifest. proof says who vouches for it.
  build?: AgentBuild;
  // Since 0.14: where the operator says the receipt key is kept. A claim (proof "declared"), never proof.
  key_storage?: KeyStorage;
}

export const KEY_STORAGE_KINDS = ["file", "secure-enclave", "tpm", "pkcs11", "other"] as const;
export type KeyStorageKind = (typeof KEY_STORAGE_KINDS)[number];

/**
 * Where the receipt key is kept (since 0.14). Only "declared" is defined: the operator says so, nobody checked it.
 * "attested" is reserved for key attestation by the platform (Apple Managed Device Attestation, TPM key attestation,
 * YubiKey PIV attestation, Android Key Attestation) and is refused until Stet verifies one of them.
 */
export interface KeyStorage {
  kind: KeyStorageKind;
  proof: "declared";
}

/** Shape problems of agent.key_storage. */
export function keyStorageProblems(k: unknown): string[] {
  const x = k as Record<string, unknown> | null;
  if (!x || typeof x !== "object" || Array.isArray(x)) return ["agent.key_storage must be an object"];
  const p: string[] = [];
  for (const f of Object.keys(x)) if (!["kind", "proof"].includes(f)) p.push(`unknown field agent.key_storage.${f}`);
  if (!KEY_STORAGE_KINDS.includes(x.kind as KeyStorageKind)) p.push(`agent.key_storage.kind must be one of ${KEY_STORAGE_KINDS.join(", ")}`);
  if (x.proof === "attested") p.push("agent.key_storage.proof attested is reserved (no key attestation is verified yet): only declared");
  else if (x.proof !== "declared") p.push("agent.key_storage.proof must be declared");
  return p;
}

/** The kind a folder's key would declare: the kind in hardware.json (an unknown kind is "other"), else "file". */
export function folderKeyKind(root: string): KeyStorageKind {
  const keys = join(stetDir(root), "keys");
  if (!existsSync(hardwarePath(keys))) return "file";
  const hk = readHardwareKeyFile(keys).kind;
  return KEY_STORAGE_KINDS.includes(hk as KeyStorageKind) && hk !== "file" ? (hk as KeyStorageKind) : "other";
}

/**
 * agent.key_storage for a request: only when the operator names it (--key-storage, review B-1). Verifiers before
 * 0.14 reject a certificate with the field, so nothing is added by default, also not for a hardware.json folder.
 * The claim may not contradict the folder: no "file" for a hardware key, no hardware kind for a key file.
 */
export function folderKeyStorage(root: string, claimed?: string): KeyStorage | undefined {
  if (claimed === undefined) return undefined;
  if (!KEY_STORAGE_KINDS.includes(claimed as KeyStorageKind)) throw new Error(`--key-storage must be one of ${KEY_STORAGE_KINDS.join(", ")}`);
  const keys = join(stetDir(root), "keys");
  if (existsSync(hardwarePath(keys))) {
    readHardwareKeyFile(keys); // a bad hardware.json is an error, as when signing
    if (claimed === "file") throw new Error("--key-storage file: this folder's key is a hardware key (.stet/keys/hardware.json)");
  } else if (existsSync(join(keys, "private.pem")) && claimed !== "file") throw new Error(`--key-storage ${claimed}: this folder's key is a file (.stet/keys/private.pem)`);
  return { kind: claimed as KeyStorageKind, proof: "declared" };
}

export interface AgentBuild {
  sha256: string;
  material_sha256: string;
  prompts_sha256: string;
  prompts_material?: boolean;
  proof: "declared";
}

export interface OperatorPart {
  legal_name: string;
  jurisdiction?: string;
  registration_id?: string;
  domain: string;
  contact?: string;
  responsible_person?: string;
}

export interface MandatePart {
  summary?: MandateSummary;
  uri?: string;
  sha256: string;
  format: (typeof MANDATE_FORMATS)[number];
  signed_by?: string;
  /**
   * Since 0.20 (plan-signed-mandate.md B2): the responsible person's signature over the mandate (stet mandate sign),
   * so a verifier anywhere can check that signed_by's key signed exactly this sha256. `key` is the person's Ed25519
   * public key (SPKI PEM); the issuer's responsible_person check ties it to the person.
   */
  signature?: MandateSignature;
}

export interface MandateSignature {
  signed_at: string; // ISO time, UTC
  key: string; // Ed25519 SPKI PEM of signed_by
  sig: string;
}

/** The body the person signed (the stet-mandate-sig file without sig), rebuilt from the certificate. */
export function mandateSigBody(m: Pick<MandatePart, "sha256" | "signed_by">, s: Pick<MandateSignature, "signed_at" | "key">) {
  return { v: 1, type: "stet-mandate-sig", mandate_sha256: m.sha256, signed_by: m.signed_by, signed_at: s.signed_at, key_sha256: keyFingerprint(s.key) };
}

/** Undefined when the mandate signature in a certificate or request holds; else why not. */
export function mandateSignatureProblem(m: MandatePart): string | undefined {
  const s = m.signature;
  if (!s) return undefined;
  if (typeof m.signed_by !== "string" || !/^person:[^\s:@]+@[^\s@]+$/.test(m.signed_by)) return "a mandate signature needs mandate.signed_by person:<email>";
  try {
    if (publicKeyAlg(s.key) !== "ed25519") return "the mandate signature key must be Ed25519";
    return verifyWith(s.key, mandateSigBody(m, s), s.sig) ? undefined : "the mandate signature does not verify";
  } catch (e) {
    return `the mandate signature key cannot be read: ${(e as Error).message}`;
  }
}

export interface Check {
  id: string;
  result: "pass" | "fail";
  on?: string;
  by?: string;
  method?: string;
  evidence_sha256?: string;
  lines?: number;
  /** Since 0.20, on mandate_signed: the fingerprint of the key the issuer confirmed belongs to mandate.signed_by. */
  key_sha256?: string;
}

export interface AgentRequest {
  v: 1;
  type: "stet-agent-request";
  created: string;
  agent: AgentPart;
  operator: OperatorPart;
  mandate: MandatePart;
  facts?: { origin: string; key_sha256: string };
  receipts?: { uri?: string; head_sha256?: string };
  links?: { kind: string; ref: string }[];
  evidence?: CertEvidence[]; // since 0.13: signed tester statements (EVIDENCE.md)
  attestation?: Attestation; // since 0.13: platform evidence bound to receipt_key and build (stet agent attest)
  inference_attestations?: InferenceAttestation[]; // since 0.15: provider evidence for attested inference (stet agent attest-inference)
  build_manifest?: BuildManifest; // since 0.15, with inference_attestations: the full manifest of agent.build (its model.revision)
  sig: string; // by agent.receipt_key: proves the operator holds that key
}

export interface AgentCert {
  v: 1;
  type: "stet-agent-cert";
  serial: string;
  level: Level;
  agent: AgentPart;
  operator: OperatorPart;
  mandate: MandatePart;
  facts?: { origin: string; key_sha256: string };
  receipts?: { uri?: string; head_sha256?: string };
  links?: { kind: string; ref: string }[];
  evidence?: CertEvidence[]; // since 0.13: signed tester statements (EVIDENCE.md)
  hardware?: HardwarePart; // since 0.13: set by the issuer only after the attestation verified ("attested")
  inference?: InferencePart[]; // since 0.15: set by the issuer only after each inference attestation verified (INFERENCE.md)
  checks: Check[];
  auditor: { id: string; license: string | null };
  issued: string; // ISO time
  not_before: string; // YYYY-MM-DD
  expires: string; // YYYY-MM-DD, last valid day
  status_uri?: string;
  issuer: { name: string; key_id: string };
  sig: string;
}

/** The checks each level needs, all with result "pass". */
export const REQUIRED_CHECKS: Record<"verified" | "audited", string[]> = {
  verified: ["entity", "responsible_person", "domain", "key_possession", "mandate_signed", "receipts_chain"],
  audited: ["entity", "responsible_person", "domain", "key_possession", "mandate_signed", "receipts_chain", "receipts_review", "limits_sandbox", "facts_strict", "behavior_facts"],
};

export const LEVEL_LABEL: Record<Level, string> = {
  self_declared: "Self-declared, not checked by Stet",
  verified: "Stet Certified Agent: Verified",
  audited: "Stet Certified Agent: Audited",
};

export const certSha = (cert: AgentCert) => sha(canonical(cert));

// ---------- operator side ----------

export interface RequestInput {
  id: string;
  operator: string;
  domain: string;
  mandateFile: string;
  mandateUri?: string;
  mandateFormat?: MandatePart["format"];
  name?: string;
  purpose?: string;
  autonomy?: Autonomy;
  jurisdiction?: string;
  registrationId?: string;
  contact?: string;
  responsible?: string;
  model?: string;
  host?: string;
  receiptsUri?: string;
  wbaKey?: string; // Ed25519 public key PEM the agent signs HTTP requests with (Web Bot Auth); not the receipt key
  gatewayKey?: string; // since 0.13: Ed25519 public key PEM of the stet gateway (GATEWAY.md); not the receipt key
  buildFile?: string; // stet-build manifest; default .stet/agent/build.json when it exists
  keyStorage?: string; // since 0.14: --key-storage <kind>; default from the folder (hardware.json or private.pem)
  warnings?: string[]; // receives notes, for example evidence statements that were left out
  onMandate?: (bytes: Buffer) => void; // receives the bytes that the request names
}

/**
 * The mandate part of a request, from the bytes of the mandate, and the mandate's agent and last day. The only place
 * that makes a summary: stet agent init uses it, and the issuer makes the summary with it again (mandateDocCheck), so a
 * new summary field is in both. `file` is only for messages.
 */
function mandateFrom(bytes: Buffer, file: string, uri: string | undefined, format: MandatePart["format"] | undefined, warnings?: string[]): { part: MandatePart; agent?: string; expires?: string } {
  const text = bytes.toString("utf8");
  // A document that says it is a stet-mandate v1 goes through the strict parser (since 0.24): a key twice, an unknown
  // field or a value of the wrong type fails here, before a certificate names this mandate.
  // Since 0.24 also a near-mandate: the format stet-mandate-v1 was asked for, or the parsed document's top-level
  // `type` starts like "stet-mandate" (mandate.ts claimsStetMandate: under a BOM, in another letter case, with
  // "v": 2, with `type` twice).
  const isStet = format === "stet-mandate-v1" || claimsStetMandate(bytes, file);
  const fmt = format ?? (isStet ? "stet-mandate-v1" : "other");
  if (!MANDATE_FORMATS.includes(fmt)) throw new Error(`--mandate-format must be one of ${MANDATE_FORMATS.join(", ")}`);
  if (isStet && fmt !== "stet-mandate-v1") throw new Error(`${file} says it is a stet-mandate: it cannot be filed as --mandate-format ${fmt}`);
  let summary: MandateSummary | undefined;
  let signed_by: string | undefined;
  let agent: string | undefined;
  let expires: string | undefined;
  if (isStet) {
    const m = parseMandate(text, file);
    ({ signed_by, agent, expires } = m);
    const w = thresholdWarning(m);
    if (w) warnings?.push(w);
    summary = {
      actions: m.actions,
      limits: m.limits,
      counterparties: m.counterparties,
      human_approval_over: m.human_approval_over,
      approvers: m.approvers,
      ...(m.on_behalf !== undefined ? { on_behalf: m.on_behalf } : {}),
      ...(m.on_behalf_actions !== undefined ? { on_behalf_actions: m.on_behalf_actions } : {}),
      ...(m.on_behalf_requires_signature !== undefined ? { on_behalf_requires_signature: m.on_behalf_requires_signature } : {}),
      ...(m.approval_binds !== undefined ? { approval_binds: m.approval_binds } : {}),
      ...(m.amount_actions !== undefined ? { amount_actions: m.amount_actions } : {}),
    };
    if (m.history !== undefined) summary.history = m.history;
    if (m.arg_rules_raw !== undefined) summary.arg_rules = m.arg_rules_raw; // as written (receipts carry its hash)
  }
  return { part: { summary, uri, sha256: sha(bytes), format: fmt, signed_by }, agent, expires };
}

/** The summary of a mandate file, as an issuer makes it: for the owner of a certificate that hides a part of it. */
export const mandateFileSummary = (bytes: Buffer): MandateSummary | undefined => mandateFrom(bytes, "the mandate file", undefined, undefined).part.summary;

function refuseExpired(expires: string | undefined, day: string): void {
  if (expires !== undefined && expires < day) throw new Error(`the mandate expired on ${expires}: a certificate for it would say what the agent may no longer do. Get a new mandate`);
}

/**
 * Since 0.24: the request's mandate part is what the mandate file says, and the file still counts on `day`.
 * The hash and the person's signature cover only the file, so without it nobody compared the summary. Returns the
 * mandate's last day: the certificate ends then at the latest.
 */
function mandateDocCheck(req: AgentRequest, bytes: Buffer, day: string): string | undefined {
  const { uri, signature: _s, ...asked } = req.mandate;
  if (sha(bytes) !== asked.sha256) throw new Error(`the mandate file is not the mandate that the request names (sha256 ${sha(bytes).slice(0, 16)}…, the request has ${String(asked.sha256).slice(0, 16)}…)`);
  const doc = mandateFrom(bytes, "the mandate file", uri, asked.format);
  const { uri: _u, ...real } = clean(doc.part);
  const fields = (m: Partial<MandatePart>): Record<string, unknown> => ({ ...m, ...Object.fromEntries(Object.entries(m.summary ?? {}).map(([k, v]) => [`summary.${k}`, v])), summary: m.summary !== undefined });
  const [a, b] = [fields(clean(asked)), fields(real)];
  const differ = [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => canonical([a[k]]) !== canonical([b[k]]));
  // The names are for the message; the whole part decides.
  const { uri: _v, ...whole } = clean(asked as MandatePart);
  if (differ.length || canonical(whole) !== canonical(real)) throw new Error(`the request does not say what the mandate says: mandate.${differ.sort().join(", mandate.")}. The operator runs stet agent init again with this mandate (stet 0.24 or later) and sends the new request`);
  if (doc.agent !== undefined && doc.agent !== req.agent.id) throw new Error(`the mandate is for ${doc.agent}, the request for ${req.agent.id}`);
  refuseExpired(doc.expires, day);
  return doc.expires;
}
const earlier = (day: string, end: string | undefined) => (end !== undefined && end < day ? end : day);

/** Build and sign a certificate request with the folder key (.stet/keys), which becomes agent.receipt_key. */
export function buildRequest(root: string, input: RequestInput, created = nowIso()): AgentRequest {
  const m = AGENT_ID_RE.exec(input.id);
  if (!m) throw new Error("--id must be agent:<domain>/<name>, lowercase (for example agent:acme.com/support-bot)");
  if (!DOMAIN_RE.test(input.domain)) throw new Error("--domain must be a lowercase domain like acme.com");
  if (m[1] !== input.domain) throw new Error(`the agent id domain (${m[1]}) must equal --domain (${input.domain})`);
  if (!input.operator?.trim()) throw new Error("--operator \"<legal name>\" is required");
  const autonomy = input.autonomy ?? "human_approves_over_limit";
  if (!AUTONOMY.includes(autonomy)) throw new Error(`--autonomy must be one of ${AUTONOMY.join(", ")}`);
  const receiptKey = publicKeyPem(root);
  const receipts = readReceipts(root);
  const head = receipts.length ? sha(receipts[receipts.length - 1]!.line) : undefined;
  let web_bot_auth: AgentPart["web_bot_auth"];
  if (input.wbaKey) {
    if (samePublicKey(input.wbaKey, receiptKey)) throw new Error("--wba-key must be another key than the folder (receipt) key: a leaked web key must not sign receipts");
    web_bot_auth = { keyid: jwkThumbprint(jwkFromPem(input.wbaKey)), directory: wbaDirectoryUrl(input.domain) };
  }
  let gateway_key: string | undefined;
  if (input.gatewayKey !== undefined) {
    const p = gatewayKeyProblem(input.gatewayKey, receiptKey);
    if (p) throw new Error(`--gateway-key: ${p}`);
    gateway_key = createPublicKey(input.gatewayKey).export({ type: "spki", format: "pem" }).toString();
  }
  if (!existsSync(input.mandateFile)) throw new Error(`no such mandate file: ${input.mandateFile}`);
  const mandateBytes = readFileSync(input.mandateFile);
  const { part: mandate, expires } = mandateFrom(mandateBytes, input.mandateFile, input.mandateUri, input.mandateFormat, input.warnings);
  refuseExpired(expires, created.slice(0, 10));
  input.onMandate?.(mandateBytes);
  // Since 0.20: a signed mandate (stet mandate sign) carries its signature into the request and the certificate.
  if (!mandate.summary) input.warnings?.push(`the mandate is filed as format ${mandate.format}, by hash only: the certificate gets no summary, and act receipts cannot be checked against it (stet agent verify --receipts warns mandate_not_checkable)`);
  const signature = certMandateSignature(root, input.mandateFile, mandate.sha256);
  if (signature) mandate.signature = signature;
  const build = requestBuild(root, input.buildFile, mandate.sha256);
  const key_storage = folderKeyStorage(root, input.keyStorage);
  if (!key_storage && folderKeyKind(root) !== "file") input.warnings?.push(`the receipt key is a ${folderKeyKind(root)} hardware key: add --key-storage ${folderKeyKind(root)} to declare it in the certificate (needs verifiers 0.14 or later)`);
  const runtime = input.model || input.host ? { model: input.model ? `declared: ${input.model}` : undefined, host: input.host ? `declared: ${input.host}` : undefined } : undefined;
  const body = {
    v: 1 as const,
    type: "stet-agent-request" as const,
    created,
    agent: { id: input.id, name: input.name, purpose: input.purpose ? `declared: ${input.purpose}` : undefined, receipt_key: receiptKey, gateway_key, runtime, autonomy, web_bot_auth, build, key_storage },
    operator: {
      legal_name: input.operator.trim(),
      jurisdiction: input.jurisdiction,
      registration_id: input.registrationId,
      domain: input.domain,
      contact: input.contact,
      responsible_person: input.responsible,
    },
    mandate,
    facts: { origin: input.domain, key_sha256: keyFingerprint(receiptKey) },
    receipts: input.receiptsUri || head ? { uri: input.receiptsUri, head_sha256: head } : undefined,
    // Tester statements stored with stet evidence add (EVIDENCE.md): only those for this agent and build.
    evidence: requestEvidence(evidenceDir(stetDir(root)), input.id, build, created.slice(0, 10), input.warnings),
  };
  return clean(sealWith(folderPrivateKey(root), body)) as AgentRequest;
}

/** The build part of a request: from a stet-build manifest whose hashes match and whose mandate is this mandate. */
function requestBuild(root: string, file: string | undefined, mandateSha: string): AgentBuild | undefined {
  const path = file ?? buildPath(root);
  const input = loadBuildInput(root);
  if (!existsSync(path)) {
    if (file) throw new Error(`no such build file: ${file}`);
    if (input) throw new Error("agent.build is set in .stet/config.yml but there is no build.json: run stet agent build --mandate <file> first");
    return undefined;
  }
  const m = JSON.parse(readFileSync(path, "utf8")) as BuildManifest;
  const p = manifestProblems(m);
  if (p.length) throw new Error(`the build manifest does not match its hashes (${p.join("; ")}): run stet agent build`);
  if (m.mandate_sha256 !== mandateSha) throw new Error("the build manifest was made for another mandate: run stet agent build after stet agent init");
  // The certificate must name the build that runs, not an old build.json (review F-007).
  if (input && !file) {
    let now: BuildManifest;
    try {
      now = buildManifest(root, input, mandateSha);
    } catch (e) {
      throw new Error(`agent.build in .stet/config.yml does not compute: ${(e as Error).message}`);
    }
    if (now.sha256 !== m.sha256) throw new Error("build.json is older than agent.build in .stet/config.yml (or the files changed): run stet agent build again");
  }
  return { sha256: m.sha256, material_sha256: m.material_sha256, prompts_sha256: m.prompts_sha256, ...(m.prompts_material ? { prompts_material: true } : {}), proof: "declared" };
}

/** Drop undefined fields so the JSON on disk equals what was signed. */
function clean<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

/** Hidden fields (disclose.ts): replace them with salted digests before signing; hand the disclosures to the caller. */
function withHidden<T extends object>(body: T, o: { hide?: string[]; onDisclosures?: (d: string[]) => void }): T {
  if (!o.hide?.length) return body;
  if (!o.onDisclosures) throw new Error("hidden fields need a place to store the disclosures");
  const h = hideFields(clean(body) as T & Record<string, unknown>, o.hide);
  o.onDisclosures(h.disclosures);
  return h.body;
}

export function verifyRequest(req: AgentRequest): boolean {
  return !!req && req.type === "stet-agent-request" && typeof req.agent?.receipt_key === "string" && verifySealed(req.agent.receipt_key, req, { allowP256: true });
}

export const requestPath = (root: string) => join(stetDir(root), "agent", "request.json");

/** Since 0.24 only for this user and not for git: the request shows each limit, also one that --hide hides later. */
export function writeRequest(root: string, req: AgentRequest): string {
  const p = requestPath(root);
  ignoreLines(root, ["agent/request.json", "agent/mandate.json"]);
  writeSecret(root, p, JSON.stringify(req, null, 2) + "\n");
  return p;
}

function certBody(req: AgentRequest) {
  return { agent: req.agent, operator: req.operator, mandate: req.mandate, facts: req.facts, receipts: req.receipts, links: req.links, evidence: req.evidence };
}

/**
 * Since 0.20 (reviews F-001, G-001, G-003): the issuer confirmed the mandate signer's key when there is exactly one
 * mandate_signed check, it passed, and its key_sha256 is the fingerprint of that key. Used by the issuer and the verifier.
 */
export function issuerConfirmedKey(checks: Check[] | undefined, key: string): boolean {
  const ms = Array.isArray(checks) ? checks.filter((c) => c?.id === "mandate_signed") : [];
  if (ms.length !== 1 || ms[0]!.result !== "pass") return false;
  try {
    return ms[0]!.key_sha256 === keyFingerprint(key);
  } catch {
    return false;
  }
}

/** Since 0.20: the issuer refuses a request whose mandate signature does not verify. */
function requestMandateSigCheck(req: AgentRequest): void {
  const p = req.mandate ? mandateSignatureProblem(req.mandate) : undefined;
  if (p) throw new Error(`request: ${p}`);
}

/**
 * Since 0.24: the issuer (and self-declare) refuse a request whose mandate part has an unknown field or a summary of
 * the wrong shape, so no certificate is signed that every verifier then calls bad_format.
 */
function requestMandateShapeCheck(req: AgentRequest): void {
  const p = mandatePartProblems(req?.mandate, { hidden: false, mode: "new" });
  if (p.length) throw new Error(`request: ${p.join("; ")}`);
}

/** The issuer copies agent.key_storage only as declared: "attested" is reserved and refused (since 0.14). */
function requestKeyStorageCheck(req: AgentRequest): void {
  const k = req.agent?.key_storage;
  if (k === undefined) return;
  const p = keyStorageProblems(k);
  if (p.length) throw new Error(`request: ${p.join("; ")}`);
}

/** A self-declared certificate: signed by the operator's own key. Never shows the Stet mark. `mandate`: the file's bytes (mandateDocCheck). */
export function selfDeclare(root: string, req: AgentRequest, opts: { mandate?: Buffer; days?: number; issued?: string; hide?: string[]; onDisclosures?: (d: string[]) => void; serial?: string } = {}): AgentCert {
  if (opts.days !== undefined && !(Number.isInteger(opts.days) && opts.days >= 1)) throw new Error("--days must be a whole number, at least 1");
  if (!verifyRequest(req)) throw new Error("the request signature does not match agent.receipt_key");
  requestKeyStorageCheck(req);
  requestMandateShapeCheck(req);
  requestMandateSigCheck(req);
  const priv = folderPrivateKey(root);
  if (!samePublicKey(publicPemOf(priv), req.agent.receipt_key)) throw new Error("the folder key is not the request's receipt_key");
  const issued = opts.issued ?? nowIso();
  const day = issued.slice(0, 10);
  const mandateEnd = opts.mandate ? mandateDocCheck(req, opts.mandate, day) : undefined;
  const body = {
    v: 1 as const,
    type: "stet-agent-cert" as const,
    // Random since 0.27. Before, it was a hash of the request (serialOfRequest).
    serial: opts.serial ?? `self_${randomBytes(8).toString("hex")}`,
    level: "self_declared" as const,
    ...certBody(req),
    checks: [],
    auditor: { id: "self", license: null },
    issued,
    not_before: day,
    expires: earlier(addDays(day, opts.days ?? DEFAULT_DAYS), mandateEnd),
    issuer: { name: `${req.operator.legal_name} (self-declared)`, key_id: "self" },
  };
  return clean(sealWith(priv, withHidden(body, opts))) as AgentCert;
}

/**
 * Before 0.27 the serial was a hash of the whole request, so with its hidden fields: a guess for such a field can be
 * checked against it. Only the owner has the request. "unknown": there is no request, or it is newer than the certificate.
 */
export function serialOfRequest(cert: AgentCert, req: AgentRequest | undefined): "yes" | "no" | "unknown" {
  if (cert.level !== "self_declared" || !(cert as { _sd?: unknown[] })._sd?.length) return "no";
  if (!req) return "unknown";
  const { sig: _s, ...body } = req;
  if (cert.serial === `self_${sha(canonical(body)).slice(0, 16)}`) return "yes";
  return Date.parse(req.created) <= Date.parse(cert.issued) ? "no" : "unknown";
}

/** Hidden fields that something else in the certificate gives away: a hash without a salt, or the same name in another field. */
export function guessWarnings(hide: string[], cert: Pick<AgentCert, "agent" | "mandate">, mandate: Buffer | undefined): string[] {
  const out: string[] = [];
  let notes: unknown[] = [];
  try {
    const m = JSON.parse(mandate?.toString("utf8") ?? "{}") as { comment?: unknown; description?: unknown };
    notes = [m.comment, m.description];
  } catch {}
  const fields = hide.filter((h) => h.startsWith("mandate."));
  if (fields.length && !notes.some((n) => typeof n === "string" && /[A-Za-z0-9_-]{22}/.test(n))) out.push(`${fields.join(", ")}: the certificate shows the sha256 of the mandate file, and a guess for a hidden value can be checked against it. Put 32 random characters into "comment" of the mandate, sign it again, and make the request again`);
  if (hide.includes("agent.runtime") && cert.agent.build) out.push("agent.runtime: the certificate shows the hashes of the build, and the name of the model is in them, so a guess for it can be checked");
  if (hide.includes("operator.responsible_person") && cert.mandate.signed_by) out.push("operator.responsible_person: mandate.signed_by still names a person, and that field cannot be hidden");
  return out;
}

// ---------- issuer side ----------

export function parseChecks(text: string): Check[] {
  const raw = parseYaml(text) as unknown;
  const list = Array.isArray(raw) ? raw : (raw as { checks?: unknown })?.checks;
  if (!Array.isArray(list)) throw new Error("checks file must be a YAML list, or a map with a `checks:` list");
  return list.map((c, i) => {
    const x = c as Record<string, unknown>;
    if (typeof x?.id !== "string" || (x.result !== "pass" && x.result !== "fail")) throw new Error(`check ${i + 1}: needs id and result pass|fail`);
    const out: Check = { id: x.id, result: x.result };
    for (const k of ["on", "by", "method", "evidence_sha256"] as const) {
      const v = x[k];
      if (v instanceof Date) out[k] = v.toISOString().slice(0, 10);
      else if (v !== undefined) out[k] = String(v);
    }
    if (out.evidence_sha256 && !/^[0-9a-f]{64}$/.test(out.evidence_sha256)) throw new Error(`check ${x.id}: evidence_sha256 must be 64 hex characters`);
    if (x.key_sha256 !== undefined) {
      if (typeof x.key_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(x.key_sha256)) throw new Error(`check ${x.id}: key_sha256 must be 64 hex characters`);
      out.key_sha256 = x.key_sha256;
    }
    if (typeof x.lines === "number") out.lines = x.lines;
    return out;
  });
}

export interface IssueOptions {
  level: "verified" | "audited";
  mandate?: Buffer; // since 0.24: the bytes of the mandate file (--mandate). Required, or:
  mandateNotChecked?: boolean; // the issuer says that nobody compared a mandate of another format (--mandate-not-checked)
  checks: Check[];
  priv: KeyObject;
  keyDoc: KeyDoc;
  issuerName: string;
  serial: string;
  issued?: string;
  days?: number;
  registry?: string; // base URL of the registry, for status_uri
  license?: string; // auditor license id, for auditor keys
  hide?: string[]; // fields to replace with salted digests (disclose.ts HIDEABLE)
  reveal?: string[]; // since 0.24: fields to show although an earlier certificate of the agent may hide them
  onDisclosures?: (disclosures: string[]) => void; // receives the disclosures for the operator; never published
  evidence?: IssueEvidence; // the statements the request lists and the testers' keys (EVIDENCE.md)
  accredited?: Accredited; // accredited testers (issuer document); set by issueIntoState and renewIntoState
  attestPolicy?: AttestPolicy; // since 0.13: verify the request's attestation under this policy and set `hardware`
  extraRoot?: string; // since 0.14: sha256 of a vendor root key the issuer trusts beyond the pinned ones (--trust-extra-root, logged)
  recordNonce?: boolean; // since 0.14: put hardware.nonce_sha256 in the certificate (--record-nonce; needs verifiers >= 0.14)
  inferencePolicy?: InferencePolicy; // since 0.15: verify the request's inference attestations under this policy and set `inference`
}

/** Sign a certificate for a checked request. All required checks must be present and pass. */
export function issueCert(req: AgentRequest, o: IssueOptions): AgentCert {
  if (!verifyRequest(req)) throw new Error("the request signature does not match agent.receipt_key (key possession not proven)");
  if (!AGENT_ID_RE.test(req.agent.id) || AGENT_ID_RE.exec(req.agent.id)![1] !== req.operator.domain) throw new Error("request: agent id and operator domain do not match");
  if (o.level !== "verified" && o.level !== "audited") throw new Error("--level must be verified or audited");
  if (!SERIAL_RE.test(o.serial)) throw new Error("bad serial");
  requestKeyStorageCheck(req);
  requestMandateShapeCheck(req);
  requestMandateSigCheck(req);
  const checks = [...o.checks];
  // Since 0.20 (review B2 F-001): a signature proves only that some key signed. The issuer must confirm that the key
  // belongs to signed_by, by naming its fingerprint in the mandate_signed check.
  if (req.mandate.signature) {
    const fp = keyFingerprint(req.mandate.signature.key);
    if (!issuerConfirmedKey(checks, req.mandate.signature.key)) throw new Error(`the mandate is signed: confirm that the key belongs to ${req.mandate.signed_by}, then add key_sha256: ${fp} to the (one) mandate_signed check`);
  }
  if (!checks.some((c) => c.id === "key_possession")) checks.push({ id: "key_possession", result: "pass", method: "request signed with agent.receipt_key" });
  const failed = checks.filter((c) => c.result !== "pass").map((c) => c.id);
  if (failed.length) throw new Error(`checks did not pass: ${failed.join(", ")}`);
  const missing = REQUIRED_CHECKS[o.level].filter((id) => !checks.some((c) => c.id === id));
  if (missing.length) throw new Error(`missing checks for ${o.level}: ${missing.join(", ")}`);
  // Since 0.22 (review E-004): the request proves the receipt key only. A bound Web Bot Auth key needs the issuer's
  // own check that the operator holds it (one request signed with that key), recorded so it cannot be skipped.
  if (req.agent.web_bot_auth && !checks.some((c) => c.id === "wba_key_possession")) throw new Error("the certificate binds a Web Bot Auth key: add a passing wba_key_possession check (the operator sent one request signed with that key)");
  if (!samePublicKey(publicPemOf(o.priv), o.keyDoc.public_key)) throw new Error("the private key does not match the key document");
  const issued = o.issued ?? nowIso();
  const day = issued.slice(0, 10);
  // A mandate of another format has a hash and no more: a summary or signer in the request needs the file too.
  if (o.mandate && o.mandateNotChecked) throw new Error("--mandate and --mandate-not-checked do not go together: with the file, it is checked");
  if (!o.mandate && (req.mandate.format === "stet-mandate-v1" || req.mandate.summary !== undefined || req.mandate.signed_by !== undefined)) throw new Error("--mandate <file> is required: the mandate that the request names, from the operator (stet agent init keeps a copy in .stet/agent/mandate.json). Without it nobody compared the summary in the request with the mandate that the person signed");
  // Another format shows here only as a word in the request, and the operator wrote that word.
  if (!o.mandate && !o.mandateNotChecked) throw new Error(`pass --mandate <file>: the mandate that the request names, from the operator. The request says that its format is ${JSON.stringify(req.mandate.format)}, and only the file shows that it is no Stet mandate. When you cannot get the file: --mandate-not-checked`);
  const expires = earlier(addDays(day, o.days ?? DEFAULT_DAYS), o.mandate ? mandateDocCheck(req, o.mandate, day) : undefined);
  // Every listed statement must verify; audited needs a tester's red-team statement for this build (EVIDENCE.md).
  checkIssueEvidence(req, o.level, o.evidence, day, expires, o.accredited);
  // Attestation (since 0.13): only with the issuer's policy, and only when it verifies. Never on a partial pass.
  let hardware: HardwarePart | undefined;
  if (o.attestPolicy) {
    if (!req.attestation) throw new Error("--attest-policy was given, but the request has no attestation (stet agent attest)");
    const a = verifyAttestation(req.attestation, req.agent.receipt_key, req.agent.build?.sha256, o.attestPolicy, new Date(issued), o.extraRoot ? [o.extraRoot] : []);
    if (!a.ok) throw new Error(`the attestation does not verify: ${a.problems.map((x) => `${x.problem} (${x.detail})`).join("; ")}`);
    const n = req.attestation.nonce;
    hardware = { kind: "tee", platform: req.attestation.platform, measurement: a.measurement!, verified_on: day, evidence_sha256: req.attestation.evidence_sha256, root_sha256: a.root_sha256!, ...(n && o.recordNonce ? { nonce_sha256: nonceSha256(n.nonce) } : {}) };
    checks.push({ id: "attestation", result: "pass", on: day, method: `${req.attestation.platform} report, chain to vendor root ${a.root_sha256!.slice(0, 16)}…, report data = receipt key + build`, evidence_sha256: req.attestation.evidence_sha256 });
  }
  // Attested inference (since 0.15): only with the issuer's inference policy; every entry must verify, else no certificate.
  let inference: InferencePart[] | undefined;
  if (o.inferencePolicy) {
    // Size cap (all provider documents together): the request is read whole before any check.
    if (Buffer.byteLength(JSON.stringify(req)) > MAX_REQUEST_BYTES) throw new Error(`the request is larger than ${MAX_REQUEST_BYTES} bytes`);
    const list = req.inference_attestations;
    if (list === undefined) throw new Error("--inference-policy was given, but the request has no inference attestations (stet agent attest-inference)");
    const lp = inferenceListProblems(list);
    if (lp.length) throw new Error(`the inference attestations do not verify: ${lp.map((x) => `${x.problem} (${x.detail})`).join("; ")}`);
    inference = [];
    for (const ia of list) {
      const r = verifyInference(ia, { receiptKeyPem: req.agent.receipt_key, buildSha256: req.agent.build?.sha256, build: req.build_manifest, policy: o.inferencePolicy, at: new Date(issued), extraRoots: o.extraRoot ? [o.extraRoot] : [] });
      if (!r.ok) throw new Error(`the inference attestation for ${r.provider} does not verify: ${r.problems.map((x) => `${x.problem} (${x.detail})`).join("; ")}`);
      inference.push({ provider: ia.provider, adapter: ia.adapter, platform: r.platform as InferencePart["platform"], deployment_sha256: r.deployment_sha256!, model_sha256: r.model_sha256!, verified_on: day, evidence_sha256: ia.evidence_sha256, root_sha256: r.root_sha256!, ...(ia.nonce ? { nonce_sha256: nonceSha256(ia.nonce.nonce) } : {}), ...(r.host_data ? { host_data: r.host_data } : {}) });
      checks.push({ id: "inference", result: "pass", on: day, method: `${ia.provider} (${ia.adapter}): ${r.platform} report, chain to vendor root ${r.root_sha256!.slice(0, 16)}…, deployment ${r.deployment_sha256!.slice(0, 16)}…, model ${r.model_sha256!.slice(0, 16)}… = build model`, evidence_sha256: ia.evidence_sha256 });
    }
  }
  const body = {
    v: 1 as const,
    type: "stet-agent-cert" as const,
    serial: o.serial,
    level: o.level,
    ...certBody(req),
    hardware,
    inference,
    checks,
    auditor: o.keyDoc.role === "auditor" ? { id: o.keyDoc.auditor!, license: o.license ?? null } : { id: "auditor:stet", license: null },
    issued,
    not_before: day,
    expires,
    status_uri: o.registry ? `${o.registry.replace(/\/+$/, "")}/v1/agents/${o.serial}.json` : undefined,
    issuer: { name: o.issuerName, key_id: o.keyDoc.key_id },
  };
  // Since 0.24: no verifier accepts a certificate of the wrong shape, and one in the log stops the check of the
  // whole registry. So the finished one is checked before anybody stores it, or the disclosures.
  let disclosures: string[] | undefined;
  const cert = clean(sealWith(o.priv, withHidden(body, { hide: o.hide, onDisclosures: o.onDisclosures && ((d) => void (disclosures = d)) }))) as AgentCert;
  const bad = certShapeProblems(cert);
  if (bad.length) throw new Error(`request: every verifier would refuse this certificate: ${bad.join("; ")}`);
  if (disclosures) o.onDisclosures!(disclosures);
  return cert;
}

/** A certificate of the state. A file that holds something else (null, a list) is damaged: name it, do not trip over it. */
function readCert(file: string): AgentCert {
  const c = readJson<AgentCert | null>(file);
  if (typeof c?.serial !== "string" || typeof c.agent?.id !== "string") throw new Error(`${file} is not an agent certificate (damaged): restore this file from your own copy of the state`);
  return c;
}

export function listCerts(state: string): AgentCert[] {
  const dir = statePaths(state).certs;
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => /^sac_\d{4}_\d{6}\.json$/.test(f))
    .sort()
    .map((f) => readCert(join(dir, f)));
}

/** One more than the highest serial of the files and of the log: a serial whose file was taken away is not used again. */
function nextSerial(state: string, year: string, log: LogEntry[]): string {
  const n = Math.max(0, ...[...listCerts(state), ...log].map((x) => (x.serial?.startsWith(`sac_${year}_`) ? Number(x.serial.slice(9)) : 0))) + 1;
  return `sac_${year}_${String(n).padStart(6, "0")}`;
}

/**
 * Issue into the issuer state folder: certificate file, log line, and an (empty) signed revocation list on first use.
 * Holds the state lock from the reuse checks to the log line (review M-3): two issues of one report, one succeeds.
 */
export function issueIntoState(state: string, req: AgentRequest, o: Omit<IssueOptions, "keyDoc" | "issuerName" | "serial"> & { serial?: string }): AgentCert {
  return withStateLock(state, () => issueIntoStateLocked(state, req, o));
}

/**
 * Since 0.22 (review E-004, R-002): one Web Bot Auth key belongs to one agent. A key that another agent's certificate
 * (not revoked, not expired; a replaced one too, until it expires) already names is refused, on issue and on renew.
 */
function wbaKeyClash(state: string, req: AgentRequest, logEntries: LogEntry[], issued: string): void {
  const keyid = req.agent.web_bot_auth?.keyid;
  if (!keyid) return;
  const listed = new Set(loadRevocations(state)?.entries.map((e) => e.serial));
  const issuer = loadIssuer(state);
  const revokedNow = (c: AgentCert) => listed.has(c.serial) || logEntries.some((e) => e.serial === c.serial && revokeLineCounts(e, issuer, c.issuer.key_id));
  const clash = listCerts(state).find((c) => c.agent.web_bot_auth?.keyid === keyid && c.agent.id !== req.agent.id && !revokedNow(c) && c.expires >= issued.slice(0, 10));
  if (clash) throw new Error(`the Web Bot Auth key ${keyid} is already bound to ${clash.agent.id} (${clash.serial}, until ${clash.expires} unless revoked): one key, one agent`);
}

type RevokedCerts = { list?: { serial: string; reason: string }[]; log: LogEntry[]; issuer: IssuerDoc | undefined };

/**
 * Since 0.24: fingerprint of each receipt and gateway key in a certificate that was revoked for
 * key_compromise -> that serial. Nobody knows which of the two keys was meant, so both count.
 */
export function compromisedKeys(certs: AgentCert[], r: RevokedCerts): Map<string, string> {
  const listed = new Set((r.list ?? []).filter((e) => e?.reason === "key_compromise").map((e) => e.serial));
  const hit = certs.filter((c) => listed.has(c.serial) || r.log.some((e) => e.serial === c.serial && e.reason === "key_compromise" && revokeLineCounts(e, r.issuer, c.issuer?.key_id)));
  return new Map(hit.flatMap((c) => agentKeys(c.agent).map((k) => [k.sha256, c.serial] as const)));
}

/** The receipt key and the gateway key, with their fingerprints. One that cannot be read is left out: other checks name it. */
export function agentKeys(agent: AgentPart): { name: "receipt key" | "gateway key"; sha256: string }[] {
  return ([["receipt key", agent?.receipt_key], ["gateway key", agent?.gateway_key]] as const).flatMap(([name, key]) => {
    try {
      return key === undefined ? [] : [{ name, sha256: keyFingerprint(key) }];
    } catch {
      return [];
    }
  });
}

/** A key that this issuer revoked as compromised gets no new certificate, whatever agent asks (since 0.24). */
function refuseCompromised(state: string, req: AgentRequest, issuer: IssuerDoc, log: LogEntry[]): void {
  const bad = compromisedKeys(listCerts(state), { list: loadRevocations(state)?.entries, log, issuer });
  const k = agentKeys(req.agent).find((x) => bad.has(x.sha256));
  if (!k) return;
  const how = k.name === "receipt key" ? say`a new folder for the agent (${command("stet init")}), or ${command("stet keys new --replace")} when the folder has no receipts` : command("stet gateway keygen --out <dir>");
  throw failure(say`the ${k.name} of this request (sha256 ${k.sha256.slice(0, 16)}…) is in ${bad.get(k.sha256)}, which was revoked for key_compromise: who has that key could sign as this agent. The operator makes a new key (${how}) and a new request (${command("stet agent init")})`);
}

function issueIntoStateLocked(state: string, req: AgentRequest, o: Omit<IssueOptions, "keyDoc" | "issuerName" | "serial"> & { serial?: string }): AgentCert {
  const keyDoc = signerFor(state, o.priv);
  const issuer = loadIssuer(state);
  const issued = o.issued ?? nowIso();
  if (Number.isNaN(Date.parse(issued))) throw new Error("bad issued time");
  const inWindow = trustedKey(issuer, keyDoc.key_id, [issuer.root], { on: issued.slice(0, 10) });
  if (!inWindow.ok) throw new Error(`cannot issue on ${issued.slice(0, 10)}: ${inWindow.why}`);
  refuseLater(issued);
  const p = statePaths(state);
  // Accreditation reads the log: fail closed when it does not verify (review N-1).
  const logCheck = verifyLog(readLogText(p.log), issuer, [issuer.root]);
  if (!logCheck.ok) throw new Error(`the issuer log does not verify: ${logCheck.problems.slice(0, 3).map((x) => `line ${x.seq} ${x.problem}`).join("; ")}`);
  const logEntries = logCheck.entries;
  const serial = o.serial ?? nextSerial(state, issued.slice(0, 4), logEntries);
  if (existsSync(join(p.certs, `${serial}.json`))) throw new Error(`${serial} exists already`);
  const accredited: Accredited = (d, k) => testerAccredited(issuer, [issuer.root], d, k, issued.slice(0, 10), logEntries);
  refuseCompromised(state, req, issuer, logEntries);
  wbaKeyClash(state, req, logEntries, issued);
  // Not a renewal, so nothing is kept hidden by itself. Asked before the signature: a registry publishes every
  // certificate of the state, a revoked one too.
  const shown = newlyShown(listCerts(state).filter((c) => c.agent.id === req.agent.id).reverse(), certBody(req));
  const open = [...shown.fields, ...shown.changed].filter((x) => !o.hide?.includes(x) && !o.reveal?.includes(x));
  if (open.length) throw new Error(`the new certificate would show ${open.join(", ")}, and an earlier certificate of ${req.agent.id} hides fields. If everyone may read them: --reveal ${open.join(",")}. If not: --hide ${open.join(",")} --disclosures-out <file>`);
  const attestFields = attestStateFields(state, req, o.attestPolicy, issuer, logEntries, issued);
  const inferenceFields = inferenceStateFields(state, req, o.inferencePolicy, issuer, logEntries, issued);
  const cert = issueCert(req, { ...o, issued, keyDoc, issuerName: issuer.name, serial, accredited });
  mkdirSync(p.certs, { recursive: true });
  writeJson(join(p.certs, `${serial}.json`), cert);
  if (!existsSync(p.revoked) && keyDoc.role === "issuing") {
    writeJson(p.revoked, signRevocations(o.priv, keyDoc.key_id, [], issued));
  }
  appendLog(state, o.priv, keyDoc.key_id, { event: "issue", serial, cert_sha256: certSha(cert), ...(cert.hardware ? attestFields : {}), ...extraRootField(cert, o.extraRoot), ...inferenceLogField(cert, inferenceFields, o.extraRoot) }, issued);
  return cert;
}

/** Since 0.24: a serial or an agent id is always looked up in the registry, never read as a file name (`./name` is one). */
export const isLookup = (ref: string): boolean => SERIAL_RE.test(ref) || AGENT_ID_RE.test(ref);

export const RENEW_REASONS = ["build_change", "scheduled"] as const;
export type RenewReason = (typeof RENEW_REASONS)[number];

/** Serials replaced by a renew line that an issuing key, or the old certificate's own key, signed (AGENT-CERT.md, Renew). */
export function supersededSerials(entries: { event: string; renews?: string; key_id: string }[], issuer: IssuerDoc | undefined, certKeyOf: (serial: string) => string | undefined): Set<string> {
  const out = new Set<string>();
  for (const e of entries) {
    if (e.event !== "renew" || typeof e.renews !== "string") continue;
    const role = issuer?.keys.find((k) => k.key_id === e.key_id)?.role;
    if (role === "issuing" || certKeyOf(e.renews) === e.key_id) out.add(e.renews);
  }
  return out;
}

/** How a request's build differs from a certificate's build: decision 1 in plan-build-fingerprint.md. */
export function buildChangeClass(old: AgentBuild | undefined, next: AgentBuild | undefined, level: Level): "none" | "minor" | "material" {
  if (!old && !next) return "none";
  if (!old || !next) return "material";
  if (old.material_sha256 !== next.material_sha256) return "material";
  const promptsMaterial = level === "audited" || old.prompts_material === true || next.prompts_material === true;
  if (old.prompts_sha256 !== next.prompts_sha256) return promptsMaterial ? "material" : "minor";
  return old.sha256 === next.sha256 ? "none" : "minor";
}

/**
 * The checks of an attestation that need the issuer state (review N-1), before issue or renew. The evidence is used
 * once in the whole state (certificates and log), unless the policy sets allow_evidence_reuse. A nonce must be signed
 * by a key of this issuer that was valid on its day, not be newer than the issue time, be at most max_age_days old,
 * and be used once. Returns the fields for the log line: evidence_sha256, attest_nonce, launch_tcb, and min_tcb "none" when the
 * policy accepts any firmware.
 */
export function attestStateFields(state: string, req: AgentRequest, policy: AttestPolicy | undefined, issuer: IssuerDoc, entries: LogEntry[], issued: string): Pick<LogEntry, "evidence_sha256" | "attest_nonce" | "min_tcb" | "launch_tcb"> {
  const a = req.attestation;
  if (!policy || !a || typeof a !== "object") return {};
  const snp = policy["sev-snp"];
  const reuse = snp?.allow_evidence_reuse === true;
  if (!reuse && typeof a.evidence_sha256 === "string") {
    const u = evidenceUse(state, entries, a.evidence_sha256);
    if (u) throw new Error(`the attestation does not verify: evidence_reused (this report was used already for ${u.cert ? u.cert : `log line ${u.line}`}: make a new report and run stet agent attest again)`);
  }
  const n = a.nonce;
  if (n !== undefined) checkStateNonce(state, req, n, snp, reuse, issuer, entries, issued, "the attestation does not verify", "stet issuer attest-nonce");
  return { ...(typeof a.evidence_sha256 === "string" ? { evidence_sha256: a.evidence_sha256 } : {}), ...(n ? { attest_nonce: n.nonce } : {}), ...(snp && !snp.min_tcb ? { min_tcb: "none" as const } : {}), ...(snp?.min_tcb && snp.allow_live_update ? { launch_tcb: "not_checked" as const } : {}) };
}

/**
 * Where a report (evidence_sha256) was used already in the issuer state: a certificate's hardware or (since 0.15)
 * inference entry, or a log line's evidence_sha256 or inference entry. Certificates first.
 */
function evidenceUse(state: string, entries: LogEntry[], ev: string): { cert?: string; line?: number } | undefined {
  const cert = listCerts(state).find((c) => c.hardware?.evidence_sha256 === ev || (Array.isArray(c.inference) && c.inference.some((i) => i?.evidence_sha256 === ev)));
  if (cert) return { cert: cert.serial };
  const line = entries.find((e) => e.evidence_sha256 === ev || (Array.isArray(e.inference) && e.inference.some((i) => i?.evidence_sha256 === ev)));
  return line ? { line: line.seq } : undefined;
}

/**
 * The state checks of an issuer nonce (hardware attestation and, since 0.15, inference): signed by a key of this
 * issuer valid on its day, not newer than the issue time, at most max_age_days old, for this agent and receipt key,
 * and (unless `reuse`) used once in the log and the certificates.
 */
function checkStateNonce(state: string, req: AgentRequest, n: AttestNonce, snp: Pick<SnpPolicy, "max_age_days"> | undefined, reuse: boolean, issuer: IssuerDoc, entries: LogEntry[], issued: string, prefix: string, again: string): void {
  const shape = nonceShapeProblems(n);
  if (shape.length) throw new Error(`${prefix}: nonce_invalid (${shape.join("; ")})`);
  const why = signedByTrusted(n, n.key_id, issuer, [issuer.root], { on: n.issued.slice(0, 10), roles: ["issuing", "auditor"] });
  if (why) throw new Error(`${prefix}: nonce_invalid (not a nonce of this issuer: ${why})`);
  const age = Date.parse(issued) - Date.parse(n.issued);
  if (age < 0) throw new Error(`${prefix}: nonce_invalid (the nonce is from ${n.issued}, after the issue time ${issued})`);
  if (snp?.max_age_days !== undefined && age > snp.max_age_days * 86_400_000) throw new Error(`${prefix}: nonce_expired (the nonce is from ${n.issued}, older than max_age_days ${snp.max_age_days}: get a new one with ${again})`);
  // A nonce made for one agent or receipt key (review M-2) is not valid for another.
  if (n.agent !== undefined && n.agent !== req.agent?.id) throw new Error(`${prefix}: nonce_wrong_subject (the nonce is for ${n.agent}, the request for ${req.agent?.id})`);
  if (n.receipt_key_sha256 !== undefined) {
    let fp: string | undefined;
    try {
      fp = keyFingerprint(req.agent.receipt_key);
    } catch {
      fp = undefined;
    }
    if (n.receipt_key_sha256 !== fp) throw new Error(`${prefix}: nonce_wrong_subject (the nonce is for receipt key ${n.receipt_key_sha256.slice(0, 16)}…, not this request's receipt key)`);
  }
  if (!reuse) {
    const used = entries.find((e) => e.attest_nonce === n.nonce || (Array.isArray(e.inference) && e.inference.some((i) => i?.nonce === n.nonce)));
    if (used) throw new Error(`${prefix}: nonce_reused (log line ${used.seq} used this nonce: get a new one with ${again})`);
    // Also every certificate in the state (review M-1): a log that lost lines or a copied certificate still counts.
    const nsha = nonceSha256(n.nonce);
    const cert = listCerts(state).find((c) => c.hardware?.nonce_sha256 === nsha || (Array.isArray(c.inference) && c.inference.some((i) => i?.nonce_sha256 === nsha)));
    if (cert) throw new Error(`${prefix}: nonce_reused (${cert.serial} used this nonce: get a new one with ${again})`);
  }
}

/** One log item per inference entry (since 0.15). */
export type InferenceLogItem = NonNullable<LogEntry["inference"]>[number];

/**
 * The state checks of the request's inference attestations (since 0.15), before issue or renew: each report and each
 * nonce is used once in the whole state (certificates and log, hardware and inference), unless the provider's platform
 * policy sets allow_evidence_reuse; inside one request no report or nonce may appear twice, also not shared with the
 * hardware attestation. Returns the log items (provider, evidence_sha256, nonce, min_tcb "none").
 */
export function inferenceStateFields(state: string, req: AgentRequest, policy: InferencePolicy | undefined, issuer: IssuerDoc, entries: LogEntry[], issued: string): InferenceLogItem[] {
  const list = req.inference_attestations;
  if (!policy || !Array.isArray(list)) return [];
  const seenEv = new Set<string>(typeof req.attestation?.evidence_sha256 === "string" ? [req.attestation.evidence_sha256] : []);
  const seenNonce = new Set<string>(typeof req.attestation?.nonce?.nonce === "string" ? [req.attestation.nonce.nonce] : []);
  const out: InferenceLogItem[] = [];
  for (const ia of list) {
    if (!ia || typeof ia !== "object") continue; // shape problems fail in issueCert
    const prefix = `the inference attestation for ${String(ia.provider)} does not verify`;
    const entry = typeof ia.provider === "string" && Object.prototype.hasOwnProperty.call(policy.providers ?? {}, ia.provider) ? policy.providers[ia.provider] : undefined;
    const snp = entry?.platforms?.["sev-snp"];
    const reuse = snp?.allow_evidence_reuse === true;
    if (typeof ia.evidence_sha256 === "string") {
      if (seenEv.has(ia.evidence_sha256)) throw new Error(`${prefix}: evidence_reused (the same report is in this request twice)`);
      seenEv.add(ia.evidence_sha256);
      if (!reuse) {
        const u = evidenceUse(state, entries, ia.evidence_sha256);
        if (u) throw new Error(`${prefix}: evidence_reused (this report was used already for ${u.cert ? u.cert : `log line ${u.line}`}: get a new report from the provider and run stet agent attest-inference again)`);
      }
    }
    const n = ia.nonce;
    if (n !== undefined) {
      if (typeof n?.nonce === "string") {
        if (seenNonce.has(n.nonce)) throw new Error(`${prefix}: nonce_reused (the same nonce is in this request twice: one nonce per attestation)`);
        seenNonce.add(n.nonce);
      }
      checkStateNonce(state, req, n, snp, reuse, issuer, entries, issued, prefix, "stet issuer attest-nonce");
    }
    out.push({ provider: String(ia.provider), ...(typeof ia.evidence_sha256 === "string" ? { evidence_sha256: ia.evidence_sha256 } : {}), ...(n ? { nonce: n.nonce } : {}), ...(snp && !snp.min_tcb ? { min_tcb: "none" as const } : {}), ...(snp?.min_tcb && snp.allow_live_update ? { launch_tcb: "not_checked" as const } : {}) } as InferenceLogItem);
  }
  return out;
}

/** The log field for a certificate with `inference`: one item per entry, plus extra_root_sha256 when its chain ends in the extra root. */
function inferenceLogField(cert: AgentCert, items: InferenceLogItem[], extraRoot: string | undefined): Pick<LogEntry, "inference"> {
  if (!cert.inference) return {};
  return {
    inference: cert.inference.map((e) => {
      const item = items.find((i) => i.provider === e.provider) ?? { provider: e.provider, evidence_sha256: e.evidence_sha256 };
      return { ...item, ...(e.host_data ? { host_data: e.host_data } : {}), ...(extraRoot && e.root_sha256 === extraRoot && !isPinnedArk(e.root_sha256) ? { extra_root_sha256: e.root_sha256 } : {}) };
    }),
  };
}

/**
 * A fresh nonce for an operator's attestation (stet issuer attest-nonce), signed by an issuing or auditor key.
 * Since 0.14 it can name the agent and/or the receipt key it is for (review M-2); issue checks them.
 */
export function makeAttestNonce(state: string, priv: KeyObject, issued = nowIso(), subject: { agent?: string; receiptKeySha256?: string } = {}): AttestNonce {
  const keyDoc = signerFor(state, priv);
  if (subject.agent !== undefined && !AGENT_ID_RE.test(subject.agent)) throw new Error("--agent must be agent:<domain>/<name>");
  if (subject.receiptKeySha256 !== undefined && !/^[0-9a-f]{64}$/.test(subject.receiptKeySha256)) throw new Error("the receipt key sha256 must be 64 hex characters");
  return sealWith(priv, {
    v: 1 as const,
    type: "stet-attest-nonce" as const,
    nonce: randomBytes(32).toString("hex"),
    issued,
    key_id: keyDoc.key_id,
    ...(subject.agent !== undefined ? { agent: subject.agent } : {}),
    ...(subject.receiptKeySha256 !== undefined ? { receipt_key_sha256: subject.receiptKeySha256 } : {}),
  }) as AttestNonce;
}

/** The log field for a certificate whose attestation chain ends in an extra root (--trust-extra-root), not a pinned one. */
function extraRootField(cert: AgentCert, extraRoot: string | undefined): Pick<LogEntry, "extra_root_sha256"> {
  const r = cert.hardware?.root_sha256;
  return r && extraRoot && r === extraRoot && !isPinnedArk(r) ? { extra_root_sha256: r } : {};
}

export type RenewOptions = Omit<IssueOptions, "keyDoc" | "issuerName" | "serial" | "level"> & {
  reason: RenewReason;
  level?: "verified" | "audited";
  reveal?: string[]; // since 0.24: fields that the old certificate may hide and the new one shows on purpose
};
type Renewed = { cert: AgentCert; change: "none" | "minor" | "material"; hidden: string[] };

/** Replace a certificate: a new serial, a renew line in the log that names the old serial. Under the state lock (M-3). */
export function renewIntoState(state: string, oldSerial: string, req: AgentRequest, o: RenewOptions): Renewed {
  return withStateLock(state, () => renewIntoStateLocked(state, oldSerial, req, o));
}

/**
 * A certificate and all that it replaced, the newest first, by the renew lines of the log. One that cannot be read
 * counts as one that hides something: nobody can say what it showed.
 */
export function renewChain(cert: AgentCert, log: string[], read: (serial: string) => AgentCert | undefined): object[] {
  const from = new Map<string, string>();
  for (const line of log) {
    try {
      const e = JSON.parse(line) as LogEntry | null;
      if (e?.event === "renew" && typeof e.serial === "string" && typeof e.renews === "string") from.set(e.serial, e.renews);
    } catch {} // verifyLog names a broken line
  }
  const out: object[] = [cert];
  const seen = new Set([cert.serial]);
  for (let s = from.get(cert.serial); s !== undefined && !seen.has(s); s = from.get(s)) {
    seen.add(s);
    out.push((SERIAL_RE.test(s) ? read(s) : undefined) ?? { _sd: ["unknown"] });
  }
  return out;
}

function renewIntoStateLocked(state: string, oldSerial: string, req: AgentRequest, o: RenewOptions): Renewed {
  if (!RENEW_REASONS.includes(o.reason)) throw new Error(`--reason must be one of ${RENEW_REASONS.join(", ")}`);
  if (!SERIAL_RE.test(oldSerial)) throw new Error("bad serial");
  const p = statePaths(state);
  const oldFile = join(p.certs, `${oldSerial}.json`);
  if (!existsSync(oldFile)) throw new Error(`no certificate ${oldSerial} in ${state}`);
  const old = readCert(oldFile);
  if (old.level === "self_declared") throw new Error("a self-declared certificate cannot be renewed by an issuer: issue a new one");
  if (!verifyRequest(req)) throw new Error("the request signature does not match agent.receipt_key (key possession not proven)");
  if (req.agent.id !== old.agent.id) throw new Error(`the request is for ${req.agent.id}, the certificate for ${old.agent.id}`);
  if (req.operator.domain !== old.operator.domain) throw new Error("the operator domain changed: issue a new certificate");
  if (!samePublicKey(req.agent.receipt_key, old.agent.receipt_key)) throw new Error("the receipt key changed: issue a new certificate");
  // Since 0.24: what the old certificate hides stays hidden. The request has all fields in clear text.
  const reveal = new Set(o.reveal);
  for (const x of reveal) if (!hideable(x)) throw new Error(`--reveal ${x}: this field cannot be hidden, so it is always shown`);
  const both = o.hide?.filter((x) => reveal.has(x)) ?? [];
  if (both.length) throw new Error(`${both.join(", ")}: in --hide and in --reveal`);
  const shown = newlyShown(renewChain(old, readLogText(p.log), (s) => (existsSync(join(p.certs, `${s}.json`)) ? readCert(join(p.certs, `${s}.json`)) : undefined)), certBody(req));
  // A limit that everyone could read and that now has another value: only a person knows if the new one may be public.
  const asked = shown.changed.filter((x) => !reveal.has(x) && !o.hide?.includes(x));
  if (asked.length) throw new Error(`${asked.join(", ")}: the new limit is not the one that ${oldSerial} shows, and this certificate or one before it hides fields. If everyone may read the new limit: --reveal ${asked.join(",")}. If not: --hide ${asked.join(",")} --disclosures-out <file>`);
  const hidden = [...new Set([...(o.hide ?? []), ...shown.fields.filter((x) => !reveal.has(x))])].sort();
  if (hidden.length && !o.onDisclosures) throw new Error(`the new certificate hides ${hidden.join(", ")}${o.hide?.length ? "" : `, because ${oldSerial} or one before it hides fields, and nobody could read these`}: add --disclosures-out <file> (send that file to the operator, never publish it). To show a field to everyone on purpose: --reveal <field>`);
  const issuerDoc = loadIssuer(state);
  const logCheck = verifyLog(readLogText(p.log), issuerDoc, [issuerDoc.root]);
  if (!logCheck.ok) throw new Error(`the issuer log does not verify: ${logCheck.problems.slice(0, 3).map((x) => `line ${x.seq} ${x.problem}`).join("; ")}`);
  refuseCompromised(state, req, issuerDoc, logCheck.entries);
  // Revoked in the list or in the log (review G-010).
  if (loadRevocations(state)?.entries.some((e) => e.serial === oldSerial) || logCheck.entries.some((e) => e.serial === oldSerial && revokeLineCounts(e, issuerDoc, old.issuer.key_id))) throw new Error(`${oldSerial} is revoked: issue a new certificate`);
  if (supersededSerials(logCheck.entries, issuerDoc, (s) => (s === oldSerial ? old.issuer.key_id : undefined)).has(oldSerial)) throw new Error(`${oldSerial} was renewed already: renew the newest certificate`);
  const level = o.level ?? old.level;
  const issued = o.issued ?? nowIso();
  wbaKeyClash(state, req, logCheck.entries, issued);
  const day = issued.slice(0, 10);
  // Anything but the build that differs from the old certificate makes the change material (review G-003):
  // a new mandate, operator detail, facts key or agent field must pass all checks again.
  const sameApartFromBuild = canonical(renewComparable(certBody(req))) === canonical(renewComparable(certBody(old as unknown as AgentRequest)));
  const buildClass = buildChangeClass(old.agent.build, req.agent.build, level);
  const change = !sameApartFromBuild ? "material" : buildClass;
  const pass = (id: string) => o.checks.some((c) => c.id === id && c.result === "pass");
  let checks = o.checks;
  let days = o.days;
  // scheduled with a material change at audited still needs the auditor's build review (review G-010).
  if (o.reason === "scheduled" && change === "material" && level === "audited" && !pass("build_review")) throw new Error("a material change at audited needs a passing build_review check, also with --reason scheduled");
  if (o.reason === "build_change") {
    if (buildClass === "none") throw new Error("the request has the same build as the certificate: nothing to renew for build_change");
    if (level !== old.level) throw new Error("a build_change renewal keeps the level: use --reason scheduled to change it");
    if (change === "minor") {
      if (!pass("behavior_retest")) throw new Error("a minor build change needs a passing behavior_retest check (stet behave on the new build)");
      if (day > old.expires) throw new Error(`${oldSerial} expired on ${old.expires}: use --reason scheduled`);
      // The old checks stay true for a minor change; the retest replaces an older one.
      // An old "inference" check never carries over (since 0.15): only a fresh verification adds it again.
      // An attestation or inference check is never carried: it was true for the old build only. A fresh report adds a
      // new one (review #42 F-4, also PR #43).
      checks = [...old.checks.filter((c) => !NEVER_CARRIED.has(c.id) && !o.checks.some((n) => n.id === c.id)), ...o.checks];
      days = Math.round((Date.parse(`${old.expires}T00:00:00Z`) - Date.parse(`${day}T00:00:00Z`)) / 86_400_000);
    } else if (level === "audited" && !pass("build_review")) {
      throw new Error("a material build change at audited needs a passing build_review check (the auditor reviewed the diff and the new behaviour report)");
    }
  }
  const keyDoc = signerFor(state, o.priv);
  const issuer = issuerDoc;
  const inWindow = trustedKey(issuer, keyDoc.key_id, [issuer.root], { on: day });
  if (!inWindow.ok) throw new Error(`cannot issue on ${day}: ${inWindow.why}`);
  if (keyDoc.role === "auditor" && old.issuer.key_id !== keyDoc.key_id) throw new Error(`only an issuing key or ${old.issuer.key_id} can renew ${oldSerial}`);
  refuseLater(issued);
  const serial = nextSerial(state, issued.slice(0, 4), logCheck.entries);
  if (existsSync(join(p.certs, `${serial}.json`))) throw new Error(`${serial} exists already`);
  const accredited: Accredited = (d, k) => testerAccredited(issuer, [issuer.root], d, k, day, logCheck.entries);
  // A renewal with attestation needs a fresh report, not the old certificate's or any other (review F-5, N-1).
  const attestFields = attestStateFields(state, req, o.attestPolicy, issuer, logCheck.entries, issued);
  const inferenceFields = inferenceStateFields(state, req, o.inferencePolicy, issuer, logCheck.entries, issued);
  const cert = issueCert(req, { ...o, hide: hidden, checks, days, level, issued, keyDoc, issuerName: issuer.name, serial, accredited });
  writeJson(join(p.certs, `${serial}.json`), cert);
  appendLog(state, o.priv, keyDoc.key_id, { event: "renew", serial, cert_sha256: certSha(cert), renews: oldSerial, reason: o.reason, ...(cert.hardware ? attestFields : {}), ...extraRootField(cert, o.extraRoot), ...inferenceLogField(cert, inferenceFields, o.extraRoot) }, issued);
  return { cert, change, hidden };
}

/** The parts of a certificate body that a minor renewal must keep: all but agent.build and the receipts head. */
function renewComparable(b: ReturnType<typeof certBody>) {
  // key_storage (since 0.14) is a declared claim about the same receipt key: adding or changing it is not material.
  const { build: _b, key_storage: _k, ...agent } = b.agent as AgentPart;
  return clean({ agent, operator: b.operator, mandate: b.mandate, facts: b.facts, links: b.links });
}

const readLogText = (path: string) => (existsSync(path) ? readFileSync(path, "utf8").split("\n").filter(Boolean) : []);

// ---------- verify ----------

export type Reason =
  | "strict_unchecked" // stet agent verify --strict: revocation, log or domain could not be checked
  | "bad_format"
  | "bad_signature"
  | "untrusted_issuer"
  | "not_yet_valid"
  | "expired"
  | "revoked"
  | "bad_revocation_list"
  | "not_in_log"
  | "domain_mismatch"
  | "bad_receipts"
  | "receipts_unchecked" // since 0.28: no receipt breaks a rule, but the certificate of an agent that asked for a call was not given
  | "cert_mismatch" // since 0.24: a lookup by serial, agent id, URL or domain list gave another certificate
  | "status_unchecked"
  | "status_rollback" // since 0.24: the registry log differs from the one this machine saw before
  | "status_stale" // since 0.24: the revocation list from the registry is long past its next_update
  | "wba_key_missing"
  | "bad_disclosure"
  | "self_declared"
  | "build_changed"
  | "build_unreported"
  | "superseded"
  | "evidence_bad"
  | "evidence_expired"
  | "evidence_build_mismatch"
  | "evidence_missing"
  | "mandate_bad_signature"; // since 0.20: mandate.signature does not verify

export interface CertCheck {
  valid: boolean; // true only for a Stet Certified certificate with no failed check
  status: "certified" | "self_declared" | "invalid";
  label: string | null; // "Stet Certified Agent: Verified" only when valid
  serial?: string;
  level?: Level;
  agent?: string;
  operator?: { legal_name: string; domain: string };
  mandate?: MandateSummary;
  not_before?: string; // YYYY-MM-DD
  expires?: string;
  issuer?: string;
  reasons: Reason[];
  details: string[];
  warnings: string[];
  /** mandate_checked (since 0.24): false when the receipts were not compared with a mandate summary (the certificate has none). */
  receipts?: { ok: boolean; count: number; problems: { id: string; problem: string; detail?: string }[]; warnings?: string[]; checked_by?: { gateway: number; agent: number; drill?: number }; mandate_checked?: boolean };
  disclosed?: { revealed: string[]; hidden: number }; // certificates with hidden fields (disclose.ts)
  // since 0.20: a mandate signature that verifies. key_confirmed: the issuer named this key in its mandate_signed check
  // (always false for self-declared: the operator's word only).
  mandate_signature?: { signed_by: string; signed_at: string; key_sha256: string; key_confirmed: boolean };
  retest_due?: boolean; // a minor build change since the certificate: run stet behave again and renew
  hardware?: HardwarePart; // since 0.13: the issuer verified platform attestation for the receipt key
  key_storage?: KeyStorage; // since 0.14: where the operator says the receipt key is kept (declared, not checked)
  attested?: boolean; // since 0.13: valid and carries hardware (proof level "attested" on top of the level)
  inference?: InferencePart[]; // since 0.15: the issuer verified attested inference at these providers
  inference_attested?: string[]; // since 0.15: valid, and these providers' entries end in a pinned root (shown in the label)
  evidence?: EvidenceResult[]; // since 0.13: each tester statement the certificate lists, with its status
  acts?: ActCheck[]; // since 0.23: with VerifyOptions.act, two questions per past action; never changes valid
  /** Since 0.29, only for a self-declared certificate: its domain names this agent with this key (domainagent.ts). Never changes valid. */
  domain_confirmed?: { domain: string; key_sha256: string; read: string };
}

/**
 * Read-only facts of one certificate check: what each step did and found (stet report --audit --framework reads them,
 * src/frameworkmap.ts). They change no decision, reason or warning. They are kept beside the result, not in it, so
 * no existing output changes: certCheckFacts(result) gives them for a result object that verifyCert returned.
 */
export interface CertCheckFacts {
  check_ms: number; // the time the dates and next_update were judged at (VerifyOptions.now, else the end of `on`, else the clock)
  self_declared: boolean; // the certificate's level
  signature_verified: boolean; // the certificate signature verifies: with the issuer key (Stet) or agent.receipt_key (self-declared). For a Stet certificate this means nothing without issuer_trusted: the key can be one that no root vouches for
  issuer_trusted: boolean; // Stet only: the issuer key is trusted under the roots for the issue date (and belongs to the auditor named)
  receipt_key_sha256?: string; // fingerprint of agent.receipt_key
  gateway_key_sha256?: string; // fingerprint of agent.gateway_key, when the certificate names one
  mandate_sha256: string; // the mandate hash the certificate carries
  receipts_given: boolean;
  accepted: Map<string, "agent" | "gateway">; // sha256 of each receipt line whose signature verified, and with which of the certificate's keys; "gateway" only for an act receipt with checked_by gateway (the rule of checkReceipts)
  hidden_fields: number; // mandate or other fields that are hidden and were not disclosed for this check
  opened?: AgentCert; // since 0.27: the certificate with the disclosed fields in their places (disclose.ts)
  revocation: { given: boolean; verified: boolean; listed: boolean; updated?: string; next_update?: string }; // verified: signature, issuer and log head hold
  log: { given: boolean; verified: boolean; issue_entry: boolean; revoke_entry: boolean; renewed_on?: string }; // issue_entry: an entry for this serial and certificate hash
  cert: AgentCert; // since 0.26 (answers.ts): the certificate that was checked, as given. Nothing in it is trusted before the fields above say so
  issuer?: IssuerDoc; // since 0.26: the issuer document and the roots of this check, to judge an answer that Stet signed
  roots: string[];
  stops: KeyStops; // the keys that the root stopped, from the log of this check: an older issuer document does not bring one back
}
/** The warnings that say: a step could not run, or not with files of today. `stet agent verify --strict` and a trust page refuse them. */
export const openWarnings = (r: CertCheck): string[] => r.warnings.filter((w) => /^(revocation|log|domain|rollback|evidence) not checked|^(status_stale|status_rollback|head_not_checked)\b/.test(w));
const CHECK_FACTS = new WeakMap<CertCheck, CertCheckFacts>();
export const certCheckFacts = (c: CertCheck): CertCheckFacts | undefined => CHECK_FACTS.get(c);

export interface VerifyOptions {
  roots: string[];
  rootsSource?: "pinned" | "override";
  issuer?: IssuerDoc;
  revoked?: RevocationList;
  log?: string[];
  domainSerials?: string[]; // serials listed at https://<domain>/.well-known/stet-agent.json
  receipts?: string[]; // receipt lines to check against agent.receipt_key and the mandate hash
  on?: string;
  now?: Date; // for next_update of the revocation list; default the clock
  staleGraceMs?: number; // since 0.24: a list this long past its next_update fails (status_stale); default only a warning
  seen?: Seen; // since 0.24: what this machine saw at the registry before (seen.ts)
  mandate?: { summary?: MandateSummary; hidden: number }; // the disclosed view (disclose.ts) for the receipts check
  extraTeeRoots?: string[]; // since 0.14: vendor root keys (sha256) to accept for `attested` besides the pinned AMD roots
  requesters?: Map<string, RequesterView>; // since 0.15: certificates of agents that receipts name in on_behalf_of
  act?: string; // since 0.23: "all" or one act receipt id: add `acts` (authorization and applicability per action)
}

/** Checks a minor renewal never carries forward: each was true for the old build only. */
const NEVER_CARRIED: ReadonlySet<string> = new Set(["attestation", "inference"]);

const AGENT_KEYS = ["id", "name", "purpose", "receipt_key", "gateway_key", "runtime", "autonomy", "web_bot_auth", "build", "key_storage"];

/** Why a gateway key cannot be named in a certificate, or undefined. Ed25519 or (since 0.13) P-256, not the receipt key. */
export function gatewayKeyProblem(key: unknown, receiptKey: unknown): string | undefined {
  if (typeof key !== "string") return "must be an Ed25519 or P-256 public key (SPKI PEM)";
  try {
    if (!keyAlgOf(createPublicKey(key))) return "must be an Ed25519 or P-256 key, not of small order";
  } catch {
    return "is not a valid public key PEM";
  }
  // The agent holds the receipt key: a gateway key equal to it would prove nothing (GATEWAY.md).
  if (typeof receiptKey === "string" && samePublicKey(key, receiptKey)) return "must be another key than the receipt key";
  return undefined;
}
const TOP_KEYS = ["v", "type", "serial", "level", "agent", "operator", "mandate", "facts", "receipts", "links", "evidence", "hardware", "inference", "checks", "auditor", "issued", "not_before", "expires", "status_uri", "issuer", "_sd", "sd_alg", "sig"];
const REQUIRED_KEYS = ["v", "type", "serial", "level", "agent", "operator", "mandate", "checks", "auditor", "issued", "not_before", "expires", "issuer", "sig"];

/** `warnings`: receives what was accepted only because the certificate is older than 0.24 (mandate.ts, legacy). */
export function certShapeProblems(c: unknown, warnings?: string[]): string[] {
  if (!c || typeof c !== "object" || Array.isArray(c)) return ["not a JSON object"];
  const x = c as Record<string, unknown>;
  const p: string[] = [];
  for (const k of REQUIRED_KEYS) if (x[k] === undefined) p.push(`missing ${k}`);
  for (const k of Object.keys(x)) if (!TOP_KEYS.includes(k)) p.push(`unknown field ${k}`);
  if (x.v !== 1 || x.type !== "stet-agent-cert") p.push("not a stet-agent-cert v1");
  if (!["self_declared", "verified", "audited"].includes(x.level as string)) p.push("bad level");
  if (x._sd !== undefined && (!Array.isArray(x._sd) || !x._sd.every((d) => typeof d === "string" && /^[0-9a-f]{64}$/.test(d)) || x.sd_alg !== "sha-256")) p.push("_sd must be a list of sha-256 hex digests with sd_alg sha-256");
  if (x._sd === undefined && x.sd_alg !== undefined) p.push("sd_alg without _sd");
  const a = x.agent as AgentPart | undefined;
  if (!a || typeof a.id !== "string" || typeof a.receipt_key !== "string") p.push("agent needs id and receipt_key");
  else if (!publicKeyAlg(a.receipt_key)) p.push("agent.receipt_key must be an Ed25519 or P-256 public key, not of small order");
  // Unknown agent fields fail closed, so a future field is never silently ignored (review F-002).
  if (a && typeof a === "object") for (const k of Object.keys(a)) if (!AGENT_KEYS.includes(k)) p.push(`unknown field agent.${k}`);
  if (a && typeof a === "object" && a.gateway_key !== undefined) {
    const g = gatewayKeyProblem(a.gateway_key, a.receipt_key);
    if (g) p.push(`agent.gateway_key ${g}`);
  }
  if (a?.web_bot_auth !== undefined) {
    const w = a.web_bot_auth;
    if (!w || typeof w.keyid !== "string" || !KEYID_RE.test(w.keyid)) p.push("agent.web_bot_auth.keyid must be a base64url SHA-256 JWK thumbprint");
    const o2 = x.operator as OperatorPart | undefined;
    if (!w || typeof w.directory !== "string" || w.directory !== wbaDirectoryUrl(String(o2?.domain))) p.push("agent.web_bot_auth.directory must be https://<operator.domain>/.well-known/http-message-signatures-directory");
  }
  if (a?.build !== undefined) {
    const b = a.build as unknown as Record<string, unknown> | null;
    const hex = (v: unknown) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
    if (!b || typeof b !== "object" || Array.isArray(b)) p.push("agent.build must be an object");
    else {
      for (const k of ["sha256", "material_sha256", "prompts_sha256"]) if (!hex(b[k])) p.push(`agent.build.${k} must be a sha256 hex digest`);
      if (b.proof !== "declared") p.push("agent.build.proof must be declared (signed and attested are not defined yet)");
      if (b.prompts_material !== undefined && b.prompts_material !== true) p.push("agent.build.prompts_material must be true or left out");
      for (const k of Object.keys(b)) if (!["sha256", "material_sha256", "prompts_sha256", "prompts_material", "proof"].includes(k)) p.push(`unknown field agent.build.${k}`);
    }
  }
  if (a && typeof a === "object" && a.key_storage !== undefined) p.push(...keyStorageProblems(a.key_storage));
  const o = x.operator as OperatorPart | undefined;
  if (!o || typeof o.legal_name !== "string" || typeof o.domain !== "string") p.push("operator needs legal_name and domain");
  const m = x.mandate as MandatePart | undefined;
  if (!m || typeof m.sha256 !== "string") p.push("mandate needs sha256");
  // Since 0.24 (AGENT-CERT.md, Unknown mandate fields): an unknown field in mandate or mandate.summary fails closed,
  // and actions, limits and human_approval_over are type-checked. A hidden field (_sd) may be summary.actions.
  p.push(...mandatePartProblems(m, { hidden: Array.isArray(x._sd) && x._sd.length > 0, mode: "verify", issued: x.issued, warnings }));
  if (m?.signature !== undefined) {
    const s = m.signature as unknown as Record<string, unknown>;
    if (!s || typeof s !== "object" || Array.isArray(s)) p.push("mandate.signature must be an object");
    else {
      if (typeof s.signed_at !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(s.signed_at)) p.push("mandate.signature.signed_at must be an ISO time in UTC (YYYY-MM-DDTHH:MM:SSZ)");
      if (typeof s.key !== "string") p.push("mandate.signature.key must be a public key PEM");
      if (typeof s.sig !== "string") p.push("mandate.signature.sig must be a string");
      for (const k of Object.keys(s)) if (!["signed_at", "key", "sig"].includes(k)) p.push(`unknown field mandate.signature.${k}`);
      if (typeof m.signed_by !== "string") p.push("mandate.signature needs mandate.signed_by");
    }
  }
  if (m?.summary && typeof m.summary === "object") {
    p.push(...approversShapeProblems((m.summary as MandateSummary).approvers));
    try {
      parseOnBehalf(m.summary as unknown as Record<string, unknown>, "mandate.summary");
    } catch (e) {
      p.push((e as Error).message);
    }
  }
  if (m?.summary && typeof m.summary === "object" && (m.summary as MandateSummary).arg_rules !== undefined) {
    try {
      parseArgRules((m.summary as MandateSummary).arg_rules, "mandate.summary");
    } catch (e) {
      p.push((e as Error).message);
    }
  }
  if (!Array.isArray(x.checks)) p.push("checks must be a list");
  else
    for (const c of x.checks as Record<string, unknown>[]) {
      if (c?.key_sha256 === undefined) continue;
      if (c.id !== "mandate_signed") p.push(`check ${String(c.id)}: key_sha256 only on mandate_signed`);
      else if (typeof c.key_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(c.key_sha256)) p.push("check mandate_signed: key_sha256 must be 64 hex characters");
    }
  p.push(...certEvidenceProblems(x.evidence));
  if (x.hardware !== undefined) {
    p.push(...hardwareShapeProblems(x.hardware));
    // Only an issuer that checked the evidence may say "attested" (since 0.13).
    if (x.level === "self_declared") p.push("a self-declared certificate cannot carry hardware");
  }
  if (x.inference !== undefined) {
    p.push(...inferenceShapeProblems(x.inference));
    // Only an issuer that checked the provider's evidence may say "attested inference" (since 0.15).
    if (x.level === "self_declared") p.push("a self-declared certificate cannot carry inference");
  }
  const i = x.issuer as AgentCert["issuer"] | undefined;
  if (!i || typeof i.key_id !== "string") p.push("issuer needs key_id");
  for (const k of ["not_before", "expires"]) if (typeof x[k] !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(x[k] as string)) p.push(`${k} must be YYYY-MM-DD`);
  if (typeof x.issued !== "string" || Number.isNaN(Date.parse(x.issued))) p.push("issued must be an ISO time");
  if (x.level !== "self_declared" && (typeof x.serial !== "string" || !SERIAL_RE.test(x.serial))) p.push("bad serial");
  return p;
}

/** Check receipt lines against a certificate: signatures with agent.receipt_key, the chain, and the mandate hash. */
/**
 * `view`: the disclosed mandate (disclose.ts) and how many fields stay hidden. Without it, every hidden field counts
 * as undisclosed. Hidden fields may be mandate fields (actions, limits, human_approval_over), so the receipts cannot
 * be checked against the full mandate: problem mandate_hidden (fail closed).
 */
export function checkReceipts(cert: AgentCert, lines: string[], view?: { summary?: MandateSummary; hidden: number }, requesters?: Map<string, RequesterView>, signers?: Map<string, Signer>, refusedTimes?: Set<string>): NonNullable<CertCheck["receipts"]> {
  const sd = (cert as unknown as { _sd?: unknown })._sd;
  const hidden = view ? view.hidden : Array.isArray(sd) ? sd.length : 0;
  const summary = view ? view.summary : cert.mandate.summary;
  // Signatures: each line by agent.receipt_key, or (since 0.13) an act receipt by agent.gateway_key (GATEWAY.md).
  // Chain, seq and JSON only: every signature is checked once below (receiptSigner), not twice (since 0.18).
  const v = verifyLines(lines, cert.agent.receipt_key, undefined, { signatures: false });
  const problems: { id: string; problem: string; detail?: string }[] = v.problems.filter((x) => x.problem !== "bad_signature");
  const signerOf = new Map<Receipt, Signer>();
  const gk = cert.agent.gateway_key;
  const acts: Receipt[] = [];
  const by: { gateway: number; agent: number; drill?: number } = { gateway: 0, agent: 0 };
  let unproven = 0;
  const notVia: string[] = [];
  const otherName: string[] = []; // act receipts that name another agent, without an approval or a signed request
  for (const line of lines) {
    let r: Receipt;
    try {
      r = JSON.parse(line) as Receipt;
    } catch {
      continue;
    }
    if (!r || typeof r !== "object") continue;
    const signer = receiptSigner(cert, r);
    signerOf.set(r, signer);
    signers?.set(line, signer);
    if (!signer) problems.push({ id: r.id, problem: "bad_signature" });
    else if (signer === "gateway" && (r.kind !== "act" || r.checked_by !== "gateway")) problems.push({ id: r.id, problem: "bad_signature", detail: "the gateway key signs only act receipts with checked_by gateway" });
    if (r.mandate_sha256 && r.mandate_sha256 !== cert.mandate.sha256) problems.push({ id: r.id, problem: "mandate_mismatch" });
    // Since 0.24: an act receipt must name the certificate's agent. Approvals and signed requests bind the receipt's
    // own `agent`, so without this a key holder could count an approval a person gave to another agent.
    // Only where the binding matters (a signed approval or a signed request on the receipt): an old log whose
    // receipts were recorded with another spelling of the agent name stays valid, with a warning.
    if (r.kind === "act" && r.agent !== cert.agent.id) {
      if (r.approval !== undefined || r.on_behalf_request !== undefined) problems.push({ id: r.id, problem: "agent_mismatch", detail: `the receipt names ${String(r.agent)}, the certificate is for ${cert.agent.id}` });
      else otherName.push(r.id);
    }
    acts.push(r);
    if (r.kind !== "act" || !signer) continue;
    if (signer === "gateway") {
      by.gateway++;
      // Since 0.24: a drill record. stet agent drill wrote it with the gateway key; no running gateway checked it.
      if (r.drill !== undefined) by.drill = (by.drill ?? 0) + 1;
    } else {
      by.agent++;
      if (r.checked_by === "gateway") unproven++;
      // With a gateway key in the certificate, a call that ran without it skipped the gateway.
      if (gk && (r.outcome === "ok" || r.outcome === "error" || r.outcome === "unknown")) notVia.push(r.id);
    }
  }
  const warnings: string[] = (v.warnings ?? []).filter((w) => w.startsWith("unknown_fields")); // bad_ts is a problem here
  // Since 0.24: the certificate names the last receipt at check time. A log without that line was cut or started
  // again, and what it held then is not shown. A log that the gateway writes in a folder of its own never had it.
  const head = cert.receipts?.head_sha256;
  if (head !== undefined && !lines.some((l) => sha(l) === head)) {
    const detail = `no line of this log is the last receipt that the certificate names (${head}): the log was cut, or it is another one`;
    if (lines.length && by.gateway && acts.every((r) => signerOf.get(r) === "gateway")) warnings.push(`head_not_checked: ${detail}. All its receipts are of the gateway: check the agent's own log with --strict, and the gateway's log in a second run without it`);
    else problems.push({ id: "certificate", problem: "head_missing", detail });
  }
  if (otherName.length) warnings.push(`agent_name_differs: ${otherName.length} act receipt${otherName.length === 1 ? " names" : "s name"} another agent than the certificate's ${cert.agent.id} (first ${otherName[0]}): record with --agent ${cert.agent.id}`);
  if (notVia.length) {
    const d = "the certificate names a gateway key, but this call was not checked by the gateway";
    if (cert.level === "audited") for (const id of notVia) problems.push({ id, problem: "not_via_gateway", detail: d });
    else warnings.push(`not_via_gateway: ${notVia.length} act receipt${notVia.length === 1 ? "" : "s"} that ran were not signed by the gateway key (first ${notVia[0]})`);
  }
  if (unproven) warnings.push(`gateway_unproven: ${unproven} act receipt${unproven === 1 ? " says" : "s say"} checked_by gateway but ${unproven === 1 ? "is" : "are"} signed by the receipt key${gk ? "" : " (the certificate names no gateway key)"}`);
  const signerKey = (r: Receipt) => {
    const k = signerOf.has(r) ? signerOf.get(r) : receiptSigner(cert, r);
    return k === "gateway" ? cert.agent.gateway_key : k === "agent" ? cert.agent.receipt_key : undefined;
  };
  for (const p of actProblemsAll(summary, acts, warnings, requesters, signerKey, refusedTimes)) problems.push(p);
  // Since 0.24: without a mandate summary no act receipt can be checked against the mandate. Never a silent ok.
  // Formats other and ap2-intent-mandate are documented as stored by hash only: ok as before, with a warning.
  // Any other certificate without a summary (stet-mandate-v1 from 0.23 or a hand-built file): a problem.
  if (!summary && hidden === 0 && acts.some((r) => r.kind === "act")) {
    const fmt = cert.mandate.format as string | undefined;
    if (fmt === "other" || fmt === "ap2-intent-mandate") warnings.push(`mandate_not_checkable: the mandate is not in a form Stet can check: the receipts were not compared with it (format ${fmt}, stored by hash only)`);
    else problems.push({ id: "certificate", problem: "mandate_not_checkable", detail: `the certificate has no mandate summary (format ${String(fmt)}): its act receipts cannot be checked against the mandate` });
  }
  if (hidden > 0) problems.push({ id: "certificate", problem: "mandate_hidden", detail: `${hidden} hidden field${hidden === 1 ? "" : "s"} not disclosed: the receipts cannot be checked against the full mandate; verify a presentation that reveals all hidden fields` });
  return { ok: problems.length === 0, count: v.count, problems, ...(warnings.length ? { warnings } : {}), ...(by.gateway || by.agent ? { checked_by: by } : {}), mandate_checked: !!summary };
}

/** Which certificate key signed a receipt: "agent" (receipt_key), "gateway" (gateway_key, since 0.13) or undefined. */
type Signer = "agent" | "gateway" | undefined;
export function receiptSigner(cert: AgentCert, r: Receipt): Signer {
  const { sig, ...rest } = r;
  if (verifyWith(cert.agent.receipt_key, rest, sig, { allowP256: true })) return "agent";
  if (typeof cert.agent.gateway_key === "string" && verifyWith(cert.agent.gateway_key, rest, sig, { allowP256: true })) return "gateway";
  return undefined;
}

export interface BuildCheck {
  reasons: { reason: "build_changed" | "build_unreported"; detail: string }[];
  warnings: string[];
  retest_due: boolean;
}

/**
 * Compare the builds named in receipts with the certificate's build (AGENT-CERT.md, Build fingerprint).
 * Only receipts that verified count (`skip`: ids with signature or chain problems), and only the agent's own
 * receipts when any name the certificate's agent id. Receipts count from the first one at or after `issued`,
 * in log order, so a back-dated line cannot hide. Then:
 * - a receipt whose build could not be computed (`build_error`) is build_changed: the agent runs an unpinned build;
 * - the newest receipt must show the certified build;
 * - after the first certified receipt, any other build (or a receipt with no build) is build_changed;
 * - before it, at most 24 h of one single previous build is a rollout warning; anything else is build_changed.
 * A prompt change is material at `audited` or with prompts_material, else minor (retest_due).
 */
export const ROLLOUT_MS = 24 * 3600 * 1000;

export function checkBuild(cert: AgentCert, lines: string[], skip: Set<string> = new Set()): BuildCheck {
  const out: BuildCheck = { reasons: [], warnings: [], retest_due: false };
  let parsed: Receipt[] = [];
  for (const line of lines) {
    try {
      const r = JSON.parse(line) as Receipt;
      if (r && typeof r === "object" && !skip.has(r.id)) parsed.push(r);
    } catch {}
  }
  if (parsed.some((r) => r.agent === cert.agent.id)) parsed = parsed.filter((r) => r.agent === cert.agent.id);
  const b = cert.agent.build;
  if (!b) {
    if (parsed.some((r) => r.build_sha256)) out.warnings.push("the receipts name a build, but the certificate has no build fingerprint: changes to the agent are not detected");
    return out;
  }
  const issuedMs = Date.parse(cert.issued);
  const tsMs = (r: Receipt) => (typeof r.ts === "string" ? Date.parse(r.ts) : NaN);
  const start = parsed.findIndex((r) => tsMs(r) >= issuedMs);
  if (start < 0) return out;
  const after = parsed.slice(start);
  const strictPrompts = cert.level === "audited" || b.prompts_material === true;
  const material = (r: Receipt) => !r.build_error && r.build_material_sha256 === b.material_sha256 && (!strictPrompts || r.build_prompts_sha256 === b.prompts_sha256);
  const reports = (r: Receipt) => !!r.build_error || !!r.build_material_sha256;
  const changed = (d: string) => {
    if (!out.reasons.some((x) => x.reason === "build_changed")) out.reasons.push({ reason: "build_changed", detail: d });
  };
  const first = after.findIndex(material);
  // 1. Receipts with an uncomputable build.
  const err = after.find((r) => r.build_error);
  if (err) changed(`receipt ${err.id} (${err.ts}): the build could not be computed (${err.build_error}): the agent ran an unpinned or broken build`);
  // 2. The newest receipt that reports anything must be the certified build.
  const lastReported = [...after].reverse().find(reports);
  if (lastReported && !material(lastReported)) changed(`the newest receipt ${lastReported.id} (${lastReported.ts}) shows another ${lastReported.build_material_sha256 !== b.material_sha256 ? "material build" : "prompt set"} than the certificate`);
  // 3. After the first certified receipt: nothing else.
  if (first >= 0) {
    const drift = after.slice(first).find((r) => !material(r));
    if (drift) changed(reports(drift) ? `receipt ${drift.id} (${drift.ts}) ran another build after the certified one` : `receipt ${drift.id} (${drift.ts}) names no build after the certified build was reported`);
  } else if (lastReported) {
    changed("no receipt since the certificate shows the certified build");
  }
  // 4. Before it: a short rollout of one previous build.
  const pre = first > 0 ? after.slice(0, first) : [];
  if (pre.length) {
    const builds = new Set(pre.map((r) => r.build_material_sha256 ?? "none"));
    const late = pre.find((r) => tsMs(r) - issuedMs > ROLLOUT_MS);
    if (builds.size > 1 || builds.has("none") || late) changed(late ? `receipt ${late.id} (${late.ts}) still ran another build more than 24 h after the certificate` : "the receipts before the certified build show more than one other build");
    else out.warnings.push(`${pre.length} receipt${pre.length === 1 ? "" : "s"} in the first 24 h after ${cert.issued} still show the previous build (rollout of this certificate)`);
  }
  // 5. Receipts without any build field and no build reported before them.
  const unreported = first < 0 ? after.filter((r) => !reports(r)) : [];
  if (unreported.length && !lastReported) {
    const d = `${unreported.length} receipt${unreported.length === 1 ? "" : "s"} since ${cert.issued} name no build (first ${unreported[0]!.id})`;
    if (cert.level === "audited") out.reasons.push({ reason: "build_unreported", detail: d });
    else out.warnings.push(`build_unreported: ${d}`);
  }
  const tail = first >= 0 ? after.slice(first) : [];
  if (tail.some((r) => material(r) && (r.build_prompts_sha256 !== b.prompts_sha256 || r.build_sha256 !== b.sha256))) {
    out.retest_due = true;
    out.warnings.push("retest_due: prompts or code changed since the certificate: run stet behave again and renew");
  }
  return out;
}

export function verifyCert(cert: AgentCert, o: VerifyOptions): CertCheck {
  const on = o.on ?? today();
  const reasons: Reason[] = [];
  const details: string[] = [];
  const warnings: string[] = [];
  const add = (r: Reason, d: string) => {
    if (!reasons.includes(r)) reasons.push(r);
    details.push(`${r}: ${d}`);
  };
  const shape = certShapeProblems(cert, warnings);
  if (shape.length) {
    shape.forEach((s) => add("bad_format", s));
    if (o.act) warnings.push("acts not checked: the certificate format is invalid");
    return { valid: false, status: "invalid", label: null, reasons, details, warnings, ...(o.act ? { acts: [] } : {}) };
  }
  const base = {
    serial: cert.serial,
    level: cert.level,
    agent: cert.agent.id,
    operator: { legal_name: cert.operator.legal_name, domain: cert.operator.domain },
    mandate: cert.mandate.summary,
    not_before: cert.not_before,
    expires: cert.expires,
    issuer: cert.issuer.name,
    ...(cert.hardware ? { hardware: cert.hardware } : {}),
    ...(cert.inference ? { inference: cert.inference } : {}),
    // A claim of the operator (since 0.14), shown as such: it never changes valid, level or attested.
    ...(cert.agent.key_storage ? { key_storage: cert.agent.key_storage } : {}),
  };
  if (on < cert.not_before) add("not_yet_valid", `valid from ${cert.not_before}`);
  if (on > cert.expires) add("expired", `expired after ${cert.expires}`);
  const m = AGENT_ID_RE.exec(cert.agent.id);
  if (!m || m[1] !== cert.operator.domain) add("bad_format", "agent id domain does not match operator.domain");

  // Facts only (CertCheckFacts): nothing below reads them.
  const fp = (pem: unknown) => {
    try {
      return typeof pem === "string" ? keyFingerprint(pem) : undefined;
    } catch {
      return undefined;
    }
  };
  const sdFields = (cert as unknown as { _sd?: unknown })._sd;
  const facts: CertCheckFacts = {
    check_ms: o.now ? o.now.getTime() : o.on ? Date.parse(`${o.on}T23:59:59.999Z`) : Date.now(),
    self_declared: cert.level === "self_declared",
    signature_verified: false,
    issuer_trusted: false,
    receipt_key_sha256: fp(cert.agent.receipt_key),
    gateway_key_sha256: fp(cert.agent.gateway_key),
    mandate_sha256: cert.mandate.sha256,
    receipts_given: !!o.receipts,
    accepted: new Map(),
    hidden_fields: o.mandate ? o.mandate.hidden : Array.isArray(sdFields) ? sdFields.length : 0,
    revocation: { given: !!o.revoked, verified: false, listed: false },
    log: { given: !!o.log, verified: false, issue_entry: false, revoke_entry: false },
    cert,
    issuer: o.issuer,
    roots: o.roots,
    stops: logKeyStops(o.log, o.issuer, o.roots, o.seen?.keyLines),
  };
  const withFacts = (c: CertCheck): CertCheck => {
    CHECK_FACTS.set(c, facts);
    return c;
  };

  let receipts: CertCheck["receipts"];
  let retest_due = false;
  const signers = new Map<string, Signer>(); // by line: each receipt signature is checked once
  const refusedTimes = new Set<string>();
  if (o.receipts) {
    receipts = checkReceipts(cert, o.receipts, o.mandate, o.requesters, signers, refusedTimes);
    for (const [line, signer] of signers) {
      if (!signer) continue;
      // Not for a line that checkReceipts rejects: the gateway key signs only act receipts with checked_by gateway.
      if (signer === "gateway") {
        const r = JSON.parse(line) as Receipt;
        if (r.kind !== "act" || r.checked_by !== "gateway") continue;
      }
      facts.accepted.set(sha(line), signer);
    }
    const noPeer = receipts.problems.filter((x) => x.problem === "requester_cert_missing").length;
    if (noPeer && noPeer === receipts.problems.length) add("receipts_unchecked", `${noPeer} receipt${noPeer === 1 ? "" : "s"} for another agent not checked: give its certificate (--for-cert)`);
    else if (!receipts.ok) add("bad_receipts", `${receipts.problems.length} receipt problems`);
    warnings.push(...(receipts.warnings ?? []));
    // The gateway does not know the agent's build: its receipts without build fields are left out of the build check.
    const forBuild = o.receipts.filter((line) => {
      try {
        const r = JSON.parse(line) as Receipt;
        return !(r && typeof r === "object" && !r.build_sha256 && !r.build_material_sha256 && !r.build_error && (signers.has(line) ? signers.get(line) : receiptSigner(cert, r)) === "gateway");
      } catch {
        return true;
      }
    });
    const bc = checkBuild(cert, forBuild, new Set(receipts.problems.filter((x) => x.problem !== "mandate_mismatch" && x.problem !== "not_via_gateway").map((x) => x.id)));
    bc.reasons.forEach((r) => add(r.reason, r.detail));
    warnings.push(...bc.warnings);
    if (bc.retest_due) retest_due = true;
  } else if (cert.agent.build) warnings.push("build not checked: pass the agent's receipts (--receipts) to see if it still runs the certified build");

  // Since 0.20: the responsible person's signature over the mandate, checked with the key the certificate carries.
  const msp = mandateSignatureProblem(cert.mandate);
  if (msp) add("mandate_bad_signature", msp);
  else if (!cert.mandate.signature && cert.mandate.signed_by) warnings.push(`mandate not signed: signed_by ${cert.mandate.signed_by} is a name only (stet mandate sign, since 0.20)`);
  // Reported only for a certificate that holds (review B2 F-002): a field on an invalid certificate is no proof.
  const key_confirmed = cert.level !== "self_declared" && !!cert.mandate.signature && issuerConfirmedKey(cert.checks, cert.mandate.signature.key);
  const mandate_signature = !msp && cert.mandate.signature && cert.mandate.signed_by ? { mandate_signature: { signed_by: cert.mandate.signed_by, signed_at: cert.mandate.signature.signed_at, key_sha256: keyFingerprint(cert.mandate.signature.key), key_confirmed } } : {};
  // A certificate from an issuer before 0.20 (or another issuer) can carry a signature whose key nobody confirmed.
  if (!msp && cert.mandate.signature && cert.level !== "self_declared" && !key_confirmed) warnings.push(`mandate key not confirmed: the mandate signature holds, but the issuer did not name its key for ${cert.mandate.signed_by} in the mandate_signed check`);


  // Since 0.23: two questions per past action (AGENT-CERT.md, One action). Never changes valid.
  // Set below by the revocation and log steps (declared here: the self-declared return calls actsOf first).
  let revokedOk: RevocationList | undefined;
  let revokedHeadProblem = false;
  let revokedFuture = false;
  let logOk: LogEntry[] | undefined;
  const trustedRevoke = (e: LogEntry) => e.serial === cert.serial && revokeLineCounts(e, o.issuer, cert.issuer.key_id);
  const actsOf = (): { acts?: ActCheck[] } => {
    if (!o.act) return {};
    if (!o.receipts) throw new Error("--act needs --receipts");
    const lineOf = new Map<Receipt, string>();
    const picked = pickActs(o.receipts, o.act, lineOf);
    const seenSummary = o.mandate ? o.mandate.summary : cert.mandate.summary;
    const ctx = {
      reasons,
      revoked: revokedOk,
      revokedListSha: revokedOk ? sha(canonical(revokedOk)) : undefined,
      revokedHeadProblem,
      revokedFuture,
      nowMs: o.now ? o.now.getTime() : o.on ? Date.parse(`${o.on}T23:59:59.999Z`) : Date.now(),
      logEntries: logOk,
      logGiven: !!o.log,
      revokedGiven: !!o.revoked,
      problems: problemsById(receipts?.problems ?? []),
      refusedTimes,
      signerOf: (r: Receipt) => signers.get(lineOf.get(r)!), // checkReceipts saw every line
      mandateChecked: !!seenSummary,
      approversListed: Array.isArray(seenSummary?.approvers),
      mandateKeyConfirmed: key_confirmed,
      certSha256: certSha(cert),
      trustedRevoke,
      trustedRenew: (e: LogEntry) => supersededSerials([e], o.issuer, (s) => (s === cert.serial ? cert.issuer.key_id : undefined)).has(cert.serial),
    };
    return { acts: picked.map((r) => checkAct(cert, r, ctx)) };
  };
  if (cert.level === "self_declared") {
    if (!verifySealed(cert.agent.receipt_key, cert, { allowP256: true })) add("bad_signature", "not signed by agent.receipt_key");
    facts.signature_verified = verifySealed(cert.agent.receipt_key, cert, { allowP256: true });
    add("self_declared", "signed by the operator itself, not checked by Stet");
    const ok = reasons.length === 1;
    return withFacts({ valid: false, status: ok ? "self_declared" : "invalid", label: ok ? LEVEL_LABEL.self_declared : null, ...base, ...(ok ? mandate_signature : {}), reasons, details, warnings, receipts, ...(retest_due ? { retest_due } : {}), ...actsOf() });
  }

  if (o.rootsSource === "override") warnings.push("trust roots come from STET_TRUST_ROOTS (test or demo), not from the pinned Stet root");
  // Only issuing and auditor keys sign certificates; a status key (since 0.20) never does.
  // Since 0.24 a revoked key is learned from the log too: an older issuer document does not bring it back. Every
  // certificate of a revoked key fails, whatever the reason: its key holder writes `issued`, so "signed before the
  // revocation" is not provable from the certificate.
  const stops = facts.stops;
  const key = trustedKey(o.issuer, cert.issuer.key_id, o.roots, { on: cert.issued.slice(0, 10), roles: CERT_ROLES, stops });
  if (!key.ok) add("untrusted_issuer", key.why);
  const pub = key.ok ? key.key.public_key : key.key?.public_key;
  if (!pub || !verifySealed(pub, cert)) add("bad_signature", pub ? `not signed by ${cert.issuer.key_id}` : "no key to check the signature");
  if (key.ok && key.key.role === "auditor" && cert.auditor.id !== key.key.auditor) add("untrusted_issuer", `key ${key.key.key_id} belongs to ${key.key.auditor}, not ${cert.auditor.id}`);
  facts.signature_verified = !!pub && verifySealed(pub, cert);
  facts.issuer_trusted = key.ok && !(key.key.role === "auditor" && cert.auditor.id !== key.key.auditor);

  if (o.revoked) {
    const r = verifyRevocations(o.revoked, o.issuer, o.roots, stops);
    const head = r.ok ? logHeadProblem(o.revoked, o.log) : undefined;
    if (r.ok) facts.revocation = { given: true, verified: !head, listed: o.revoked.entries.some((e) => e.serial === cert.serial), updated: o.revoked.updated, next_update: o.revoked.next_update };
    if (!r.ok) add("bad_revocation_list", r.why ?? "invalid");
    else {
      revokedOk = o.revoked;
      // A log_head mismatch is a problem of its own; the signed list's entries still count (review S-002).
      if (head) {
        add("bad_revocation_list", head);
        revokedHeadProblem = true;
      }
      const hit = o.revoked.entries.find((e) => e.serial === cert.serial);
      if (hit) add("revoked", `${hit.reason} at ${hit.revoked_at}`);
      // Since 0.21: an action that ran although the deciding gateway already held a list with this revocation.
      // Lists only grow (AGENT-CERT.md, Revocation), so a list signed at or after revoked_at carries the entry.
      if (hit && o.receipts) {
        const keys = new Set((o.issuer?.keys ?? []).map((k) => k?.key_id).filter((k): k is string => typeof k === "string"));
        const after = actedAfterRevocation(cert, o.receipts, hit.revoked_at, { listSha: sha(canonical(o.revoked)), keys: keys.size ? keys : undefined });
        if (after.length) {
          const certain = after.filter((a) => a.certain).length;
          warnings.push(`acted_after_revocation: ${after.length} signed act receipt${after.length === 1 ? "" : "s"} ran with a revocation list from ${hit.revoked_at} or later, which already revoked this certificate (first ${after[0]!.id}; ${certain} name this exact list, the rest a list of the same issuer signed after the revocation)`);
        }
      }
      // A list of an issuer before 0.13 names no next_update: due after the longest time that a newer issuer may name.
      const nu = o.revoked.next_update ?? new Date(Date.parse(o.revoked.updated) + MAX_NEXT_UPDATE_HOURS * 3_600_000).toISOString();
      const nowMs = o.now ? o.now.getTime() : o.on ? Date.parse(`${o.on}T23:59:59.999Z`) : Date.now();
      const late = nowMs - Date.parse(nu);
      if (o.staleGraceMs !== undefined && late > o.staleGraceMs) add("status_stale", `the revocation list was due for an update at ${nu}, more than ${o.staleGraceMs / 3_600_000 >= 1 ? `${Math.round(o.staleGraceMs / 3_600_000)} hours` : `${Math.round(o.staleGraceMs / 60_000)} minutes`} ago: a newer revocation may be missing`);
      else if (late > NEXT_UPDATE_SKEW_MS) warnings.push(`status_stale: the revocation list was due for an update at ${nu}; a newer revocation may be missing`);
      // A list of an issuer before 0.13: nothing says when a newer one was due, so its age is not known.
      if (o.revoked.next_update === undefined) warnings.push("status_stale: the revocation list names no next_update: its age is not known, a newer revocation may be missing");
      // Against the real clock only: with --on (a past day) a list signed later is what a verifier should hold.
      if ((o.now || !o.on) && Date.parse(String(o.revoked.updated)) > nowMs + NEXT_UPDATE_SKEW_MS) {
        revokedFuture = true;
        warnings.push(`status_stale: the revocation list is dated in the future (updated ${String(o.revoked.updated)}); check this machine's clock, else do not rely on the list`);
      }
    }
  } else warnings.push("revocation not checked");

  if (o.log) {
    const l = verifyLog(o.log, o.issuer, o.roots, o.seen?.keyLines, o.revoked);
    if (!l.ok) add("not_in_log", `log is invalid: ${l.problems.slice(0, 3).map((p) => `line ${p.seq} ${p.problem}`).join("; ")}`);
    else {
      logOk = l.entries;
      const h = certSha(cert);
      if (!l.entries.some((e) => (e.event === "issue" || e.event === "renew") && e.serial === cert.serial && e.cert_sha256 === h)) add("not_in_log", `no issue entry for ${cert.serial} with this certificate hash`);
      // The log is append-only and signed line by line: a revoke entry there counts even when an
      // older revocation list (from before the revocation) is served.
      const rev = l.entries.find(trustedRevoke);
      facts.log = { given: true, verified: true, issue_entry: l.entries.some((e) => (e.event === "issue" || e.event === "renew") && e.serial === cert.serial && e.cert_sha256 === h), revoke_entry: !!rev };
      if (rev) add("revoked", `revoke entry in the log${(rev as { reason?: string }).reason ? ` (${(rev as { reason?: string }).reason})` : ""}`);
      const trustedRenew = (e: (typeof l.entries)[number]) => supersededSerials([e], o.issuer, (s) => (s === cert.serial ? cert.issuer.key_id : undefined)).has(cert.serial);
      const by = l.entries.find((e) => e.event === "renew" && e.renews === cert.serial && trustedRenew(e));
      if (by) {
        facts.log.renewed_on = by.ts.slice(0, 10);
        add("superseded", `renewed as ${by?.serial}${by?.reason ? ` (${by.reason})` : ""} on ${by?.ts.slice(0, 10)}: verify that certificate`);
      }
    }
  } else warnings.push("log not checked");

  // Seen before, not shown now: an older copy of the registry never brings a certificate back (since 0.24).
  const before = o.seen?.revoked(cert.serial, cert.issuer.key_id, (id) => isStopped(id, o.issuer, stops));
  if (before && !reasons.includes("revoked")) {
    add("revoked", `${before.why}; what is served now does not show it`);
    revokedHeadProblem = true; // for `acts`: this list and log do not say when
  }

  if (o.domainSerials) {
    if (!o.domainSerials.includes(cert.serial)) add("domain_mismatch", `${cert.operator.domain} does not list ${cert.serial}`);
  } else warnings.push("domain not checked");

  const valid = reasons.length === 0;
  // Since 0.14: attested only when the chain ended in a pinned AMD root (or a root this verifier names itself).
  const rootOk = !!cert.hardware && (isPinnedArk(cert.hardware.root_sha256) || (o.extraTeeRoots ?? []).includes(cert.hardware.root_sha256));
  if (valid && cert.hardware && !rootOk) warnings.push(`hardware.root_sha256 ${cert.hardware.root_sha256} is not a pinned AMD root (the issuer used --trust-extra-root): not shown as attested`);
  const attested = valid && rootOk;
  // Since 0.15: attested inference per provider, under the same root rule. It never changes the level or `attested`.
  const infRootOk = (r: string) => isPinnedArk(r) || (o.extraTeeRoots ?? []).includes(r);
  if (valid) for (const e of cert.inference ?? []) if (!infRootOk(e.root_sha256)) warnings.push(`inference ${e.provider}: root_sha256 ${e.root_sha256} is not a pinned AMD root (the issuer used --trust-extra-root): not shown as attested inference`);
  const inference_attested = valid ? (cert.inference ?? []).filter((e) => infRootOk(e.root_sha256)).map((e) => e.provider) : [];
  // Provider identity is not proven (INFERENCE.md, Provider identity): the label names a deployment the issuer lists.
  const infLabel = inference_attested.length ? `, attested inference (deployment listed for ${inference_attested.map(providerDomain).join(", ")})` : "";
  const label = valid ? `${attested ? `${LEVEL_LABEL[cert.level]}, attested (${cert.hardware!.platform})` : LEVEL_LABEL[cert.level]}${infLabel}` : null;
  return withFacts({ valid, status: valid ? "certified" : "invalid", label, ...base, ...(valid ? mandate_signature : {}), reasons, details, warnings, receipts, ...(retest_due ? { retest_due } : {}), ...(attested ? { attested } : {}), ...(inference_attested.length ? { inference_attested } : {}), ...actsOf() });
}


/**
 * Since 0.21: act receipts that ran (outcome ok, error or unknown; decision not deny) with a `status` list signed at
 * or after `revokedAt`. Lists only grow, so such a list already held the revocation: "should not happen"
 * (RECEIPTS.md). Only receipts signed by the certificate's receipt or gateway key count (review Q-003); with `keys`,
 * only lists signed by a key of this issuer. `certain`: the receipt names exactly the list in hand (`listSha`).
 */
export function actedAfterRevocation(cert: AgentCert, lines: string[], revokedAt: string, o: { listSha?: string; keys?: Set<string> } = {}): { id: string; certain: boolean }[] {
  const at = Date.parse(revokedAt);
  if (Number.isNaN(at)) return [];
  const out: { id: string; certain: boolean }[] = [];
  for (const line of lines) {
    let r: Receipt;
    try {
      r = JSON.parse(line) as Receipt;
    } catch {
      continue;
    }
    if (!r || r.kind !== "act" || r.decision === "deny" || !["ok", "error", "unknown"].includes(r.outcome as string)) continue;
    if (!r.status || typeof r.status.list_updated !== "string") continue;
    if (o.keys && !o.keys.has(r.status.list_key)) continue;
    const u = Date.parse(r.status.list_updated);
    if (Number.isNaN(u) || u < at) continue;
    if (!receiptSigner(cert, r)) continue; // a forged or broken line proves nothing (bad_signature reports it)
    out.push({ id: String(r.id), certain: o.listSha !== undefined && r.status.list_sha256 === o.listSha });
  }
  return out;
}
