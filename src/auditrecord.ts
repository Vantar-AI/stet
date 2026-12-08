// Stet act receipts as records of the Tamper-Evident Audit Record Contract (canonical form `audit-record-contract/1`,
// https://github.com/notboatanchor/audit-record-contract, Apache-2.0, by Notboatanchor Labs LLC; successor of MCP SEP-3004).
// Mapping, lossy points and limits: docs/audit-record-mapping.md.
//
// The canonicalizer and verifier here are written from the specification text (§2.1 to §2.7), zero dependencies.
// The signed Stet receipt log stays the source of truth: a record is a second, unsigned view of one act receipt,
// bound to it by `receipt_sha256`. The records form their own SHA-256 chain, as the contract asks.
import { createHash } from "node:crypto";
import { canonical, keyFingerprint, verifyWith } from "./keys";
import { verifyLines, type Receipt } from "./receipts";

export const CANONICAL_FORM = "audit-record-contract/1";
/** The reference implementation's internal label for the same form (spec, Compatibility). */
export const CANONICAL_FORM_ALIASES = [CANONICAL_FORM, "gif-audit/2"];
export const STET_EXTENSION = "stet-mandate";
export const MAX_FIELD_LEN = 8192; // UTF-16 code units, on the normalized value (§2.3)
export const MAX_DEPTH = 64; // recursion bound for untrusted input (spec, Security Implications)

export const OUTCOMES = ["allowed", "denied", "deferred", "error"] as const;
export type Outcome = (typeof OUTCOMES)[number];

/** A record of the contract (§2.1). Unknown top-level fields are allowed and ignored. */
export interface AuditRecord {
  event_id: string;
  occurred_at: string;
  principal_id: string;
  event_type: string;
  tool_name: string | null;
  outcome: string;
  previous_hash: string | null;
  event_hash: string;
  extensions: Record<string, Record<string, unknown>>;
  anchor_witness?: unknown;
  [key: string]: unknown;
}

export interface AttestationManifest {
  storage_mechanism: string;
  chain_algorithm: string;
  canonical_form_version: string;
  verification_procedure_ref: string;
}

export interface CheckResult {
  ok: boolean;
  failures: string[];
}

// ---------------------------------------------------------------------------
// §2.3 Canonical form
// ---------------------------------------------------------------------------

export class CanonicalError extends Error {}

/** True for a code unit in Unicode category Cc: U+0000 to U+001F and U+007F to U+009F (C0, DEL, C1). */
const isControl = (c: number) => c <= 0x1f || (c >= 0x7f && c <= 0x9f);

/**
 * Normalize one protected string value (§2.3): reject control characters and unpaired surrogates, then NFC,
 * then trim U+0020 only (not the full whitespace class), then the length cap on the result.
 */
export function normalizeString(s: string): string {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (isControl(c)) throw new CanonicalError(`control character U+${c.toString(16).toUpperCase().padStart(4, "0")} in a protected string`);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = i + 1 < s.length ? s.charCodeAt(i + 1) : -1;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++; // a well-formed pair: one astral code point
        continue;
      }
      throw new CanonicalError("unpaired surrogate in a protected string");
    }
    if (c >= 0xdc00 && c <= 0xdfff) throw new CanonicalError("unpaired surrogate in a protected string");
  }
  let n = s.normalize("NFC");
  let a = 0;
  let b = n.length;
  while (a < b && n.charCodeAt(a) === 0x20) a++;
  while (b > a && n.charCodeAt(b - 1) === 0x20) b--;
  n = n.slice(a, b);
  if (n.length > MAX_FIELD_LEN) throw new CanonicalError(`protected string longer than ${MAX_FIELD_LEN} UTF-16 code units`);
  return n;
}

/** Minimal escaping (§2.3): only `"` and `\`. Everything else, non-ASCII included, is written literally. */
const quote = (s: string) => `"${s.replace(/[\\"]/g, (m) => `\\${m}`)}"`;

/**
 * Object keys are registry vocabulary (§2.2, §2.3): written verbatim, not normalized. We accept printable ASCII
 * without `"` and `\` only, so a key never needs escaping and every sort basis gives the same order.
 */
function checkKey(k: string) {
  if (!/^[\x20-\x7e]+$/.test(k) || /["\\]/.test(k)) throw new CanonicalError(`key ${JSON.stringify(k)} is not printable ASCII registry vocabulary`);
}

/** Ascending order of Unicode code points (= UTF-8 byte order). For ASCII keys this is plain `<`. */
function byCodePoint(a: string, b: string): number {
  const x = [...a];
  const y = [...b];
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const d = x[i]!.codePointAt(0)! - y[i]!.codePointAt(0)!;
    if (d) return d;
  }
  return x.length - y.length;
}

/**
 * The canonical form (§2.3): sorted keys at every level, no whitespace, values only string, boolean or null.
 * Bare numbers and arrays are refused (the spec excludes them; the reference canonicalizer still writes them,
 * see notboatanchor/audit-record-contract#4). An object member whose value is `undefined` is absent.
 */
export function canonicalize(value: unknown, depth = 0): string {
  if (depth > MAX_DEPTH) throw new CanonicalError(`nesting deeper than ${MAX_DEPTH}`);
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "string") return quote(normalizeString(value));
  if (typeof value === "number" || typeof value === "bigint") throw new CanonicalError("bare number in a protected value: encode it as a string (§2.3)");
  if (Array.isArray(value)) throw new CanonicalError("array in a protected value: only strings, booleans and null (§2.3)");
  if (typeof value === "object" && Object.getPrototypeOf(value) !== null && Object.getPrototypeOf(value) !== Object.prototype) {
    throw new CanonicalError("protected value is not a plain object");
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).filter((k) => obj[k] !== undefined);
    for (const k of keys) checkKey(k);
    keys.sort(byCodePoint);
    return `{${keys.map((k) => `${quote(k)}:${canonicalize(obj[k], depth + 1)}`).join(",")}}`;
  }
  throw new CanonicalError(`value of type ${typeof value} cannot be canonicalized`);
}

const CORE_PROTECTED = ["event_id", "occurred_at", "principal_id", "event_type", "tool_name", "outcome", "previous_hash"] as const;

/** The protected body (§2.3, §2.4): the core minus `event_hash`, plus `extensions`. No `anchor_witness`, no unknown fields. */
export function protectedBody(r: Partial<AuditRecord>): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  for (const f of CORE_PROTECTED) body[f] = r[f];
  body.extensions = r.extensions;
  return body;
}

export const canonicalPreimage = (r: Partial<AuditRecord>) => canonicalize(protectedBody(r));
export const sha256hex = (s: string) => createHash("sha256").update(Buffer.from(s, "utf8")).digest("hex");
/** §2.4: event_hash = SHA-256 of the UTF-8 bytes of the canonical form, lowercase hex. */
export const computeEventHash = (r: Partial<AuditRecord>) => sha256hex(canonicalPreimage(r));

// ---------------------------------------------------------------------------
// Extension registry (§2.2). Status as of the contract at ddead4d (1.0.0) and its issue tracker on 2026-12-08.
// ---------------------------------------------------------------------------

type Field = { name: string; values?: readonly string[]; hex64?: boolean };
interface Registration {
  status: "registered" | "proposed";
  note: string;
  required: readonly Field[];
  optional: readonly Field[];
  /** Field types: "string" (all values strings, OPTIONAL may be null) or the caller-governance rule. */
  strings?: "all" | "caller-governance";
}

const f = (name: string, extra: Omit<Field, "name"> = {}): Field => ({ name, ...extra });

export const REGISTRY: Record<string, Registration> = {
  "caller-governance": {
    status: "registered",
    note: "specified in §2.2",
    required: [f("purpose_declared")],
    optional: ["session_id", "invoked_by_principal_id", "flagged", "sources_touched", "sensitivity_encountered", "output_disposition", "human_actor_id"].map((n) => f(n)),
    strings: "caller-governance",
  },
  "runtime-security": {
    status: "registered",
    note: "registered in §2.2 from its implementer's text",
    required: [f("drift_status"), f("severity", { values: ["info", "low", "medium", "high"] }), f("quarantine_decision", { values: ["release", "hold", "quarantine"] }), f("policy_id")],
    optional: [f("evidence_hash")],
    strings: "all",
  },
  "admission-control": { status: "registered", note: "registered by reference (ATSA, MCP PR #2809); fields not checked here", required: [], optional: [] },
  "delegated-authority": {
    status: "proposed",
    note: "accepted in notboatanchor/audit-record-contract#5, by reference to LAP's text; added to §2.2 at the next tag",
    required: [f("authority_format"), f("authority_verified", { values: ["true", "false"] }), f("decision_code"), f("action"), f("resource")],
    optional: [],
    strings: "all",
  },
  [STET_EXTENSION]: {
    status: "proposed",
    note: "proposed by Stet, not registered yet (docs/audit-record-mapping.md)",
    required: [
      f("receipt_id"),
      f("receipt_sha256", { hex64: true }),
      f("receipt_key_sha256", { hex64: true }),
      f("action"),
      f("decision", { values: ["allow", "ask", "deny"] }),
      f("call_outcome", { values: ["ok", "error", "blocked", "unknown"] }),
      f("checked_by", { values: ["agent", "gateway"] }),
    ],
    optional: [
      f("mandate"),
      f("mandate_sha256", { hex64: true }),
      f("amount"),
      f("currency"),
      f("approved_by"),
      f("approval_signer"),
      f("approval_key_sha256", { hex64: true }),
      f("approval_sha256", { hex64: true }),
      f("args_sha256", { hex64: true }),
      f("result_sha256", { hex64: true }),
      f("started_at"),
    ],
    strings: "all",
  },
};

/** stet-mandate outcome binding (§2.1.1): the call ran or may have run -> allowed; it did not run -> denied. */
export const OUTCOME_BINDING: Record<string, Outcome> = { ok: "allowed", error: "allowed", unknown: "allowed", blocked: "denied" };
/** Own keys only: a type id or value like "__proto__" or "constructor" must never hit Object.prototype. */
const own = <T>(m: Record<string, T>, k: unknown): T | undefined => (typeof k === "string" && Object.hasOwn(m, k) ? m[k] : undefined);

// ---------------------------------------------------------------------------
// Checks. Names follow the conformance clauses: C-REC-1 (shape), C-REC-3/4 (hash, chain), C-REC-7 (manifest).
// ---------------------------------------------------------------------------

const HEX64 = /^[0-9a-f]{64}$/;
const MS_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** C-REC-1, core: every core field present with its type; outcome from the closed list; time and digest forms. */
export function validateSkeleton(r: Partial<AuditRecord>): CheckResult {
  const failures: string[] = [];
  for (const k of [...CORE_PROTECTED, "event_hash", "extensions"]) if (!(k in r)) failures.push(`missing required field: ${k}`);
  for (const k of ["event_id", "principal_id", "event_type"] as const) if (k in r && (typeof r[k] !== "string" || r[k] === "")) failures.push(`${k} MUST be a non-empty string`);
  if ("occurred_at" in r && (typeof r.occurred_at !== "string" || !MS_UTC.test(r.occurred_at) || Number.isNaN(Date.parse(r.occurred_at)) || new Date(r.occurred_at).toISOString() !== r.occurred_at)) {
    failures.push("occurred_at MUST be RFC 3339 UTC with milliseconds and Z (2026-06-02T12:00:00.000Z)");
  }
  if ("tool_name" in r && r.tool_name !== null && typeof r.tool_name !== "string") failures.push("tool_name MUST be string or null");
  if ("outcome" in r && !OUTCOMES.includes(r.outcome as Outcome)) failures.push(`outcome MUST be one of ${OUTCOMES.join(", ")}`);
  if ("previous_hash" in r && r.previous_hash !== null && (typeof r.previous_hash !== "string" || !HEX64.test(r.previous_hash))) failures.push("previous_hash MUST be null or 64 lowercase hex");
  if ("event_hash" in r && (typeof r.event_hash !== "string" || !HEX64.test(r.event_hash))) failures.push("event_hash MUST be 64 lowercase hex");
  if ("extensions" in r && !isObj(r.extensions)) failures.push("extensions MUST be a keyed object");
  if (r.anchor_witness !== undefined && r.anchor_witness !== null) failures.push("anchor_witness MUST be absent or null in v1 (§2.8)");
  return { ok: failures.length === 0, failures };
}

export interface ExtensionCheck extends CheckResult {
  proposed: string[]; // type ids that are proposed, not registered
}

/**
 * C-REC-1, extensions: at least one; each type id known; each REQUIRED field present and not null; closed vocabularies;
 * value types per the registration. `allowProposed`: accept proposed type ids (they are still listed in `proposed`).
 */
export function validateExtensions(r: Partial<AuditRecord>, allowProposed = false): ExtensionCheck {
  const failures: string[] = [];
  const proposed: string[] = [];
  const entries = isObj(r.extensions) ? Object.entries(r.extensions) : [];
  if (entries.length === 0) failures.push("extensions MUST declare at least one registered type");
  for (const [type, data] of entries) {
    const reg = own(REGISTRY, type);
    if (!reg) {
      failures.push(`unregistered extension type: ${type}`);
      continue;
    }
    if (reg.status === "proposed") {
      proposed.push(type);
      if (!allowProposed) failures.push(`unregistered extension type: ${type} (${reg.note})`);
    }
    if (!isObj(data)) {
      failures.push(`extension ${type}: data MUST be an object`);
      continue;
    }
    for (const fl of reg.required) if (data[fl.name] === undefined || data[fl.name] === null) failures.push(`extension ${type} requires ${fl.name}`);
    for (const fl of [...reg.required, ...reg.optional]) {
      const v = data[fl.name];
      if (v === undefined || v === null) continue;
      if (reg.strings === "all" && typeof v !== "string") failures.push(`extension ${type}: ${fl.name} MUST be a string`);
      if (reg.strings === "caller-governance" && (fl.name === "flagged" ? typeof v !== "boolean" : typeof v !== "string")) failures.push(`extension ${type}: ${fl.name} has the wrong type`);
      if (fl.values && !fl.values.includes(v as string)) failures.push(`extension ${type}: ${fl.name} MUST be one of ${fl.values.join(", ")}`);
      if (fl.hex64 && (typeof v !== "string" || !HEX64.test(v))) failures.push(`extension ${type}: ${fl.name} MUST be 64 lowercase hex`);
    }
    const bound = type === STET_EXTENSION ? own(OUTCOME_BINDING, data.call_outcome) : undefined;
    if (bound && r.outcome !== bound) {
      failures.push(`extension ${type}: call_outcome ${String(data.call_outcome)} binds to outcome ${bound}, the record says ${String(r.outcome)}`);
    }
  }
  return { ok: failures.length === 0, failures, proposed };
}

type ChainFinding = { id: string; kind: "bad_hash" | "broken_chain"; detail: string };

function hashFinding(r: Partial<AuditRecord>): ChainFinding | undefined {
  const id = String(r.event_id);
  let want: string;
  try {
    want = computeEventHash(r);
  } catch (e) {
    return { id, kind: "bad_hash", detail: `canonicalization failed on ${id}: ${(e as Error).message}` };
  }
  return want === r.event_hash ? undefined : { id, kind: "bad_hash", detail: `event_hash mismatch on ${id}: expected ${want}, stored ${String(r.event_hash)}` };
}

/** `unparsed`: indexes of lines that were not JSON objects (already reported as bad_json): no hash check for them. */
function chainFindings(records: Partial<AuditRecord>[], unparsed = new Set<number>()): ChainFinding[] {
  const out: ChainFinding[] = [];
  records.forEach((r, i) => {
    const h = unparsed.has(i) ? undefined : hashFinding(r);
    if (h) out.push(h);
    const id = String(r.event_id);
    if (i === 0) {
      if (r.previous_hash !== null) out.push({ id, kind: "broken_chain", detail: `segment head ${id} MUST have null previous_hash` });
    } else if (r.previous_hash !== records[i - 1]!.event_hash) {
      out.push({ id, kind: "broken_chain", detail: `broken link at ${id}: previous_hash ${String(r.previous_hash)} != prior event_hash ${String(records[i - 1]!.event_hash)}` });
    }
  });
  return out;
}

/** C-REC-3: event_hash equals the hash of the canonical form. A value the canonical form refuses fails the record. */
export function verifyRecordHash(r: Partial<AuditRecord>): CheckResult {
  const h = hashFinding(r);
  return h ? { ok: false, failures: [h.detail] } : { ok: true, failures: [] };
}

/** §2.6 over one segment: every record's hash (step 1) and continuous previous_hash threading (step 2). */
export function verifyChainSegment(records: Partial<AuditRecord>[]): CheckResult {
  const failures = chainFindings(records).map((x) => x.detail);
  return { ok: failures.length === 0, failures };
}

/** C-REC-7: the manifest declares the four fields, non-empty. Plus: the values this verifier can check. */
export function validateManifest(m: unknown): CheckResult {
  const failures: string[] = [];
  const o = isObj(m) ? m : {};
  for (const k of ["storage_mechanism", "chain_algorithm", "canonical_form_version", "verification_procedure_ref"]) {
    const v = o[k];
    if (typeof v !== "string" || v.trim() === "") failures.push(`attestation manifest missing or empty: ${k}`);
  }
  if (typeof o.chain_algorithm === "string" && o.chain_algorithm.trim() && !["sha-256", "sha256"].includes(o.chain_algorithm.toLowerCase())) failures.push(`chain_algorithm ${o.chain_algorithm}: this verifier checks sha-256 only`);
  if (typeof o.canonical_form_version === "string" && o.canonical_form_version.trim() && !CANONICAL_FORM_ALIASES.includes(o.canonical_form_version)) failures.push(`canonical_form_version ${o.canonical_form_version}: this verifier checks ${CANONICAL_FORM} only`);
  return { ok: failures.length === 0, failures };
}

// ---------------------------------------------------------------------------
// Export: one record per act receipt.
// ---------------------------------------------------------------------------

export class ExportError extends Error {}

export interface ExportOptions {
  /** Every record's principal_id (for example a pseudonymous id, spec Privacy Considerations). Default: the receipt's `agent`. */
  principal?: string;
  /** The receipt key (SPKI PEM) and, optional, the stet gateway key: decides `receipt_key_sha256`. */
  publicPem: string;
  gatewayPem?: string;
}

/** A value that the canonical form would change (trim, NFC) is refused: the record must say what the receipt says. */
function exact(v: string, what: string, id: string): string {
  let n: string;
  try {
    n = normalizeString(v);
  } catch (e) {
    throw new ExportError(`receipt ${id}: ${what} cannot go into a record: ${(e as Error).message}`);
  }
  if (n !== v) throw new ExportError(`receipt ${id}: ${what} is not in normalized form (NFC, no leading or trailing spaces): not exported, the record would differ from the receipt`);
  return v;
}

/** sha256 of an approval: the same canonical JSON its signature covers, with `sig` (so two approvals never share a hash). */
const approvalSha = (a: object) => createHash("sha256").update(canonical(a)).digest("hex");

/** The record body (without previous_hash and event_hash) for one act receipt line. */
export interface RecordBody {
  event_id: string;
  occurred_at: string;
  principal_id: string;
  event_type: string;
  tool_name: string | null;
  outcome: Outcome;
  extensions: Record<string, Record<string, string | null>>;
}

export function recordBodyFor(line: string, opts: ExportOptions): RecordBody {
  const r = JSON.parse(line) as Receipt;
  const id = String(r.id);
  if (r.kind !== "act") throw new ExportError(`receipt ${id} is kind ${r.kind}, not act`);
  const { sig, ...body } = r;
  const signedBy = verifyWith(opts.publicPem, body, sig, { allowP256: true })
    ? opts.publicPem
    : opts.gatewayPem && r.checked_by === "gateway" && verifyWith(opts.gatewayPem, body, sig, { allowP256: true })
      ? opts.gatewayPem
      : undefined;
  if (!signedBy) throw new ExportError(`receipt ${id}: signature does not verify with the receipt key${opts.gatewayPem ? " or the gateway key" : ""}`);
  const ms = Date.parse(r.ts);
  if (typeof r.ts !== "string" || Number.isNaN(ms)) throw new ExportError(`receipt ${id}: ts is not a time`);
  const outcome = own(OUTCOME_BINDING, r.outcome);
  if (!outcome) throw new ExportError(`receipt ${id}: outcome ${String(r.outcome)} has no mapping`);
  if (!["allow", "ask", "deny"].includes(r.decision ?? "")) throw new ExportError(`receipt ${id}: decision ${String(r.decision)} has no mapping`);
  if (typeof r.action !== "string" || !r.action) throw new ExportError(`receipt ${id}: no action`);
  const s = (v: unknown, what: string) => (typeof v === "string" ? exact(v, what, id) : null);
  const ext: Record<string, string | null> = {
    receipt_id: exact(id, "id", id),
    receipt_sha256: createHash("sha256").update(line).digest("hex"),
    receipt_key_sha256: keyFingerprint(signedBy),
    action: exact(r.action, "action", id),
    decision: r.decision!,
    call_outcome: r.outcome!,
    checked_by: r.checked_by === "gateway" ? "gateway" : "agent",
    mandate: s(r.mandate, "mandate"),
    mandate_sha256: s(r.mandate_sha256, "mandate_sha256"),
    amount: s(r.amount, "amount"),
    currency: s(r.currency, "currency"),
    approved_by: s(r.approved_by, "approved_by"),
    approval_signer: r.approval ? s(r.approval.approver, "approval.approver") : null,
    approval_key_sha256: r.approval ? s(r.approval.key_sha256, "approval.key_sha256") : null,
    approval_sha256: r.approval ? approvalSha(r.approval) : null,
    args_sha256: s(r.args_sha256, "args_sha256"),
    result_sha256: s(r.result_sha256, "result_sha256"),
    started_at: s(r.started_at, "started_at"),
  };
  return {
    event_id: ext.receipt_id!,
    occurred_at: new Date(ms).toISOString(),
    principal_id: opts.principal !== undefined ? exact(opts.principal, "--principal", id) : exact(r.agent, "agent", id),
    event_type: "tool_call",
    tool_name: s(r.tool, "tool"),
    outcome,
    extensions: { [STET_EXTENSION]: ext },
  };
}

/** One canonical JSON line per record: the canonical form of the whole record, `event_hash` included. */
export const recordLine = (r: AuditRecord) => canonicalize({ ...r });

export interface ExportResult {
  records: AuditRecord[];
  lines: string[];
  skipped: { kind: string; count: number }[];
}

/**
 * Export the act receipts of a receipt log as one chain segment. The whole log must verify first (signatures and
 * Stet hash chain): a log that does not verify exports nothing. Other kinds are skipped and counted.
 */
export function exportRecords(receiptLines: string[], opts: ExportOptions): ExportResult {
  const v = verifyLines(receiptLines, opts.publicPem, opts.gatewayPem);
  if (!v.ok) throw new ExportError(`the receipt log does not verify (${v.problems.map((p) => `${p.id} ${p.problem}`).join(", ")}): nothing exported`);
  const records: AuditRecord[] = [];
  const skipped = new Map<string, number>();
  const seen = new Set<string>();
  for (const line of receiptLines) {
    const kind = (JSON.parse(line) as Receipt).kind;
    if (kind !== "act") {
      skipped.set(kind, (skipped.get(kind) ?? 0) + 1);
      continue;
    }
    const body = recordBodyFor(line, opts);
    if (seen.has(body.event_id)) throw new ExportError(`receipt id ${body.event_id} appears twice: event_id must be unique in the chain`);
    seen.add(body.event_id);
    const rec = { ...body, previous_hash: records.length ? records[records.length - 1]!.event_hash : null } as AuditRecord;
    rec.event_hash = computeEventHash(rec);
    records.push(rec);
  }
  return { records, lines: records.map(recordLine), skipped: [...skipped].map(([kind, count]) => ({ kind, count })) };
}

/** The §2.7 attestation manifest for an export. */
export function manifestFor(): AttestationManifest {
  return {
    storage_mechanism: "stet-receipts-v1: append-only JSONL, each line signed by the receipt key and hash-chained, chain head kept outside the folder, optional witness log; records are an unsigned export bound to the receipts by receipt_sha256",
    chain_algorithm: "sha-256",
    canonical_form_version: CANONICAL_FORM,
    verification_procedure_ref: "https://github.com/Vantar-AI/stet/blob/main/docs/audit-record-mapping.md#verify",
  };
}

// ---------------------------------------------------------------------------
// Verify an exported record set.
// ---------------------------------------------------------------------------

export type RecordProblem =
  | "bad_json" // a line is not UTF-8 JSON of an object
  | "bad_record" // C-REC-1 core shape
  | "bad_extension" // C-REC-1 extensions (unknown type, required field, vocabulary, outcome binding)
  | "bad_hash" // C-REC-3: event_hash is not the hash of the canonical form, or a value the form refuses
  | "broken_chain" // C-REC-4: previous_hash threading
  | "duplicate_event_id"
  | "bad_manifest" // C-REC-7
  | "receipt_missing" // --file: no receipt line has this receipt_sha256
  | "receipt_mismatch" // --file: the record does not say what its receipt says
  | "receipt_not_exported" // --file: an act receipt of the log has no record (§2.9 emission completeness)
  | "receipt_log"; // --file: the receipt log itself does not verify

export interface RecordVerifyResult {
  ok: boolean;
  count: number;
  /** The §2.6 verdict alone: every hash and every link. */
  chain_ok: boolean;
  head?: string; // event_hash of the last record
  proposed_extensions: string[];
  problems: { id: string; problem: RecordProblem; detail?: string }[];
  warnings: { warning: "extension_proposed" | "manifest_missing"; detail: string }[];
}

export interface RecordVerifyOptions {
  /** Unregistered but proposed type ids (stet-mandate, delegated-authority) fail the result. Default: warning only. */
  strict?: boolean;
  manifest?: unknown;
  /** Cross-check against the receipt log: the log, its receipt key, and the gateway key if any. */
  receipts?: { lines: string[]; publicPem: string; gatewayPem?: string; principal?: string };
}

/** Parse a records file: UTF-8 (invalid bytes are an error, never replaced), one JSON object per line. */
export function parseRecordLines(bytes: Uint8Array): { lines: string[]; error?: string } {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return { lines: [], error: "the file is not valid UTF-8" };
  }
  return { lines: text.split("\n").filter((l) => l.trim() !== "") };
}

export function verifyRecords(lines: string[], opts: RecordVerifyOptions = {}): RecordVerifyResult {
  const problems: RecordVerifyResult["problems"] = [];
  const warnings: RecordVerifyResult["warnings"] = [];
  const records: Partial<AuditRecord>[] = [];
  const proposed = new Set<string>();
  const ids = new Set<string>();
  const unparsed = new Set<number>();
  lines.forEach((line, i) => {
    let r: unknown;
    try {
      r = JSON.parse(line);
    } catch {
      r = undefined;
    }
    if (!isObj(r)) {
      problems.push({ id: `line ${i + 1}`, problem: "bad_json" });
      unparsed.add(i);
      records.push({ event_id: `line ${i + 1}`, event_hash: "", previous_hash: null });
      return;
    }
    const rec = r as Partial<AuditRecord>;
    records.push(rec);
    const id = typeof rec.event_id === "string" ? rec.event_id : `line ${i + 1}`;
    for (const d of validateSkeleton(rec).failures) problems.push({ id, problem: "bad_record", detail: d });
    const ext = validateExtensions(rec, !opts.strict);
    for (const d of ext.failures) problems.push({ id, problem: "bad_extension", detail: d });
    for (const p of ext.proposed) proposed.add(p);
    if (ids.has(id)) problems.push({ id, problem: "duplicate_event_id" });
    ids.add(id);
  });
  const chain = chainFindings(records, unparsed);
  for (const c of chain) problems.push({ id: c.id, problem: c.kind, detail: c.detail });
  for (const p of proposed) warnings.push({ warning: "extension_proposed", detail: `${p} is ${own(REGISTRY, p)!.note}; a strict verifier (--strict) rejects it under C-REC-1` });
  if (opts.manifest === undefined) warnings.push({ warning: "manifest_missing", detail: "no attestation manifest given (§2.7): pass --manifest <file>" });
  else for (const d of validateManifest(opts.manifest).failures) problems.push({ id: "manifest", problem: "bad_manifest", detail: d });
  if (opts.receipts) crossCheck(records, opts.receipts, problems);
  return {
    ok: problems.length === 0,
    count: lines.length,
    chain_ok: chain.length === 0 && !problems.some((p) => p.problem === "bad_json"),
    head: records.length ? (records[records.length - 1]!.event_hash as string) : undefined,
    proposed_extensions: [...proposed],
    problems,
    warnings,
  };
}

/**
 * Each record must be the export of a receipt in the log, field for field, in log order, with `stet-mandate` as its
 * only extension; every act receipt must have one. `principal_id` must be the receipt's agent, or `src.principal`.
 */
function crossCheck(records: Partial<AuditRecord>[], src: NonNullable<RecordVerifyOptions["receipts"]>, problems: RecordVerifyResult["problems"]) {
  let logProblems: ReturnType<typeof verifyLines>["problems"];
  try {
    logProblems = verifyLines(src.lines, src.publicPem, src.gatewayPem).problems;
  } catch (e) {
    logProblems = [{ id: "log", problem: "bad_json", detail: (e as Error).message }];
  }
  for (const p of logProblems) problems.push({ id: p.id, problem: "receipt_log", detail: p.problem });
  const byHash = new Map<string, { line: string; index: number }>();
  src.lines.forEach((l, index) => byHash.set(createHash("sha256").update(l).digest("hex"), { line: l, index }));
  const covered = new Set<string>();
  let lastIndex = -1;
  for (const rec of records) {
    const id = String(rec.event_id);
    const types = isObj(rec.extensions) ? Object.keys(rec.extensions) : [];
    if (types.length !== 1 || types[0] !== STET_EXTENSION) {
      problems.push({ id, problem: "receipt_mismatch", detail: `a record from Stet carries exactly one extension, ${STET_EXTENSION}; this one has: ${types.join(", ") || "none"}` });
      continue;
    }
    const ext = rec.extensions![STET_EXTENSION]!;
    const hit = typeof ext.receipt_sha256 === "string" ? byHash.get(ext.receipt_sha256) : undefined;
    if (!hit) {
      problems.push({ id, problem: "receipt_missing", detail: "no line of the receipt log has this receipt_sha256" });
      continue;
    }
    if (hit.index <= lastIndex) problems.push({ id, problem: "receipt_mismatch", detail: "records are not in the order of their receipts in the log" });
    lastIndex = Math.max(lastIndex, hit.index);
    covered.add(ext.receipt_sha256 as string);
    let want: RecordBody;
    try {
      want = recordBodyFor(hit.line, { publicPem: src.publicPem, gatewayPem: src.gatewayPem, principal: src.principal });
    } catch (e) {
      problems.push({ id, problem: "receipt_mismatch", detail: (e as Error).message });
      continue;
    }
    const diff: string[] = [];
    for (const k of ["event_id", "occurred_at", "principal_id", "event_type", "tool_name", "outcome"] as const) if (rec[k] !== want[k]) diff.push(k);
    const wantExt = want.extensions[STET_EXTENSION]!;
    for (const k of new Set([...Object.keys(wantExt), ...Object.keys(ext)])) if (ext[k] !== wantExt[k]) diff.push(`${STET_EXTENSION}.${k}`);
    if (diff.length) problems.push({ id, problem: "receipt_mismatch", detail: `differs from its receipt: ${diff.join(", ")}${diff.includes("principal_id") && !src.principal ? " (exported with --principal? pass the same --principal to verify)" : ""}` });
  }
  for (const [h, { line }] of byHash) {
    let r: unknown;
    try {
      r = JSON.parse(line);
    } catch {
      continue;
    }
    if (isObj(r) && r.kind === "act" && !covered.has(h)) problems.push({ id: String(r.id), problem: "receipt_not_exported", detail: "an act receipt of the log has no record" });
  }
}
