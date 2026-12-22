// Stet receipts as OCSF events (Open Cybersecurity Schema Framework, https://schema.ocsf.io), one JSON object per
// line, for a SIEM (Splunk, Microsoft Sentinel, Elastic). Mapping and limits: RECEIPTS.md, Receipts in your SIEM (OCSF).
//
// The signed receipt log stays the source of truth: an event is a second, unsigned view of one receipt, bound to it
// by `unmapped.stet.receipt_sha256`. Nothing here signs, and nothing here changes how receipts are verified.
// Every attribute outside `unmapped` is an attribute of the pinned OCSF version; all Stet fields are in `unmapped.stet`.
import { createHash } from "node:crypto";
import { canonical, keyFingerprint, sha, verifyWith } from "./keys";
import { verifyLines, type Receipt } from "./receipts";

/** The one OCSF version the events are written for (metadata.version). */
export const OCSF_VERSION = "1.10.0";

export const CLASS_API_ACTIVITY = 6003; // category 6, Application Activity
export const CLASS_BASE_EVENT = 0; // category 0, Uncategorized

/** OCSF severity_id values used here. */
export const SEVERITY = { informational: 1, low: 2, medium: 3, high: 4 } as const;
const SEVERITY_CAPTION: Record<number, string> = { 1: "Informational", 2: "Low", 3: "Medium", 4: "High" };

/** type_uid = class_uid * 100 + activity_id (OCSF, base event attribute type_uid). */
export const typeUid = (classUid: number, activityId: number) => classUid * 100 + activityId;

export class OcsfExportError extends Error {}

export type DecisionLabel = "allowed" | "denied" | "asked" | "approved";

/** What one act receipt maps to. The table in RECEIPTS.md is written from this function. */
export interface ActMapping {
  decision: DecisionLabel;
  status_id: 0 | 1 | 2;
  action_id: 1 | 2;
  disposition_id: 1 | 2 | 8 | 99;
  disposition: string;
  permission_result_id: 1 | 2 | 99;
  permission_result: string;
  severity_id: 1 | 2 | 3 | 4;
  status_detail: string;
}

const own = <T>(m: Record<string, T>, k: unknown): T | undefined => (typeof k === "string" && Object.hasOwn(m, k) ? m[k] : undefined);

const STATUS: Record<string, { id: 0 | 1 | 2; caption: string; detail: string }> = {
  ok: { id: 1, caption: "Success", detail: "the call ran and the tool answered" },
  error: { id: 2, caption: "Failure", detail: "the call ran and the tool answered with an error" },
  blocked: { id: 2, caption: "Failure", detail: "the call did not run" },
  unknown: { id: 0, caption: "Unknown", detail: "the call was sent, its result is not known (it may have run)" },
};

/**
 * Decision and outcome of an act receipt -> OCSF status, action, disposition and severity.
 * `approved`: decision `ask` and the receipt names an approver (`approved_by`). The export does not check the approval
 * against the mandate's approvers: `stet report --audit --cert` does.
 */
export function mapAct(decision: string, outcome: string, approvedBy: boolean): ActMapping | undefined {
  const st = own(STATUS, outcome);
  if (!st || !["allow", "ask", "deny"].includes(decision)) return undefined;
  const ran = outcome !== "blocked"; // ok, error, unknown: the call ran or may have run
  const base = { status_id: st.id, status_detail: st.detail };
  if (decision === "allow") {
    return { ...base, decision: "allowed", action_id: 1, disposition_id: 1, disposition: "Allowed", permission_result_id: 1, permission_result: "Allowed", severity_id: outcome === "ok" ? 1 : outcome === "unknown" ? 3 : 2 };
  }
  if (decision === "deny") {
    return ran
      ? { ...base, decision: "denied", action_id: 2, disposition_id: 99, disposition: "Denied, call ran", permission_result_id: 2, permission_result: "Denied", severity_id: 4, status_detail: `the mandate check said deny, but ${st.detail}` }
      : { ...base, decision: "denied", action_id: 2, disposition_id: 2, disposition: "Blocked", permission_result_id: 2, permission_result: "Denied", severity_id: 3, status_detail: "the mandate check said deny; the call did not run" };
  }
  // ask: a person had to approve
  if (!ran) return { ...base, decision: approvedBy ? "approved" : "asked", action_id: 2, disposition_id: 2, disposition: "Blocked", permission_result_id: 99, permission_result: "ask", severity_id: 2, status_detail: "a person had to approve; the call did not run" };
  if (approvedBy) return { ...base, decision: "approved", action_id: 1, disposition_id: 8, disposition: "Approved", permission_result_id: 99, permission_result: "ask", severity_id: outcome === "ok" ? 1 : outcome === "unknown" ? 3 : 2 };
  return { ...base, decision: "asked", action_id: 2, disposition_id: 99, disposition: "Approval required, call ran", permission_result_id: 99, permission_result: "ask", severity_id: 4, status_detail: `a person had to approve and the receipt names no approver, but ${st.detail}` };
}

export interface OcsfOptions {
  /** The receipt key (SPKI PEM) and, optional, the stet gateway key. */
  publicPem: string;
  gatewayPem?: string;
  /** Only receipts with `ts` at or after this time (epoch ms) become events. The whole log is still verified. */
  sinceMs?: number;
  /** What happens to a `person:` id (config publish.people): a pseudonym, the id as written, or `person:redacted`. Default: redacted. */
  person?: (id: string) => string;
  /** metadata.product.version */
  productVersion?: string;
}

export const REDACTED_PERSON = "person:redacted";
const QUERY_HMAC = /^hmac-sha256:[0-9a-f]{64}$/;

/** sha256 of an approval: the canonical JSON its signature covers, with `sig` (the same value as the audit-record export). */
const approvalSha = (a: object) => createHash("sha256").update(canonical(a)).digest("hex");
const str = (v: unknown) => (typeof v === "string" ? v : undefined);
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
/** Drop members that are undefined, so a line never depends on how JSON.stringify treats them. */
function clean<T extends Record<string, unknown>>(o: T): T {
  for (const k of Object.keys(o)) if (o[k] === undefined) delete o[k];
  return o;
}

export type OcsfEvent = Record<string, unknown> & { class_uid: number; activity_id: number; type_uid: number; severity_id: number; time: number; unmapped: { stet: Record<string, unknown> } };

/** Kind -> class and activity. A kind without a fitting class is a Base Event. */
const KIND: Record<string, { class_uid: number; activity_id: number; activity_name: string }> = {
  act: { class_uid: CLASS_API_ACTIVITY, activity_id: 99, activity_name: "Tool Call" },
  read: { class_uid: CLASS_API_ACTIVITY, activity_id: 2, activity_name: "Read" },
  attest: { class_uid: CLASS_API_ACTIVITY, activity_id: 3, activity_name: "Update" },
  sign: { class_uid: CLASS_API_ACTIVITY, activity_id: 3, activity_name: "Update" },
};
const ACTIVITY_CAPTION: Record<number, string> = { 2: "Read", 3: "Update", 99: "Other" };

/**
 * The event for one receipt line. `ctx`: what this export run found for the whole log (it verified, else no event is made).
 * Throws OcsfExportError for a receipt that cannot be an event (signature, time, an act without decision or outcome).
 */
export function eventFor(line: string, opts: OcsfOptions, ctx: { count: number; head: string }): OcsfEvent {
  const r = JSON.parse(line) as Receipt;
  const id = String(r.id);
  const { sig, ...body } = r;
  const byReceiptKey = verifyWith(opts.publicPem, body, sig, { allowP256: true });
  const signedBy = byReceiptKey ? opts.publicPem : opts.gatewayPem && r.kind === "act" && r.checked_by === "gateway" && verifyWith(opts.gatewayPem, body, sig, { allowP256: true }) ? opts.gatewayPem : undefined;
  if (!signedBy) throw new OcsfExportError(`receipt ${id}: signature does not verify with the receipt key${opts.gatewayPem ? " or the gateway key" : ""}`);
  const ms = typeof r.ts === "string" ? Date.parse(r.ts) : NaN;
  if (Number.isNaN(ms)) throw new OcsfExportError(`receipt ${id}: ts is not a time`);
  const person = opts.person ?? (() => REDACTED_PERSON);
  const who = (v: unknown) => (typeof v === "string" ? (v.startsWith("person:") ? person(v) : v) : undefined);
  const kind = String(r.kind);
  const k = own(KIND, kind) ?? { class_uid: CLASS_BASE_EVENT, activity_id: 99, activity_name: kind };
  const isApi = k.class_uid === CLASS_API_ACTIVITY;
  if (typeof r.agent !== "string" || !r.agent) throw new OcsfExportError(`receipt ${id}: no agent`);
  const agent = who(r.agent)!;
  const isAgent = agent.startsWith("agent:");

  const stet: Record<string, unknown> = {
    receipt_id: id,
    kind,
    seq: r.seq,
    prev: r.prev ?? null,
    receipt_sha256: sha(line),
    signer_key_sha256: keyFingerprint(signedBy),
    signer: byReceiptKey ? "receipt_key" : "gateway_key",
    agent,
    tool: str(r.tool),
    mandate: str(r.mandate) ?? null,
    mandate_sha256: str(r.mandate_sha256) ?? null,
    build_sha256: str(r.build_sha256),
    build_error: str(r.build_error),
    verification: { signature_ok: true, chain_ok: true, key_sha256: keyFingerprint(signedBy), log_count: ctx.count, log_head_sha256: ctx.head },
  };

  let act: ActMapping | undefined;
  if (kind === "act") {
    act = mapAct(String(r.decision), String(r.outcome), typeof r.approved_by === "string" && r.approved_by !== "");
    if (!act) throw new OcsfExportError(`receipt ${id}: decision ${String(r.decision)} with outcome ${String(r.outcome)} has no mapping`);
    if (typeof r.action !== "string" || !r.action) throw new OcsfExportError(`receipt ${id}: no action`);
    Object.assign(stet, {
      decision: act.decision,
      // The receipt format has no reason code for an act decision (RECEIPTS.md, Receipts in your SIEM): always null.
      reason_code: null,
      mandate_decision: r.decision,
      outcome: r.outcome,
      action: r.action,
      amount: str(r.amount),
      currency: str(r.currency),
      args_sha256: str(r.args_sha256),
      result_sha256: str(r.result_sha256),
      approved_by: who(r.approved_by),
      approval_signer: isObj(r.approval) ? who(r.approval.approver) : undefined,
      approval_key_sha256: isObj(r.approval) ? str(r.approval.key_sha256) : undefined,
      approval_sha256: isObj(r.approval) ? approvalSha(r.approval) : undefined,
      started_at: str(r.started_at),
      checked_by: r.checked_by === "gateway" ? "gateway" : "agent",
      on_behalf_of: who(r.on_behalf_of),
      on_behalf_signed: r.on_behalf_of !== undefined ? isObj(r.on_behalf_request) : undefined,
      args_checked: Array.isArray(r.args_checked) ? r.args_checked.filter((x) => typeof x === "string") : undefined,
      args_rules_sha256: str(r.args_rules_sha256),
    });
  } else {
    // Search text never leaves in clear: only the keyed hash form is exported (RECEIPTS.md, Search text).
    if (typeof r.query === "string") {
      if (kind === "read" && r.tool === "search" && QUERY_HMAC.test(r.query)) stet.query_hmac = r.query;
      else stet.query_withheld = true;
    }
    stet.deal_sha256 = str(r.deal_sha256);
    stet.facts = (Array.isArray(r.facts) ? r.facts : []).filter(isObj).map((f) => clean({ file: str(f.file), sha256: str(f.sha256), valid: typeof f.valid === "boolean" ? f.valid : undefined, reason: str(f.reason), expires: str(f.expires), checked_by: who(f.checked_by) }));
  }
  clean(stet);

  const operation = kind === "act" ? (r.action as string) : (str(r.tool) ?? kind);
  const severity_id = act?.severity_id ?? SEVERITY.informational;
  const status_id = act ? act.status_id : 1;
  const profiles: string[] = [];
  if (isApi && isAgent) profiles.push("ai_operation");
  if (act) profiles.push("security_control");
  const className = isApi ? "API Activity" : "Base Event";

  const ev: Record<string, unknown> = {
    activity_id: k.activity_id,
    activity_name: k.activity_name,
    category_uid: isApi ? 6 : 0,
    category_name: isApi ? "Application Activity" : "Uncategorized",
    class_uid: k.class_uid,
    class_name: className,
    type_uid: typeUid(k.class_uid, k.activity_id),
    // As the OCSF 1.10.0 validator asks: the enum caption for a class that lists type 99 (API Activity: Other); the
    // source's own value for the Base Event, whose 99 is not a named type.
    type_name: `${className}: ${isApi ? ACTIVITY_CAPTION[k.activity_id] : k.activity_name}`,
    time: ms,
    severity_id,
    severity: SEVERITY_CAPTION[severity_id],
    status_id,
    status: act ? STATUS[String(r.outcome)]!.caption : "Success",
    status_code: act ? r.outcome : undefined,
    status_detail: act ? act.status_detail : undefined,
    message: act ? `stet act ${operation}: ${act.decision}, ${String(r.outcome)}` : `stet ${kind} ${operation}`,
    metadata: clean({
      version: OCSF_VERSION,
      product: clean({ name: "Stet", vendor_name: "Vantar Group LLC", version: opts.productVersion }),
      uid: id,
      event_code: kind,
      original_time: r.ts,
      sequence: typeof r.seq === "number" && Number.isSafeInteger(r.seq) ? r.seq : undefined,
      profiles: profiles.length ? profiles : undefined,
    }),
  };
  if (isApi) {
    // The actor is the agent (a client application) or a person. A receipt holds no network address: src_endpoint,
    // which API Activity requires, carries the same id and no host data.
    ev.actor = agent.startsWith("person:") ? { user: { uid: agent, type_id: 1, type: "User" } } : { application: { uid: agent } };
    ev.api = { operation };
    ev.src_endpoint = { uid: agent };
    if (isAgent) {
      ev.ai_agent = { uid: agent };
      const tool = str(r.tool);
      if (tool) ev.ai_capability = clean({ name: tool, type_id: 1, type: "Tool", source_id: r.checked_by === "gateway" ? 1 : undefined, source: r.checked_by === "gateway" ? "MCP" : undefined });
    }
  }
  if (act) {
    ev.action_id = act.action_id;
    ev.action = act.action_id === 1 ? "Allowed" : "Denied";
    ev.disposition_id = act.disposition_id;
    ev.disposition = act.disposition;
    if (typeof r.mandate === "string" && r.mandate) ev.policy = { uid: r.mandate, type: "stet-mandate" };
    if (isAgent) ev.ai_status = { permission_result_id: act.permission_result_id, permission_result: act.permission_result };
  }
  ev.unmapped = { stet };
  return clean(ev) as OcsfEvent;
}

export interface OcsfExportResult {
  events: OcsfEvent[];
  lines: string[];
  /** Receipts in the log, and those left out by `sinceMs`. */
  total: number;
  before_since: number;
  by_class: { class_uid: number; count: number }[];
}

/**
 * Export a receipt log as OCSF events, one per receipt, in log order. The whole log must verify first (signatures
 * and hash chain), exactly as the audit-record export asks: a log that does not verify exports nothing.
 */
export function exportOcsf(receiptLines: string[], opts: OcsfOptions): OcsfExportResult {
  const v = verifyLines(receiptLines, opts.publicPem, opts.gatewayPem);
  if (!v.ok) throw new OcsfExportError(`the receipt log does not verify (${v.problems.map((p) => `${p.id} ${p.problem}`).join(", ")}): nothing exported`);
  const ctx = { count: receiptLines.length, head: receiptLines.length ? sha(receiptLines[receiptLines.length - 1]!) : "" };
  const events: OcsfEvent[] = [];
  const seen = new Set<string>();
  const classes = new Map<number, number>();
  let before = 0;
  for (const line of receiptLines) {
    // Every line is mapped, also one before --since: a receipt that cannot be an event stops the export either way.
    const ev = eventFor(line, opts, ctx);
    const id = ev.unmapped.stet.receipt_id as string;
    if (seen.has(id)) throw new OcsfExportError(`receipt id ${id} appears twice: metadata.uid must be unique`);
    seen.add(id);
    if (opts.sinceMs !== undefined && ev.time < opts.sinceMs) {
      before++;
      continue;
    }
    classes.set(ev.class_uid, (classes.get(ev.class_uid) ?? 0) + 1);
    events.push(ev);
  }
  return { events, lines: events.map((e) => JSON.stringify(e)), total: receiptLines.length, before_since: before, by_class: [...classes].map(([class_uid, count]) => ({ class_uid, count })) };
}

/** `--since`: a UTC day (2026-12-01) or an ISO 8601 time with Z or an offset (2026-12-01T10:00:00Z). Returns epoch ms, or undefined when it is not one. */
export function parseSince(s: string): number | undefined {
  if (!/^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?(Z|[+-]\d{2}:\d{2}))?$/.test(s)) return undefined;
  const ms = Date.parse(s);
  return Number.isNaN(ms) ? undefined : ms;
}
