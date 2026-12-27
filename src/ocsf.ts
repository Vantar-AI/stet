// Stet receipts as OCSF events (Open Cybersecurity Schema Framework, https://schema.ocsf.io), one JSON object per
// line, for a SIEM (Splunk, Microsoft Sentinel, Elastic). Mapping and limits: RECEIPTS.md, Receipts in your SIEM (OCSF).
//
// The signed receipt log stays the source of truth: an event is a second, unsigned view of one receipt, bound to it
// by `unmapped.stet.receipt_sha256`. Nothing here signs, and nothing here changes how receipts are verified.
// Every attribute outside `unmapped` is an attribute of the pinned OCSF version; all Stet fields are in `unmapped.stet`.
import { createHash } from "node:crypto";
import { approvalProblems } from "./approval";
import { canonical, keyFingerprint, sha, verifyWith } from "./keys";
import { verifyLines, type Receipt, type VerifyResult } from "./receipts";

/** The one OCSF version the events are written for (metadata.version). */
export const OCSF_VERSION = "1.10.0";

export const CLASS_API_ACTIVITY = 6003; // category 6, Application Activity
export const CLASS_BASE_EVENT = 0; // category 0, Uncategorized

/** OCSF severity_id values used here. */
export const SEVERITY = { informational: 1, low: 2, medium: 3, high: 4 } as const;
const SEVERITY_CAPTION: Record<number, string> = { 1: "Informational", 2: "Low", 3: "Medium", 4: "High" };
const ACTION_CAPTION: Record<number, string> = { 1: "Allowed", 2: "Denied", 3: "Observed" };

/** type_uid = class_uid * 100 + activity_id (OCSF, base event attribute type_uid). */
export const typeUid = (classUid: number, activityId: number) => classUid * 100 + activityId;

export class OcsfExportError extends Error {}

export type DecisionLabel = "allowed" | "denied" | "asked" | "approved" | "approval_malformed" | "approved_name_only";
/**
 * What the receipt says about an approval. `well_formed`: `approved_by`, and an `approval` that has the form of a
 * `stet-approval`, names the same approver, and is bound to this call: same agent, action, amount, currency,
 * arguments and requester, and valid at the time of the call. Its signature and the approver's right to approve
 * are NOT checked here (that needs the mandate's approvers and their keys). `malformed`: `approved_by` and an
 * `approval` that fails one of these checks. `name_only`: `approved_by` alone, a typed name. `none`: no
 * `approved_by` (an approval object without it did not count, RECEIPTS.md, Signed approvals).
 */
export type ApprovalState = "none" | "name_only" | "well_formed" | "malformed";

/** Reasons of `approvalProblems` that hold only values that passed a form check (amounts, currency codes, ISO times). */
const SAFE_REASON = /^(amount: the approval is for (no amount|[0-9.]{1,40} [A-Z]{3}), the call is (no amount|[0-9.]{1,40} [A-Z]{3})|expired: the approval was valid until [0-9TZ:.-]{1,40}, the call is at [0-9TZ:.+-]{1,40}|the approval \([0-9TZ:.-]{1,40}\) is later than the call \([0-9TZ:.+-]{1,40}\))$/;
/** Fixed texts for reasons that would carry a text of the approval's or the receipt's writer (a field name, an action, an id). */
const FIXED_REASON: [string, string][] = [
  ["unknown field", "unknown field in the approval"],
  ["agent:", "agent: the approval is for another agent"],
  ["action:", "action: the approval is for another action"],
  ["amount:", "amount: the approval is for another amount or currency"],
  ["on_behalf_of:", "on_behalf_of: the approval is for another requester"],
  ["tool:", "tool: the approval is for another tool"],
  ["executor_key_sha256:", "executor_key_sha256: the approval is for another executor"],
  ["expired:", "expired: the approval was not valid any more at the time of the call"],
  ["the approval (", "the approval is later than the call"],
];
/** The texts of `approvalProblems` that are fixed in src/approval.ts (no value of a writer in them). */
const PLAIN_REASON = /^(not a JSON object|not a stet-approval v1|missing [a-z_0-9]{1,20}|approver must be person:<email>|nonce must be 32 hex characters|key_sha256 must be a sha256 hex digest|amount must be a decimal string|currency must be an ISO 4217 code|amount and currency go together|args_sha256 must be a sha256 hex digest|tool must be a tool name of 1 to 256 characters|executor_key_sha256 must be a sha256 hex digest|on_behalf_of must be agent:<domain>\/<name>|(approved_at|expires_at) must be an ISO time in UTC|expires_at must be after approved_at|an approval may live at most 24 h|reason must be one line of 1 to 500 characters, with no control or invisible characters and no space at its ends|args_sha256: the approval is for other arguments|the call has no valid time)$/;
/** A code leaves as it is; any other value (a text of a writer) does not. */
const reasonCode = (v: unknown): string | null => (typeof v === "string" && /^[a-z0-9_]{1,64}$/.test(v) ? v : null);
/** One reason for the event: an allowlist. A text this export does not know becomes a fixed text, never a copy. */
function safeReason(p: string): string {
  if (SAFE_REASON.test(p) || PLAIN_REASON.test(p)) return p;
  return FIXED_REASON.find(([start]) => p.startsWith(start))?.[1] ?? "the approval does not pass the check";
}

/**
 * The approval state of an act receipt, and for `malformed` the reasons. The check is `approvalProblems` without an
 * approver list (form, binding to the call, time; no signature, and not which key signed the receipt). A reason never carries a text that the writer of
 * the approval or of the receipt chose (a field name, an action, an id): see `safeReason`.
 */
export function approvalCheck(r: Record<string, unknown>): { state: ApprovalState; problems: string[] } {
  if (typeof r.approved_by !== "string" || r.approved_by === "") return { state: "none", problems: [] };
  if (r.approval === undefined) return { state: "name_only", problems: [] };
  const t = (v: unknown) => (typeof v === "string" ? v : undefined);
  // The time of the call, as the audit does: started_at when it is a usable time, else ts.
  const at = strictIsoMs(r.started_at) !== undefined ? (r.started_at as string) : String(r.ts);
  const raw = approvalProblems(r.approval, { agent: String(r.agent), action: String(r.action), tool: t(r.tool), executor_key_sha256: t((r.approval as { executor_key_sha256?: unknown } | null)?.executor_key_sha256), amount: t(r.amount), currency: t(r.currency), args_sha256: t(r.args_sha256), on_behalf_of: t(r.on_behalf_of), at }, undefined);
  const problems = [...new Set(raw.map(safeReason))].slice(0, 12);
  if (!raw.length && String((r.approval as { approver: unknown }).approver).toLowerCase() !== r.approved_by.toLowerCase()) problems.push("approver: the approval is not by the receipt's approved_by");
  return { state: problems.length ? "malformed" : "well_formed", problems };
}
export const approvalState = (r: Record<string, unknown>): ApprovalState => approvalCheck(r).state;

/** What one act receipt maps to. The table in RECEIPTS.md is written from this function, row for row. */
export interface ActMapping {
  decision: DecisionLabel;
  status_id: 0 | 1 | 2;
  action_id: 1 | 2 | 3;
  disposition_id: 1 | 2 | 15 | 99; // never 8 (Approved): this export verifies no approval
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
  unknown: { id: 0, caption: "Unknown", detail: "the call was sent and may have run; its result is not known" },
};

/**
 * Decision and outcome of an act receipt -> OCSF status, action, disposition and severity.
 * action_id 2 (Denied) only for a call that did not run. A call that ran, or may have run, against the decision is
 * action_id 3 (Observed) with disposition 15 (Detected): the control saw it and did not stop it.
 */
export function mapAct(decision: string, outcome: string, approval: ApprovalState): ActMapping | undefined {
  const st = own(STATUS, outcome);
  if (!st || !["allow", "ask", "deny"].includes(decision)) return undefined;
  const ran = outcome !== "blocked"; // ok, error, unknown: the call ran or may have run
  const ranWords = outcome === "unknown" ? "the call may have run (its result is not known)" : outcome === "error" ? "the call ran (the tool answered with an error)" : "the call ran";
  const byOutcome = outcome === "ok" ? 1 : outcome === "unknown" ? 3 : 2;
  const base = { status_id: st.id, status_detail: st.detail };
  const perm = decision === "allow" ? { permission_result_id: 1 as const, permission_result: "Allowed" } : decision === "deny" ? { permission_result_id: 2 as const, permission_result: "Denied" } : { permission_result_id: 99 as const, permission_result: "ask" };
  const blocked = (d: DecisionLabel, sev: 2 | 3, why: string): ActMapping => ({ ...base, ...perm, decision: d, action_id: 2, disposition_id: 2, disposition: "Blocked", severity_id: sev, status_detail: `${why}; the call did not run` });
  if (decision === "allow") {
    if (!ran) return blocked("allowed", 2, "the mandate check said allow");
    return { ...base, ...perm, decision: "allowed", action_id: 1, disposition_id: 1, disposition: "Allowed", severity_id: byOutcome };
  }
  if (decision === "deny") {
    if (!ran) return blocked("denied", 3, "the mandate check said deny");
    return { ...base, ...perm, decision: "denied", action_id: 3, disposition_id: 15, disposition: "Detected", severity_id: 4, status_detail: `the mandate check said deny, but ${ranWords}` };
  }
  // ask: a person had to approve
  if (!ran) return blocked("asked", 2, "a person had to approve");
  if (approval === "well_formed") return { ...base, ...perm, decision: "approved", action_id: 1, disposition_id: 99, disposition: "Approval attached, not verified by this export", severity_id: outcome === "unknown" ? 3 : 2, status_detail: `the receipt holds an approval in the right form for this call and time; its signature and the approver's right are not verified by this export; ${st.detail}` };
  if (approval === "malformed") return { ...base, ...perm, decision: "approval_malformed", action_id: 3, disposition_id: 99, disposition: "Approval object not valid", severity_id: 4, status_detail: `the receipt names an approver, but its approval is not a valid stet-approval by that approver for this call and time; ${ranWords}` };
  if (approval === "name_only") return { ...base, ...perm, decision: "approved_name_only", action_id: 3, disposition_id: 99, disposition: "Approver named, no signed approval", severity_id: 3, status_detail: `the receipt names an approver but holds no signed approval; ${ranWords}` };
  return { ...base, ...perm, decision: "asked", action_id: 3, disposition_id: 15, disposition: "Detected", severity_id: 4, status_detail: `a person had to approve and the receipt names no approver, but ${ranWords}` };
}

export interface OcsfOptions {
  /** The receipt key (SPKI PEM) and, optional, the stet gateway key. */
  publicPem: string;
  gatewayPem?: string;
  /** Where the receipt key came from: `--key` ("flag") or the folder's public.pem ("folder"). The gateway key is always a flag. Default: flag. */
  keySource?: "flag" | "folder";
  /** The log's end was compared with the head kept outside the folder (only possible in the folder that wrote it). Default: false. */
  headChecked?: boolean;
  /** Only receipts after this place in the log become events: the sha256 of a line (64 hex). The whole log is still verified. */
  after?: string;
  /** Only receipts with `ts` at or after this time (epoch ms) become events, plus every receipt with a `ts` before the `ts` of an earlier line. Not for a feed: see `after`. The whole log is still verified. */
  sinceMs?: number;
  /** The time of the run (epoch ms), to find a `ts` in the future. Default: the clock. */
  nowMs?: number;
  /** What happens to an id that is not `agent:…` (a person). Default: `person:redacted`. */
  person?: (id: string) => string;
  /** metadata.product.version */
  productVersion?: string;
}

export const REDACTED_PERSON = "person:redacted";
const QUERY_HMAC = /^hmac-sha256:[0-9a-f]{64}$/;
const HEX64 = /^[0-9a-f]{64}$/;

/** sha256 of an approval: the canonical JSON its signature covers, with `sig` (the same value as the audit-record export). */
const approvalSha = (a: object) => createHash("sha256").update(canonical(a)).digest("hex");
const str = (v: unknown) => (typeof v === "string" ? v : undefined);
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
/** Drop members that are undefined, so a line never depends on how JSON.stringify treats them. */
function clean<T extends Record<string, unknown>>(o: T): T {
  for (const k of Object.keys(o)) if (o[k] === undefined) delete o[k];
  return o;
}

/**
 * A strict ISO 8601 time with seconds and `Z` or an offset (2026-12-01T10:00:00Z, 2026-12-01T10:00:00.123+01:00) ->
 * epoch ms. A date that does not exist (02-30), hour 24, or a time without a zone gives undefined: no guessing.
 */
export function strictIsoMs(s: unknown): number | undefined {
  if (typeof s !== "string") return undefined;
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|([+-])(\d{2}):(\d{2}))$/.exec(s);
  if (!m) return undefined;
  const ms = Date.parse(s);
  if (Number.isNaN(ms)) return undefined;
  const off = m[8] === "Z" ? 0 : (m[9] === "-" ? -1 : 1) * (Number(m[10]) * 60 + Number(m[11]));
  if (Number(m[10] ?? 0) > 23 || Number(m[11] ?? 0) > 59) return undefined;
  const d = new Date(ms + off * 60_000); // the wall clock the text names, read as UTC
  const same = d.getUTCFullYear() === Number(m[1]) && d.getUTCMonth() + 1 === Number(m[2]) && d.getUTCDate() === Number(m[3]) && d.getUTCHours() === Number(m[4]) && d.getUTCMinutes() === Number(m[5]) && d.getUTCSeconds() === Number(m[6]);
  return same ? ms : undefined;
}

/** `--since`: a UTC day (2026-12-01) or a strict ISO time with seconds and Z or an offset. Returns epoch ms, or undefined when it is not one. */
export function parseSince(s: string): number | undefined {
  return strictIsoMs(/^\d{4}-\d{2}-\d{2}$/.test(s) ? `${s}T00:00:00Z` : s);
}

/** `--after`: the sha256 of a receipt line (64 lowercase hex). A number of lines is not a place: a rewritten log has the same count. */
export function parseAfter(s: string): string | undefined {
  return HEX64.test(s) ? s : undefined;
}

/** A `ts` later than the run time plus this is "in the future": it does not move the time-order mark. */
export const FUTURE_SKEW_MS = 5 * 60_000;
/** Free text of a signer, cut for the event. */
const asText = (v: unknown) => (v === undefined ? undefined : (typeof v === "string" ? v : (JSON.stringify(v) ?? String(v))).slice(0, 256));
/** In an API Activity event, where the receipt has no agent or no action. */
export const UNKNOWN = "unknown";

/** The last part of a mandate reference (a path or a URL), without query or fragment: never the folders or the host path before it. */
export function mandateName(ref: string): string {
  const noQuery = ref.split(/[?#]/)[0]!.replace(/[/\\]+$/, "");
  return (noQuery.split(/[/\\]/).pop() ?? "").slice(0, 128);
}

/** A text of a drill record that may leave: a reason code, a time or a serial, never free text. */
const DRILL_TEXT = /^[A-Za-z0-9_.:+-]{1,64}$/;
/**
 * The `drill` member of an act receipt (GATEWAY.md, Kill-switch drill) for `unmapped.stet.drill`: its known members
 * only. `by` is a person and goes through `who`.
 */
function drillCopy(d: Record<string, unknown>, who: (v: unknown) => string | undefined): Record<string, unknown> {
  const plain = (v: unknown) => (typeof v === "string" ? DRILL_TEXT.test(v) : typeof v === "number" || typeof v === "boolean");
  const pick = (o: unknown, keys: string[]) => (isObj(o) ? Object.fromEntries(keys.filter((k) => plain(o[k])).map((k) => [k, o[k]])) : undefined);
  return clean({
    ...pick(d, ["mode", "started_at", "ended_at", "result", "time_to_deny_ms", "restored"]),
    reasons: Array.isArray(d.reasons) ? d.reasons.filter(plain).slice(0, 32) : undefined,
    probes: pick(d.probes, ["before", "stopped", "after", "status"]),
    by: who(d.by),
    revocation: pick(d.revocation, ["expect", "max_age_s", "list_updated", "next_update", "list_age_s", "fetch_age_s", "serial", "revoked_at", "revocation_age_s"]),
  });
}

/**
 * Whether an act receipt is a passed kill-switch drill as `stet agent drill` writes it: its tool, blocked, no money,
 * and probes and reasons that fit the pass. The member never lowers the severity of another call.
 */
function drillPassed(r: Receipt, d: Record<string, unknown>): boolean {
  if (d.result !== "pass" || r.tool !== "stet agent drill" || r.outcome !== "blocked" || r.amount !== undefined || r.currency !== undefined) return false;
  if (!isObj(d.probes) || !Array.isArray(d.reasons)) return false;
  const { before, stopped, after, status } = d.probes;
  const reasons = JSON.stringify(d.reasons);
  if (d.mode === "local_stop") {
    if (stopped !== "stopped") return false;
    // The agent was stopped before the drill: one probe, nothing set and nothing to restore.
    if (reasons === '["stop_already_active"]' || reasons === '["stop_already_active","stop_left_by_drill"]') return true;
    return reasons === "[]" && typeof before === "string" && before !== "stopped" && after === before && d.restored === true;
  }
  const expect = d.mode === "revocation" && isObj(d.revocation) ? d.revocation.expect : undefined;
  return (expect === "good" && status === "good" && reasons === "[]") || (expect === "revoked" && status === "revoked" && reasons === '["revoked"]');
}

/** One event as one line for every reader: JSON, with DEL, the C1 controls, U+2028 and U+2029 escaped (some readers split lines on them). */
export function eventLine(e: unknown): string {
  return JSON.stringify(e).replace(/[\u007f-\u009f\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

export type OcsfEvent = Record<string, unknown> & { class_uid: number; activity_id: number; type_uid: number; severity_id: number; time: number; unmapped: { stet: Record<string, unknown> } };

/** Kind -> class and activity. A kind without a fitting class is a Base Event. */
const KIND: Record<string, { class_uid: number; activity_id: number; activity_name: string }> = {
  act: { class_uid: CLASS_API_ACTIVITY, activity_id: 99, activity_name: "Tool Call" },
  read: { class_uid: CLASS_API_ACTIVITY, activity_id: 2, activity_name: "Read" },
  attest: { class_uid: CLASS_API_ACTIVITY, activity_id: 3, activity_name: "Update" },
  sign: { class_uid: CLASS_API_ACTIVITY, activity_id: 3, activity_name: "Update" },
  deal: { class_uid: CLASS_BASE_EVENT, activity_id: 99, activity_name: "Deal" },
};
const ACTIVITY_CAPTION: Record<number, string> = { 2: "Read", 3: "Update", 99: "Other" };

export interface OcsfSummary {
  /** Events written. */
  count: number;
  /** Receipts in the log (all verified), and those left out by `after` or `sinceMs`. */
  total: number;
  skipped: number;
  /** Receipts that verified but could not be mapped in full (severity High, `unmapped.stet.unmappable`). */
  unmappable: number;
  /** Receipts with a `ts` before the `ts` of an earlier line. */
  ts_backwards: number;
  /** Receipts with a `ts` more than 5 minutes after the run time. */
  ts_future: number;
  by_class: { class_uid: number; count: number }[];
  /** For the next run: `--after <log_head_sha256>`. */
  log_count: number;
  log_head_sha256: string | null;
}

/**
 * Export a receipt log as OCSF events, one per receipt, in log order. `emit` gets each event as it is made.
 * The whole log must verify (signatures, hash chain, seq), with the same rules as `verifyLines` and so as the
 * audit-record export. On the first problem no further event is emitted and the call throws: the caller must then
 * discard what `emit` got (the CLI writes to a temporary file and removes it).
 */
export function streamOcsf(receiptLines: string[], opts: OcsfOptions, emit: (line: string, ev: OcsfEvent) => void): OcsfSummary {
  // Chain, seq and JSON form by the log verifier. Signatures are checked below, once per line, with the verifier's own rule.
  const problems: VerifyResult["problems"] = [...verifyLines(receiptLines, opts.publicPem, opts.gatewayPem, { signatures: false }).problems];
  const shas = receiptLines.map((l) => sha(l));
  const total = receiptLines.length;
  const head = total ? shas[total - 1]! : null;
  let start = 0;
  if (opts.after !== undefined) {
    const i = shas.lastIndexOf(opts.after);
    if (i < 0) throw new OcsfExportError(`--after ${opts.after}: no line of the log has this sha256 (was the log cut or replaced?): nothing exported`);
    start = i + 1;
  }
  const receiptFp = keyFingerprint(opts.publicPem);
  const gatewayFp = opts.gatewayPem ? keyFingerprint(opts.gatewayPem) : undefined;
  const person = opts.person ?? (() => REDACTED_PERSON);
  /** An actor id: `agent:…` as written; anything else is a person (or a bare name or e-mail) and goes through `person`. */
  const who = (v: unknown) => (typeof v === "string" && v ? (v.startsWith("agent:") ? v : person(v)) : undefined);
  const product = clean({ name: "Stet", vendor_name: "Vantar Group LLC", version: opts.productVersion });

  const seen = new Set<string>();
  const classes = new Map<number, number>();
  const futureFrom = (opts.nowMs ?? Date.now()) + FUTURE_SKEW_MS;
  let maxTs: number | undefined; // the latest valid ts of the lines before, without a ts in the future
  let future = 0;
  let count = 0;
  let skipped = 0;
  let unmappableCount = 0;
  let backwards = 0;

  for (const [index, line] of receiptLines.entries()) {
    let r: Receipt;
    try {
      r = JSON.parse(line) as Receipt;
    } catch {
      continue; // bad_json, already in `problems`
    }
    if (!isObj(r)) continue;
    const { sig, ...body } = r;
    const byReceiptKey = verifyWith(opts.publicPem, body, sig, { allowP256: true });
    const byGateway = !byReceiptKey && opts.gatewayPem !== undefined && r.kind === "act" && r.checked_by === "gateway" && verifyWith(opts.gatewayPem, body, sig, { allowP256: true });
    if (!byReceiptKey && !byGateway) problems.push({ id: typeof r.id === "string" ? r.id : `line ${index + 1}`, problem: "bad_signature" });
    if (problems.length) continue; // nothing more is emitted; the rest of the log is still checked for the message

    const receiptSha = shas[index]!;
    const kind = String(r.kind);
    const ms = strictIsoMs(r.ts);
    const tsBackwards = ms !== undefined && maxTs !== undefined && ms < maxTs;
    // One ts far in the future must not mark every later, honest receipt as out of order.
    const tsFuture = ms !== undefined && ms > futureFrom;
    const idOk = typeof r.id === "string" && r.id !== "";
    const agent = who(r.agent);

    // A receipt that verified but cannot be mapped in full still becomes an event (High), so one odd line never
    // stops the feed for the rest of an append-only log. An act receipt keeps its class, action and disposition as
    // long as decision and outcome can be mapped; everything else is a Base Event.
    const approval = kind === "act" ? approvalCheck(r as unknown as Record<string, unknown>) : undefined;
    const act: ActMapping | undefined = approval ? mapAct(String(r.decision), String(r.outcome), approval.state) : undefined;
    const approvalBad = act?.decision === "approval_malformed" ? approval!.problems : undefined;
    const dupId = idOk && seen.has(r.id);
    let why: string | undefined;
    if (!idOk) why = "the receipt has no id (a non-empty text)";
    else if (dupId) why = "the receipt id was used by an earlier line";
    else if (ms === undefined) why = "ts is not an ISO time with seconds and Z or an offset";
    else if (agent === undefined) why = "the receipt has no agent";
    else if (kind === "act") {
      if (!act) why = "decision or outcome is not one this export knows";
      else if (typeof r.action !== "string" || !r.action) why = "the act receipt has no action";
      else if ((r.amount !== undefined && typeof r.amount !== "string") || (r.currency !== undefined && typeof r.currency !== "string")) why = "amount or currency is not text";
    }
    if (idOk) seen.add(r.id);
    // metadata.uid must be unique and a text: the line's hash where the id cannot serve.
    const uid = idOk && !dupId ? r.id : `sha256:${receiptSha}`;
    // Signer-written text: only a strict ISO time leaves as metadata.original_time.
    const originalTime = ms !== undefined ? (r.ts as string) : undefined;

    // The record of a kill-switch drill. A passed one is Informational: the probe was blocked as it should be.
    const rawDrill = (r as { drill?: unknown }).drill;
    const drill = kind === "act" && isObj(rawDrill) ? drillCopy(rawDrill, who) : undefined;
    const passedDrill = drill !== undefined && drillPassed(r, rawDrill as Record<string, unknown>);

    const signerFp = byReceiptKey ? receiptFp : gatewayFp!;
    const stet: Record<string, unknown> = {
      receipt_id: idOk ? r.id : undefined,
      kind,
      seq: typeof r.seq === "number" ? r.seq : undefined,
      prev: typeof r.prev === "string" ? r.prev : null,
      receipt_sha256: receiptSha,
      signer_key_sha256: signerFp,
      signer: byReceiptKey ? "receipt_key" : "gateway_key",
      agent,
      tool: str(r.tool),
      // The mandate reference can be a local path or a URL: only its last part and hashes leave.
      mandate: typeof r.mandate === "string" && r.mandate ? mandateName(r.mandate) : null,
      mandate_ref_sha256: typeof r.mandate === "string" && r.mandate ? sha(r.mandate) : undefined,
      mandate_sha256: str(r.mandate_sha256) ?? null,
      build_sha256: str(r.build_sha256),
      build_error: str(r.build_error),
      drill,
      ts_backwards: tsBackwards ? true : undefined,
      ts_future: tsFuture ? true : undefined,
      verification: {
        signature_ok: true,
        chain_ok: true,
        head_checked: opts.headChecked === true,
        key_sha256: signerFp,
        key_source: byReceiptKey ? (opts.keySource ?? "flag") : "flag",
        log_count: total,
        log_head_sha256: head,
      },
    };

    let ev: Record<string, unknown>;
    if (why !== undefined) {
      unmappableCount++;
      stet.unmappable = why;
    }
    if (why !== undefined && !act) {
      if (kind === "act") Object.assign(stet, { mandate_decision: asText(r.decision), outcome: asText(r.outcome), action: asText(r.action) });
      ev = {
        activity_id: 99,
        activity_name: "Unmappable receipt",
        category_uid: 0,
        category_name: "Uncategorized",
        class_uid: CLASS_BASE_EVENT,
        class_name: "Base Event",
        type_uid: typeUid(CLASS_BASE_EVENT, 99),
        type_name: "Base Event: Other",
        // A required attribute: without a usable ts, the latest time of the lines before (0 when there is none).
        time: ms ?? maxTs ?? 0,
        severity_id: SEVERITY.high,
        severity: SEVERITY_CAPTION[SEVERITY.high],
        status_id: 0,
        status: "Unknown",
        message: `stet receipt that this export cannot map: ${why}`,
        metadata: clean({ version: OCSF_VERSION, product, uid, event_code: kind, original_time: originalTime }),
      };
    } else {
      const k = own(KIND, kind) ?? { class_uid: CLASS_BASE_EVENT, activity_id: 99, activity_name: kind };
      const isApi = k.class_uid === CLASS_API_ACTIVITY;
      // Only an act receipt that cannot be mapped in full comes here without an agent or an action.
      const actor = agent ?? UNKNOWN;
      const isAgent = actor.startsWith("agent:");
      if (act) {
        const approved = act.decision === "approved" || act.decision === "approval_malformed" || act.decision === "approved_name_only";
        Object.assign(stet, {
          decision: act.decision,
          // Since 0.31 stet gateway writes them. null: a receipt of an older version or of a hook, or not a code.
          reason_code: reasonCode(r.reason_code),
          reason_rule: reasonCode(r.reason_rule) ?? undefined,
          mandate_decision: r.decision,
          outcome: r.outcome,
          action: asText(r.action),
          // Not text: the event is marked unmappable, and the value leaves as text so the SIEM still sees it.
          amount: why !== undefined ? asText(r.amount) : str(r.amount),
          currency: why !== undefined ? asText(r.currency) : str(r.currency),
          args_sha256: str(r.args_sha256),
          result_sha256: str(r.result_sha256),
          approved_by: who(r.approved_by),
          // The export does not check an approval's signature or the mandate's approvers: never true here.
          approval_verified: approved ? false : undefined,
          approval_problems: approvalBad,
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
      const known = own(KIND, kind) !== undefined;
      const operation = (kind === "act" ? str(r.action) || str(r.tool) || UNKNOWN : str(r.tool)) ?? kind;
      // A receipt out of time order, or with a ts in the future, is at least Medium: its time may be false.
      const severity_id = Math.max(act && !passedDrill ? act.severity_id : SEVERITY.informational, tsBackwards || tsFuture ? SEVERITY.medium : 0, why !== undefined ? SEVERITY.high : 0);
      const profiles: string[] = [];
      if (isApi && isAgent) profiles.push("ai_operation");
      if (act) profiles.push("security_control");
      const className = isApi ? "API Activity" : "Base Event";
      ev = {
        activity_id: k.activity_id,
        activity_name: k.activity_name,
        category_uid: isApi ? 6 : 0,
        category_name: isApi ? "Application Activity" : "Uncategorized",
        class_uid: k.class_uid,
        class_name: className,
        type_uid: typeUid(k.class_uid, k.activity_id),
        type_name: `${className}: ${ACTIVITY_CAPTION[k.activity_id]}`,
        // A required attribute: without a usable ts, the latest time of the lines before (0 when there is none).
        time: ms ?? maxTs ?? 0,
        severity_id,
        severity: SEVERITY_CAPTION[severity_id],
        // A kind this export does not know says nothing about an outcome.
        status_id: act ? act.status_id : known ? 1 : 0,
        status: act ? STATUS[String(r.outcome)]!.caption : known ? "Success" : "Unknown",
        status_code: act ? r.outcome : undefined,
        status_detail: act ? act.status_detail + (approvalBad ? ` (${approvalBad.join("; ")})` : "") + (why !== undefined ? `; this export cannot map the receipt in full: ${why}` : "") : undefined,
        message: act ? `stet act ${operation}: ${act.decision}, ${String(r.outcome)}${why !== undefined ? ` (not mapped in full: ${why})` : ""}` : `stet ${kind} ${operation}`,
        metadata: clean({
          version: OCSF_VERSION,
          product,
          uid,
          event_code: kind,
          original_time: originalTime,
          sequence: typeof r.seq === "number" && Number.isSafeInteger(r.seq) ? r.seq : undefined,
          profiles: profiles.length ? profiles : undefined,
        }),
      };
      if (isApi) {
        // The actor is the agent (a client application) or a person. A receipt holds no network address: src_endpoint,
        // which API Activity requires, carries the same id and no host data.
        ev.actor = isAgent || agent === undefined ? { application: { uid: actor } } : { user: { uid: actor, type_id: 1, type: "User" } };
        ev.api = { operation };
        ev.src_endpoint = { uid: actor };
        if (isAgent) {
          ev.ai_agent = { uid: actor };
          const tool = str(r.tool);
          if (tool) ev.ai_capability = clean({ name: tool, type_id: 1, type: "Tool", source_id: r.checked_by === "gateway" ? 1 : undefined, source: r.checked_by === "gateway" ? "MCP" : undefined });
        }
      }
      if (act) {
        ev.action_id = act.action_id;
        ev.action = ACTION_CAPTION[act.action_id];
        ev.disposition_id = act.disposition_id;
        ev.disposition = act.disposition;
        if (typeof r.mandate === "string" && r.mandate) ev.policy = clean({ uid: str(r.mandate_sha256) ?? sha(r.mandate), name: mandateName(r.mandate) || undefined, type: "stet-mandate" });
        if (isAgent) ev.ai_status = { permission_result_id: act.permission_result_id, permission_result: act.permission_result };
      }
    }
    if (ms !== undefined && !tsFuture && (maxTs === undefined || ms > maxTs)) maxTs = ms;
    if (tsBackwards) backwards++;
    if (tsFuture) future++;
    ev.unmapped = { stet: clean(stet) };
    const event = clean(ev) as OcsfEvent;
    // --after is a place in the log: the flag for a feed. --since is the signer's own clock and is not for a feed.
    // It still exports a receipt without a usable ts, and one with a ts before the ts of an earlier line. It does
    // NOT find a back-dated receipt after a quiet time (ts later than every line before it, but before --since).
    const out = index >= start && (opts.sinceMs === undefined || ms === undefined || tsBackwards || ms >= opts.sinceMs);
    if (!out) {
      skipped++;
      continue;
    }
    count++;
    classes.set(event.class_uid, (classes.get(event.class_uid) ?? 0) + 1);
    emit(eventLine(event), event);
  }
  if (problems.length) throw new OcsfExportError(`the receipt log does not verify (${problems.map((p) => `${p.id} ${p.problem}`).join(", ")}): nothing exported`);
  return { count, total, skipped, unmappable: unmappableCount, ts_backwards: backwards, ts_future: future, by_class: [...classes].map(([class_uid, n]) => ({ class_uid, count: n })), log_count: total, log_head_sha256: head };
}

export interface OcsfExportResult extends OcsfSummary {
  events: OcsfEvent[];
  lines: string[];
}

/** `streamOcsf` into memory: all events, or (a log that does not verify) an error and nothing. */
export function exportOcsf(receiptLines: string[], opts: OcsfOptions): OcsfExportResult {
  const events: OcsfEvent[] = [];
  const lines: string[] = [];
  const summary = streamOcsf(receiptLines, opts, (line, ev) => {
    lines.push(line);
    events.push(ev);
  });
  return { ...summary, events, lines };
}
