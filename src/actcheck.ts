// Since 0.23: two questions for one past action (AGENT-CERT.md, One action: authorization and applicability).
// authorization: what supported the action, from facts fixed before it ran.
// applicability: was that authority still in force when it ran.
// Nothing here changes `valid`: it is an after-the-fact audit view next to it.
import { idKey } from "./act";
import type { AgentCert, Reason } from "./agentcert";
import type { LogEntry, RevocationList } from "./issuer";
import type { Receipt } from "./receipts";

export type ActResult = "pass" | "fail" | "unknown";
export interface ActItem {
  id: string;
  result: ActResult;
  detail?: string;
}
export interface ActBlock {
  result: ActResult;
  checks: ActItem[];
}
export interface ActCheck {
  act: string;
  at: string;
  /** false: the call was blocked or denied, it never ran. Both blocks still say what held at that time. */
  ran: boolean;
  outcome?: string;
  action?: string;
  amount?: string;
  currency?: string;
  authorization: ActBlock;
  applicability: ActBlock;
}

type ReceiptProblem = { id: string; problem: string; detail?: string };
export function problemsById(problems: ReceiptProblem[]): Map<string, ReceiptProblem[]> {
  const by = new Map<string, ReceiptProblem[]>();
  for (const p of problems) {
    const of = by.get(idKey(p.id));
    if (of) of.push(p);
    else by.set(idKey(p.id), [p]);
  }
  return by;
}

/** What verifyCert already found, so nothing is verified twice. */
export interface ActContext {
  reasons: Reason[];
  /** The revocation list, only when it verified. */
  revoked?: RevocationList;
  /** sha256 of the canonical list in hand, to match the list a receipt names. */
  revokedListSha?: string;
  /** The list verified but does not fit the log (log_head), so it may be a replay. */
  revokedHeadProblem?: boolean;
  /** The list verified but its `updated` is later than the verifier's clock (plus skew). */
  revokedFuture?: boolean;
  /** The log entries, only when the log verified. */
  logEntries?: LogEntry[];
  logGiven: boolean;
  revokedGiven: boolean;
  /** Receipt problems by receipt id (problemsById, from checkReceipts). */
  problems: Map<string, ReceiptProblem[]>;
  /** Ids (idKey) of the receipts whose started_at the receipts check refused. */
  refusedTimes: Set<string>;
  /** Since 0.24, what the receipts could be compared with. False gives unknown, never pass. */
  mandateChecked: boolean; // the certificate has a mandate summary
  approversListed: boolean; // the mandate names the approvers and their keys
  mandateKeyConfirmed: boolean; // the issuer confirmed the key of mandate.signed_by
  /** Which key signed a receipt line. */
  signerOf: (r: Receipt) => "agent" | "gateway" | undefined;
  certSha256: string;
  /** A revoke line for the certificate by a key that may revoke it (revokeLineCounts). */
  trustedRevoke: (e: LogEntry) => boolean;
  /** A renew line by a key this issuer trusts for the certificate (supersededSerials). */
  trustedRenew: (e: LogEntry) => boolean;
  /** The verifier's clock, for next_update of the list in hand. */
  nowMs: number;
}

const ROLLOUT_MS = 24 * 3600 * 1000;
const SKEW_MS = 5 * 60 * 1000; // as the kill switch (AGENT-CERT.md, Revocation)
// Problems of the receipt itself (signature, chain, order): its fields, its time included, cannot be trusted.
const INTEGRITY = new Set(["bad_signature", "broken_chain", "bad_seq", "seq_missing", "truncated", "ts_backwards", "bad_ts", "bad_json", "bad_version"]);
// Problems that live in the other block or are reported per check there.
const ELSEWHERE = new Set(["mandate_mismatch"]);
const KNOWN_SAFE_REASONS = new Set(["mandate_breach", "operator_request", "non_payment", "misstatement"]);

const block = (checks: ActItem[]): ActBlock => ({
  result: checks.some((c) => c.result === "fail") ? "fail" : checks.some((c) => c.result === "unknown") ? "unknown" : "pass",
  checks,
});
const ms = (s: unknown) => (typeof s === "string" ? Date.parse(s) : NaN);
/** a <= b, false when either is not a time (fail closed). */
const le = (a: number, b: number) => !Number.isNaN(a) && !Number.isNaN(b) && a <= b;
const short = (x: unknown) => (typeof x === "string" ? `${x.slice(0, 12)}…` : "?");

/** The act receipts to check: all, or the one with id `which`. Throws when `which` names no act receipt. `lineOf` gets the line of each. */
export function pickActs(lines: string[], which: string, lineOf?: Map<Receipt, string>): Receipt[] {
  const out: Receipt[] = [];
  for (const line of lines) {
    let r: Receipt;
    try {
      r = JSON.parse(line) as Receipt;
    } catch {
      continue;
    }
    if (r && typeof r === "object" && r.kind === "act" && (which === "all" || r.id === which)) {
      out.push(r);
      lineOf?.set(r, line);
    }
  }
  if (which !== "all" && !out.length) throw new Error(`no act receipt with id ${which} in the receipts`);
  return out;
}

/** One receipt; a malformed receipt gives unknown items, never a thrown error for the whole run. */
export function checkAct(cert: AgentCert, r: Receipt, c: ActContext): ActCheck {
  try {
    return checkActInner(cert, r, c);
  } catch (e) {
    const u = (id: string): ActItem => ({ id, result: "unknown", detail: `the receipt could not be read: ${(e as Error).message}` });
    return { act: String(r?.id), at: String(r?.ts), ran: false, authorization: block([u("receipt")]), applicability: block([u("receipt")]) };
  }
}

function checkActInner(cert: AgentCert, r: Receipt, c: ActContext): ActCheck {
  const atStr = typeof r.started_at === "string" ? r.started_at : typeof r.ts === "string" ? r.ts : "";
  const t = ms(atStr);
  const badTime = Number.isNaN(t);
  const day = badTime ? "" : new Date(t).toISOString().slice(0, 10);
  const mine = c.problems.get(idKey(r.id)) ?? [];
  const signer = c.signerOf(r);
  const integrity = mine.filter((p) => INTEGRITY.has(p.problem));
  // The time and every other field are the signer's claim; a broken or unsigned receipt proves nothing.
  // A started_at the receipts check refused (not UTC, after ts, over 24 h before ts, out of order) is no time (R-002).
  const badStart = c.refusedTimes.has(idKey(r.id)) ? mine.find((p) => p.problem === "bad_act")?.detail ?? "the receipts check refused started_at" : undefined;
  const untrusted = !signer ? "the receipt is not signed by receipt_key or gateway_key" : integrity.length ? `the receipt has ${integrity.map((p) => p.problem).join(", ")}` : badTime ? "the receipt has no valid time" : badStart ? `the action time is not trusted: ${badStart}` : undefined;
  const ran = (r.outcome === "ok" || r.outcome === "error" || r.outcome === "unknown") && r.decision !== "deny";

  // ---------- authorization ----------
  const auth: ActItem[] = [];
  const issuerBad = c.reasons.filter((x) => x === "bad_format" || x === "bad_signature" || x === "untrusted_issuer" || x === "self_declared");
  auth.push(issuerBad.length ? { id: "issuer", result: "fail", detail: issuerBad.join(", ") } : { id: "issuer", result: "pass" });

  if (!c.logEntries) auth.push({ id: "in_log_before_act", result: "unknown", detail: c.logGiven ? "the log is invalid" : "log not checked" });
  else {
    const e = c.logEntries.find((x) => (x.event === "issue" || x.event === "renew") && x.serial === cert.serial && x.cert_sha256 === c.certSha256);
    if (!e) auth.push({ id: "in_log_before_act", result: "fail", detail: `no issue entry for ${cert.serial} with this certificate hash` });
    else if (badTime) auth.push({ id: "in_log_before_act", result: "unknown", detail: "the action time is not valid" });
    else if (!le(ms(e.ts), t)) auth.push({ id: "in_log_before_act", result: "fail", detail: `logged at ${e.ts}, after the action at ${atStr}` });
    else auth.push({ id: "in_log_before_act", result: "pass", detail: `${e.event} entry ${e.ts}` });
  }

  const sig = cert.mandate.signature;
  if (c.reasons.includes("mandate_bad_signature")) auth.push({ id: "mandate_signed", result: "fail", detail: "the mandate signature does not verify" });
  else if (!sig) auth.push({ id: "mandate_signed", result: "unknown", detail: cert.mandate.signed_by ? `signed_by ${cert.mandate.signed_by} is a name only` : "the mandate is not signed" });
  else if (badTime) auth.push({ id: "mandate_signed", result: "unknown", detail: "the action time is not valid" });
  else if (!le(ms(sig.signed_at), t)) auth.push({ id: "mandate_signed", result: "fail", detail: `signed at ${sig.signed_at}, after the action at ${atStr}` });
  else if (!c.mandateKeyConfirmed) auth.push({ id: "mandate_signed", result: "unknown", detail: `the signature holds, but the issuer has not confirmed that its key belongs to ${cert.mandate.signed_by ?? "the signer"}` });
  else auth.push({ id: "mandate_signed", result: "pass", detail: `${cert.mandate.signed_by ?? "signed"} at ${sig.signed_at}` });

  const badSig = mine.find((p) => p.problem === "bad_signature");
  if (!signer) auth.push({ id: "receipt_signed", result: "fail", detail: "not signed by receipt_key or gateway_key" });
  else if (badSig) auth.push({ id: "receipt_signed", result: "fail", detail: badSig.detail ?? "bad_signature" });
  else if (integrity.length) auth.push({ id: "receipt_signed", result: "fail", detail: `signed, but ${integrity.map((p) => p.problem).join(", ")}` });
  else auth.push({ id: "receipt_signed", result: "pass", detail: signer === "gateway" ? "gateway_key" : "receipt_key (the times are the agent's own claim)" });

  // Every other problem the receipts check found for this receipt, and hidden mandate fields for all of them.
  const scope = [...mine.filter((p) => !INTEGRITY.has(p.problem) && !ELSEWHERE.has(p.problem)), ...(c.problems.get("certificate") ?? []).filter((p) => p.problem === "mandate_hidden")];
  if (scope.length) auth.push({ id: "action_in_scope", result: "fail", detail: scope.map((p) => (p.detail ? `${p.problem}: ${p.detail}` : p.problem)).join("; ") });
  else if (!c.mandateChecked) auth.push({ id: "action_in_scope", result: "unknown", detail: "the certificate has no mandate summary (stored by hash only): the action was not compared with the mandate" });
  else auth.push({ id: "action_in_scope", result: "pass", ...(Array.isArray(r.args_checked) && r.args_checked.length ? { detail: `args_checked: ${r.args_checked.map(String).join(", ")}` } : {}) });

  // ---------- applicability ----------
  if (untrusted) {
    const ids = ["within_validity", "not_revoked_at_act", "not_superseded_at_act", "mandate_matches_receipt", "approval_valid_at_act", "status_known_at_act"];
    return result(cert, r, atStr, ran, auth, ids.map((id) => ({ id, result: "unknown", detail: untrusted })));
  }
  const app: ActItem[] = [];
  if (day < cert.not_before || day > cert.expires) app.push({ id: "within_validity", result: "fail", detail: `valid ${cert.not_before} to ${cert.expires}, action on ${day}` });
  else app.push({ id: "within_validity", result: "pass" });

  // Revocation: the list and the log the verifier holds now (what was true at t). The earliest time counts.
  const hits: { at: string; reason?: string }[] = [];
  const listHit = c.revoked?.entries.find((e) => e.serial === cert.serial);
  if (listHit) hits.push({ at: listHit.revoked_at, reason: listHit.reason });
  const logHit = c.logEntries?.find(c.trustedRevoke);
  if (logHit) hits.push({ at: logHit.ts, reason: (logHit as { reason?: string }).reason });
  const listStale = !!c.revoked && typeof c.revoked.next_update === "string" && !le(c.nowMs, ms(c.revoked.next_update));
  const gap = c.revokedGiven && !c.revoked ? "the revocation list did not verify" : c.logGiven && !c.logEntries ? "the log did not verify" : c.revokedHeadProblem ? "the revocation list does not fit the log (log_head)" : c.revokedFuture ? "the revocation list is dated in the future" : listStale ? "the revocation list is stale: a newer revocation may be missing" : !c.revoked && !c.logEntries ? "revocation not checked" : undefined;
  const badHit = hits.find((h) => Number.isNaN(ms(h.at)));
  if (badHit) app.push({ id: "not_revoked_at_act", result: "fail", detail: `revoked at a time that is not valid (${String(badHit.at)})` });
  else if (hits.length) {
    const first = hits.reduce((a, b) => (ms(b.at) < ms(a.at) ? b : a));
    // A compromised key, or a reason we do not know, may have leaked before the revocation was written.
    const unsure = hits.find((x) => !KNOWN_SAFE_REASONS.has(x.reason as string));
    if (!(ms(first.at) > t)) app.push({ id: "not_revoked_at_act", result: "fail", detail: `revoked at ${first.at}${first.reason ? ` (${first.reason})` : ""}, action at ${atStr}` });
    else if (unsure) app.push({ id: "not_revoked_at_act", result: "unknown", detail: `revoked at ${unsure.at} for ${unsure.reason ?? "an unknown reason"}: the key may have leaked before the action at ${atStr}` });
    else if (gap) app.push({ id: "not_revoked_at_act", result: "unknown", detail: `revoked at ${first.at}, after the action, but ${gap}` });
    else app.push({ id: "not_revoked_at_act", result: "pass", detail: `revoked at ${first.at} (${first.reason}), after the action at ${atStr}` });
  } else if (gap) app.push({ id: "not_revoked_at_act", result: "unknown", detail: gap });
  else app.push({ id: "not_revoked_at_act", result: "pass" });

  if (!c.logEntries) app.push({ id: "not_superseded_at_act", result: "unknown", detail: c.logGiven ? "the log is invalid" : "log not checked" });
  else {
    const by = c.logEntries.find((e) => e.event === "renew" && e.renews === cert.serial && c.trustedRenew(e));
    const byMs = by ? ms(by.ts) : NaN;
    if (by && Number.isNaN(byMs)) app.push({ id: "not_superseded_at_act", result: "unknown", detail: `renewed as ${by.serial} at an unreadable time` });
    else if (by && byMs + ROLLOUT_MS <= t) app.push({ id: "not_superseded_at_act", result: "fail", detail: `renewed as ${by.serial} at ${by.ts}, 24 h or more before the action at ${atStr}` });
    else app.push({ id: "not_superseded_at_act", result: "pass", ...(by ? { detail: `renewed as ${by.serial} at ${by.ts}, less than 24 h before the action or after it` } : {}) });
  }

  if (r.mandate_sha256 === undefined) app.push({ id: "mandate_matches_receipt", result: "unknown", detail: "the receipt names no mandate hash" });
  else if (r.mandate_sha256 !== cert.mandate.sha256) app.push({ id: "mandate_matches_receipt", result: "fail", detail: `the receipt ran under mandate ${short(r.mandate_sha256)}, the certificate has ${short(cert.mandate.sha256)}` });
  else app.push({ id: "mandate_matches_receipt", result: "pass" });

  const a = r.approval as { approver?: unknown; approved_at?: unknown; expires_at?: unknown } | undefined;
  const apBad = mine.filter((p) => p.problem === "approval_bad" || p.problem === "approval_reused" || p.problem === "unapproved");
  if (apBad.length) app.push({ id: "approval_valid_at_act", result: "fail", detail: apBad.map((p) => p.problem).join(", ") });
  else if (a && typeof a === "object") {
    if (le(ms(a.approved_at), t) && le(t, ms(a.expires_at))) app.push(!c.approversListed ? { id: "approval_valid_at_act", result: "unknown", detail: `the mandate lists no approvers: the signature of ${String(a.approver)} was not checked against a key` } : { id: "approval_valid_at_act", result: "pass", detail: `${String(a.approver)} approved ${String(a.approved_at)} until ${String(a.expires_at)}` });
    else app.push({ id: "approval_valid_at_act", result: "fail", detail: `approved ${String(a.approved_at)} until ${String(a.expires_at)}, action at ${atStr}` });
  } else if (r.decision === "ask") app.push({ id: "approval_valid_at_act", result: "unknown", detail: typeof r.approved_by === "string" && r.approved_by ? `approved_by ${r.approved_by} is a name only, no signed approval with a time` : "an ask with no approval" });
  else if (!c.mandateChecked && ran) app.push({ id: "approval_valid_at_act", result: "unknown", detail: "no approval on the receipt, and no mandate summary that says whether one was needed" });
  else app.push({ id: "approval_valid_at_act", result: "pass", detail: "no approval needed" });

  const st = r.status as { fetched_at?: unknown; list_updated?: unknown; list_sha256?: unknown } | undefined;
  if (!st || typeof st !== "object") app.push({ id: "status_known_at_act", result: "unknown", detail: "the receipt does not name the revocation list the gateway used (receipts before 0.21, or no kill switch)" });
  else if (typeof st.list_sha256 !== "string") app.push({ id: "status_known_at_act", result: "unknown", detail: "the receipt's status has no list hash: it does not name the list" });
  else if (!le(ms(st.list_updated), t + SKEW_MS) || !le(ms(st.fetched_at), t + SKEW_MS)) app.push({ id: "status_known_at_act", result: "unknown", detail: `the list times (updated ${String(st.list_updated)}, fetched ${String(st.fetched_at)}) are not valid or are after the action at ${atStr}` });
  else {
    const inHand = c.revoked && typeof st.list_sha256 === "string" && c.revokedListSha === st.list_sha256 ? c.revoked : undefined;
    const nu = inHand?.next_update;
    if (inHand && typeof nu === "string" && Number.isNaN(ms(nu))) app.push({ id: "status_known_at_act", result: "unknown", detail: `next_update ${nu} is not a time` });
    else if (inHand && typeof nu === "string" && t > ms(nu) + SKEW_MS) app.push({ id: "status_known_at_act", result: "fail", detail: `the gateway used a list due for an update at ${nu}, action at ${atStr}` });
    else app.push({ id: "status_known_at_act", result: "pass", detail: `list ${short(st.list_sha256)} updated ${String(st.list_updated)}, fetched ${String(st.fetched_at)}${inHand ? "" : " (not the list in hand: next_update not checked)"}` });
  }
  return result(cert, r, atStr, ran, auth, app);
}

function result(cert: AgentCert, r: Receipt, at: string, ran: boolean, auth: ActItem[], app: ActItem[]): ActCheck {
  void cert;
  return {
    act: String(r.id),
    at,
    ran,
    ...(typeof r.outcome === "string" ? { outcome: r.outcome } : {}),
    ...(typeof r.action === "string" ? { action: r.action } : {}),
    ...(typeof r.amount === "string" ? { amount: r.amount } : {}),
    ...(typeof r.currency === "string" ? { currency: r.currency } : {}),
    authorization: block(auth),
    applicability: block(app),
  };
}
