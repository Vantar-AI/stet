// Since 0.23: two questions for one past action (AGENT-CERT.md, One action: authorization and applicability).
// authorization: what supported the action, from facts fixed before it ran.
// applicability: was that authority still in force when it ran.
// Nothing here changes `valid`: it is an after-the-fact audit view next to it.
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
  action?: string;
  amount?: string;
  currency?: string;
  authorization: ActBlock;
  applicability: ActBlock;
}

/** What verifyCert already found, so nothing is verified twice. */
export interface ActContext {
  reasons: Reason[];
  /** The revocation list, only when it verified. */
  revoked?: RevocationList;
  /** sha256 of the canonical list in hand, to match the list a receipt names. */
  revokedListSha?: string;
  /** The log entries, only when the log verified. */
  logEntries?: LogEntry[];
  logGiven: boolean;
  revokedGiven: boolean;
  /** Receipt problems by receipt id (from checkReceipts). */
  problems: { id: string; problem: string; detail?: string }[];
  /** Which key signed a receipt line. */
  signerOf: (r: Receipt) => "agent" | "gateway" | undefined;
  certSha256: string;
  /** Serials of trusted renewals of this certificate, from supersededSerials (renew lines by a trusted key). */
  trustedRenew: (e: LogEntry) => boolean;
}

const ROLLOUT_MS = 24 * 3600 * 1000;
const SCOPE = new Set(["action_outside_mandate", "over_limit", "unapproved", "bad_act", "approval_bad", "mandate_hidden"]);

const block = (checks: ActItem[]): ActBlock => ({
  result: checks.some((c) => c.result === "fail") ? "fail" : checks.some((c) => c.result === "unknown") ? "unknown" : "pass",
  checks,
});
const ms = (s: unknown) => (typeof s === "string" ? Date.parse(s) : NaN);

/** The act receipts to check: all, or the one with id `which`. Throws when `which` names no act receipt. */
export function pickActs(lines: string[], which: string): Receipt[] {
  const out: Receipt[] = [];
  for (const line of lines) {
    let r: Receipt;
    try {
      r = JSON.parse(line) as Receipt;
    } catch {
      continue;
    }
    if (r && typeof r === "object" && r.kind === "act" && (which === "all" || r.id === which)) out.push(r);
  }
  if (which !== "all" && !out.length) throw new Error(`no act receipt with id ${which} in the receipts`);
  return out;
}

export function checkAct(cert: AgentCert, r: Receipt, c: ActContext): ActCheck {
  const atStr = typeof r.started_at === "string" ? r.started_at : r.ts;
  const t = ms(atStr);
  const day = typeof atStr === "string" ? atStr.slice(0, 10) : "";
  const badTime = Number.isNaN(t);

  // ---------- authorization ----------
  const auth: ActItem[] = [];
  const issuerBad = c.reasons.filter((x) => x === "bad_format" || x === "bad_signature" || x === "untrusted_issuer" || x === "self_declared");
  auth.push(issuerBad.length ? { id: "issuer", result: "fail", detail: issuerBad.join(", ") } : { id: "issuer", result: "pass" });

  if (!c.logEntries) auth.push({ id: "in_log_before_act", result: "unknown", detail: c.logGiven ? "the log is invalid" : "log not checked" });
  else {
    const e = c.logEntries.find((x) => (x.event === "issue" || x.event === "renew") && x.serial === cert.serial && x.cert_sha256 === c.certSha256);
    if (!e) auth.push({ id: "in_log_before_act", result: "fail", detail: `no issue entry for ${cert.serial} with this certificate hash` });
    else if (badTime || ms(e.ts) > t) auth.push({ id: "in_log_before_act", result: "fail", detail: `logged at ${e.ts}, after the action at ${atStr}` });
    else auth.push({ id: "in_log_before_act", result: "pass", detail: `${e.event} entry ${e.ts}` });
  }

  const sig = cert.mandate.signature;
  if (c.reasons.includes("mandate_bad_signature")) auth.push({ id: "mandate_signed", result: "fail", detail: "the mandate signature does not verify" });
  else if (!sig) auth.push({ id: "mandate_signed", result: "unknown", detail: cert.mandate.signed_by ? `signed_by ${cert.mandate.signed_by} is a name only` : "the mandate is not signed" });
  else if (badTime || ms(sig.signed_at) > t) auth.push({ id: "mandate_signed", result: "fail", detail: `signed at ${sig.signed_at}, after the action at ${atStr}` });
  else auth.push({ id: "mandate_signed", result: "pass", detail: `${cert.mandate.signed_by ?? "signed"} at ${sig.signed_at}` });

  const signer = c.signerOf(r);
  auth.push(signer ? { id: "receipt_signed", result: "pass", detail: signer === "gateway" ? "gateway_key" : "receipt_key" } : { id: "receipt_signed", result: "fail", detail: "not signed by receipt_key or gateway_key" });

  const scope = c.problems.filter((p) => p.id === r.id && SCOPE.has(p.problem));
  if (scope.length) auth.push({ id: "action_in_scope", result: "fail", detail: scope.map((p) => (p.detail ? `${p.problem}: ${p.detail}` : p.problem)).join("; ") });
  else auth.push({ id: "action_in_scope", result: "pass", ...(r.args_checked?.length ? { detail: `args_checked: ${r.args_checked.join(", ")}` } : {}) });

  // ---------- applicability ----------
  const app: ActItem[] = [];
  if (badTime) app.push({ id: "within_validity", result: "fail", detail: "the receipt has no valid time" });
  else if (day < cert.not_before || day > cert.expires) app.push({ id: "within_validity", result: "fail", detail: `valid ${cert.not_before} to ${cert.expires}, action on ${day}` });
  else app.push({ id: "within_validity", result: "pass" });

  // Revocation: the list and the log the verifier holds now (what was true at t). The earliest time counts.
  const hits: { at: string; reason?: string }[] = [];
  const listHit = c.revoked?.entries.find((e) => e.serial === cert.serial);
  if (listHit) hits.push({ at: listHit.revoked_at, reason: listHit.reason });
  const logHit = c.logEntries?.find((e) => e.event === "revoke" && e.serial === cert.serial);
  if (logHit) hits.push({ at: logHit.ts, reason: (logHit as { reason?: string }).reason });
  if (hits.length) {
    hits.sort((a, b) => ms(a.at) - ms(b.at));
    const h = hits[0]!;
    // A compromised key (or a reason we cannot read) may have leaked before the revocation was written.
    const unsure = hits.some((x) => x.reason === undefined || x.reason === "key_compromise");
    if (badTime || Number.isNaN(ms(h.at)) || ms(h.at) <= t) app.push({ id: "not_revoked_at_act", result: "fail", detail: `revoked at ${h.at}${h.reason ? ` (${h.reason})` : ""}, action at ${atStr}` });
    else if (unsure) app.push({ id: "not_revoked_at_act", result: "unknown", detail: `revoked at ${h.at} for ${hits.find((x) => x.reason === undefined || x.reason === "key_compromise")?.reason ?? "an unknown reason"}: the key may have leaked before the action at ${atStr}` });
    else app.push({ id: "not_revoked_at_act", result: "pass", detail: `revoked at ${h.at} (${h.reason}), after the action at ${atStr}` });
  } else if (!c.revoked && !c.logEntries) app.push({ id: "not_revoked_at_act", result: "unknown", detail: c.revokedGiven || c.logGiven ? "the revocation list and log did not verify" : "revocation not checked" });
  else app.push({ id: "not_revoked_at_act", result: "pass" });

  if (!c.logEntries) app.push({ id: "not_superseded_at_act", result: "unknown", detail: c.logGiven ? "the log is invalid" : "log not checked" });
  else {
    const by = c.logEntries.find((e) => e.event === "renew" && e.renews === cert.serial && c.trustedRenew(e));
    if (by && (badTime || ms(by.ts) + ROLLOUT_MS <= t)) app.push({ id: "not_superseded_at_act", result: "fail", detail: `renewed as ${by.serial} at ${by.ts}, more than 24 h before the action at ${atStr}` });
    else app.push({ id: "not_superseded_at_act", result: "pass", ...(by ? { detail: `renewed as ${by.serial} at ${by.ts}, within 24 h of the action (rollout)` } : {}) });
  }

  if (!r.mandate_sha256) app.push({ id: "mandate_matches_receipt", result: "unknown", detail: "the receipt names no mandate hash" });
  else if (r.mandate_sha256 !== cert.mandate.sha256) app.push({ id: "mandate_matches_receipt", result: "fail", detail: `the receipt ran under mandate ${r.mandate_sha256.slice(0, 12)}…, the certificate has ${cert.mandate.sha256.slice(0, 12)}…` });
  else app.push({ id: "mandate_matches_receipt", result: "pass" });

  const a = r.approval;
  if (!a) app.push({ id: "approval_valid_at_act", result: "pass", detail: r.decision === "ask" ? "no signed approval in the receipt (see action_in_scope)" : "no approval needed" });
  else if (badTime || !(ms(a.approved_at) <= t && t <= ms(a.expires_at))) app.push({ id: "approval_valid_at_act", result: "fail", detail: `approved ${a.approved_at} until ${a.expires_at}, action at ${atStr}` });
  else app.push({ id: "approval_valid_at_act", result: "pass", detail: `${a.approver} approved ${a.approved_at} until ${a.expires_at}` });

  const st = r.status;
  if (!st || typeof st.list_updated !== "string") app.push({ id: "status_known_at_act", result: "unknown", detail: "the receipt does not name the revocation list the gateway used (receipts before 0.21, or no kill switch)" });
  else {
    const inHand = c.revoked && c.revokedListSha === st.list_sha256 ? c.revoked : undefined;
    const nu = inHand?.next_update;
    if (typeof nu === "string" && !badTime && t > ms(nu)) app.push({ id: "status_known_at_act", result: "fail", detail: `the gateway used a list due for an update at ${nu}, action at ${atStr}` });
    else app.push({ id: "status_known_at_act", result: "pass", detail: `list ${st.list_sha256.slice(0, 12)}… updated ${st.list_updated}, fetched ${st.fetched_at}${inHand ? "" : " (not the list in hand: next_update not checked)"}` });
  }

  return {
    act: r.id,
    at: atStr,
    ...(r.action ? { action: r.action } : {}),
    ...(r.amount ? { amount: r.amount } : {}),
    ...(r.currency ? { currency: r.currency } : {}),
    authorization: block(auth),
    applicability: block(app),
  };
}
