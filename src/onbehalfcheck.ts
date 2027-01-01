// The on-behalf check (RECEIPTS.md, "On behalf of another agent", since 0.15), shared by stet act check and
// stet gateway. Runs after the caller's own mandate decision and can only make it stricter.
// SECURITY CODE: fail closed. Every unknown state (no policy, no certificate, bad signature, used nonce) denies.
import { decide, todaySpend, withNote, type DaySums, type Decision, type MandateDoc, summaryAsMandate, sumKeys } from "./act";
import { AGENT_ID_RE, type AgentCert } from "./agentcert";
import { stetDir } from "./config";
import { certStatus, type CertStatusOptions } from "./killswitch";
import { modeFor, requestProblems, type ActionMode, type OnBehalfPolicy, type OnBehalfRequest } from "./onbehalf";
import { giveBackNonce, takeNonce } from "./nonces";
import { checkPeers } from "./peercheck";
import { readReceipts } from "./receipts";
import { today } from "./spec";

export interface OnBehalfInput {
  agent: string; // the caller
  requester: string; // the agent the call is made for (a claim, unless `request` is signed by it)
  request?: unknown; // a stet-on-behalf-request, when the requester signed the call
  forCert?: string; // the requester's certificate: file, serial or agent id; default its agent id (registry)
  action: string;
  amount?: string;
  currency?: string;
  args_sha256?: string;
  args?: Record<string, unknown>; // the call's arguments, for the requester's arg_rules in mode both (since 0.15)
  allowedArgs?: string[]; // stet gateway: tool_map allowed_args, allowed without a rule
  unread?: string; // since 0.24, stet act check: why nobody could look for money names in the arguments
  money?: string; // since 0.24, a call with no amount: the argument that looks like money (gateway.ts, moneyArg)
  executor_key_sha256?: string; // the key that signs this call's receipt (folder key, or the gateway key)
  at?: string; // ISO time of the check; default now
  sums?: DaySums; // stet gateway: what it counted today itself
}

/** Why a call for another agent is denied (also the stet gateway reason). */
export type OnBehalfCode = "on_behalf_denied" | "requester_cert_invalid" | "requester_unsigned" | "requester_not_allowed";

export interface OnBehalfResult {
  ok: boolean; // false: deny
  why: string;
  code?: OnBehalfCode; // set when ok is false
  mode?: ActionMode;
  signed?: boolean; // a valid requester signature was checked
  nonce?: string; // the request's nonce, to reserve when the call runs (reserveRequest)
  requester_cert?: { serial?: string; level?: string; why: string };
  /** Since 0.24, mode both: the requester's mandate, for reserveSpend. Not for output. */
  requester_mandate?: MandateDoc;
  /** Since 0.28, mode both: for the arguments that the requester's mandate adds up (approval_sum_by) or allows once (once_by). For the receipt. */
  sum_keys?: Record<string, string>;
  /** Since 0.24: how to recover a status cache, for the person who runs the folder. For the log, never for the agent. */
  operator_hint?: string;
}

/** The mandate's on_behalf policy, or undefined (no requester concept). */
export function policyOf(m: MandateDoc): OnBehalfPolicy | undefined {
  return m.on_behalf === undefined ? undefined : { on_behalf: m.on_behalf, on_behalf_actions: m.on_behalf_actions, on_behalf_requires_signature: m.on_behalf_requires_signature };
}

/**
 * True when a receipt of a call that ran (not blocked) already carries a request with this nonce. A blocked call keeps
 * its request as evidence only, so the same request still works once, for example after an approval (as verify counts).
 */
export function requestUsed(root: string, nonce: string): boolean {
  return readReceipts(root).some(({ receipt: r }) => r.outcome !== "blocked" && (r.on_behalf_request as { nonce?: unknown } | undefined)?.nonce === nonce);
}

/**
 * Reserve a request's nonce for one call (nonces.ts). Call it only when the call will run,
 * so a request whose call waits for an approval can be used once the approval is there. False: used before.
 */
export const reserveRequest = (root: string, nonce: string, info: object): boolean => !requestUsed(root, nonce) && takeNonce(root, "on-behalf", nonce, info);

/** Give a reserved request back, when the call will not run after all (no approval could be reserved). */
export const releaseRequest = (root: string, nonce: string): void => giveBackNonce(root, "on-behalf", nonce);

/**
 * Is this call allowed for `requester` under the caller's mandate `m`? Does not reserve the nonce.
 * ok true: the caller's own decision stands. ok false: deny.
 */
export async function checkOnBehalf(root: string, m: MandateDoc, i: OnBehalfInput, status: Omit<CertStatusOptions, "peer" | "gatewayKey" | "receiptsFile"> = {}): Promise<OnBehalfResult> {
  let code: OnBehalfCode = "on_behalf_denied";
  const deny = (why: string, extra: Partial<OnBehalfResult> = {}): OnBehalfResult => ({ ok: false, why, code, ...extra });
  if (!AGENT_ID_RE.test(i.requester)) return deny(`the requester must be agent:<domain>/<name>, not ${JSON.stringify(i.requester)}`);
  if (i.requester === i.agent) return deny("the requester is the agent itself: a call on behalf of itself is a normal call");
  const policy = policyOf(m);
  // A mandate without on_behalf has no requester concept: a call claimed for another agent is not covered by it.
  if (!policy) return deny(`the mandate does not say whether this agent may act for another agent: set on_behalf (deny, own_mandate or both; per action also signed_only) to run calls for ${i.requester}`);
  const mode = modeFor(policy, i.action);
  if (mode === "deny") return deny(`the mandate does not allow ${i.action} on behalf of another agent (on_behalf deny)`, { mode });
  code = "requester_unsigned";
  // signed_only (per action): as both, and the requester must sign.
  const both = mode === "both" || mode === "signed_only";
  const needSig = policy.on_behalf_requires_signature === true || mode === "signed_only";
  if (needSig && i.request === undefined) return deny(`the mandate needs a request signed by ${i.requester} (${mode === "signed_only" ? `${i.action} is signed_only` : "on_behalf_requires_signature"}): the requester runs stet act request`, { mode });
  // The requester's certificate: for its mandate (both) and its receipt key (a signed request).
  let cert: AgentCert | undefined;
  let certInfo: OnBehalfResult["requester_cert"];
  if (both || i.request !== undefined) {
    code = "requester_cert_invalid";
    const s = await certStatus(root, i.forCert ?? i.requester, { ...status, peer: i.requester });
    certInfo = { serial: s.serial, level: s.level, why: s.why };
    if (!s.ok || !s.cert) return deny(`the requester's certificate is not good: ${s.why}`, { mode, requester_cert: certInfo, ...(s.operator_hint ? { operator_hint: s.operator_hint } : {}) });
    cert = s.cert;
  }
  code = "requester_unsigned";
  let signed = false;
  let nonce: string | undefined;
  if (i.request !== undefined) {
    const p = requestProblems(i.request, { requester: i.requester, agent: i.agent, action: i.action, args_sha256: i.args_sha256, amount: i.amount, currency: i.currency, executor_key_sha256: i.executor_key_sha256, at: i.at ?? new Date().toISOString() }, cert?.agent.receipt_key);
    if (p.length) return deny(`the requester's signed request is not valid: ${p.join("; ")}`, { mode, requester_cert: certInfo });
    nonce = (i.request as OnBehalfRequest).nonce;
    if (requestUsed(root, nonce)) return deny("the requester's signed request was used already (same nonce): ask the requester again", { mode, requester_cert: certInfo });
    signed = true;
  }
  code = "requester_not_allowed";
  let peer: MandateDoc | undefined;
  let peerKeys: Record<string, string> | undefined;
  if (both) {
    const sum = cert!.mandate?.summary;
    if (!sum || !Array.isArray(sum.actions)) return deny("the requester's certificate has no stet-mandate summary: its mandate cannot be checked", { mode, requester_cert: certInfo });
    // The requester's daily sum: calls made for it in this folder. What it spent itself or through other helpers is in
    // other logs and is not seen here.
    let doc: ReturnType<typeof summaryAsMandate>;
    try {
      doc = summaryAsMandate(sum);
    } catch (e) {
      return deny(`the requester's mandate cannot be read: ${(e as Error).message}`, { mode, requester_cert: certInfo });
    }
    // Before the sums are read, as in the gateway: a lookup takes time.
    const peers = await checkPeers(root, doc, { action: i.action, args: i.args }, status);
    const sum_keys = sumKeys(root, [doc], i);
    const { spent, sums, once, known, calls, cut, note } = todaySpend(root, doc, { action: i.action, amount: i.amount, currency: i.currency, sum_keys, args_sha256: i.args_sha256 }, i.requester, i.sums);
    peerKeys = sum_keys;
    // The requester's argument rules apply to the same arguments (no arguments: an action with rules denies).
    const d: { decision: Decision; why: string } = withNote(decide(doc, { action: i.action, amount: i.amount, currency: i.currency, args: i.args, allowedArgs: i.allowedArgs, sums, once, known, calls, peers }, today(), spent, true), note);
    peer = doc;
    // The requester's threshold and limits need an amount. This agent's tool_map says nothing to the requester, so a
    // money-like argument that nobody read as the amount is a deny here, also for a mapped tool.
    if (!doc.actions.includes(i.action)) return deny(`the requester's mandate does not allow it: ${d.why}`, { mode, requester_cert: certInfo }); // before a hint on arguments
    if (i.amount === undefined && i.unread !== undefined && (doc.human_approval_over !== undefined || doc.limits?.length)) return deny(`${i.unread}, so nobody could look for an amount in them, and the mandate of ${i.requester} limits money: pass the arguments as a JSON object (--args-file, or --args '{}' when the call has none), or --amount and --currency`, { mode, requester_cert: certInfo });
    if (i.amount === undefined && i.money !== undefined && (doc.human_approval_over !== undefined || doc.limits?.length)) return deny(`${i.money === "" ? "the arguments are too deep or too large to check for money names" : `argument ${JSON.stringify(i.money)} looks like money, but the call names no amount`}, and the mandate of ${i.requester} limits money: map the tool with amount_arg and currency_arg (stet act check: pass --amount and --currency)`, { mode, requester_cert: certInfo });
    if (d.decision === "deny") return deny(`the requester's mandate does not allow it: ${d.why}`, { mode, requester_cert: certInfo });
    if (cut) return deny(cut, { mode, requester_cert: certInfo });
    // The requester's approvers cannot sign here: its own process must get the approval and make the call itself.
    if (d.decision === "ask") return deny(`the requester's mandate needs a person's approval (${d.why}): the requester must get it and make the call itself`, { mode, requester_cert: certInfo });
  }
  const why = both ? `allowed by this agent's mandate and by the mandate of ${i.requester}` : `on behalf of ${i.requester}, checked against this agent's own mandate`;
  return { ok: true, why: `${why}${signed ? " (signed request)" : " (the requester is only claimed: no signed request)"}`, mode, signed, ...(nonce ? { nonce } : {}), ...(certInfo ? { requester_cert: certInfo } : {}), ...(peer ? { requester_mandate: peer } : {}), ...(peerKeys ? { sum_keys: peerKeys } : {}) };
}
