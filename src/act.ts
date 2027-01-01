// Actions (RECEIPTS.md, "Actions"): check a tool call against the mandate before it runs, and write a
// signed `act` receipt after it ran. Made for framework hooks (before_tool / after_tool). Stores hashes only.
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { policyProblem } from "./anchor";
import { stetDir } from "./config";
import type { MandateLimit, MandateSummary } from "./agentcert";
import { parseStrictJson } from "./strict-json";
import { argRulesHash, checkArgs, parseArgRules, type ArgRules, type Peers } from "./argrules";
import { allowKey, listHashes, listHashesOk, payeesFor, type Payees } from "./payeelist";
import { AGENT_RE as AGENT_ID_RE, isSignedOnly, modeFor, requestProblems, NO_REQUESTER_KEY, requestShapeProblems, type OnBehalfRequest } from "./onbehalf";
import { approvalIssues, approvalProblems, approvalShapeProblems, type Approval, type ApprovalExpect, type ApprovalIssue, type Approver } from "./approval";
import { parseApproval, parseMandate as parseMandateStrict, thresholdWarning, UNKNOWN_ACTION, type ToolMapEntry } from "./mandate";
import { AMOUNT_RE, CURRENCY_RE, bounded, MAX_NAME } from "./bounds";
import { command, failure, message, ours, said, say, shellFlag, warn, type Shown } from "./show";
import { compareDecimal } from "./deal";
import { keyFingerprint, publicPemOf, sha } from "./keys";
import { loadPeople, loadPeopleFile } from "./people";
import { mandateSigProblem } from "./mandatesig";
import { giveBackNonce, nonceDirs, takeNonce } from "./nonces";
import { checkedLog, lastLine, publicKeyPem, readReceipts, withReceiptLock, writeReceipt, type DrillRecord, type Receipt, folderPrivateKey, tsMs, verifyCanonical } from "./receipts";
import { addDecimal, countsToday, DaySums, daySum, historyFacts, historyNeeds, ISO_UTC, limitFor, MAX_CALL_MS, namesText, onceName, ownKey, REPAIR, type Before, type HistoryCall } from "./history";
import { firstName, firstTimeRule, historyAsks, historyProblems, parseHistory, rateRules, stillCounts, type HistoryRule, type RateRule } from "./historyrules";
import { today } from "./spec";
import { hasFolderKey, sumKey, sumKeyExact } from "./privacy";
import { computerId, openReservations, releaseReservation, reservationOf, sumKeysOk, writeReservation, type Reservation } from "./spend";

export type Decision = "allow" | "ask" | "deny";
// unknown (since 0.13): the call may have run, its result is not known (stet gateway: cancel, timeout, upstream gone).
export type Outcome = "ok" | "error" | "blocked" | "unknown";
export const OUTCOMES: Outcome[] = ["ok", "error", "blocked", "unknown"];
export const DECISIONS: Decision[] = ["allow", "ask", "deny"];
export { UNKNOWN_ACTION };

export interface ActInput {
  action: string;
  amount?: string;
  currency?: string;
  // The call's arguments (an object), for the mandate's arg_rules (since 0.15). Leave out when the caller has none.
  args?: Record<string, unknown>;
  allowedArgs?: string[]; // stet gateway: tool_map allowed_args and amount arguments, allowed without a rule
  // Since 0.28, for a limit with approval_sum_by: per argument name, today's sum of the calls with the same value that no
  // person approved (todaySpend). Without a sum for each name, decide says deny.
  sums?: Record<string, string>;
  // Since 0.28, for a limit with once_by: the earlier call with the same values (todaySpend), {} when there is none. Left
  // out: nobody looked, or the call does not have the arguments, and decide says deny.
  once?: Before;
  // Since 0.32, for a history rule (todaySpend): is the payee known (first_time_by), and the calls in each window (max_calls).
  // Left out: nobody looked, and decide says deny.
  known?: boolean;
  calls?: Record<string, number>;
  // Since 0.32, for a payee_list rule: the lists as read from the folder (payeesFor). Left out: the rule does not pass.
  payees?: Payees;
  // Since 0.30, for a certified_agent rule: what checkPeers (peercheck.ts) found. Left out: nobody looked, and the rule does not pass.
  peers?: Peers;
}

/** Since 0.28: can an amount, or an earlier call for the same thing, make a call of this mandate wait for a person? */
export const asksOverAmount = (m: Pick<MandateDoc, "limits" | "human_approval_over" | "history">): boolean => historyAsks(m.history) || m.human_approval_over !== undefined || !!m.limits?.some((l) => l.approval_over !== undefined || l.once_by !== undefined);

/**
 * Since 0.28 (RECEIPTS.md, Sums for approvals and Pay once): which calls count together. For each argument that a limit names in
 * approval_sum_by, a keyed hash of its value, and for once_by one of all its values. An argument that is missing, or that is not text or a number, has none:
 * decide then denies. `mandates`: this agent's, and the requester's in mode both.
 */
export function sumKeys(root: string, mandates: Pick<MandateDoc, "limits" | "history">[], a: Pick<ActInput, "action" | "currency" | "args">): Record<string, string> | undefined {
  const lims = mandates.map((m) => limitFor(m, a.action, a.currency));
  const names = [...new Set(lims.flatMap((l) => l?.approval_sum_by ?? []))];
  const once = lims.flatMap((l) => (l?.once_by ? [[...l.once_by].sort()] : []));
  const first = mandates.flatMap((m) => firstTimeRule(m.history, a.action) ?? []);
  if (!names.length && !once.length && !first.length) return undefined;
  const args = a.args && typeof a.args === "object" && !Array.isArray(a.args) ? a.args : {};
  const out: [string, string][] = [];
  const text = (name: string): string | undefined => {
    const v = Object.prototype.hasOwnProperty.call(args, name) ? args[name] : undefined;
    return (typeof v === "string" && v.trim() !== "") || (typeof v === "number" && Number.isFinite(v)) ? String(v) : undefined;
  };
  for (const name of names) {
    const v = text(name);
    if (v !== undefined) out.push([name, sumKey(root, name, v)]);
  }
  for (const rule of first) {
    const all = [...rule.first_time_by].sort();
    // A number that JSON cannot hold exactly is two payees with one value.
    const vs = all.map((n) => (typeof args[n] === "number" && !Number.isSafeInteger(args[n]) ? undefined : text(n)));
    const name = firstName(all);
    if (vs.every((v) => v !== undefined)) out.push([name, sumKeyExact(root, name, ...(vs as string[]).map(allowKey))]);
  }
  for (const by of once) {
    const vs = by.map(text);
    if (vs.every((v) => v !== undefined)) out.push([onceName(by), sumKey(root, onceName(by), ...(vs as string[]))]);
  }
  return Object.fromEntries(out);
}

export interface MandateDoc extends Omit<MandateSummary, "arg_rules" | "history"> {
  history?: HistoryRule[]; // since 0.32: what earlier calls mean for the next one (historyrules.ts)
  expires?: string;
  amount_actions?: string[]; // the mandate's amount_actions, and actions that tool_map maps with amount_arg: they need an amount
  arg_rules?: ArgRules; // since 0.15: parsed argument rules per action (RECEIPTS.md, Argument rules)
  arg_rules_raw?: Record<string, unknown>; // the same, as written in the mandate (hashed into receipts)
}

/**
 * Since 0.15: a certificate's mandate summary as a mandate for decide (the requester's mandate in mode both).
 * Its arg_rules are parsed here; a malformed rule throws (the caller denies).
 */
export function summaryAsMandate(sum: MandateSummary): MandateDoc {
  const { arg_rules, history, ...rest } = sum;
  return { ...rest, history: parseHistory(history, "the requester's mandate summary"), arg_rules: parseArgRules(arg_rules, "the requester's mandate summary"), arg_rules_raw: arg_rules };
}

/** What the argument rules decided for one call: the rules that passed and the hash of the rule set used. */
export interface ArgsResult {
  args_checked?: string[];
  args_rules_sha256?: string;
  payee_lists?: Record<string, string>; // since 0.32: payee list -> sha256 of the signed file that was used
}

export { addDecimal, countsToday, DaySums, MAX_CALL_MS, onceName, parseApproval };
export { sumDecimals } from "./history";
export type { Before } from "./history";

/**
 * What decide returns. `code` internal_error (since 0.24): the check itself failed, so the answer is deny. `rule` (since
 * 0.31): which rule said deny or ask, as a code (RECEIPTS.md, Why a call was stopped). Of several, the one that `why` names first.
 */
export type Decided = { decision: Decision; why: string; rule?: string; code?: "internal_error"; signed_after?: string; cert_since?: string } & ArgsResult;

/**
 * The decision for one action (RECEIPTS.md, steps 1 to 7). `spentToday`: the sum of today's ok actions.
 * Since 0.15: an action marked signed_only in on_behalf_actions becomes ask for a plain call (`withRequester` false):
 * it runs only with a person's approval, or for a signed request through the on-behalf check.
 */
export function decide(m: MandateDoc, a: ActInput, on = today(), spentToday = "0", withRequester = false): Decided {
  // Since 0.24: an exception inside the check (a value the code cannot compare, a mandate object of the wrong shape)
  // is a deny with a reason code, never a throw: a caller that does not catch must not let the call through.
  try {
    const d = decideInner(m, a, on, spentToday);
    if (!withRequester && d.decision !== "deny" && isSignedOnly(m, a.action)) return { ...d, decision: "ask", why: `${a.action} runs only for a request signed by a certified agent whose mandate allows it, or with a person's approval (on_behalf_actions signed_only)${d.decision === "ask" ? `. Also: ${d.why}` : ""}`, rule: "signed_only" };
    return d;
  } catch (e) {
    return { decision: "deny", code: "internal_error", why: `the mandate check failed (${(e as Error)?.message ?? String(e)}): denied` };
  }
}

/** Since 0.28: the amount over which a person must approve, in the currency of the limit: of the two amounts the smaller one. */
const approvalOver = (m: Pick<MandateDoc, "human_approval_over">, lim: MandateLimit): string | undefined => {
  const h = typeof m.human_approval_over === "string" ? parseApproval(m.human_approval_over) : undefined;
  return smallerAmount(h?.currency === lim.currency ? h.amount : undefined, lim.approval_over);
};
const smallerAmount = (a: string | undefined, b: string | undefined): string | undefined => (a === undefined ? b : b === undefined || compareDecimal(a, b) <= 0 ? a : b);

function overDaily(lim: MandateLimit, amount: string, spent: string): string | undefined {
  const total = addDecimal(spent, amount);
  return lim.max_per_day && compareDecimal(total, lim.max_per_day) > 0 ? `${total} ${lim.currency} today would be over the daily limit of ${lim.max_per_day}` : undefined;
}

/** Since 0.32: why one more call is too many for this rule, or undefined. */
const tooMany = (r: { action: string; max_calls: number; per_minutes: number }, had: number): string | undefined => (had + 1 > r.max_calls ? `${had} calls of ${r.action} in the last ${r.per_minutes} minute${r.per_minutes === 1 ? "" : "s"}, and the mandate allows ${r.max_calls} (max_calls)` : undefined);

function decideInner(m: MandateDoc, a: ActInput, on: string, spentToday: string): Decided {
  if (m.expires && m.expires < on) return { decision: "deny", why: `the mandate expired on ${m.expires}`, rule: "mandate_expired" };
  if (!m.actions.includes(a.action)) return { decision: "deny", why: `${a.action} is not in the mandate's actions (${m.actions.join(", ")})`, rule: "action_not_allowed" };
  if (a.amount !== undefined && !AMOUNT_RE.test(a.amount)) return { decision: "deny", why: `amount "${a.amount}" is not a decimal like 480.00`, rule: "bad_amount" };
  if (a.currency !== undefined && !CURRENCY_RE.test(a.currency)) return { decision: "deny", why: `currency "${a.currency}" is not an ISO 4217 code`, rule: "bad_currency" };
  // A money action (tool_map gives it amount_arg) without an amount would skip human_approval_over (review F-4).
  if (a.amount === undefined && m.amount_actions?.includes(a.action)) return { decision: "deny", why: `${a.action} moves money (tool_map names its amount, or amount_actions lists it): pass --amount and --currency`, rule: "no_amount" };
  // One limit per action and currency (since 0.28; before: per action): the strict parser refuses a mandate with two.
  const lims: MandateLimit[] = m.limits?.filter((l) => l.action === a.action) ?? [];
  if (new Set(lims.map((l) => l.currency)).size !== lims.length) return { decision: "deny", why: `the mandate has ${lims.length} limits for ${a.action}: one limit per action and currency`, rule: "two_limits" };
  const lim = limitFor(m, a.action, a.currency);
  if (lims.length) {
    if (a.amount === undefined || a.currency === undefined) return { decision: "deny", why: `${a.action} has a limit: pass --amount and --currency`, rule: "no_amount" };
    if (!lim) return { decision: "deny", why: `the limit for ${a.action} is in ${lims.map((l) => l.currency).join(" and ")}, not ${a.currency}`, rule: "other_currency" };
  }
  if (lim && a.amount !== undefined) {
    if (lim.max_per_action && compareDecimal(a.amount, lim.max_per_action) > 0) return { decision: "deny", why: `${a.amount} ${a.currency} is over the limit of ${lim.max_per_action} per ${a.action}`, rule: "over_action_limit" };
    if (lim.max_per_day) {
      const over = overDaily(lim, a.amount, spentToday);
      if (over) return { decision: "deny", why: over, rule: "over_daily_limit" };
    }
  }
  // Since 0.32, max_calls: how often, before what. Without a count nobody looked: deny.
  let rateAsk: string | undefined;
  for (const r of rateRules(m.history, a.action)) {
    const had = a.calls && Object.prototype.hasOwnProperty.call(a.calls, r.per_minutes) ? a.calls[r.per_minutes] : undefined;
    if (had === undefined) return { decision: "deny", why: `the mandate limits the number of calls of ${a.action} (max_calls), and nobody counted the earlier ones`, rule: "log_incomplete" };
    const over = tooMany(r, had);
    if (over && r.on_over !== "ask") return { decision: "deny", why: over, rule: "too_many_calls" };
    rateAsk ??= over && `${over}: a person must approve`;
  }
  // Argument rules (since 0.15): after the amount checks, before human_approval_over. Fail closed: no arguments, deny.
  let res: ArgsResult & { signed_after?: string; cert_since?: string } = {};
  let argAsk: string | undefined;
  let askRule = "argument_rule";
  const rules = m.arg_rules?.get(a.action);
  const first = firstTimeRule(m.history, a.action);
  let listed = false;
  if (rules) {
    if (!a.args || typeof a.args !== "object" || Array.isArray(a.args)) return { decision: "deny", why: `${a.action} has argument rules in the mandate: pass the call's arguments (a JSON object, --args-file)`, rule: "no_arguments" };
    const c = checkArgs(rules, a.args, new Set(a.allowedArgs ?? []), a.peers, a.payees);
    if (c.deny.length) return { decision: "deny", why: `${c.deny.join("; ")} (mandate arg_rules for ${a.action})`, rule: c.rule ?? "argument_rule" };
    res = { args_checked: c.checked, args_rules_sha256: argRulesHash(m.arg_rules_raw?.[a.action]), ...((used) => (used ? { payee_lists: used } : {}))(listHashes(a.payees)), ...(c.cert_since !== undefined ? { cert_since: c.cert_since } : {}) };
    if (c.ask.length) argAsk = `${c.ask.join("; ")}: a person must approve`;
    if (c.ask.length && c.rule) askRule = c.rule;
    // A person signed each of these values into a payee list: that person was asked already.
    listed = !!first && first.first_time_by.every((n) => rules.get(n)?.payee_list !== undefined && c.checked.includes(n));
  }
  const askToo = (why: string, rule: string) => {
    if (!argAsk) askRule = rule;
    argAsk = argAsk ? `${argAsk}; ${why}` : why;
  };
  // Since 0.32, first_time_by: always a person, whatever the amount is.
  if (first) {
    if (a.known === undefined) return { decision: "deny", why: `the first ${a.action} with a new ${namesText(first.first_time_by)} waits for a person (first_time_by), and the call has no text or number there: pass the call's arguments (a JSON object, --args-file)`, rule: "no_arguments" };
    if (!a.known && !listed) askToo(`this is the first ${a.action} with this ${namesText(first.first_time_by)} (first_time_by)${first.approval_days === undefined ? "" : `, or the last approval is older than ${first.approval_days} days`}: a person must approve`, "first_payment");
  }
  if (rateAsk) askToo(rateAsk, "too_many_calls");
  // Since 0.28, once_by: a second call for the same thing waits for a person, who must have known of the first one.
  if (lim?.once_by) {
    if (!a.once) return { decision: "deny", why: `the mandate allows ${a.action} once for the same ${namesText(lim.once_by)} (once_by), and the call has no text or number there: pass the call's arguments (a JSON object, --args-file)`, rule: "no_arguments" };
    if (a.once.why !== undefined) {
      askToo(a.once.why, "paid_before");
      res = { ...res, signed_after: a.once.at };
    }
  }
  // human_approval_over (review G-005): when it cannot be compared, a person decides; when it does not parse, deny.
  // Since 0.28 a limit can have its own amount for its currency (approval_over): of two amounts the smaller one counts.
  if (m.human_approval_over !== undefined || lim?.approval_over !== undefined) {
    const h = m.human_approval_over === undefined ? undefined : parseApproval(m.human_approval_over);
    if (!h && m.human_approval_over !== undefined) return { decision: "deny", why: `human_approval_over "${m.human_approval_over}" is not "<amount> <currency>" like "250.00 USD"`, rule: "bad_approval_amount" };
    const ask = (rule: string, why: string) => ({ decision: "ask" as const, why: argAsk ? `${why}; ${argAsk}` : why, rule, ...res });
    if (a.amount !== undefined) {
      if (!a.currency) return ask("other_currency", `${a.amount} has no currency, so it cannot be compared with ${m.human_approval_over}: a person must approve`);
      const over = smallerAmount(h?.currency === a.currency ? h!.amount : undefined, lim?.approval_over);
      if (over === undefined) return ask("other_currency", `human approval is set in ${h!.currency}, the amount is in ${a.currency}: a person must approve`);
      // Since 0.28: many small calls for the same thing are one large one. No sum: nobody added up, so deny.
      const sums: string[] = [];
      for (const name of lim?.approval_sum_by ?? []) {
        const had = a.sums && Object.prototype.hasOwnProperty.call(a.sums, name) ? a.sums[name] : undefined;
        if (had === undefined) return { decision: "deny", why: `the mandate adds up ${a.action} by the argument ${JSON.stringify(name)} (approval_sum_by), and the call has no text or number there: pass the call's arguments (a JSON object, --args-file)`, rule: "no_arguments" };
        const total = addDecimal(had, a.amount);
        if (compareDecimal(total, over) > 0) sums.push(`${total} ${a.currency} today with the same ${JSON.stringify(name)}`);
      }
      if (compareDecimal(a.amount, over) > 0) return ask("over_approval_amount", `${a.amount} ${a.currency} is over ${over} ${a.currency}: a person must approve`);
      if (sums.length) return ask("over_approval_sum", `${sums.join(" and ")} (this call, and those of today that no person approved) is over ${over} ${a.currency}: a person must approve`);
    }
  }
  if (argAsk) return { decision: "ask", why: argAsk, rule: askRule, ...res };
  return { decision: "allow", why: m.human_approval_over !== undefined && a.amount === undefined ? `inside the mandate; no amount was given, so human_approval_over (${m.human_approval_over}) was not compared` : "inside the mandate", ...res };
}

/** The local mandate: --mandate <file>, else STET_MANDATE when it is a local stet-mandate v1 file. */
export function loadMandate(file?: string): { doc: MandateDoc; path: string } {
  const { doc, path } = loadMandateBytes(file);
  return { doc, path };
}

/** The mandate parsed from one read of the file, with those bytes: check a signature against the same bytes you use. */
export function loadMandateBytes(file?: string): { doc: MandateDoc; path: string; agent?: string; warning?: string; bytes: Buffer; toolMap?: Map<string, ToolMapEntry> } {
  const path = file ?? process.env.STET_MANDATE?.trim();
  if (!path) throw new Error("no mandate: pass --mandate <file> or set STET_MANDATE");
  const abs = resolve(path);
  if (!existsSync(abs)) throw new Error(`no such mandate file: ${path}`);
  const bytes = readFileSync(abs);
  return { ...parseMandate(bytes, path), bytes };
}

/** A mandate file, or one that was loaded already and whose signature was checked: it is then not read again. */
export type MandateRef = string | { doc: MandateDoc; path: string };

/** The mandate from bytes the caller already holds (no file read): the same parser as loadMandateBytes (delegation.ts). */
export function mandateFromBytes(bytes: Buffer, where: string): MandateDoc {
  return parseMandate(bytes, where).doc;
}

/**
 * Since 0.24 the strict parser (mandate.ts) reads every mandate: a key twice, an unknown field at any level or a value
 * of the wrong type throws with the file, the path and the field.
 */
function parseMandate(bytes: Buffer, path: string): { doc: MandateDoc; path: string; agent?: string; warning?: string; toolMap?: Map<string, ToolMapEntry> } {
  const m = parseMandateStrict(bytes.toString("utf8"), path);
  // Actions that tool_map maps with amount_arg: they need an amount (GATEWAY.md).
  // Since 0.24 also the ones that amount_actions lists.
  const amount = [...new Set([...(m.amount_actions ?? []), ...[...(m.tool_map?.values() ?? [])].filter((e) => e.amount_arg !== undefined).map((e) => e.action)])];
  return {
    path,
    agent: m.agent,
    warning: thresholdWarning(m),
    toolMap: m.tool_map,
    doc: {
      actions: m.actions,
      limits: m.limits,
      ...(m.history !== undefined ? { history: m.history } : {}),
      human_approval_over: m.human_approval_over,
      approvers: m.approvers,
      expires: m.expires,
      amount_actions: amount.length ? amount : undefined,
      arg_rules: m.arg_rules,
      arg_rules_raw: m.arg_rules_raw,
      ...(m.on_behalf !== undefined ? { on_behalf: m.on_behalf } : {}),
      ...(m.on_behalf_actions !== undefined ? { on_behalf_actions: m.on_behalf_actions } : {}),
      ...(m.on_behalf_requires_signature !== undefined ? { on_behalf_requires_signature: m.on_behalf_requires_signature } : {}),
      ...(m.approval_binds !== undefined ? { approval_binds: m.approval_binds } : {}),
    },
  };
}

/**
 * The exit code of stet act check: 0 allow (or ask with a valid signed approval), 4 ask, 3 deny. --observe reports
 * and exits 0, but never for internal_error (since 0.24): then the check itself failed, and a caller in shadow mode
 * must see that, as with the gateway.
 */
export function checkExitCode(r: Pick<Decided, "decision" | "code">, approved: boolean, observe: boolean): 0 | 3 | 4 {
  if (observe && r.code !== "internal_error") return 0;
  return r.decision === "allow" || (r.decision === "ask" && approved) ? 0 : r.decision === "ask" ? 4 : 3;
}

/** Sum of today's `act` receipts with outcome ok or unknown for this action and currency. */
export const spentToday = (root: string, action: string, currency: string | undefined, on = today()): string => daySum(readReceipts(root).map((x) => x.receipt), { action, currency }, on);

/** What a person does about such a receipt. Its text comes from the agent, so each value is quoted for the shell. */
function repairAdvice(root: string, { r, line }: { r: Receipt; line: number }, needArgs = false): Shown {
  const known = r.action !== UNKNOWN_ACTION;
  const flags = Object.entries({
    ...(known ? { action: r.action } : {}),
    agent: r.agent,
    decision: r.decision,
    ...(r.on_behalf_of === undefined ? {} : { for: r.on_behalf_of }),
    tool: `${REPAIR}${r.id}`,
    "started-at": r.started_at ?? r.ts,
    root: resolve(root),
  }).map(([k, v]) => [k, String(v)] as const);
  const words = [...(known ? [] : ["--action <action>"]), ...flags.map(([k, v]) => shellFlag(k, v, flags.map((x) => x[1]))), `--outcome ok --amount <amount> --currency <currency>${needArgs ? " --args-file <the arguments of the call> --mandate <mandate file>" : ""}`];
  const how = words.includes(undefined)
    ? say`run stet act record with the values of that line and --tool ${REPAIR}<its id>. There is no command here, because one of its values has quotes, a backslash, control or invisible characters, or is too long: look who wrote it`
    : say`run this with the ${known ? "" : say`action, `}amount and currency filled in (amount 0 when no money moved): ${command(`stet act record ${words.join(" ")}`)}`;
  const id = /^[\w-]{1,64}$/.test(String(r.id)) ? say` (${r.id})` : "";
  return say`the receipt in line ${line} of the log${id} is of a call that ran, and it has no ${known ? say`amount` : say`readable action`}. It blocks until midnight UTC, or until its amount is known. This is for a person, not for an agent: look what the call did, then ${how}`;
}

/**
 * What decide() needs about today: the sum, and with a daily limit for the action also why that sum cannot be trusted
 * (`cut`: deny a call that is allowed otherwise). Check and sum use the same read of the log. `requester`: only the
 * calls made for this agent (on_behalf mode both). `own`: what a running gateway counted itself; the larger sum is used.
 * With a daily limit, calls that went out and have no receipt yet count too (since 0.24, spend.ts): `note` says which.
 * This only reads the folder. history.ts is the one place that adds up: the log, the gateway's memory and the reservations.
 */
export function todaySpend(root: string, m: MandateDoc, a: HistoryCall, requester?: string, own?: DaySums): { spent: string; sums?: Record<string, string>; once?: Before; known?: boolean; calls?: Record<string, number>; cut?: string; note?: string } {
  const needs = historyNeeds(m, a);
  if (a.amount === undefined && !needs.open) return { spent: "0" };
  const log: ReturnType<typeof checkedLog> = needs.open ? checkedLog(root) : { receipts: readReceipts(root) };
  const day = today();
  const now = Date.now();
  // The log first: a call that ends between the two reads is then in both, never in none.
  const trusted = needs.open && !log.problem;
  const f = historyFacts(
    { receipts: log.receipts.map((x) => x.receipt), day, now, ...(log.problem ? { broken: true } : {}), ...(trusted ? { open: openReservations(root, day) } : {}), ...(trusted && needs.ended ? { ended: openReservations(root, day, now, true) } : {}), ...(trusted ? { approved: approvedHere(root, m, log.receipts.map((x) => x.receipt), own?.signer) } : {}) },
    m,
    a,
    requester,
    own,
  );
  const { spent, sums, once, known, calls } = f;
  const why = log.problem ? message(log.problem.detail, log.problem) : f.uncounted ? repairAdvice(root, f.uncounted, needs.args) : f.unread;
  if (why !== undefined) return { spent, sums, once, known, calls, ...said("cut", m.limits?.some((l) => l.action === a.action && l.max_per_day) ? say`today's sum for the daily limit of ${a.action} cannot be trusted: ${why}` : say`the log of the calls of ${a.action} cannot be trusted: ${why}`) };
  return needs.open ? { spent, sums, once, known, calls, note: f.note } : { spent };
}

/** The problems of the approval in a receipt, for the call that the receipt names. `key_sha256`: the key that signed the receipt. */
function receiptApproval(m: Pick<MandateSummary, "approvers" | "approval_binds"> | undefined, r: Receipt, key_sha256: string | undefined, require_args: boolean): string[] {
  const t = tsMs(r.ts);
  const at = typeof r.started_at === "string" && ISO_UTC.test(r.started_at) && Date.parse(r.started_at) <= t ? r.started_at : r.ts;
  const p = approvalProblems(r.approval, { agent: r.agent, action: r.action!, tool: typeof r.tool === "string" ? r.tool : undefined, executor_key_sha256: key_sha256, binds: m?.approval_binds, amount: r.amount, currency: r.currency, args_sha256: r.args_sha256, on_behalf_of: typeof r.on_behalf_of === "string" ? r.on_behalf_of : undefined, at, require_args }, Array.isArray(m?.approvers) ? m.approvers : undefined);
  const a = r.approval as Partial<Approval>;
  if (r.decision !== "ask") p.push(`an approval on a receipt with decision ${r.decision}`);
  if (!approvalShapeProblems(a).length && (typeof r.approved_by !== "string" || r.approved_by.toLowerCase() !== a.approver!.toLowerCase())) p.push(`approved_by (${r.approved_by ?? "none"}) is not the approver ${a.approver}`);
  return p;
}

/**
 * Since 0.32, first_time_by: which receipts show that a person approved. Only those that the key of this check signed: of the
 * gateway when it has its own, else of the folder. The public key comes from the private one, never from a file in the folder:
 * somebody who can only write files could put the public key of their own there. With approvers in the mandate the approval in
 * the receipt is checked again, against this mandate, and no earlier receipt used it.
 */
function approvedHere(root: string, m: MandateDoc, log: readonly Receipt[], gatewayKey: string | undefined): (r: Receipt) => boolean {
  let trusted: string | undefined;
  return (r) => {
    try {
      if (gatewayKey === undefined && !hasFolderKey(root)) return false; // reading it would make a new one
      trusted ??= gatewayKey ?? publicPemOf(folderPrivateKey(root));
      const { sig, ...body } = r;
      if (!verifyCanonical(body, sig, trusted, { allowP256: true })) return false;
      if (!m.approvers) return true;
      if (r.approval === undefined || receiptApproval(m, r, keyFingerprint(trusted), true).length) return false;
      const nonce = (r.approval as Approval).nonce;
      return log.find((x) => (x?.approval as Partial<Approval> | undefined)?.nonce === nonce) === r;
    } catch {
      return false; // a key or a receipt that cannot be read shows nothing
    }
  };
}

/** Can a call of this action become an ask without an amount (signed_only for a plain call, a rule with on_fail ask)? */
export function mayAsk(m: MandateDoc, action: string, withRequester: boolean): boolean {
  return historyAsks(m.history, action) || (!withRequester && isSignedOnly(m, action)) || [...(m.arg_rules?.get(action)?.values() ?? [])].some((r) => r.on_fail === "ask");
}

/**
 * Since 0.28 (RECEIPTS.md, The same call again): why a person must look before this call runs. The same call (action and
 * hash of the arguments) went out in the last 24 hours and nobody knows how it ended: its receipt says unknown, or it has
 * no receipt (it still runs, or its process died). Only an ok of a call that began after it closes the question: that call
 * ran with a person's approval. `at`: an approval from before that time was given by a person who could not know.
 * Only for a call with an amount: a search that timed out may run again.
 */
export function sameCallOpen(root: string, a: { action: string; amount?: string; args_sha256?: string }, now = Date.now()): { why: string; at: string } | undefined {
  if (a.args_sha256 === undefined || a.amount === undefined || /^[0.]+$/.test(a.amount)) return undefined;
  return sameCall(readReceipts(root).map((x) => x.receipt), () => openReservations(root, today(), now, true), a, now);
}

/** The same over a log that was read already: it reads no file and no clock. `held`: the calls with no receipt, read after the log. */
export function sameCall(log: readonly Receipt[], held: Pick<ReturnType<typeof openReservations>, "open" | "problem"> | (() => ReturnType<typeof openReservations>), a: { action: string; amount?: string; args_sha256?: string }, now: number): { why: string; at: string } | undefined {
  if (a.args_sha256 === undefined || a.amount === undefined || /^[0.]+$/.test(a.amount)) return undefined;
  const same = log.filter((r) => r?.kind === "act" && r.action === a.action && r.args_sha256 === a.args_sha256);
  const began = (r: Receipt) => (typeof r.started_at === "string" && ISO_UTC.test(r.started_at) ? r.started_at : r.ts);
  const closed = (at: string) => same.some((r) => r.outcome === "ok" && Date.parse(began(r)) >= Date.parse(at));
  const look = "Look first if the money moved (for example in the bank account). Approve the call only when it did not: a person must approve";
  const open = same.filter((r) => r.outcome === "unknown" && !(now - tsMs(r.ts) > MAX_CALL_MS) && !closed(r.ts)).at(-1);
  if (open) return { at: open.ts, why: `the same call was made already, and nobody knows if it worked (receipt ${/^[\w-]{1,64}$/.test(String(open.id)) ? open.id : "with an odd id"}, outcome unknown). ${look}` };
  const { open: files, problem } = typeof held === "function" ? held() : held;
  if (problem) return { at: new Date(now).toISOString(), why: `nobody can tell if the same call is still open: ${problem}` };
  // Only an ok closes it: a receipt with the same start time can be of another gateway that blocked its own call.
  const one = files.find(({ r }) => now - Date.parse(r.started_at) < MAX_CALL_MS && r.action === a.action && r.args_sha256 === a.args_sha256 && !closed(r.started_at));
  return one ? { at: one.r.started_at, why: `the same call was made already, and it has no result yet (${one.file}). When it still runs, wait for its result. Else: ${look}` } : undefined;
}

/** The decision, and an ask when the same call is still open (sameCallOpen). A deny stays a deny. */
export function askAgain<T extends Decided>(root: string, d: T, a: { action: string; amount?: string; args_sha256?: string }): T & { signed_after?: string } {
  if (d.decision === "deny") return d;
  const open = sameCallOpen(root, a);
  return open === undefined ? d : { ...d, decision: "ask", why: d.decision === "ask" ? `${d.why}. Also: ${open.why}` : open.why, rule: d.rule ?? "last_result_unknown", signed_after: d.signed_after !== undefined && Date.parse(d.signed_after) > Date.parse(open.at) ? d.signed_after : open.at };
}

/** The decision with the note about open calls, when the daily limit is the reason. */
export const withNote = <T extends { decision: Decision; why: string }>(d: T, note?: string): T => (note && d.decision === "deny" && d.why.includes("over the daily limit of") ? { ...d, why: `${d.why}. ${note}` } : d);

/**
 * Reserve a call's amount before it goes out (since 0.24): under the lock of the receipt log the sums are read once
 * more, compared, and the reservation is written, so two processes cannot both take the last amount. `checks`: the
 * mandates whose daily limit must hold (the caller's own, and the requester's in mode both). `why`: do not run the call.
 * `signed_after`: the last call for the same thing that the check saw (once_by): a later one was not known to the person.
 * {}: no daily limit applies. An exception (the folder cannot be written, the lock is held) also means: do not run it.
 */
export function reserveSpend(root: string, checks: { m: MandateDoc; requester?: string }[], a: Omit<Reservation, "v" | "type" | "amount" | "currency"> & { amount?: string; currency?: string; decision: Decision; signed_after?: string }, own?: DaySums): { id?: string; why?: string; rule?: string } {
  const { amount, currency } = a;
  const rated = checks.filter((c) => rateRules(c.m.history, a.action).length);
  const free = a.decision === "allow"; // no person approved this call: it is in the sums that ask for one
  const noMoney = amount === undefined || currency === undefined || /^[0.]+$/.test(amount);
  const limited = noMoney ? [] : checks.flatMap((c) => (c.m.limits ?? []).filter((l) => l.action === a.action && l.currency === currency && (l.max_per_day || l.approval_sum_by || l.once_by)).map((lim) => ({ ...c, lim })));
  if (!limited.length && !rated.length) return {};
  return withReceiptLock(root, () => {
    if (free) {
      const again = sameCallOpen(root, a);
      if (again) return { why: `${again.why}. Make the call again to ask for the approval`, rule: "last_result_unknown" };
    }
    for (const { m, requester } of rated) {
      const { calls, cut } = todaySpend(root, m, a, requester, own);
      if (cut) return { why: cut, rule: "log_incomplete" };
      for (const r of rateRules(m.history, a.action)) {
        const over = tooMany(r, calls?.[r.per_minutes] ?? r.max_calls);
        // A person who approves a call over the number knows it. The person of a requester is not here.
        if (over && (r.on_over !== "ask" || free || requester !== undefined)) return { why: `${over}${requester === undefined ? "" : `. This is a rule of ${requester}`}`, rule: "too_many_calls" };
      }
    }
    if (amount === undefined || currency === undefined) return { id: hold() };
    for (const { m, requester, lim } of limited) {
      const { spent, sums, once, cut, note } = todaySpend(root, m, a, requester, own);
      const most = approvalOver(m, lim);
      const late = free || requester !== undefined ? lim.approval_sum_by?.find((n) => sums?.[n] === undefined || most === undefined || compareDecimal(addDecimal(sums[n], amount), most) > 0) : undefined;
      const over = cut ?? overDaily(lim, amount, spent) ?? (late === undefined ? undefined : `another call with the same ${JSON.stringify(late)} went out at this moment, and the sum is now over ${most} ${currency}. Make the call again to ask for the approval`);
      if (!cut && lim.once_by && (!once || (once.at !== undefined && (requester !== undefined || a.signed_after === undefined || Date.parse(once.at) > Date.parse(a.signed_after))))) return { why: once?.why === undefined ? `the call has no text or number in ${namesText(lim.once_by)} (once_by)` : `${once.why}${requester === undefined ? ". Make the call again to ask for the approval" : `. This is a rule of ${requester}: its own person must decide`}`, rule: once?.why === undefined ? "no_arguments" : "paid_before" };
      if (over) return { why: withNote({ decision: "deny", why: over }, note).why, rule: cut ? "log_incomplete" : late !== undefined && !overDaily(lim, amount, spent) ? "over_approval_sum" : "over_daily_limit" };
    }
    return { id: hold() };
  });
  function hold(): string {
    return writeReservation(root, { v: 1, type: "stet-reservation", agent: a.agent, action: a.action, ...(amount !== undefined && currency !== undefined ? { amount, currency } : {}), ...(a.on_behalf_of !== undefined ? { on_behalf_of: a.on_behalf_of } : {}), started_at: a.started_at, by: a.by, ...(a.by === "gateway" ? { pid: process.pid, host: computerId() } : {}), ...(a.args_sha256 !== undefined ? { args_sha256: a.args_sha256 } : {}), ...(a.sum_keys && Object.keys(a.sum_keys).length ? { sum_keys: a.sum_keys } : {}), ...(free ? {} : { approved: true as const }) });
  }
}

export function checkAction(root: string, a: ActInput & { args_sha256?: string }, mandateFile?: string | ReturnType<typeof loadMandateBytes>, withRequester = false): Decided & { mandate: string; signed_after?: string; spent_today?: string; sum_keys?: Record<string, string> } {
  const { doc, path, bytes } = typeof mandateFile === "object" ? mandateFile : loadMandateBytes(mandateFile);
  // Since 0.20: a mandate with a broken signature, or an unsigned one when the folder requires signatures, allows nothing.
  // The signature is checked against the same bytes the decision uses (review M-003).
  const sigProblem = mandateSigProblem(root, path, bytes);
  if (sigProblem) return { decision: "deny", ...said("why", say`${ours(sigProblem.why)}: ${message(sigProblem.detail, sigProblem)}`), mandate: path };
  return { ...decideToday(root, doc, a, withRequester), mandate: path };
}

/** decide with today's sum: the log, and the calls that have no receipt yet. */
export function decideToday(root: string, doc: MandateDoc, a: ActInput & { args_sha256?: string }, withRequester = false): Decided & { signed_after?: string; spent_today?: string; sum_keys?: Record<string, string> } {
  a = { ...a, payees: payeesFor(root, doc.arg_rules?.get(a.action)) };
  const sum_keys = sumKeys(root, [doc], a);
  const sum = todaySpend(root, doc, { ...a, sum_keys });
  const { spent, sums, once, known, calls, cut, note } = sum;
  let d = withNote(decide(doc, { ...a, sums, once, known, calls }, today(), spent, withRequester), note);
  if (cut && d.decision !== "deny") d = { decision: "deny", ...said("why", message(cut, sum)), rule: "log_incomplete" };
  return { ...askAgain(root, d, a), ...(a.amount !== undefined ? { spent_today: spent } : {}), ...(sum_keys ? { sum_keys } : {}) };
}

export interface RecordInput extends Omit<ActInput, "args"> {
  agent: string;
  tool?: string;
  args?: string | Buffer; // hashed, never stored
  result?: string | Buffer; // hashed, never stored
  argsSha256?: string; // when the caller hashed them itself
  resultSha256?: string;
  outcome: Outcome;
  decision: Decision;
  approvedBy?: string;
  approval?: unknown; // a stet-approval (parsed JSON), checked before the receipt is written
  mandateFile?: MandateRef; // where the approvers list comes from; default STET_MANDATE
  startedAt?: string; // ISO time the call started (the check time); approvals are checked at this time
  // stet gateway (GATEWAY.md): sign with the gateway key, mark the receipt, name the mandate the gateway loaded.
  signer?: import("node:crypto").KeyObject;
  checkedBy?: "gateway";
  mandate?: { ref: string; sha256: string };
  // Since 0.15: the argument rules that passed and the hash of the rule set (from decide). Without them, and with
  // `args` and a mandate that has rules for the action, recordAction checks the rules on `args` itself.
  argsChecked?: string[];
  argsRulesSha256?: string;
  payeeLists?: Record<string, string>; // since 0.32: payee_lists of decide
  // Since 0.28: the sum_keys of the check (gateway). Without them recordAction makes them from `args` and the mandate.
  sumKeys?: Record<string, string>;
  // since 0.15 (RECEIPTS.md, On behalf of another agent): the agent the call was made for, and its signed request.
  onBehalfOf?: string;
  onBehalfRequest?: unknown;
  // since 0.21 (RECEIPTS.md, Status at decision time): the revocation list the decision used (from certStatus)
  statusAsOf?: Receipt["status"];
  // since 0.24 (GATEWAY.md, Kill-switch drill): the record of a drill. Only with outcome blocked.
  drill?: DrillRecord;
  // since 0.31 (stet gateway): why the decision is not allow, and the approvals that did not count.
  why?: StopReason;
  // since 0.24: the reservation of this call (reserveSpend). Removed when the receipt is in the log.
  reservation?: string;
}

const SHA256_HEX = /^[0-9a-f]{64}$/;

/** Since 0.31: why an act receipt's decision is not allow (RECEIPTS.md, Why a call was stopped). Codes only: no text of a call. */
export type StopReason = Pick<Receipt, "reason_code" | "reason_rule" | "approvals_rejected" | "approvals_rejected_total">;
export const MAX_REJECTED = 8;
export const REASON_CODE = /^[a-z0-9_]{1,64}$/;

/** In approvals_rejected the name is an unproven claim, so only a plain address: no spaces, quotes or brackets that could pass for words of Stet. */
export const CLAIMED_PERSON = /^person:[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,185}$/;

/** The shape of those fields. A string says what is wrong; undefined means it is fine, or that there are none. */
export function stopReasonProblem(r: StopReason & Pick<Receipt, "decision">): string | undefined {
  const { reason_code: code, reason_rule: rule, approvals_rejected: list, approvals_rejected_total: total } = r as Record<string, unknown>;
  if (code === undefined && rule === undefined && list === undefined && total === undefined) return undefined;
  if (typeof code !== "string" || !REASON_CODE.test(code)) return "reason_code must be a reason code (the other reason fields need it)";
  if (rule !== undefined && (typeof rule !== "string" || !REASON_CODE.test(rule))) return "reason_rule must be a reason code";
  if (r.decision === "allow") return "reason_code goes with decision ask or deny";
  if (total !== undefined && (!Number.isSafeInteger(total) || (total as number) <= MAX_REJECTED || !Array.isArray(list) || list.length !== MAX_REJECTED)) return `approvals_rejected_total is only for more than ${MAX_REJECTED} approvals`;
  if (list === undefined) return undefined;
  if (!Array.isArray(list) || !list.length || list.length > MAX_REJECTED) return `approvals_rejected must be a list of 1 to ${MAX_REJECTED}`;
  for (const x of list as unknown[]) {
    if (!x || typeof x !== "object" || Array.isArray(x)) return "approvals_rejected must hold objects";
    const a = x as Record<string, unknown>;
    if (Object.keys(a).some((k) => !["sha256", "approver", "nonce", "codes"].includes(k))) return "approvals_rejected has an unknown member";
    if (typeof a.sha256 !== "string" || !SHA256_HEX.test(a.sha256)) return "approvals_rejected.sha256 must be sha256 hex";
    if (a.approver !== undefined && (typeof a.approver !== "string" || !CLAIMED_PERSON.test(a.approver))) return "approvals_rejected.approver must be person:<email>";
    if (a.nonce !== undefined && (typeof a.nonce !== "string" || !/^[0-9a-f]{32}$/.test(a.nonce))) return "approvals_rejected.nonce must be 32 hex characters";
    if (!Array.isArray(a.codes) || !a.codes.length || a.codes.length > 32 || !a.codes.every((c) => typeof c === "string" && REASON_CODE.test(c))) return "approvals_rejected.codes must be a list of reason codes";
  }
  return undefined;
}

/** Since 0.21: the shape of an act receipt's `status`. A string says what is wrong; undefined means it is fine. */
export function statusShapeProblem(s: unknown): string | undefined {
  const x = s as Record<string, unknown> | null;
  const iso = (v: unknown) => typeof v === "string" && ISO_UTC.test(v) && !Number.isNaN(Date.parse(v));
  if (!x || typeof x !== "object" || Array.isArray(x)) return "status must be an object";
  const extra = Object.keys(x).filter((k) => !["source", "fetched_at", "list_key", "list_updated", "list_sha256"].includes(k));
  if (extra.length) return `status has unknown members: ${extra.join(", ")}`;
  if (x.source !== "registry" && x.source !== "cache") return "status.source must be registry or cache";
  if (!iso(x.fetched_at) || !iso(x.list_updated)) return "status.fetched_at and status.list_updated must be ISO times in UTC";
  if (typeof x.list_key !== "string" || !x.list_key || x.list_key.length > 200) return "status.list_key must be a key id";
  if (typeof x.list_sha256 !== "string" || !SHA256_HEX.test(x.list_sha256)) return "status.list_sha256 must be sha256 hex";
  return undefined;
}

const DRILL_KEYS = ["mode", "started_at", "ended_at", "result", "reasons", "probes", "time_to_deny_ms", "restored", "by", "revocation"];
const DRILL_REVOCATION_KEYS = ["expect", "max_age_s", "list_updated", "next_update", "list_age_s", "fetch_age_s", "serial", "revoked_at", "revocation_age_s"];
const DRILL_CODE = /^[a-z0-9_]{1,64}$/;

/** Since 0.24: the shape of an act receipt's `drill` (GATEWAY.md, Kill-switch drill). A string says what is wrong. */
/** The tool name of a drill receipt, and the reason codes that say what happened without making a drill fail. */
export const DRILL_TOOL = "stet agent drill";
export const DRILL_NOTES: ReadonlySet<string> = new Set(["stop_already_active", "stop_left_by_drill", "revoked"]);

export function drillShapeProblem(d: unknown): string | undefined {
  const x = d as Record<string, unknown> | null;
  const obj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
  const iso = (v: unknown) => typeof v === "string" && ISO_UTC.test(v) && !Number.isNaN(Date.parse(v));
  const count = (v: unknown) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
  if (!obj(x)) return "drill must be an object";
  const extra = Object.keys(x).filter((k) => !DRILL_KEYS.includes(k));
  if (extra.length) return `drill has unknown members: ${extra.join(", ")}`;
  if (x.mode !== "local_stop" && x.mode !== "revocation") return "drill.mode must be local_stop or revocation";
  if (!iso(x.started_at) || !iso(x.ended_at) || Date.parse(x.started_at as string) > Date.parse(x.ended_at as string)) return "drill.started_at and drill.ended_at must be ISO times in UTC, in order";
  if (x.result !== "pass" && x.result !== "fail") return "drill.result must be pass or fail";
  if (!Array.isArray(x.reasons) || x.reasons.length > 32 || !x.reasons.every((r) => typeof r === "string" && DRILL_CODE.test(r))) return "drill.reasons must be a list of reason codes";
  if (!obj(x.probes) || !Object.entries(x.probes).every(([k, v]) => ["before", "stopped", "after", "status"].includes(k) && typeof v === "string" && DRILL_CODE.test(v))) return "drill.probes must name a reason code for before, stopped, after or status";
  if (x.time_to_deny_ms !== undefined && !count(x.time_to_deny_ms)) return "drill.time_to_deny_ms must be a whole number of milliseconds";
  if (x.restored !== undefined && typeof x.restored !== "boolean") return "drill.restored must be true or false";
  if (x.by !== undefined && (typeof x.by !== "string" || !/^person:.{1,200}$/.test(x.by))) return "drill.by must be person:<email>";
  if ((x.mode === "revocation") !== (x.revocation !== undefined)) return "drill.revocation goes with mode revocation";
  if (x.revocation !== undefined) {
    const v = x.revocation;
    if (!obj(v)) return "drill.revocation must be an object";
    const more = Object.keys(v).filter((k) => !DRILL_REVOCATION_KEYS.includes(k));
    if (more.length) return `drill.revocation has unknown members: ${more.join(", ")}`;
    if (v.expect !== "good" && v.expect !== "revoked") return "drill.revocation.expect must be good or revoked";
    for (const k of ["max_age_s", "list_age_s", "fetch_age_s", "revocation_age_s"]) if ((k === "max_age_s" || v[k] !== undefined) && !count(v[k])) return `drill.revocation.${k} must be a whole number of seconds`;
    for (const k of ["list_updated", "next_update", "revoked_at"]) if (v[k] !== undefined && !iso(v[k])) return `drill.revocation.${k} must be an ISO time in UTC`;
    if (v.serial !== undefined && (typeof v.serial !== "string" || v.serial.length > 64)) return "drill.revocation.serial must be a serial";
  }
  return undefined;
}

/** The argument rules result for a recorded call: from the caller, else from the mandate's rules on the raw args. */
function recordArgsResult(root: string, i: RecordInput): ArgsResult {
  if (i.argsChecked !== undefined || i.argsRulesSha256 !== undefined) {
    if (!Array.isArray(i.argsChecked) || !i.argsChecked.every((x) => typeof x === "string") || typeof i.argsRulesSha256 !== "string" || !/^[0-9a-f]{64}$/.test(i.argsRulesSha256)) throw new Error("argsChecked (names) and argsRulesSha256 (sha256 hex) go together");
    return { args_checked: [...i.argsChecked].sort(), args_rules_sha256: i.argsRulesSha256, ...(i.payeeLists !== undefined ? { payee_lists: i.payeeLists } : {}) };
  }
  if (i.args === undefined) return {};
  let doc: MandateDoc;
  try {
    doc = typeof i.mandateFile === "object" ? i.mandateFile.doc : loadMandate(i.mandateFile).doc;
  } catch {
    return {}; // no usable mandate: nothing checked, verify reports args_unchecked when the certificate has rules
  }
  const rules = doc.arg_rules?.get(i.action);
  if (!rules) return {};
  let args: unknown;
  try {
    args = parseStrictJson(Buffer.isBuffer(i.args) ? i.args.toString("utf8") : i.args); // duplicate keys: nothing checked
  } catch {
    args = undefined;
  }
  const payees = payeesFor(root, rules);
  const used = listHashes(payees);
  const checked = args && typeof args === "object" && !Array.isArray(args) ? checkArgs(rules, args as Record<string, unknown>, undefined, i.peers, payees).checked : [];
  return { args_checked: checked, args_rules_sha256: argRulesHash(doc.arg_rules_raw?.[i.action]), ...(used ? { payee_lists: used } : {}) };
}

/** The reservation is for this call: agent, action, amount, currency and requester. */
const isCallOf = (r: Reservation, i: Pick<RecordInput, "agent" | "action" | "amount" | "currency" | "onBehalfOf">): boolean =>
  r.agent === i.agent && r.action === i.action && r.on_behalf_of === i.onBehalfOf && r.currency === i.currency && (r.amount === undefined || i.amount === undefined ? r.amount === i.amount : AMOUNT_RE.test(i.amount) && compareDecimal(r.amount, i.amount) === 0);

/** Since 0.28: when the call began by its reservation, when that is later than the caller says (a hook takes the time before it asks a person). */
export function startOf(root: string, i: Pick<RecordInput, "agent" | "action" | "amount" | "currency" | "onBehalfOf" | "reservation" | "startedAt" | "decision">): string | undefined {
  // An approved call with no start time stays without one: the order rule for approvals would count from the check.
  if (i.startedAt === undefined && i.decision !== "allow") return undefined;
  try {
    const r = i.reservation === undefined ? undefined : reservationOf(root, i.reservation);
    return r && isCallOf(r, i) && !(Date.parse(i.startedAt ?? "") >= Date.parse(r.started_at)) ? r.started_at : i.startedAt;
  } catch {
    return i.startedAt; // recordAction says what is wrong with it
  }
}

/** Since 0.28: the receipt's sum_keys, from the caller, else from the mandate and the raw arguments. */
function recordSumKeys(root: string, i: RecordInput): Record<string, string> | undefined {
  if (i.sumKeys !== undefined) return i.sumKeys;
  try {
    // The check of this very call wrote them down: a hook that records only the hash of the arguments has them there.
    if (i.reservation !== undefined) {
      const r = reservationOf(root, i.reservation);
      const given = i.args !== undefined ? sha(i.args) : i.argsSha256;
      if (r?.sum_keys && isCallOf(r, i) && (given === undefined || r.args_sha256 === given)) return r.sum_keys;
    }
    if (i.args === undefined) return undefined;
    const doc = typeof i.mandateFile === "object" ? i.mandateFile.doc : loadMandate(i.mandateFile).doc;
    const args = parseStrictJson(Buffer.isBuffer(i.args) ? i.args.toString("utf8") : i.args) as Record<string, unknown>;
    // A receipt without an amount names its payment too: then the rule of each currency counts.
    const currencies = i.currency !== undefined ? [i.currency] : (doc.limits ?? []).filter((l) => l.action === i.action).map((l) => l.currency);
    return Object.assign({}, ...(currencies.length ? currencies : [undefined]).map((currency) => sumKeys(root, [doc], { action: i.action, currency, args })));
  } catch {
    return undefined; // the call ran, so its receipt is written: without keys it counts in every sum (and for once_by it can be any payment of 24 hours), and verify says so
  }
}

/** Since 0.28: the once_by names of the mandate (since 0.32 also first_time_by), when the receipt of a call that ran has no key for them, and what follows. */
function unnamedPayment(i: RecordInput, keys: Record<string, string> | undefined): string | undefined {
  try {
    const doc = typeof i.mandateFile === "object" ? i.mandateFile.doc : loadMandate(i.mandateFile).doc;
    const lim = doc.limits?.find((l) => l.action === i.action && (i.currency === undefined || l.currency === i.currency) && l.once_by && ownKey(keys, onceName(l.once_by)) === undefined);
    if (lim) return `${namesText(lim.once_by!)} (once_by), so for 24 hours each other ${i.action} waits for a person: record a call with --reservation, or with --args-file and --mandate`;
    const first = firstTimeRule(doc.history, i.action);
    return first && ownKey(keys, firstName(first.first_time_by)) === undefined ? `${namesText(first.first_time_by)} (first_time_by), so the next ${i.action} to this payee waits for a person again: record a call with --args-file and --mandate` : undefined;
  } catch {
    return undefined; // no mandate here: nobody can tell
  }
}

const SKEW_MS = 60_000;

/**
 * Who may approve: with a mandate (--mandate or STET_MANDATE), only its `approvers`; the mandate must load and
 * list them. Without a mandate: the folder's .stet/people.yml. Anything else throws (never a silent fallback).
 */
export function approversFor(root: string, mandateFile?: MandateRef): { approvers: Approver[]; from: string; mandate?: MandateDoc } {
  const ref = mandateFile ?? (process.env.STET_MANDATE?.trim() || undefined);
  if (ref) {
    let doc: MandateDoc;
    const path = typeof ref === "object" ? ref.path : ref;
    if (typeof ref === "object") doc = ref.doc;
    else {
      const m = loadMandateBytes(ref); // throws when it is not a local stet-mandate v1
      const bad = mandateSigProblem(root, ref, m.bytes);
      if (bad) throw failure(say`cannot check the approval: ${ours(bad.why)}: ${message(bad.detail, bad)}`);
      doc = m.doc;
    }
    if (!doc.approvers) throw new Error(`cannot check the approval: ${path} lists no approvers`);
    // Since 0.25: a key that this folder revoked approves nothing here, also while an old mandate still lists it.
    const dead = new Set((loadPeopleFile(root)?.revoked ?? []).map((x) => x.key_sha256));
    const changed = policyProblem(root); // else an edit takes the key out of the list again, or the whole file is gone
    if (changed) throw failure(say`cannot check the approval: ${changed}`);
    return { approvers: doc.approvers.filter((x) => !dead.has(keyFingerprint(x.key))), from: path, mandate: doc };
  }
  const changed = policyProblem(root);
  if (changed) throw failure(say`cannot check the approval: ${changed}`);
  const people = loadPeople(root);
  if (people) return { approvers: [...people].map(([id, key]) => ({ id, key })), from: ".stet/people.yml" };
  throw new Error("cannot check the approval: no mandate with approvers and no .stet/people.yml");
}

/** Make the places where an approval's nonce is reserved (nonces.ts). Throws when one cannot be used. */
export const approvalNonces = (root: string) => nonceDirs(root, "approvals");

/** Reserve an approval's nonce for one call, so that one approval cannot let two calls run (nonces.ts). False: reserved before. */
export const reserveNonce = (root: string, nonce: string, info: object): boolean => takeNonce(root, "approvals", nonce, info);
/** Give back a nonce that this call reserved with reserveNonce: a stop came before the call could run. */
export const releaseNonce = (root: string, nonce: string): void => giveBackNonce(root, "approvals", nonce);

/**
 * Why `approval` does not approve this call here: fields, times, the signer (mandate approvers or people.yml),
 * and a nonce already used in this folder's receipts. Empty means approved. Never throws.
 */
export const checkApproval = (root: string, approval: unknown, exp: ApprovalExpect, mandateFile?: MandateRef): string[] => checkApprovalIssues(root, approval, exp, mandateFile).map((x) => x.text);

/** The same with a code for each problem (since 0.31: approvals_rejected in the receipt). */
export function checkApprovalIssues(root: string, approval: unknown, exp: ApprovalExpect, mandateFile?: MandateRef): ApprovalIssue[] {
  let list: ReturnType<typeof approversFor>;
  try {
    list = approversFor(root, mandateFile);
  } catch (e) {
    return [{ code: "no_approvers_list", text: (e as Error).message }];
  }
  // Since 0.15: with argument rules for the action, an approval must bind the arguments (review F-1).
  const require_args = exp.require_args ?? (!!list.mandate?.arg_rules?.has(exp.action) || !!firstTimeRule(list.mandate?.history, exp.action));
  const p = approvalIssues(approval, { ...exp, require_args, binds: exp.binds ?? list.mandate?.approval_binds }, list.approvers).map((x) => (x.code === "not_an_approver" || x.code === "other_key" ? { ...x, text: `${x.text} (approvers from ${list.from})` } : x));
  const nonce = (approval as { nonce?: unknown } | null)?.nonce;
  if (typeof nonce === "string" && readReceipts(root).some(({ receipt: r }) => r.approval?.nonce === nonce)) p.push({ code: "used", text: "this approval was used already (same nonce): ask the person again" });
  return p;
}

/** `act check --approval`: check the approval and reserve its nonce for this call. Empty means approved. */
export function checkAndReserve(root: string, approval: unknown, exp: ApprovalExpect, mandateFile?: MandateRef): string[] {
  const p = checkApproval(root, approval, exp, mandateFile);
  if (p.length) return p;
  const nonce = (approval as Approval).nonce;
  if (!reserveNonce(root, nonce, { agent: exp.agent, action: exp.action, args_sha256: exp.args_sha256 })) return ["this approval is reserved by another call already (same nonce): ask the person again"];
  return [];
}

/** Thrown after the receipt was written when the requester's signed request could not be kept (verify reports it). */
export class RequestNotKept extends Error {
  constructor(public receipt: Receipt, public problems: string[]) {
    super(`receipt ${receipt.id} written, but the requester's signed request is not in it: ${problems.join("; ")}`);
  }
}

/** Thrown after the receipt was written when the approval did not count (verify will report it). */
export class ApprovalNotCounted extends Error {
  constructor(public receipt: Receipt, public problems: string[]) {
    super(`receipt ${receipt.id} written, but the approval does not count: ${problems.join("; ")}`);
  }
}

/** Thrown after the receipt was written when --reservation names a call other than the recorded one: its file stays. */
export class ReservationKept extends Error {
  constructor(public receipt: Receipt, public problem: string) {
    super(`receipt ${receipt.id} written, but ${problem}`);
  }
}

/**
 * The receipt is in the log: its reservation goes. One that cannot be removed counts twice, never less. Returns why a
 * reservation stays because it is for another call: else a receipt of a small call could free the amount of a large one.
 */
function settle(root: string, i: RecordInput): string | undefined {
  const id = i.reservation!;
  const shown = (v: string) => JSON.stringify(bounded(v));
  try {
    const r = reservationOf(root, id);
    if (!r) return void warn(say`stet: warning: there is no reserved amount ${id}: its call was recorded already, or the id is wrong. The receipt is written`);
    if (!isCallOf(r, i)) return `the reserved amount ${id} is for another call (${shown(r.action)}${r.amount === undefined ? "" : ` ${r.amount} ${r.currency}`} by ${shown(r.agent)}${r.on_behalf_of ? ` for ${shown(r.on_behalf_of)}` : ""}): it stays and counts until that call is recorded`;
    const args = i.args !== undefined ? sha(i.args) : i.argsSha256;
    if (r.args_sha256 !== undefined && args !== undefined && args !== r.args_sha256) return `the reserved amount ${id} is for a call with other arguments: it stays and counts until that call is recorded`;
    releaseReservation(root, id);
  } catch (e) {
    warn(say`stet: warning: the receipt is written, but its reserved amount stays and counts: ${(e as Error).message}`);
  }
}

export function recordAction(root: string, i: RecordInput): Receipt {
  if (i.statusAsOf !== undefined) {
    const bad = statusShapeProblem(i.statusAsOf);
    if (bad) throw new Error(bad);
  }
  if (i.drill !== undefined) {
    const bad = drillShapeProblem(i.drill);
    if (bad) throw new Error(bad);
    if (i.outcome !== "blocked") throw new Error("a drill receipt has outcome blocked: the probe never runs a tool");
  }
  // Never lose the receipt of a call for a reason that cannot be written: it is then left out.
  const why = i.why && stopReasonProblem({ ...i.why, decision: i.decision }) === undefined ? i.why : undefined;
  if (!i.action) throw new Error("--action is required");
  if (!OUTCOMES.includes(i.outcome)) throw new Error(`--outcome must be one of ${OUTCOMES.join(", ")}`);
  if (!DECISIONS.includes(i.decision)) throw new Error(`--decision must be one of ${DECISIONS.join(", ")}`);
  if (i.amount !== undefined && !AMOUNT_RE.test(i.amount)) throw new Error("--amount must be a decimal like 480.00");
  if (i.currency !== undefined && !CURRENCY_RE.test(i.currency)) throw new Error("--currency must be an ISO 4217 code like USD");
  if ((i.amount === undefined) !== (i.currency === undefined)) throw new Error("--amount and --currency go together");
  for (const [k, v] of [["--args-sha256", i.argsSha256], ["--result-sha256", i.resultSha256]] as const) if (v !== undefined && !/^[0-9a-f]{64}$/.test(v)) throw new Error(`${k} must be a sha256 hex digest`);
  if (i.approvedBy !== undefined && !/^person:.+/.test(i.approvedBy)) throw new Error("--approved-by must be person:<email>");
  if (i.onBehalfOf !== undefined && !AGENT_ID_RE.test(i.onBehalfOf)) throw new Error("--for must be agent:<domain>/<name>");
  if (i.onBehalfOf !== undefined && i.onBehalfOf === i.agent) throw new Error("--for is the agent itself: leave it out");
  if (i.onBehalfRequest !== undefined && i.onBehalfOf === undefined) throw new Error("--for-request needs --for agent:<domain>/<name>");
  const now = Date.now();
  if (i.startedAt !== undefined && (!ISO_UTC.test(i.startedAt) || Number.isNaN(Date.parse(i.startedAt)))) throw new Error("--started-at must be an ISO time in UTC");
  // A call may run at most 24 h: an older started_at would move an approval check far back in time. Such a time, or one
  // after the clock now, means that the clock was changed during the call: the receipt is written without it, not lost.
  const age = i.startedAt === undefined ? 0 : now - Date.parse(i.startedAt);
  if (age < -SKEW_MS || age > MAX_CALL_MS) {
    warn(say`stet: warning: the start time ${i.startedAt} is ${age < 0 ? "after the clock now" : "more than 24 h ago"} (was the clock changed during the call?): the receipt has no started_at`);
    i = { ...i, startedAt: undefined };
  } else if (age < 0) i = { ...i, startedAt: new Date(now).toISOString() };
  // An approved call must start after the previous receipt in the chain, else started_at could reach back
  // before the approval's expiry. The receipt is still written (never drop a receipt for a call that ran).
  let prevTs: unknown;
  if (i.startedAt !== undefined && i.approval !== undefined) {
    const prev = lastLine(root);
    try {
      prevTs = prev ? (JSON.parse(prev) as Receipt).ts : undefined;
    } catch {}
  }
  const args_sha256 = i.args !== undefined ? sha(i.args) : i.argsSha256;
  const argsRes = recordArgsResult(root, i);
  const keys = recordSumKeys(root, i);
  const unnamed = countsToday(i.outcome) ? unnamedPayment(i, keys) : undefined;
  if (unnamed) warn(say`stet: warning: this receipt does not say its ${unnamed}`);
  // The call ran (or was blocked): its receipt is always written. An approval that does not hold is kept as
  // evidence but does not count: approved_by stays empty, so verify reports the call as unapproved.
  let approval: Approval | undefined;
  let problems: string[] = [];
  if (i.approval !== undefined) {
    problems = checkApproval(root, i.approval, { agent: i.agent, action: i.action, tool: i.tool ?? i.action, executor_key_sha256: keyFingerprint(i.signer ? publicPemOf(i.signer) : publicKeyPem(root)), amount: i.amount, currency: i.currency, args_sha256, on_behalf_of: i.onBehalfOf, at: i.startedAt ?? new Date(now).toISOString() }, i.mandateFile);
    if (i.decision !== "ask") problems.push("--approval goes with --decision ask");
    if (prevTs !== undefined && Number.isNaN(tsMs(prevTs))) problems.push("the previous receipt in the log has no readable time (ts), so the order of this approved call cannot be checked. Stet never writes such a receipt: a person must look at the last line of the log");
    else if (prevTs !== undefined && Date.parse(i.startedAt!) < tsMs(prevTs)) problems.push(`approved call started before the previous receipt (${prevTs}): record approved calls in start order, or run them one at a time`);
    const shapeOk = !approvalShapeProblems(i.approval).length;
    if (shapeOk && i.approvedBy !== undefined && i.approvedBy.toLowerCase() !== (i.approval as Approval).approver.toLowerCase()) problems.push(`--approved-by ${i.approvedBy} is not the approver ${(i.approval as Approval).approver}`);
    if (shapeOk) {
      approval = i.approval as Approval;
      try {
        if (!problems.length) reserveNonce(root, approval.nonce, { agent: i.agent, action: i.action, args_sha256 }); // may exist from act check
      } catch (e) {
        // The call ran: its receipt is written, and it is what marks the approval as used in this folder.
        warn(say`stet: the approval's nonce could not be reserved in every place: ${(e as Error).message}`);
      }
    }
  }
  const counted = approval !== undefined && !problems.length;
  // The requester's signed request: kept when its form is valid and it names this requester. Verify checks the rest
  // (signature, binding, time, nonce) with the requester's certificate.
  let request: OnBehalfRequest | undefined;
  let requestIssues: string[] = [];
  if (i.onBehalfRequest !== undefined) {
    requestIssues = requestShapeProblems(i.onBehalfRequest);
    if (!requestIssues.length && (i.onBehalfRequest as OnBehalfRequest).requester !== i.onBehalfOf) requestIssues.push(`the request is from ${(i.onBehalfRequest as OnBehalfRequest).requester}, not ${i.onBehalfOf}`);
    if (!requestIssues.length) request = i.onBehalfRequest as OnBehalfRequest;
  }
  // A name longer than MAX_NAME is written short (bounds.ts). An action that the mandate names stays whole: verify
  // compares it with the certificate. The caller decided with the full name before this.
  let action = i.action;
  if (action.length > MAX_NAME) {
    let doc: MandateDoc | undefined;
    try {
      doc = typeof i.mandateFile === "object" ? i.mandateFile.doc : loadMandate(i.mandateFile).doc;
    } catch {}
    if (!doc?.actions.includes(action)) action = bounded(action);
  }
  // ask + ok without an approver is written as it happened (observe mode); verify reports it as unapproved.
  let kept: string | undefined;
  const receipt = writeReceipt(root, {
    kind: "act",
    agent: i.agent,
    tool: i.tool ?? i.action,
    facts: [],
    action,
    amount: i.amount,
    currency: i.currency,
    args_sha256,
    result_sha256: i.result !== undefined ? sha(i.result) : i.resultSha256,
    outcome: i.outcome,
    decision: i.decision,
    started_at: i.startedAt,
    approved_by: counted ? approval!.approver : i.approval !== undefined ? undefined : i.approvedBy,
    approval,
    checked_by: i.checkedBy,
    ...argsRes,
    ...(keys && Object.keys(keys).length ? { sum_keys: keys } : {}),
    ...(i.onBehalfOf !== undefined ? { on_behalf_of: i.onBehalfOf } : {}),
    ...(request ? { on_behalf_request: request } : {}),
    ...(i.mandate ? { mandate: i.mandate.ref, mandate_sha256: i.mandate.sha256 } : {}),
    ...(i.statusAsOf !== undefined ? { status: i.statusAsOf } : {}),
    ...(why ?? {}),
    ...(i.drill !== undefined ? { drill: i.drill } : {}),
  }, i.signer, i.reservation === undefined ? undefined : () => void (kept = settle(root, i)));
  if (kept && ((i.approval !== undefined && !counted) || requestIssues.length)) warn(say`stet: warning: ${kept}`); // the other problem is thrown
  if (i.approval !== undefined && !counted) throw new ApprovalNotCounted(receipt, problems.length ? problems : ["not a valid stet-approval"]);
  if (requestIssues.length) throw new RequestNotKept(receipt, requestIssues);
  if (kept) throw new ReservationKept(receipt, kept);
  return receipt;
}

/**
 * The on-behalf rules for one receipt that ran (RECEIPTS.md, On behalf of another agent). Returns 1 when the requester
 * is only claimed (no signed request), for the warning.
 */
/** The certificate that was current at `at`: the newest one issued before it, else the oldest. */
function viewAt(v: RequesterView | undefined, at: string): RequesterView | undefined {
  if (!v?.earlier?.length) return v;
  const all = [v, ...v.earlier].sort((a, b) => Date.parse(b.from ?? "") - Date.parse(a.from ?? ""));
  return all.find((x) => Date.parse(x.from ?? "") <= Date.parse(at)) ?? all.at(-1);
}

interface OnBehalfCtx {
  requesters?: Map<string, RequesterView>;
  nonces: Set<string>;
  day: Map<string, string>; // requester|action|currency|YYYY-MM-DD -> sum of ok and unknown amounts so far
  groups: Map<string, string>; // since 0.28: the same, per value of an argument (approval_sum_by)
  once: Map<string, OnceCalls>; // since 0.28: the calls of each payment (once_by)
  went: Went; // since 0.32: max_calls of a requester
  signedBy: (r: Receipt) => string | undefined; // the fingerprint of the key that signed this receipt
  warn?: (w: string) => void;
}

/**
 * Since 0.28, approval_sum_by over a log: adds this receipt to the sums of its values, when no person approved it (for a requester: always, inSum).
 * `over`: the sums that needed a person. `missing`: the arguments whose value the receipt does not name.
 */
function groupSums(sums: Map<string, string>, m: Pick<MandateDoc, "human_approval_over">, lim: MandateLimit | undefined, r: Receipt, at: string, forRequester = false): { over: string[]; missing: string[] } | undefined {
  if (!lim?.approval_sum_by) return undefined;
  const out = { over: [] as string[], missing: [] as string[] };
  const most = approvalOver(m, lim);
  if ((r.decision !== "allow" && !(forRequester && r.decision === "ask")) || r.amount === undefined || !AMOUNT_RE.test(r.amount) || !countsToday(r.outcome)) return out;
  for (const name of lim.approval_sum_by) {
    const key = ownKey(r.sum_keys, name);
    if (key === undefined) {
      out.missing.push(JSON.stringify(name));
      continue;
    }
    const k = `${at}${JSON.stringify([name, key])}`;
    const total = addDecimal(sums.get(k) ?? "0", r.amount);
    sums.set(k, total);
    if (most !== undefined && compareDecimal(total, most) > 0) out.over.push(`${total} ${lim.currency} on this day with the same ${JSON.stringify(name)} is over ${most} ${lim.currency}, and no person approved it`);
  }
  return out;
}

/** The calls of one payment (once_by) in a log, for one mandate: this agent's, or that of a requester. */
type OnceCalls = { names: string; requester?: string; calls: { r: Receipt; start: number; held: boolean }[] };

/** Since 0.28, once_by over a log: puts a call that ran to the ones with the same values. The text: it does not name them. `held`: each call is reserved, also without money (max_calls). */
function onceAdd(all: Map<string, OnceCalls>, lim: MandateLimit | undefined, r: Receipt, held: boolean, requester?: string): string | undefined {
  if (!lim?.once_by || !countsToday(r.outcome)) return undefined;
  const name = onceName(lim.once_by);
  const key = ownKey(r.sum_keys, name);
  if (key === undefined) return namesText(lim.once_by);
  const k = JSON.stringify([requester ?? null, r.action, name, key]);
  const of = all.get(k) ?? { names: namesText(lim.once_by), requester, calls: [] };
  all.set(k, of);
  const [start, end] = [Date.parse(String(r.started_at)), tsMs(r.ts)];
  if (of.calls.at(-1)?.r !== r) of.calls.push({ r, start: start <= end ? start : end, held });
  return undefined;
}

/** Since 0.32, max_calls over a log: the calls of one action, of this agent or for one requester. Each with its rules: a requester can renew its certificate. */
type Went = Map<string, { requester?: string; calls: { r: Receipt; start: number; rules: RateRule[] }[] }>;
function wentAdd(went: Went, of: { action: string; requester?: string; rules: RateRule[] }, r: Receipt, start: number): void {
  const k = JSON.stringify([of.requester ?? null, of.action]);
  const w = went.get(k) ?? { requester: of.requester, calls: [] };
  went.set(k, w);
  w.calls.push({ r, start, rules: of.rules });
}

/** Between the start of a call and the moment when it goes out: the look for the certificate and for an approval. */
const AT_ONCE_MS = 60_000;

/** The second and later calls of one payment, in the order in which they began, that no person approved after the one before. */
function onceProblems({ names, requester, calls }: OnceCalls): { r: Receipt; why: string }[] {
  return calls.sort((a, b) => a.start - b.start).flatMap(({ r }, i) => {
    // A call without money has no reservation, except under max_calls: one that still ran was not known to this one.
    const unseen = (c: (typeof calls)[number]) => !c.held && /^[0.]+$/.test(String(c.r.amount)) && tsMs(c.r.ts) >= calls[i]!.start;
    let k = i - 1;
    while (k >= 0 && unseen(calls[k]!)) k--;
    const before = calls[k];
    if (!before) return [];
    // A signed approval from after this call began: the person knew of it, so that one is the second.
    const knew = (c: (typeof calls)[number]) => c.r.decision === "ask" && Date.parse(String((c.r.approval as Partial<Approval> | undefined)?.approved_at)) >= calls[i]!.start;
    if (requester === undefined && calls.slice(0, i).every((c) => unseen(c) || knew(c))) return [];
    const second = `the same ${names} as receipt ${before.r.id} (once_by)`;
    if (requester !== undefined) return [{ r, why: `the mandate of ${requester}: ${second}` }];
    if (r.decision !== "ask") return [{ r, why: `${second}, and no person approved a second call` }];
    const signed = (r.approval as Partial<Approval> | undefined)?.approved_at;
    return typeof signed === "string" && Math.floor(Date.parse(signed) / 1000) < Math.floor(before.start / 1000) ? [{ r, why: `${second}, and the approval (${signed}) is from before that call began` }] : [];
  });
}

function onBehalfProblems(m: MandateSummary | undefined, r: Receipt, requester: string, ctx: OnBehalfCtx, add: (problem: string, detail?: string) => void): number {
  const action = r.action!;
  // Since 0.28 its own problem: nobody checked the requester. That is not the same as a requester that broke a rule.
  const noCert = `the certificate of ${requester} was not given (stet agent verify --for-cert <its certificate>)`;
  if (!m || m.on_behalf === undefined) {
    add("on_behalf_denied", `ran for ${requester}, but the mandate does not set on_behalf`);
    return 0;
  }
  const mode = modeFor({ on_behalf: m.on_behalf, on_behalf_actions: m.on_behalf_actions }, action);
  if (mode === "deny") add("on_behalf_denied", `ran ${action} for ${requester}; the mandate says on_behalf deny`);
  const both = mode === "both" || mode === "signed_only";
  const req = r.on_behalf_request;
  const at = typeof r.started_at === "string" && ISO_UTC.test(r.started_at) ? r.started_at : r.ts;
  const given = ctx.requesters?.get(requester);
  const view = given?.refused === undefined ? viewAt(given, at) : undefined;
  const refused = given?.refused === undefined ? undefined : `the certificate of ${requester} was given and is ${given.refused}`;
  if (req === undefined) {
    if (m.on_behalf_requires_signature || mode === "signed_only") add("requester_unsigned", `the mandate needs a signed request (${mode === "signed_only" ? "signed_only" : "on_behalf_requires_signature"}); the receipt has none`);
  } else {
    // Without the requester's certificate the signature cannot be checked: fail closed.
    const shape = view ? [] : requestShapeProblems(req);
    if (refused) shape.push(`${refused}: the signature cannot be checked`);
    // What the request says can be compared with the call without the key: a request for another call is wrong for sure.
    const said = { requester, agent: r.agent, action, args_sha256: r.args_sha256, amount: r.amount, currency: r.currency, executor_key_sha256: ctx.signedBy(r), at };
    if (!view && !refused && !shape.length) shape.push(...requestProblems(req, said, undefined).filter((x) => x !== NO_REQUESTER_KEY));
    if (!view && !refused && !shape.length) add("requester_cert_missing", `${noCert}: the signature of its request was not checked`);
    const p = view ? requestProblems(req, said, view.receipt_key) : shape;
    // A request signed after the requester's key was reported compromised, or after its certificate expired, proves nothing.
    if (view?.revoked && (view.revoked.at === undefined || Date.parse(at) >= Date.parse(view.revoked.at))) p.push(`the certificate of ${requester} was revoked (key_compromise${view.revoked.at ? ` at ${view.revoked.at}` : ""}): its signature does not count`);
    if (view?.expires && at.slice(0, 10) > view.expires) p.push(`the certificate of ${requester} expired on ${view.expires}, before this call`);
    if (p.length) add("requester_unsigned", p.join("; "));
    else if (view?.status_unknown) add("requester_status_unknown", `${requester}: ${view.status_unknown}`);
    const nonce = typeof (req as { nonce?: unknown })?.nonce === "string" ? (req as OnBehalfRequest).nonce : undefined;
    if (nonce !== undefined && ctx.nonces.has(nonce)) add("requester_unsigned", `the signed request (nonce ${nonce}) was used by an earlier receipt`);
    if (nonce !== undefined) ctx.nonces.add(nonce);
  }
  if (both) {
    // Since 0.24 also without a signed request: the requester's mandate counts here, so its status must be known.
    if (req === undefined && view?.status_unknown) add("requester_status_unknown", `${requester}: ${view.status_unknown}`);
    const sum = view?.summary;
    if (refused) add("requester_not_allowed", `${refused}: its mandate cannot be checked`);
    else if (!view) add("requester_cert_missing", `${noCert}: its mandate was not checked`);
    else if (!sum || !Array.isArray(sum.actions)) add("requester_not_allowed", `the certificate of ${requester} has no stet-mandate summary`);
    else if (view?.ended && (view.ended.at === undefined || !(Date.parse(at) < Date.parse(view.ended.at)))) {
      // As the kill switch, which denies such a requester at call time (since 0.24).
      add("requester_not_allowed", `the certificate of ${requester} was ${view.ended.why}${view.ended.at ? ` at ${view.ended.at}, before this call` : ""}: its mandate does not count`);
    } else {
      if (view?.from && Date.parse(at) < Date.parse(view.from)) ctx.warn?.(`requester_cert_later: receipt ${r.id}: the certificate of ${requester} was issued at ${view.from}, after this call; give the one from before too, if there was one`);
      // The requester's daily sum over the calls made for it in this log (other logs are not seen).
      const on = typeof r.ts === "string" ? r.ts.slice(0, 10) : today();
      const k = `${requester}|${action}|${r.currency}|${on}`;
      const spent = ctx.day.get(k) ?? "0";
      let doc: MandateDoc | undefined;
      try {
        doc = summaryAsMandate(sum);
      } catch (e) {
        add("requester_not_allowed", `the mandate of ${requester}: ${(e as Error).message}`);
      }
      if (doc) {
        // Receipts keep argument hashes only: the requester's argument rules were checked at call time (stet act check
        // --for, stet gateway) and cannot be checked again here.
        const hasRules = !!doc.arg_rules?.has(action);
        if (hasRules) {
          doc.arg_rules!.delete(action);
          ctx.warn?.(`requester_args_unchecked: receipt ${r.id}: the argument rules of ${requester} for ${action} were checked at call time only`);
        }
        const sums = groupSums(ctx.groups, doc, limitFor(doc, action, r.currency), r, `${k}|`, true);
        if (sums?.missing.length) ctx.warn?.(`requester_args_unchecked: receipt ${r.id}: the sums that ${requester} wants by ${sums.missing.join(", ")} were checked at call time only`);
        const missing = onceAdd(ctx.once, limitFor(doc, action, r.currency), r, rateRules(doc.history, action).length > 0, requester);
        if (missing) ctx.warn?.(`requester_args_unchecked: receipt ${r.id}: that ${requester} allows the same ${missing} once was checked at call time only`);
        const first = firstTimeRule(doc.history, action);
        // Its person is not here, so no payee is known for its rule. Only a payee list of the requester lets such a call through.
        if (first && !first.first_time_by.every((n) => (sum.arg_rules?.[action] as Record<string, { payee_list?: unknown }> | undefined)?.[n]?.payee_list !== undefined)) add("requester_not_allowed", `the mandate of ${requester}: the first ${action} with a new ${namesText(first.first_time_by)} waits for its own person (first_time_by)`);
        else if (first) ctx.warn?.(`requester_args_unchecked: receipt ${r.id}: the rule of ${requester} for the first ${action} was checked at call time only`);
        const rates = rateRules(doc.history, action);
        if (rates.length && !Number.isNaN(Date.parse(at))) wentAdd(ctx.went, { action, requester, rules: rates }, r, Date.parse(at));
        doc.history = undefined;
        doc.limits = doc.limits?.map((l) => ({ ...l, approval_sum_by: undefined, once_by: undefined }));
        if (sums?.over.length) add("requester_not_allowed", `the mandate of ${requester}: ${sums.over.join("; ")}`);
        const d = decide(doc, { action, amount: r.amount, currency: r.currency }, on, spent, true);
        if (d.decision !== "allow") add("requester_not_allowed", `the mandate of ${requester}: ${d.why}`);
      }
    }
  }
  if (r.amount !== undefined && AMOUNT_RE.test(r.amount) && countsToday(r.outcome) && typeof r.ts === "string") {
    const k = `${requester}|${action}|${r.currency}|${r.ts.slice(0, 10)}`;
    ctx.day.set(k, addDecimal(ctx.day.get(k) ?? "0", r.amount));
  }
  return req === undefined ? 1 : 0;
}

/**
 * Problems of `act` receipts against a certificate's mandate summary (used by stet agent verify, review G-006).
 * Checks each receipt that ran (outcome ok or error), and the daily sum per action and UTC day.
 */
/** The key for a receipt's problems. An id that is not text has no name of its own: such receipts share one key. */
export const idKey = (id: unknown): string => (typeof id === "string" ? id : "\0");

/** A requester's certificate as verify sees it (since 0.15): its mandate summary and receipt key. */
export interface RequesterView {
  summary?: MandateSummary;
  receipt_key: string;
  revoked?: { at?: string }; // revoked for key_compromise (at unknown: every request is suspect)
  expires?: string; // YYYY-MM-DD
  from?: string; // when it was issued (ISO time): of two certificates of one agent, the newest issued before the call counts
  ended?: { at?: string; why: string }; // renewed or revoked: its mandate allows no call from then on (at unknown: none)
  earlier?: RequesterView[]; // other certificates of the same agent (since 0.24)
  refused?: string; // since 0.28: a certificate was given and does not count (why); nothing else of this view is used
  status_unknown?: string; // no valid revocation list: why (a signed request, or a call under both mandates, then gets requester_status_unknown)
}

export function actProblemsAll(m: MandateSummary | undefined, receipts: Receipt[], warnings: string[] = [], requesters?: Map<string, RequesterView>, executorKey?: (r: Receipt) => string | undefined, refusedTimes?: Set<string>): { id: string; problem: string; detail?: string }[] {
  const out: { id: string; problem: string; detail?: string }[] = [];
  const seen = new Map<unknown, Set<string>>(); // id -> its problems: one problem is listed once per id
  let claimedOnly = 0;
  const day = new Map<string, string>(); // action|currency|YYYY-MM-DD -> sum of ok amounts
  const groups = new Map<string, string>(); // since 0.28: the same per value of an argument (approval_sum_by)
  const addTo = (r: Receipt, problem: string, detail?: string) => {
    const of = seen.get(r.id) ?? new Set<string>();
    if (of.has(problem)) return;
    seen.set(r.id, of.add(problem));
    out.push({ id: r.id, problem, ...(detail ? { detail } : {}) });
  };
  const once = new Map<string, OnceCalls>(); // since 0.28: the calls of each payment (once_by)
  const hao = typeof m?.human_approval_over === "string" ? parseApproval(m.human_approval_over) : undefined;
  const badHao = m?.human_approval_over !== undefined && !hao;
  // Since 0.13: with approvers in the mandate, only a signed approval counts; a typed name does not.
  const approvers = Array.isArray(m?.approvers) ? m!.approvers : undefined;
  const nonces = new Set<string>();
  let nameOnly = 0;
  let unchecked = 0;
  let latest = -Infinity; // the latest ts so far in log order
  const signedBy = (r: Receipt): string | undefined => {
    try {
      const k = executorKey?.(r);
      return k ? keyFingerprint(k) : undefined;
    } catch {
      return undefined;
    }
  };
  // A list that is not valid makes the certificate invalid (mandatePartProblems): nothing to count with it here.
  const rules = m?.history !== undefined && !historyProblems(m.history, "history").length ? (m.history as HistoryRule[]) : undefined;
  const known = new Map<string, number>(); // since 0.32, first_time_by: action and payee that a person approved, and when it was paid
  const went: Went = new Map(); // since 0.32, max_calls: the calls of an action, of this agent and for each requester
  // A part of a log does not say what was before it.
  const whole = receipts.length === 0 || receipts[0]!.prev === null;
  let before0 = 0;
  const obCtx: OnBehalfCtx = { requesters, nonces: new Set<string>(), day: new Map(), groups: new Map(), once, went, signedBy, warn: (w) => warnings.push(w) };
  let prevMs: number | undefined; // time of the previous receipt in the chain; NaN when it has no readable ts
  for (const r of receipts) {
    const t = tsMs(r.ts);
    const before = prevMs;
    prevMs = t;
    const backwards = !Number.isNaN(t) && t < latest;
    if (!Number.isNaN(t)) latest = Math.max(latest, t);
    const add = (problem: string, detail?: string) => addTo(r, problem, detail);
    const badStart = (detail: string) => {
      refusedTimes?.add(idKey(r.id));
      add("bad_act", detail);
    };
    // Since 0.24, for every kind. Stet writes both. Without them a problem has no name, and no order or day can be
    // checked. Not in verifyLines: stet audit export goes on past a signed receipt it cannot map (F-010).
    if (typeof r.id !== "string" || !r.id) add("bad_act", "id must be text");
    if (Number.isNaN(t)) add("bad_ts", "ts must be an ISO time in UTC");
    if (r.kind !== "act") continue;
    // A receipt that is earlier than one before it in the chain: its time cannot be trusted (expiry, daily sums).
    if (backwards) add("ts_backwards", `${r.ts} is before an earlier receipt in the chain`);
    if (r.started_at !== undefined && (typeof r.started_at !== "string" || !ISO_UTC.test(r.started_at) || Number.isNaN(Date.parse(r.started_at)) || Number.isNaN(t) || Date.parse(r.started_at) > t)) badStart( "started_at must be an ISO time in UTC, not after ts");
    else if (typeof r.started_at === "string" && t - Date.parse(r.started_at) > MAX_CALL_MS) badStart("started_at is more than 24 h before ts");
    else if (r.approval !== undefined && typeof r.started_at === "string" && before !== undefined && !(Date.parse(r.started_at) >= before)) badStart(Number.isNaN(before) ? "approved call after a receipt with no readable time: its start cannot be compared" : "approved call started before the previous receipt");
    if (!r.action || !OUTCOMES.includes(r.outcome as Outcome) || !DECISIONS.includes(r.decision as Decision)) {
      add("bad_act");
      continue;
    }
    if (r.amount !== undefined && (!AMOUNT_RE.test(r.amount) || !r.currency || !CURRENCY_RE.test(r.currency))) add("bad_act");
    if (r.checked_by !== undefined && r.checked_by !== "gateway") add("bad_act", "checked_by must be gateway or left out");
    // Since 0.15: args_checked (names) and args_rules_sha256 go together.
    const hasArgs = r.args_checked !== undefined || r.args_rules_sha256 !== undefined;
    const argsShapeOk = !hasArgs || (Array.isArray(r.args_checked) && r.args_checked.every((x) => typeof x === "string") && typeof r.args_rules_sha256 === "string" && /^[0-9a-f]{64}$/.test(r.args_rules_sha256));
    if (r.payee_lists !== undefined && (!hasArgs || !listHashesOk(r.payee_lists))) add("bad_act", "payee_lists must name payee lists with the sha256 of each, and goes with args_checked");
    if (!argsShapeOk) add("bad_act", "args_checked (a list of argument names) and args_rules_sha256 (sha256 hex) go together");
    if (r.sum_keys !== undefined && !sumKeysOk(r.sum_keys)) add("bad_act", "sum_keys must be an object of argument names and hmac-sha256 values");
    // Since 0.21: the revocation list the decision used. Its times are the gateway's claim, signed with the receipt.
    if (r.status !== undefined) {
      const bad = statusShapeProblem(r.status);
      if (bad) add("bad_act", bad);
      else if (Date.parse(r.status.fetched_at) > t) add("bad_act", "status.fetched_at is after ts");
    }
    const badReason = stopReasonProblem(r);
    if (badReason) add("bad_act", badReason);
    // Since 0.24: the record of a kill-switch drill. The probe never runs, so the receipt must say blocked.
    if (r.drill !== undefined) {
      const bad = drillShapeProblem(r.drill);
      if (bad) add("bad_act", bad);
      else if (r.outcome !== "blocked") add("bad_act", "a receipt with drill must have outcome blocked");
    }
    // A signed approval: it must match this receipt, be signed by a listed approver, and be used once.
    let approved = false;
    if (r.approval !== undefined) {
      const require_args = (!!m?.arg_rules && Object.prototype.hasOwnProperty.call(m.arg_rules, r.action)) || !!firstTimeRule(rules, r.action);
      const p = receiptApproval(m, r, signedBy(r), require_args);
      const a = r.approval as Partial<Approval>;
      if (p.length) add("approval_bad", p.join("; "));
      const nonce = typeof a?.nonce === "string" ? a.nonce : undefined;
      const reused = nonce !== undefined && nonces.has(nonce);
      if (nonce !== undefined) nonces.add(nonce);
      if (reused) add("approval_reused", `nonce ${nonce} was used by an earlier receipt`);
      approved = !p.length && !reused && !!approvers;
      if (!p.length && !reused && !approvers) unchecked++;
    }
    // On behalf of another agent (since 0.15): the fields' form, for every receipt.
    const obo = r.on_behalf_of;
    if (obo !== undefined && (typeof obo !== "string" || !AGENT_ID_RE.test(obo) || obo === r.agent)) add("bad_act", "on_behalf_of must be agent:<domain>/<name>, not the agent itself");
    if (r.on_behalf_request !== undefined && obo === undefined) add("bad_act", "on_behalf_request without on_behalf_of");
    if (r.outcome === "blocked") continue; // the call did not run: evidence that the guard worked
    if (typeof obo === "string") claimedOnly += onBehalfProblems(m, r, obo, obCtx, add);
    if (m && !m.actions.includes(r.action)) add("action_outside_mandate");
    // Argument rules (since 0.15): receipts keep hashes only, so verify checks what the signer recorded.
    if (m && argsShapeOk) {
      const raw = m.arg_rules && Object.prototype.hasOwnProperty.call(m.arg_rules, r.action) ? m.arg_rules[r.action] : undefined;
      if (raw !== undefined) {
        const names = raw && typeof raw === "object" && !Array.isArray(raw) ? Object.keys(raw) : [];
        if (!hasArgs) add("args_unchecked", `the mandate has argument rules for ${r.action}, the receipt does not say they were checked`);
        else if (r.args_rules_sha256 !== argRulesHash(raw)) add("args_rules_mismatch", "args_rules_sha256 is not the hash of the certificate's arg_rules for this action");
        else {
          // An ask may carry a failed on_fail ask rule: the person approved those values. An allow may not carry a
          // failed rule, and no decision may carry a failed on_fail deny rule (review F-3).
          const onFail = (n: string) => ((raw as Record<string, { on_fail?: unknown } | undefined>)[n]?.on_fail === "ask" ? "ask" : "deny");
          const missing = names.filter((n) => !r.args_checked!.includes(n) && (r.decision === "allow" || onFail(n) === "deny"));
          if (missing.length) add("args_unchecked", `rule${missing.length === 1 ? "" : "s"} for ${missing.map((n) => JSON.stringify(n)).join(", ")} did not pass (decision ${r.decision})`);
          // Since 0.32: a rule with a payee list passed or asked because of one signed list. Without its hash nobody can say which.
          const lists = [...new Set(names.map((n) => (raw as Record<string, { payee_list?: unknown } | undefined>)[n]?.payee_list).filter((x): x is string => typeof x === "string"))].filter((l) => !(listHashesOk(r.payee_lists) && Object.prototype.hasOwnProperty.call(r.payee_lists, l)));
          if (lists.length) add("args_unchecked", `the receipt does not name the payee list ${lists.join(", ")} that was used`);
        }
      } else if (hasArgs) add("args_rules_mismatch", `the receipt names argument rules, the certificate's mandate has none for ${r.action}`);
    }
    if (r.decision === "deny") add("unapproved");
    if (r.decision === "ask") {
      if (approvers) {
        if (!approved) add("unapproved", r.approval === undefined ? "the mandate lists approvers: an ask needs a signed approval" : "the approval is not valid");
      } else if (!r.approved_by) add("unapproved");
      else if (r.approval === undefined) nameOnly++;
    }
    const okAmount = r.amount !== undefined && AMOUNT_RE.test(r.amount);
    if (!okAmount && Array.isArray(m?.amount_actions) && m.amount_actions.includes(r.action)) add("over_limit", `${r.action} is in the mandate's amount_actions, the receipt has no amount`);
    if (badHao && r.decision === "allow") add("unapproved", "human_approval_over in the mandate cannot be read, so no amount was compared with it");
    // A certificate with two limits for one action and currency is bad_format since 0.24. Here every limit must hold, so a
    // summary from another source never lets the first one win.
    const all = m?.limits?.filter((l) => l.action === r.action) ?? [];
    const lims = all.filter((l) => l.currency === r.currency);
    const over = lims.reduce<string | undefined>((x, l) => smallerAmount(x, l.approval_over), hao && hao.currency === r.currency ? hao.amount : undefined);
    if (okAmount && r.decision === "allow" && (over === undefined ? !!hao : compareDecimal(r.amount!, over) > 0)) add("unapproved");
    // Since 0.28: many small calls with the same value of an argument (approval_sum_by) are one large one.
    for (const lim of Number.isNaN(t) ? [] : lims) {
      const s = groupSums(groups, m ?? {}, lim, r, `${r.action}|${r.currency}|${r.ts.slice(0, 10)}|`);
      if (s?.missing.length) add("args_unchecked", `the mandate adds up ${r.action} by ${s.missing.join(", ")} (approval_sum_by), the receipt does not name the value`);
      if (s?.over.length) add("unapproved", s.over.join("; "));
    }
    for (const lim of lims) {
      const missing = onceAdd(once, lim, r, rateRules(rules, r.action).length > 0);
      if (missing) add("args_unchecked", `the mandate allows ${r.action} once for the same ${missing} (once_by), the receipt does not name the value`);
    }
    const first = firstTimeRule(rules, r.action);
    if (first) {
      const key = ownKey(r.sum_keys, firstName(first.first_time_by));
      const payee = JSON.stringify([r.action, key]);
      // Without started_at the log does not say when the check was: it can be up to a day before the receipt.
      const began = typeof r.started_at === "string" ? Date.parse(r.started_at) : t - MAX_CALL_MS;
      const raw = m?.arg_rules && Object.prototype.hasOwnProperty.call(m.arg_rules, r.action) ? ((m.arg_rules[r.action] ?? {}) as Record<string, { payee_list?: unknown } | undefined>) : {};
      const listed = first.first_time_by.every((n) => Object.prototype.hasOwnProperty.call(raw, n) && raw[n]?.payee_list !== undefined && Array.isArray(r.args_checked) && r.args_checked.includes(n));
      if (key === undefined) add("args_unchecked", `the first ${r.action} with a new ${namesText(first.first_time_by)} waits for a person (first_time_by), the receipt does not name the value`);
      else if (r.decision === "allow" && !listed && !(known.has(payee) && stillCounts(first, known.get(payee)!, began))) {
        if (whole || known.has(payee)) add("unapproved", known.has(payee) ? `a person approved this ${namesText(first.first_time_by)} more than ${first.approval_days} days before (approval_days), and nobody again` : `the first ${r.action} with this ${namesText(first.first_time_by)} (first_time_by), and no person approved it`);
        else before0++;
      }
      if (r.outcome === "ok" && r.decision === "ask" && (approvers ? approved : r.approved_by !== undefined)) known.set(payee, t);
    }
    if (!Number.isNaN(t) && rateRules(rules, r.action).length) {
      const start = typeof r.started_at === "string" ? Date.parse(r.started_at) : t;
      wentAdd(went, { action: r.action, rules: rateRules(rules, r.action) }, r, start <= t ? start : t);
    }
    // signed_only (0.15): a plain call (no requester) needs a person's approval, so its decision must be ask.
    if (typeof obo !== "string" && isSignedOnly(m, r.action) && r.decision !== "ask") add("unapproved", `${r.action} is signed_only: a call with no signed request needs a person's approval`);
    // ... and that approval must be signed by a listed approver: a typed approved_by does not count (review N-2).
    else if (typeof obo !== "string" && isSignedOnly(m, r.action) && r.decision === "ask" && !approvers && !approved) add("unapproved", `${r.action} is signed_only: a plain call needs a signed approval by an approver the mandate lists`);
    if (!all.length) continue;
    if (!okAmount || !lims.length) {
      add("over_limit");
      continue;
    }
    if (lims.some((lim) => lim.max_per_action && compareDecimal(r.amount!, lim.max_per_action) > 0)) add("over_limit");
    if (lims.some((lim) => lim.max_per_day) && countsToday(r.outcome) && !Number.isNaN(t)) {
      const k = `${r.action}|${r.currency}|${r.ts.slice(0, 10)}`;
      const sum = addDecimal(day.get(k) ?? "0", r.amount!);
      day.set(k, sum);
      if (lims.some((lim) => lim.max_per_day && compareDecimal(sum, lim.max_per_day) > 0)) add("over_limit");
    }
  }
  // Two processes can write their receipts in another order than the calls began: compared when the whole log is read.
  for (const c of once.values()) for (const { r, why } of onceProblems(c)) addTo(r, c.requester === undefined ? "unapproved" : "requester_not_allowed", why);
  let cut = false;
  const begin = tsMs(receipts[0]?.ts);
  for (const { requester, calls } of went.values()) {
    calls.sort((a, b) => a.start - b.start);
    const from = new Map<number, number>(); // for each length of a window: the first call in it
    calls.forEach(({ r, start, rules: rates }, i) => {
      for (const rule of rates) {
        const ms = rule.per_minutes * 60_000;
        if (!whole && !(start - ms >= begin)) cut = true;
        let k = from.get(ms) ?? 0;
        while (calls[k]!.start <= start - ms) k++;
        from.set(ms, k);
        let before = i - k;
        // Two calls that began at the same moment: the one that a person approved can have gone out after this one.
        if (rule.on_over === "ask" && requester === undefined && tooMany(rule, before) !== undefined) for (let n = k; n < i; n++) if (calls[n]!.r.decision === "ask" && calls[n]!.r.approved_by !== undefined && tsMs(calls[n]!.r.ts) >= start && start - calls[n]!.start < AT_ONCE_MS) before--;
        const why = tooMany(rule, before);
        if (why === undefined) continue;
        if (requester !== undefined) addTo(r, "requester_not_allowed", `the mandate of ${requester}: ${why}`);
        else if (rule.on_over !== "ask") addTo(r, "over_limit", why);
        else if (r.decision === "allow") addTo(r, "unapproved", `${why}, and no person approved it`);
      }
    });
  }
  if (cut) warnings.push("history_unchecked: this part of the log does not show the calls before it, so the first calls of it can be over max_calls: give the whole log to check it");
  if (before0) warnings.push(`history_unchecked: ${before0} receipt${before0 === 1 ? " pays" : "s pay"} a payee that this part of the log does not know (first_time_by): give the whole log to check it`);
  if (claimedOnly) warnings.push(`on_behalf_claimed: ${claimedOnly} receipt${claimedOnly === 1 ? "" : "s"} name${claimedOnly === 1 ? "s" : ""} a requester without a signed request: on_behalf_of is only the caller's claim`);
  if (nameOnly) warnings.push(`approval_unsigned: ${nameOnly} receipt${nameOnly === 1 ? "" : "s"} with decision ask name${nameOnly === 1 ? "s" : ""} an approver without a signed approval (the mandate lists no approvers, so a typed name counts)`);
  if (unchecked) warnings.push(`approval_unsigned: ${unchecked} signed approval${unchecked === 1 ? " was" : "s were"} not checked against a key (the mandate lists no approvers)`);
  return out;
}
