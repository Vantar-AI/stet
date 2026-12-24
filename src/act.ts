// Actions (RECEIPTS.md, "Actions"): check a tool call against the mandate before it runs, and write a
// signed `act` receipt after it ran. Made for framework hooks (before_tool / after_tool). Stores hashes only.
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { policyProblem } from "./anchor";
import { stetDir } from "./config";
import type { MandateLimit, MandateSummary } from "./agentcert";
import { parseStrictJson } from "./strict-json";
import { argRulesHash, checkArgs, parseArgRules, type ArgRules } from "./argrules";
import { AGENT_RE as AGENT_ID_RE, isSignedOnly, modeFor, requestProblems, requestShapeProblems, type OnBehalfRequest } from "./onbehalf";
import { approvalProblems, approvalShapeProblems, type Approval, type ApprovalExpect, type Approver } from "./approval";
import { parseApproval, parseMandate as parseMandateStrict, thresholdWarning, UNKNOWN_ACTION, type ToolMapEntry } from "./mandate";
import { AMOUNT_RE, CURRENCY_RE, bounded, MAX_NAME } from "./bounds";
import { command, failure, message, ours, said, say, shellFlag, warn, type Shown } from "./show";
import { compareDecimal } from "./deal";
import { keyFingerprint, publicPemOf, sha } from "./keys";
import { loadPeople, loadPeopleFile, peoplePath } from "./people";
import { mandateSigProblem } from "./mandatesig";
import { giveBackNonce, nonceDirs, takeNonce } from "./nonces";
import { checkedLog, lastLine, PLAIN_AMOUNT, publicKeyPem, readReceipts, withReceiptLock, writeReceipt, type DrillRecord, type Receipt, tsMs } from "./receipts";
import { today } from "./spec";
import { computerId, openNote, openReservations, releaseReservation, reservationOf, writeReservation, type Reservation } from "./spend";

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
}

export interface MandateDoc extends Omit<MandateSummary, "arg_rules"> {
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
  const { arg_rules, ...rest } = sum;
  return { ...rest, arg_rules: parseArgRules(arg_rules, "the requester's mandate summary"), arg_rules_raw: arg_rules };
}

/** What the argument rules decided for one call: the rules that passed and the hash of the rule set used. */
export interface ArgsResult {
  args_checked?: string[];
  args_rules_sha256?: string;
}

/** Add two decimal strings exactly (no floats). */
export function addDecimal(a: string, b: string): string {
  const [ai, af = ""] = a.split(".");
  const [bi, bf = ""] = b.split(".");
  const n = Math.max(af.length, bf.length);
  const x = BigInt(ai + af.padEnd(n, "0")) + BigInt(bi + bf.padEnd(n, "0"));
  const s = x.toString().padStart(n + 1, "0");
  return n ? `${s.slice(0, -n)}.${s.slice(-n)}` : s;
}

export { parseApproval };

/** What decide returns. `code` internal_error (since 0.24): the check itself failed, so the answer is deny. */
export type Decided = { decision: Decision; why: string; code?: "internal_error" } & ArgsResult;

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
    if (!withRequester && d.decision !== "deny" && isSignedOnly(m, a.action)) return { ...d, decision: "ask", why: `${a.action} runs only for a request signed by a certified agent whose mandate allows it, or with a person's approval (on_behalf_actions signed_only)` };
    return d;
  } catch (e) {
    return { decision: "deny", code: "internal_error", why: `the mandate check failed (${(e as Error)?.message ?? String(e)}): denied` };
  }
}

function overDaily(lim: MandateLimit, amount: string, spent: string): string | undefined {
  const total = addDecimal(spent, amount);
  return lim.max_per_day && compareDecimal(total, lim.max_per_day) > 0 ? `${total} ${lim.currency} today would be over the daily limit of ${lim.max_per_day}` : undefined;
}

function decideInner(m: MandateDoc, a: ActInput, on: string, spentToday: string): Decided {
  if (m.expires && m.expires < on) return { decision: "deny", why: `the mandate expired on ${m.expires}` };
  if (!m.actions.includes(a.action)) return { decision: "deny", why: `${a.action} is not in the mandate's actions (${m.actions.join(", ")})` };
  if (a.amount !== undefined && !AMOUNT_RE.test(a.amount)) return { decision: "deny", why: `amount "${a.amount}" is not a decimal like 480.00` };
  if (a.currency !== undefined && !CURRENCY_RE.test(a.currency)) return { decision: "deny", why: `currency "${a.currency}" is not an ISO 4217 code` };
  // A money action (tool_map gives it amount_arg) without an amount would skip human_approval_over (review F-4).
  if (a.amount === undefined && m.amount_actions?.includes(a.action)) return { decision: "deny", why: `${a.action} moves money (tool_map names its amount, or amount_actions lists it): pass --amount and --currency` };
  // One limit per action (since 0.24): the strict parser refuses a mandate with two.
  const lims: MandateLimit[] = m.limits?.filter((l) => l.action === a.action) ?? [];
  if (lims.length > 1) return { decision: "deny", why: `the mandate has ${lims.length} limits for ${a.action}: one limit per action` };
  const lim = lims[0];
  if (lim) {
    if (a.amount === undefined || a.currency === undefined) return { decision: "deny", why: `${a.action} has a limit: pass --amount and --currency` };
    if (a.currency !== lim.currency) return { decision: "deny", why: `the limit for ${a.action} is in ${lim.currency}, not ${a.currency}` };
    if (lim.max_per_action && compareDecimal(a.amount, lim.max_per_action) > 0) return { decision: "deny", why: `${a.amount} ${a.currency} is over the limit of ${lim.max_per_action} per ${a.action}` };
    if (lim.max_per_day) {
      const over = overDaily(lim, a.amount, spentToday);
      if (over) return { decision: "deny", why: over };
    }
  }
  // Argument rules (since 0.15): after the amount checks, before human_approval_over. Fail closed: no arguments, deny.
  let res: ArgsResult = {};
  let argAsk: string | undefined;
  const rules = m.arg_rules?.get(a.action);
  if (rules) {
    if (!a.args || typeof a.args !== "object" || Array.isArray(a.args)) return { decision: "deny", why: `${a.action} has argument rules in the mandate: pass the call's arguments (a JSON object, --args-file)` };
    const c = checkArgs(rules, a.args, new Set(a.allowedArgs ?? []));
    if (c.deny.length) return { decision: "deny", why: `${c.deny.join("; ")} (mandate arg_rules for ${a.action})` };
    res = { args_checked: c.checked, args_rules_sha256: argRulesHash(m.arg_rules_raw?.[a.action]) };
    if (c.ask.length) argAsk = `${c.ask.join("; ")}: a person must approve`;
  }
  // human_approval_over (review G-005): when it cannot be compared, a person decides; when it does not parse, deny.
  if (m.human_approval_over !== undefined) {
    const h = parseApproval(m.human_approval_over);
    if (!h) return { decision: "deny", why: `human_approval_over "${m.human_approval_over}" is not "<amount> <currency>" like "250.00 USD"` };
    const ask = (why: string) => ({ decision: "ask" as const, why: argAsk ? `${why}; ${argAsk}` : why, ...res });
    if (a.amount !== undefined) {
      if (!a.currency) return ask(`${a.amount} has no currency, so it cannot be compared with ${m.human_approval_over}: a person must approve`);
      if (a.currency !== h.currency) return ask(`human approval is set in ${h.currency}, the amount is in ${a.currency}: a person must approve`);
      if (compareDecimal(a.amount, h.amount) > 0) return ask(`${a.amount} ${a.currency} is over ${m.human_approval_over}: a person must approve`);
    }
  }
  if (argAsk) return { decision: "ask", why: argAsk, ...res };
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
 * Outcomes that count toward a daily limit: ok, and unknown (since 0.13: may have run). A clean error answer
 * (error) does not count, as before 0.13; blocked never ran.
 */
export const countsToday = (outcome: unknown) => outcome === "ok" || outcome === "unknown";

/**
 * The same sum as adding with addDecimal one by one (since 0.18, faster on long logs): plain amounts are added as
 * integers per number of decimals and written out once. Any other amount string: the one-by-one sum, as before.
 */
export function sumDecimals(amounts: string[]): string {
  // typeof: a non-string (e.g. ["12"] in a foreign line) must take the old path, which throws (review P-002).
  if (!amounts.every((a) => typeof a === "string" && PLAIN_AMOUNT.test(a))) return amounts.reduce(addDecimal, "0");
  const byScale = new Map<number, bigint>();
  for (const a of amounts) {
    const dot = a.indexOf(".");
    const scale = dot < 0 ? 0 : a.length - dot - 1;
    const digits = dot < 0 ? a : a.slice(0, dot) + a.slice(dot + 1);
    byScale.set(scale, (byScale.get(scale) ?? 0n) + BigInt(digits));
  }
  let total = "0";
  for (const [scale, x] of [...byScale].sort((p, q) => p[0] - q[0])) {
    const s = x.toString().padStart(scale + 1, "0");
    total = addDecimal(total, scale ? `${s.slice(0, -scale)}.${s.slice(-scale)}` : s);
  }
  return total;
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

function daySum(log: ReturnType<typeof readReceipts>, a: Pick<ActInput, "action" | "currency">, on: string, requester?: string): string {
  const amounts: string[] = [];
  for (const { receipt: r } of log) {
    if (r?.kind !== "act" || r.action !== a.action || !countsToday(r.outcome) || !r.amount || r.currency !== a.currency) continue;
    if (requester !== undefined && r.on_behalf_of !== requester) continue;
    if (typeof r.ts !== "string" || r.ts.slice(0, 10) !== on) continue;
    // Not an amount of Stet (checkedLog): the action has no daily limit, or a person accepted the line.
    if (typeof r.amount !== "string" || !PLAIN_AMOUNT.test(r.amount)) continue;
    amounts.push(r.amount);
  }
  return sumDecimals(amounts);
}

/** The calls of today's sum that nobody knows the result of: a denial must name them, or it reads like a wrong sum. */
function unknownNote(log: ReturnType<typeof readReceipts>, a: Pick<ActInput, "action" | "currency">, requester?: string): string | undefined {
  const odd = log.filter(({ receipt: r }) => r?.outcome === "unknown" && compareDecimal(daySum([{ receipt: r } as (typeof log)[number]], a, today(), requester), "0") > 0);
  if (!odd.length) return undefined;
  const ids = odd.slice(0, 3).map(({ receipt: r }) => (/^[\w-]{1,64}$/.test(String(r.id)) ? r.id : "(odd id)")).join(", ") + (odd.length > 3 ? ` and ${odd.length - 3} more` : "");
  // A gateway call has no such setting: the hint is only for receipts that a program or a hook wrote.
  const hook = odd.some(({ receipt: r }) => r.checked_by !== "gateway") ? `. When Stet's Python hooks wrote the receipt: failed_outcome="error" does not count a tool that failed; use it only for tools that never do half of a job` : "";
  return `The sum has ${daySum(odd, a, today(), requester)} ${a.currency} of ${odd.length} call${odd.length === 1 ? "" : "s"} with outcome unknown (failed or timed out, and may have worked), receipt${odd.length === 1 ? "" : "s"} ${ids}: they count until midnight UTC. For a person: look what ${odd.length === 1 ? "it" : "they"} did before the call is made again${hook}`;
}

/** Sum of today's `act` receipts with outcome ok or unknown for this action and currency. */
export const spentToday = (root: string, action: string, currency: string | undefined, on = today()): string => daySum(readReceipts(root), { action, currency }, on);

type SumKey = Pick<ActInput, "action" | "currency">;
/**
 * The sums of a running gateway in memory, per UTC day, action, currency and requester: receipts that are lost, or
 * lines that are cut from the log, do not lower them. They also keep the highest sum the log had. A restart begins
 * again with the log.
 */
export class DaySums {
  private days = new Map<string, Map<string, string>>();
  private of(on: string): Map<string, string> {
    let m = this.days.get(on);
    if (!m) {
      this.days.set(on, (m = new Map()));
      if (this.days.size > 3) this.days.delete([...this.days.keys()].sort()[0]!); // a call can run past midnight
    }
    return m;
  }
  private key = (a: SumKey, requester: string | undefined) => JSON.stringify([a.action, a.currency, requester]);
  atLeast(on: string, a: SumKey, requester: string | undefined, logged: string): string {
    const sums = this.of(on);
    const k = this.key(a, requester);
    const had = sums.get(k) ?? "0";
    if (compareDecimal(logged, had) < 0) return had;
    sums.set(k, logged);
    return logged;
  }
  /** Count a call, for the action and for its requester. A negative amount takes it off again. */
  add(on: string, a: SumKey, requester: string | undefined, amount: string): void {
    const sums = this.of(on);
    for (const k of new Set([this.key(a, undefined), this.key(a, requester)])) sums.set(k, addDecimal(sums.get(k) ?? "0", amount));
  }
}

/**
 * The first call of `day` that ran and whose money nobody can add up: a limited action without an amount, or an action
 * that is not known (outcome ok or unknown). Not a call that the check denied: that ran in observe mode, and an operator
 * who starts to enforce must not wait until midnight. A later receipt whose tool is `repair:<id>` with the id of this one,
 * for the same requester, repairs it, and each repairs one call only.
 */
function uncounted(receipts: Receipt[], action: string, day: string, requester?: string): { r: Receipt; line: number } | undefined {
  const ran = receipts.map((r, i) => ({ r, line: i + 1 })).filter(({ r }) => r?.kind === "act" && typeof r.ts === "string" && r.ts.startsWith(day) && (r.outcome === "ok" || r.outcome === "unknown") && (requester === undefined || r.on_behalf_of === requester));
  const used = new Set<number>();
  return ran.find(({ r, line }) => {
    if (r.decision === "deny" || !(r.action === UNKNOWN_ACTION || (r.action === action && r.amount === undefined))) return false;
    const fix = ran.find((x) => x.line > line && !used.has(x.line) && x.r.decision !== "deny" && x.r.tool === `${REPAIR}${r.id}` && x.r.on_behalf_of === r.on_behalf_of && (r.action === UNKNOWN_ACTION ? x.r.action !== UNKNOWN_ACTION : x.r.action === r.action) && (x.r.action !== action || x.r.amount !== undefined));
    if (fix) used.add(fix.line);
    return !fix;
  });
}
/** The tool name in a receipt that repairs an odd one, before the id of the odd one. */
const REPAIR = "repair:";

/** What a person does about such a receipt. Its text comes from the agent, so each value is quoted for the shell. */
function repairAdvice(root: string, { r, line }: { r: Receipt; line: number }): Shown {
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
  const words = [...(known ? [] : ["--action <action>"]), ...flags.map(([k, v]) => shellFlag(k, v, flags.map((x) => x[1]))), "--outcome ok --amount <amount> --currency <currency>"];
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
 * This is the one place that adds up: the log, the gateway's memory and the reservations.
 */
export function todaySpend(root: string, m: MandateDoc, a: Pick<ActInput, "action" | "amount" | "currency">, requester?: string, own?: DaySums): { spent: string; cut?: string; note?: string } {
  if (a.amount === undefined) return { spent: "0" };
  const daily = m.limits?.some((l) => l.action === a.action && l.max_per_day);
  const log = daily ? checkedLog(root) : { receipts: readReceipts(root) };
  const logged = daySum(log.receipts, a, today(), requester);
  const problem = "problem" in log ? log.problem : undefined;
  const spent = own && !problem ? own.atLeast(today(), a, requester, logged) : logged;
  const untrusted = (why: unknown) => ({ spent, ...said("cut", say`today's sum for the daily limit of ${a.action} cannot be trusted: ${why}`) });
  if (problem) return untrusted(message(problem.detail, problem));
  if (!daily) return { spent };
  const odd = uncounted(log.receipts.map((x) => x.receipt), a.action, today(), requester);
  if (odd) return untrusted(repairAdvice(root, odd));
  const note = unknownNote(log.receipts, a, requester);
  const held = openReservations(root);
  if (held.problem) return untrusted(held.problem);
  const open = held.open.filter(({ r }) => r.action === a.action && r.currency === a.currency && (requester === undefined || r.on_behalf_of === requester));
  if (!open.length) return { spent, note };
  const more = sumDecimals(open.map((x) => x.r.amount));
  // The gateway's own sum has its own open calls already: the larger one, never both.
  const withOpen = addDecimal(logged, more);
  return { spent: compareDecimal(withOpen, spent) > 0 ? withOpen : spent, note: [note, openNote(open, more, a.currency)].filter(Boolean).join(". ") };
}

/** Can a call of this action become an ask without an amount (signed_only for a plain call, a rule with on_fail ask)? */
export function mayAsk(m: MandateDoc, action: string, withRequester: boolean): boolean {
  return (!withRequester && isSignedOnly(m, action)) || [...(m.arg_rules?.get(action)?.values() ?? [])].some((r) => r.on_fail === "ask");
}

/** The decision with the note about open calls, when the daily limit is the reason. */
export const withNote = <T extends { decision: Decision; why: string }>(d: T, note?: string): T => (note && d.decision === "deny" && d.why.includes("over the daily limit of") ? { ...d, why: `${d.why}. ${note}` } : d);

/**
 * Reserve a call's amount before it goes out (since 0.24): under the lock of the receipt log the sums are read once
 * more, compared, and the reservation is written, so two processes cannot both take the last amount. `checks`: the
 * mandates whose daily limit must hold (the caller's own, and the requester's in mode both). `why`: do not run the call.
 * {}: no daily limit applies. An exception (the folder cannot be written, the lock is held) also means: do not run it.
 */
export function reserveSpend(root: string, checks: { m: MandateDoc; requester?: string }[], a: Omit<Reservation, "v" | "type" | "amount" | "currency"> & { amount?: string; currency?: string }, own?: DaySums): { id?: string; why?: string } {
  const { amount, currency } = a;
  if (amount === undefined || currency === undefined || /^[0.]+$/.test(amount)) return {};
  const limited = checks.flatMap((c) => (c.m.limits ?? []).filter((l) => l.action === a.action && l.max_per_day).map((lim) => ({ ...c, lim })));
  if (!limited.length) return {};
  return withReceiptLock(root, () => {
    for (const { m, requester, lim } of limited) {
      const { spent, cut, note } = todaySpend(root, m, a, requester, own);
      const over = cut ?? overDaily(lim, amount, spent);
      if (over) return { why: withNote({ decision: "deny", why: over }, note).why };
    }
    return { id: writeReservation(root, { v: 1, type: "stet-reservation", agent: a.agent, action: a.action, amount, currency, ...(a.on_behalf_of !== undefined ? { on_behalf_of: a.on_behalf_of } : {}), started_at: a.started_at, by: a.by, ...(a.by === "gateway" ? { pid: process.pid, host: computerId() } : {}) }) };
  });
}

export function checkAction(root: string, a: ActInput, mandateFile?: string | ReturnType<typeof loadMandateBytes>, withRequester = false): Decided & { mandate: string; spent_today?: string } {
  const { doc, path, bytes } = typeof mandateFile === "object" ? mandateFile : loadMandateBytes(mandateFile);
  // Since 0.20: a mandate with a broken signature, or an unsigned one when the folder requires signatures, allows nothing.
  // The signature is checked against the same bytes the decision uses (review M-003).
  const sigProblem = mandateSigProblem(root, path, bytes);
  if (sigProblem) return { decision: "deny", ...said("why", say`${ours(sigProblem.why)}: ${message(sigProblem.detail, sigProblem)}`), mandate: path };
  return { ...decideToday(root, doc, a, withRequester), mandate: path };
}

/** decide with today's sum: the log, and the calls that have no receipt yet. */
export function decideToday(root: string, doc: MandateDoc, a: ActInput, withRequester = false): Decided & { spent_today?: string } {
  const sum = todaySpend(root, doc, a);
  const { spent, cut, note } = sum;
  let d = withNote(decide(doc, a, today(), spent, withRequester), note);
  if (cut && d.decision !== "deny") d = { decision: "deny", ...said("why", message(cut, sum)) };
  return { ...d, ...(a.amount !== undefined ? { spent_today: spent } : {}) };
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
  // since 0.15 (RECEIPTS.md, On behalf of another agent): the agent the call was made for, and its signed request.
  onBehalfOf?: string;
  onBehalfRequest?: unknown;
  // since 0.21 (RECEIPTS.md, Status at decision time): the revocation list the decision used (from certStatus)
  statusAsOf?: Receipt["status"];
  // since 0.24 (GATEWAY.md, Kill-switch drill): the record of a drill. Only with outcome blocked.
  drill?: DrillRecord;
  // since 0.24: the reservation of this call (reserveSpend). Removed when the receipt is in the log.
  reservation?: string;
}

const SHA256_HEX = /^[0-9a-f]{64}$/;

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
function recordArgsResult(i: RecordInput): ArgsResult {
  if (i.argsChecked !== undefined || i.argsRulesSha256 !== undefined) {
    if (!Array.isArray(i.argsChecked) || !i.argsChecked.every((x) => typeof x === "string") || typeof i.argsRulesSha256 !== "string" || !/^[0-9a-f]{64}$/.test(i.argsRulesSha256)) throw new Error("argsChecked (names) and argsRulesSha256 (sha256 hex) go together");
    return { args_checked: [...i.argsChecked].sort(), args_rules_sha256: i.argsRulesSha256 };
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
  const checked = args && typeof args === "object" && !Array.isArray(args) ? checkArgs(rules, args as Record<string, unknown>).checked : [];
  return { args_checked: checked, args_rules_sha256: argRulesHash(doc.arg_rules_raw?.[i.action]) };
}

const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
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
    if (existsSync(peoplePath(root))) {
      const changed = policyProblem(root); // else an edit takes the key out of the list again
      if (changed) throw failure(say`cannot check the approval: ${changed}`);
    }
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
export function checkApproval(root: string, approval: unknown, exp: ApprovalExpect, mandateFile?: MandateRef): string[] {
  let list: ReturnType<typeof approversFor>;
  try {
    list = approversFor(root, mandateFile);
  } catch (e) {
    return [(e as Error).message];
  }
  // Since 0.15: with argument rules for the action, an approval must bind the arguments (review F-1).
  const require_args = exp.require_args ?? !!list.mandate?.arg_rules?.has(exp.action);
  const p = approvalProblems(approval, { ...exp, require_args, binds: exp.binds ?? list.mandate?.approval_binds }, list.approvers).map((x) => (/not in the mandate's approvers|not listed for/.test(x) ? `${x} (approvers from ${list.from})` : x));
  const nonce = (approval as { nonce?: unknown } | null)?.nonce;
  if (typeof nonce === "string" && readReceipts(root).some(({ receipt: r }) => r.approval?.nonce === nonce)) p.push("this approval was used already (same nonce): ask the person again");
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
    const same = r.agent === i.agent && r.action === i.action && r.on_behalf_of === i.onBehalfOf && r.currency === i.currency && i.amount !== undefined && compareDecimal(r.amount, i.amount) === 0;
    if (!same) return `the reserved amount ${id} is for another call (${shown(r.action)} ${r.amount} ${r.currency} by ${shown(r.agent)}${r.on_behalf_of ? ` for ${shown(r.on_behalf_of)}` : ""}): it stays and counts until that call is recorded`;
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
  const argsRes = recordArgsResult(i);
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
    ...(i.onBehalfOf !== undefined ? { on_behalf_of: i.onBehalfOf } : {}),
    ...(request ? { on_behalf_request: request } : {}),
    ...(i.mandate ? { mandate: i.mandate.ref, mandate_sha256: i.mandate.sha256 } : {}),
    ...(i.statusAsOf !== undefined ? { status: i.statusAsOf } : {}),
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
  signedBy: (r: Receipt) => string | undefined; // the fingerprint of the key that signed this receipt
  warn?: (w: string) => void;
}

function onBehalfProblems(m: MandateSummary | undefined, r: Receipt, requester: string, ctx: OnBehalfCtx, add: (problem: string, detail?: string) => void): number {
  const action = r.action!;
  if (!m || m.on_behalf === undefined) {
    add("on_behalf_denied", `ran for ${requester}, but the mandate does not set on_behalf`);
    return 0;
  }
  const mode = modeFor({ on_behalf: m.on_behalf, on_behalf_actions: m.on_behalf_actions }, action);
  if (mode === "deny") add("on_behalf_denied", `ran ${action} for ${requester}; the mandate says on_behalf deny`);
  const both = mode === "both" || mode === "signed_only";
  const req = r.on_behalf_request;
  const at = typeof r.started_at === "string" && ISO_UTC.test(r.started_at) ? r.started_at : r.ts;
  const view = viewAt(ctx.requesters?.get(requester), at);
  if (req === undefined) {
    if (m.on_behalf_requires_signature || mode === "signed_only") add("requester_unsigned", `the mandate needs a signed request (${mode === "signed_only" ? "signed_only" : "on_behalf_requires_signature"}); the receipt has none`);
  } else {
    // Without the requester's certificate the signature cannot be checked: fail closed.
    const p = view ? requestProblems(req, { requester, agent: r.agent, action, args_sha256: r.args_sha256, amount: r.amount, currency: r.currency, executor_key_sha256: ctx.signedBy(r), at }, view.receipt_key) : [...requestShapeProblems(req), `the requester's certificate was not given (stet agent verify --for-cert): the signature of ${requester} cannot be checked`];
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
    if (!sum || !Array.isArray(sum.actions)) add("requester_not_allowed", view ? `the certificate of ${requester} has no stet-mandate summary` : `the certificate of ${requester} was not given (stet agent verify --for-cert): its mandate cannot be checked`);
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

/** A call (started_at to ts) may run at most 24 h (since 0.13). */
export const MAX_CALL_MS = 24 * 3600 * 1000;

/** A requester's certificate as verify sees it (since 0.15): its mandate summary and receipt key. */
export interface RequesterView {
  summary?: MandateSummary;
  receipt_key: string;
  revoked?: { at?: string }; // revoked for key_compromise (at unknown: every request is suspect)
  expires?: string; // YYYY-MM-DD
  from?: string; // when it was issued (ISO time): of two certificates of one agent, the newest issued before the call counts
  ended?: { at?: string; why: string }; // renewed or revoked: its mandate allows no call from then on (at unknown: none)
  earlier?: RequesterView[]; // other certificates of the same agent (since 0.24)
  status_unknown?: string; // no valid revocation list: why (a signed request, or a call under both mandates, then gets requester_status_unknown)
}

export function actProblemsAll(m: MandateSummary | undefined, receipts: Receipt[], warnings: string[] = [], requesters?: Map<string, RequesterView>, executorKey?: (r: Receipt) => string | undefined, refusedTimes?: Set<string>): { id: string; problem: string; detail?: string }[] {
  const out: { id: string; problem: string; detail?: string }[] = [];
  const seen = new Map<unknown, Set<string>>(); // id -> its problems: one problem is listed once per id
  let claimedOnly = 0;
  const day = new Map<string, string>(); // action|currency|YYYY-MM-DD -> sum of ok amounts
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
  const obCtx: OnBehalfCtx = { requesters, nonces: new Set<string>(), day: new Map(), signedBy, warn: (w) => warnings.push(w) };
  let prevMs: number | undefined; // time of the previous receipt in the chain; NaN when it has no readable ts
  for (const r of receipts) {
    const t = tsMs(r.ts);
    const before = prevMs;
    prevMs = t;
    const backwards = !Number.isNaN(t) && t < latest;
    if (!Number.isNaN(t)) latest = Math.max(latest, t);
    const add = (problem: string, detail?: string) => {
      const of = seen.get(r.id) ?? new Set<string>();
      if (of.has(problem)) return;
      seen.set(r.id, of.add(problem));
      out.push({ id: r.id, problem, ...(detail ? { detail } : {}) });
    };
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
    if (!argsShapeOk) add("bad_act", "args_checked (a list of argument names) and args_rules_sha256 (sha256 hex) go together");
    // Since 0.21: the revocation list the decision used. Its times are the gateway's claim, signed with the receipt.
    if (r.status !== undefined) {
      const bad = statusShapeProblem(r.status);
      if (bad) add("bad_act", bad);
      else if (Date.parse(r.status.fetched_at) > t) add("bad_act", "status.fetched_at is after ts");
    }
    // Since 0.24: the record of a kill-switch drill. The probe never runs, so the receipt must say blocked.
    if (r.drill !== undefined) {
      const bad = drillShapeProblem(r.drill);
      if (bad) add("bad_act", bad);
      else if (r.outcome !== "blocked") add("bad_act", "a receipt with drill must have outcome blocked");
    }
    // A signed approval: it must match this receipt, be signed by a listed approver, and be used once.
    let approved = false;
    if (r.approval !== undefined) {
      const at = typeof r.started_at === "string" && ISO_UTC.test(r.started_at) && Date.parse(r.started_at) <= t ? r.started_at : r.ts;
      const require_args = !!m?.arg_rules && Object.prototype.hasOwnProperty.call(m.arg_rules, r.action);
      const p = approvalProblems(r.approval, { agent: r.agent, action: r.action, tool: typeof r.tool === "string" ? r.tool : undefined, executor_key_sha256: signedBy(r), binds: m?.approval_binds, amount: r.amount, currency: r.currency, args_sha256: r.args_sha256, on_behalf_of: typeof r.on_behalf_of === "string" ? r.on_behalf_of : undefined, at, require_args }, approvers);
      const a = r.approval as Partial<Approval>;
      if (r.decision !== "ask") p.push(`an approval on a receipt with decision ${r.decision}`);
      if (!approvalShapeProblems(a).length && (typeof r.approved_by !== "string" || r.approved_by.toLowerCase() !== a.approver!.toLowerCase())) p.push(`approved_by (${r.approved_by ?? "none"}) is not the approver ${a.approver}`);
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
    if (hao && okAmount && r.decision === "allow" && (r.currency !== hao.currency || compareDecimal(r.amount!, hao.amount) > 0)) add("unapproved");
    // signed_only (0.15): a plain call (no requester) needs a person's approval, so its decision must be ask.
    if (typeof obo !== "string" && isSignedOnly(m, r.action) && r.decision !== "ask") add("unapproved", `${r.action} is signed_only: a call with no signed request needs a person's approval`);
    // ... and that approval must be signed by a listed approver: a typed approved_by does not count (review N-2).
    else if (typeof obo !== "string" && isSignedOnly(m, r.action) && r.decision === "ask" && !approvers && !approved) add("unapproved", `${r.action} is signed_only: a plain call needs a signed approval by an approver the mandate lists`);
    // A certificate with two limits for one action is bad_format since 0.24. Here every limit must hold, so a
    // summary from another source never lets the first one win.
    const lims = m?.limits?.filter((l) => l.action === r.action) ?? [];
    if (!lims.length) continue;
    if (!okAmount || lims.some((lim) => r.currency !== lim.currency)) {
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
  if (claimedOnly) warnings.push(`on_behalf_claimed: ${claimedOnly} receipt${claimedOnly === 1 ? "" : "s"} name${claimedOnly === 1 ? "s" : ""} a requester without a signed request: on_behalf_of is only the caller's claim`);
  if (nameOnly) warnings.push(`approval_unsigned: ${nameOnly} receipt${nameOnly === 1 ? "" : "s"} with decision ask name${nameOnly === 1 ? "s" : ""} an approver without a signed approval (the mandate lists no approvers, so a typed name counts)`);
  if (unchecked) warnings.push(`approval_unsigned: ${unchecked} signed approval${unchecked === 1 ? " was" : "s were"} not checked against a key (the mandate lists no approvers)`);
  return out;
}
