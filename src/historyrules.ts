// The mandate's `history` rules (since 0.32, RECEIPTS.md "History rules"): what earlier calls mean for the next one.
//   { "action": "payout", "first_time_by": ["iban"] }                                   the first payment to a payee waits for a person
//   { "action": "payout", "first_time_by": ["iban"], "approval_days": 90 }              and again when that approval is older than 90 days
//   { "action": "payout", "max_calls": 10, "per_minutes": 60, "on_over": "deny" }       at most 10 calls in each 60 minutes
// SECURITY CODE (rope 1). They stand at the top level of the mandate, so that a Stet before 0.32 refuses the mandate. A rule
// can only make a decision stricter. This file reads no file and no clock, as history.ts.
import type { Receipt } from "./receipts";
import { countsToday, ISO_UTC, ownKey } from "./history";

export interface FirstTimeRule {
  action: string;
  first_time_by: string[]; // argument names: a payee is known when one earlier call had the same values of all of them
  approval_days?: number; // the payment that a person approved makes the payee known for so many days; left out: for always
}
export interface RateRule {
  action: string;
  max_calls: number;
  per_minutes: number;
  on_over?: "ask" | "deny"; // default deny
}
export type HistoryRule = FirstTimeRule | RateRule;
export const isRate = (r: HistoryRule): r is RateRule => "max_calls" in r;

export const MAX_HISTORY_RULES = 64;
const MAX_NAMES = 8; // as approval_sum_by
const MAX_NAME = 128;
export const MAX_CALLS = 100_000;
export const MAX_MINUTES = 1440; // one day
export const MAX_APPROVAL_DAYS = 3650;
const FIRST_KEYS = ["action", "first_time_by", "approval_days"];
const RATE_KEYS = ["action", "max_calls", "per_minutes", "on_over"];

const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
const whole = (x: unknown, max: number): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 1 && x <= max;

/** Problems of a `history` list, each with its path. None: it is a HistoryRule[]. `actions`: each rule must name one of them. */
export function historyProblems(v: unknown, at: string, actions?: readonly string[]): string[] {
  if (!Array.isArray(v) || !v.length || v.length > MAX_HISTORY_RULES) return [`${at} must be a list of 1 to ${MAX_HISTORY_RULES} rules`];
  const p: string[] = [];
  const seen = new Set<string>();
  v.forEach((r: unknown, i) => {
    const here = `${at}[${i}]`;
    if (!isObj(r)) return void p.push(`${here} must be an object`);
    if (typeof r.action !== "string" || !r.action) return void p.push(`${here}.action must be an action name (a non-empty string)`);
    if (actions && !actions.includes(r.action)) p.push(`${here}.action: ${JSON.stringify(r.action)} is not in actions (${actions.join(", ")}): a rule for an action the mandate does not list never applies`);
    const first = r.first_time_by !== undefined;
    if (first === (r.max_calls !== undefined)) return void p.push(`${here} needs first_time_by or max_calls, and not both: one rule, one question`);
    for (const k of Object.keys(r)) if (!(first ? FIRST_KEYS : RATE_KEYS).includes(k)) p.push(`${here}: unknown field ${JSON.stringify(k)} (a rule with ${first ? "first_time_by" : "max_calls"} has ${(first ? FIRST_KEYS : RATE_KEYS).join(", ")})`);
    // Two rules for one question: the reader of the mandate would have to know which one counts.
    const key = JSON.stringify(first ? [r.action] : [r.action, r.per_minutes]);
    if (seen.has(key)) p.push(`${here}: a second rule for ${JSON.stringify(r.action)} ${first ? "with first_time_by" : `and ${String(r.per_minutes)} minutes`}: one is enough`);
    seen.add(key);
    if (first) {
      const by = r.first_time_by;
      if (!Array.isArray(by) || !by.length || by.length > MAX_NAMES || new Set(by).size !== by.length || !by.every((x) => typeof x === "string" && x && x[0] !== "[" && x.length <= MAX_NAME)) p.push(`${here}.first_time_by must be a list of 1 to ${MAX_NAMES} argument names like ["iban"], each once, not longer than ${MAX_NAME} characters and not with "[" at the start`);
      if (r.approval_days !== undefined && !whole(r.approval_days, MAX_APPROVAL_DAYS)) p.push(`${here}.approval_days must be a whole number from 1 to ${MAX_APPROVAL_DAYS}`);
      return;
    }
    if (!whole(r.max_calls, MAX_CALLS)) p.push(`${here}.max_calls must be a whole number from 1 to ${MAX_CALLS}`);
    if (!whole(r.per_minutes, MAX_MINUTES)) p.push(`${here}.per_minutes must be a whole number from 1 to ${MAX_MINUTES} (one day)`);
    if (r.on_over !== undefined && r.on_over !== "ask" && r.on_over !== "deny") p.push(`${here}.on_over must be "deny" (also when it is left out) or "ask"`);
  });
  return p;
}

/** The name in sum_keys for the payee. Not the plain argument name: approval_sum_by has that one, with a broad comparison. */
export const firstName = (names: readonly string[]): string => JSON.stringify({ first_time_by: [...names].sort() });

/** A rule in words, for a page or a report. */
export const historyText = (r: HistoryRule): string => (isRate(r) ? `at most ${r.max_calls} calls in ${r.per_minutes} minutes, more ${r.on_over === "ask" ? "wait for a person" : "are denied"}` : `a person approves the first one with a new ${r.first_time_by.join(" + ")}${r.approval_days === undefined ? "" : `, and again after ${r.approval_days} days`}`);

/**
 * Does a payment that a person approved, written at `paid`, still count for a call that began at `began`? Both in milliseconds.
 * A time that cannot be read does not count: then a person is asked once more.
 */
export const stillCounts = (rule: FirstTimeRule, paid: number, began: number): boolean => rule.approval_days === undefined || began - paid <= rule.approval_days * 86_400_000;

export const firstTimeRule = (rules: readonly HistoryRule[] | undefined, action: string): FirstTimeRule | undefined => rules?.find((r): r is FirstTimeRule => r.action === action && !isRate(r));
export const rateRules = (rules: readonly HistoryRule[] | undefined, action: string): RateRule[] => (rules ?? []).filter((r): r is RateRule => r.action === action && isRate(r));

/** A rule that can make a call wait for a person: then a signed approval must be possible, and it must bind the arguments. */
export const historyAsks = (rules: readonly HistoryRule[] | undefined, action?: string): boolean => !!rules?.some((r) => (action === undefined || r.action === action) && (!isRate(r) || r.on_over === "ask"));

/** The rules for a reader that must have them right (a certificate, a grant). Throws on any problem. */
export function parseHistory(v: unknown, where: string): HistoryRule[] | undefined {
  if (v === undefined) return undefined;
  const p = historyProblems(v, `${where}: history`);
  if (p.length) throw new Error(p.join("; "));
  return v as HistoryRule[];
}

/**
 * Did an earlier call of this action pay the same payee with the approval of a person? Only a call that ended ok counts: after
 * an unknown result nobody saw that the account is right. A call that the mandate allowed alone does not make a payee known,
 * so a small test payment opens nothing. Undefined: this call does not say its values (no key). For the rule of a requester no
 * payee is known: a person who approved here is not one of its people.
 * `counts`: was the receipt really signed here, and the approval by somebody who may approve under this mandate (act.ts)? Nobody
 * else can say so: a line in the log is only text. It costs two signature checks, so the newest receipt is first: after a change
 * of approver the old ones do not count, and the new one is at the end.
 * `at`, for approval_days: when this call began, and the clock. A receipt that is later than the clock does not count then.
 */
export function knownPayee(log: readonly Receipt[], rule: FirstTimeRule, call: { sum_keys?: Record<string, string> }, o: { counts: (r: Receipt) => boolean; requester?: string; at: { began: number; now: number } }): boolean | undefined {
  const name = firstName(rule.first_time_by);
  const key = ownKey(call.sum_keys, name);
  if (key === undefined) return undefined;
  if (o.requester !== undefined) return false;
  const fresh = (r: Receipt) => {
    if (rule.approval_days === undefined) return true;
    const t = typeof r.ts === "string" && ISO_UTC.test(r.ts) ? Date.parse(r.ts) : Number.NaN;
    return t <= o.at.now && stillCounts(rule, t, o.at.began);
  };
  return log.findLast((r) => r?.kind === "act" && r.action === rule.action && r.outcome === "ok" && r.decision === "ask" && r.approved_by !== undefined && ownKey(r.sum_keys, name) === key && fresh(r) && o.counts(r)) !== undefined;
}

/**
 * How many calls of this action are in the window before `now`, from the log and from the calls with no receipt yet. Each call
 * that went out counts, also one that failed: a loop that gets errors is a loop. A call that Stet stopped does not.
 * A time that cannot be read, or that is later than `now`, counts as now: a wrong clock must not open the limit.
 */
export function callsInWindow(log: readonly Receipt[], open: readonly { r: { action: string; started_at: string; on_behalf_of?: string } }[], rule: RateRule, now: number, requester?: string): number {
  const from = now - rule.per_minutes * 60_000;
  const inside = (x: unknown) => {
    const t = typeof x === "string" && ISO_UTC.test(x) ? Date.parse(x) : Number.NaN;
    return Number.isNaN(t) || t > from;
  };
  const mine = (r: { action?: string; on_behalf_of?: string }) => r.action === rule.action && (requester === undefined || r.on_behalf_of === requester);
  const ran = log.filter((r) => r?.kind === "act" && mine(r) && (countsToday(r.outcome) || r.outcome === "error") && inside(r.started_at ?? r.ts)).length;
  return ran + open.filter(({ r }) => mine(r) && inside(r.started_at)).length;
}
