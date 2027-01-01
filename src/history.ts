// What the calls of before mean for the next one: sums, earlier payments, calls that still run. Everything that counts or
// compares with the past is here. This file reads no file and no clock: act.ts loads the log and the reservations, this
// file counts, decide (act.ts) decides. So the same answer comes out for another time or another mandate.
import type { ActInput, MandateDoc } from "./act";
import type { MandateLimit } from "./agentcert";
import { compareDecimal } from "./deal";
import { UNKNOWN_ACTION } from "./mandate";
import { callsInWindow, firstTimeRule, knownPayee, rateRules } from "./historyrules";
import { PLAIN_AMOUNT, type Receipt } from "./receipts";
import { openNote, sumKeysOk, type openReservations } from "./spend";

/** The calls without a receipt, as spend.ts reads them. */
type Held = ReturnType<typeof openReservations>;

export interface History {
  /** All receipts of the log, in order. */
  receipts: readonly Receipt[];
  /** The UTC day that counts, YYYY-MM-DD. */
  day: string;
  /** ms */
  now: number;
  /** The log was changed or lost lines: no sum of a gateway is compared with it, and nothing but `spent` is counted. */
  broken?: true;
  /** first_time_by: does the approval in this receipt count (act.ts)? Missing: none does. */
  approved?: (r: Receipt) => boolean;
  /** The calls that have no receipt yet. Missing: this mandate does not need them (historyNeeds). */
  open?: Held;
  /** The same for once_by: also calls of before, and those whose process is gone. */
  ended?: Held;
}

/** One call, as the limits see it. */
export type HistoryCall = Pick<ActInput, "action" | "amount" | "currency"> & { sum_keys?: Record<string, string>; args_sha256?: string; started_at?: string };

export interface Facts {
  /** Today's sum of this action and currency. */
  spent: string;
  /** approval_sum_by: today's sum per argument, of the calls with the same value. */
  sums?: Record<string, string>;
  /** once_by: the earlier call for the same thing. */
  once?: Before;
  /** Since 0.32, first_time_by: a person approved a payment to this payee before. Missing: the call does not say its payee. */
  known?: boolean;
  /** Since 0.32, max_calls: the calls in each window, by its minutes. */
  calls?: Record<string, number>;
  /** Why the sums cannot be trusted: a receipt without its amount, or a reservation that cannot be read. */
  uncounted?: { r: Receipt; line: number };
  unread?: string;
  /** The calls in the sum that have no certain result. */
  note?: string;
}

/** An earlier call for the same thing (once_by): why a person must look, and when it was. */
export type Before = { why?: string; at?: string };

/** The limit of the mandate for this action in this currency (one per action and currency, mandate.ts). */
export const limitFor = (m: Pick<MandateDoc, "limits">, action: string, currency: string | undefined): MandateLimit | undefined => m.limits?.find((l) => l.action === action && l.currency === currency);

/** Since 0.28, once_by: the name in sum_keys for these arguments together. The parser refuses a name that starts with "[". */
export const onceName = (names: string[]): string => JSON.stringify([...names].sort());
export const ownKey = (keys: unknown, name: string): string | undefined => (sumKeysOk(keys) && Object.prototype.hasOwnProperty.call(keys, name) ? keys[name] : undefined);

export const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;

/** A call (started_at to ts) may run at most 24 h (since 0.13). */
export const MAX_CALL_MS = 24 * 3600 * 1000;

/** Add two decimal strings exactly (no floats). */
export function addDecimal(a: string, b: string): string {
  const [ai, af = ""] = a.split(".");
  const [bi, bf = ""] = b.split(".");
  const n = Math.max(af.length, bf.length);
  const x = BigInt(ai + af.padEnd(n, "0")) + BigInt(bi + bf.padEnd(n, "0"));
  const s = x.toString().padStart(n + 1, "0");
  return n ? `${s.slice(0, -n)}.${s.slice(-n)}` : s;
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

export function daySum(log: readonly Receipt[], a: Pick<ActInput, "action" | "currency">, on: string, requester?: string, only?: (r: Receipt) => boolean): string {
  const amounts: string[] = [];
  for (const r of log) {
    if (r?.kind !== "act" || r.action !== a.action || !countsToday(r.outcome) || !r.amount || r.currency !== a.currency) continue;
    if (requester !== undefined && r.on_behalf_of !== requester) continue;
    if (only && !only(r)) continue;
    if (typeof r.ts !== "string" || r.ts.slice(0, 10) !== on) continue;
    // Not an amount of Stet (checkedLog): the action has no daily limit, or a person accepted the line.
    if (typeof r.amount !== "string" || !PLAIN_AMOUNT.test(r.amount)) continue;
    amounts.push(r.amount);
  }
  return sumDecimals(amounts);
}

/**
 * Since 0.28: does this receipt count in the sum of `key` for the argument `name` (approval_sum_by)? A call that a person
 * approved does not: the person saw it. In the sum of a requester it does: the person was not one of the requester's.
 * A receipt that does not say its value counts in every sum, never in none.
 */
const inSum = (name: string, key: string, requester?: string) => (r: Receipt): boolean => {
  if (r.decision !== "allow" && !(requester !== undefined && r.decision === "ask")) return false;
  const k = ownKey(r.sum_keys, name);
  return k === undefined || k === key;
};

export const namesText = (names: string[]): string => names.map((n) => JSON.stringify(n)).join(" and ");

/**
 * Since 0.28 (RECEIPTS.md, Pay once): the last call of this action with the same values of the once_by arguments that ran
 * (ok or unknown), on any day of this log and in any currency, or that has no receipt yet. {}: there is none. Undefined:
 * the call has no value there. Equal arguments are the same call too: a receipt from before the rule has no key.
 * A call of the last 24 hours that does not say its values can be the same one: a person must look.
 */
function paidBefore(log: readonly Receipt[], { open, problem, odd }: Held, now: number, names: string[], a: { action: string; currency?: string; sum_keys?: Record<string, string>; args_sha256?: string }, requester?: string): Before | undefined {
  const name = onceName(names);
  const key = ownKey(a.sum_keys, name);
  if (key === undefined) return undefined;
  const unread = (why: string) => `nobody can tell if a call with the same ${namesText(names)} is still open: ${why}`;
  if (problem !== undefined) return { at: new Date(now).toISOString(), why: unread(problem) };
  // A time that cannot be read is now: no approval from before counts.
  const time = (x: unknown) => (typeof x === "string" && ISO_UTC.test(x) && !Number.isNaN(Date.parse(x)) ? Date.parse(x) : now);
  // Only a receipt that does not say its values can be repaired, and only by one that says them (after it, as uncounted).
  const repairs = new Map<string, Receipt[]>();
  for (const r of log) if (r?.kind === "act" && typeof r.tool === "string" && r.tool.startsWith(REPAIR)) repairs.set(r.tool, [...(repairs.get(r.tool) ?? []), r]);
  const repaired = (r: Receipt) => repairs.size > 0 && ownKey(r.sum_keys, name) === undefined && !!repairs.get(`${REPAIR}${r.id}`)?.some((x) => x.id !== r.id && x.decision !== "deny" && countsToday(x.outcome) && x.action === r.action && x.on_behalf_of === r.on_behalf_of && x.amount !== undefined && ownKey(x.sum_keys, name) !== undefined && log.indexOf(x) > log.indexOf(r));
  let last: { at: number; what: string; same: boolean } | undefined;
  const look = (r: Pick<Receipt, "action" | "currency" | "amount" | "sum_keys" | "args_sha256" | "on_behalf_of">, when: () => number, what: () => string) => {
    if (r.action !== a.action || (requester !== undefined && r.on_behalf_of !== requester)) return;
    const k = (r.sum_keys as Record<string, unknown> | undefined)?.[name];
    const same = k === key || (a.args_sha256 !== undefined && r.args_sha256 === a.args_sha256);
    if (!same && k !== undefined) return;
    const at = when();
    const silent = k === undefined && (r.currency === undefined || r.currency === a.currency) && !(r.amount !== undefined && /^[0.]+$/.test(r.amount)) && now - at < MAX_CALL_MS;
    if ((same || silent) && (last === undefined || at > last.at || (at === last.at && same))) last = { at, what: what(), same };
  };
  for (const r of log) if (r?.kind === "act" && countsToday(r.outcome) && (!repaired(r) || (a.args_sha256 !== undefined && r.args_sha256 === a.args_sha256))) look(r, () => time(r.ts), () => `receipt ${/^[\w-]{1,64}$/.test(String(r.id)) ? r.id : "with an odd id"}, outcome ${r.outcome}`);
  // A reservation counts from the moment it was written: a person who approved before that did not know of it.
  for (const { r, file, written } of open) look(r, () => Math.max(time(r.started_at), written), () => `no result yet, ${file}`);
  // A file that cannot be read does not hide what the log says: both reasons, and the later time.
  const file = odd && { at: Math.min(now, odd.written), why: unread(odd.why) };
  if (last === undefined) return file ? { at: new Date(file.at).toISOString(), why: file.why } : {};
  const at = new Date(last.at).toISOString();
  const why = last.same
    ? `${a.action} with the same ${namesText(names)} was made already (${at}, ${last.what}), and the mandate allows it once (once_by). Look first if it was paid: a person must approve a second one`
    : `a ${a.action} of the last 24 hours does not say its ${namesText(names)} (${at}, ${last.what}), so this call can be the same one, and the mandate allows it once (once_by). Look first what that one paid: a person must approve this one`;
  return file ? { at: new Date(Math.max(last.at, file.at)).toISOString(), why: `${why}. Also: ${file.why}` } : { at, why };
}

/** The calls of today's sum that nobody knows the result of: a denial must name them, or it reads like a wrong sum. */
function unknownNote(log: readonly Receipt[], a: Pick<ActInput, "action" | "currency">, day: string, requester?: string): string | undefined {
  const odd = log.filter((r) => r?.outcome === "unknown" && compareDecimal(daySum([r], a, day, requester), "0") > 0);
  if (!odd.length) return undefined;
  const ids = odd.slice(0, 3).map((r) => (/^[\w-]{1,64}$/.test(String(r.id)) ? r.id : "(odd id)")).join(", ") + (odd.length > 3 ? ` and ${odd.length - 3} more` : "");
  // A gateway call has no such setting: the hint is only for receipts that a program or a hook wrote.
  const hook = odd.some((r) => r.checked_by !== "gateway") ? `. When Stet's Python hooks wrote the receipt: failed_outcome="error" does not count a tool that failed; use it only for tools that never do half of a job` : "";
  return `The sum has ${daySum(odd, a, day, requester)} ${a.currency} of ${odd.length} call${odd.length === 1 ? "" : "s"} with outcome unknown (failed or timed out, and may have worked), receipt${odd.length === 1 ? "" : "s"} ${ids}: they count until midnight UTC. For a person: look what ${odd.length === 1 ? "it" : "they"} did before the call is made again${hook}`;
}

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
  /** The public key that signs the receipts of this gateway, when it is not the key of the folder. */
  signer?: string;
  private calls = new Map<string, number[]>();
  /** Since 0.32, max_calls: this gateway lets a call go out. It stays counted, whatever its result is. */
  went(action: string, requester: string | undefined, at: number): void {
    for (const w of new Set([undefined, requester])) {
      const k = JSON.stringify([action, w]);
      const all = this.calls.get(k) ?? [];
      if (!all.length) this.calls.set(k, all);
      all.push(at);
      // In steps: to move the whole list at each call is slow with many calls.
      if (all.length > 1000 && all[500]! <= at - MAX_CALL_MS) all.splice(0, 500);
    }
  }
  wentSince(action: string, requester: string | undefined, from: number): number {
    return this.calls.get(JSON.stringify([action, requester]))?.filter((t) => t > from).length ?? 0;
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
  /** Since 0.28: the sum of the calls with one value of an argument (approval_sum_by) has a name of its own. */
  static group = (requester: string | undefined, name: string, key: string) => JSON.stringify([requester, name, key]);
  /** Count a call, for the action and for its requester. A negative amount takes it off again. `approved`: by a person, so not in this agent's own sums by argument. */
  add(on: string, a: SumKey, requester: string | undefined, amount: string, sum_keys?: Record<string, string>, approved = false): void {
    const sums = this.of(on);
    const who = [...new Set([undefined, requester])];
    const groups = Object.entries(sum_keys ?? {}).flatMap(([name, key]) => who.filter((w) => !approved || w !== undefined).map((w) => DaySums.group(w, name, key)));
    for (const k of [...who, ...groups].map((w) => this.key(a, w))) sums.set(k, addDecimal(sums.get(k) ?? "0", amount));
  }
}

/**
 * The first call of `day` that ran and whose money nobody can add up: a limited action without an amount, or an action
 * that is not known (outcome ok or unknown). Not a call that the check denied: that ran in observe mode, and an operator
 * who starts to enforce must not wait until midnight. A later receipt whose tool is `repair:<id>` with the id of this one,
 * for the same requester, repairs it, and each repairs one call only.
 */
function uncounted(receipts: readonly Receipt[], action: string, day: string, requester?: string): { r: Receipt; line: number } | undefined {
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
export const REPAIR = "repair:";

/** What the history of a call must hold: `open` and a checked log, `ended`, and if a repair must name the arguments. */
export function historyNeeds(m: Pick<MandateDoc, "limits" | "history">, a: Pick<HistoryCall, "action" | "currency">): { open: boolean; ended: boolean; args: boolean; money: boolean } {
  const { approval_sum_by: sumBy, once_by: onceBy } = limitFor(m, a.action, a.currency) ?? {};
  const first = !!firstTimeRule(m.history, a.action);
  const rates = rateRules(m.history, a.action).length > 0;
  const money = !!sumBy || !!onceBy || !!m.limits?.some((l) => l.action === a.action && l.max_per_day);
  return { open: money || first || rates, ended: !!onceBy || rates, args: !!sumBy || !!onceBy, money };
}

/** What the past says about a call with an amount. `own`: a running gateway's own sums; the larger one is used. */
export function historyFacts(h: History, m: Pick<MandateDoc, "limits" | "history">, a: HistoryCall, requester?: string, own?: DaySums): Facts {
  const { approval_sum_by: sumBy, once_by: onceBy } = limitFor(m, a.action, a.currency) ?? {};
  const logged = daySum(h.receipts, a, h.day, requester);
  const spent = own && !h.broken ? own.atLeast(h.day, a, requester, logged) : logged;
  const first = firstTimeRule(m.history, a.action);
  const rates = rateRules(m.history, a.action);
  // Without trust the call is denied. The empty sums only keep decide from a wrong reason (arguments that are missing).
  const none = { spent, sums: sumBy && Object.fromEntries(sumBy.filter((n) => ownKey(a.sum_keys, n) !== undefined).map((n) => [n, "0"])), once: onceBy && ownKey(a.sum_keys, onceName(onceBy)) !== undefined ? {} : undefined, known: first && knownPayee([], first, a, { counts: () => false, at: { began: h.now, now: h.now } }) !== undefined ? true : undefined, calls: Object.fromEntries(rates.map((r) => [r.per_minutes, 0])) };
  if (h.broken) return none;
  const needs = historyNeeds(m, a);
  if (!needs.open) return { spent };
  const odd = needs.money ? uncounted(h.receipts, a.action, h.day, requester) : undefined;
  if (odd) return { ...none, uncounted: odd };
  // A caller that forgets to load them must not get a sum that is too low.
  if (!h.open || (needs.ended && !h.ended)) return { ...none, unread: "the calls with no receipt were not read" };
  if (h.open.problem !== undefined) return { ...none, unread: h.open.problem };
  // A call is in its window, or an approval is old, at the time when the call began: so the log shows the same later. A start
  // that is later than the clock does not count.
  const began = Math.min(h.now, Date.parse(a.started_at ?? "") || h.now);
  const past: Pick<Facts, "known" | "calls"> = { known: first && knownPayee(h.receipts, first, a, { counts: h.approved ?? (() => false), requester, at: { began, now: h.now } }) };
  if (rates.length) {
    const held = h.ended!;
    if (held.problem !== undefined) return { ...none, unread: held.problem };
    if (held.odd && held.odd.written > began - Math.max(...rates.map((r) => r.per_minutes)) * 60_000) return { ...none, unread: held.odd.why };
    past.calls = Object.fromEntries(rates.map((r) => [r.per_minutes, Math.max(callsInWindow(h.receipts, held.open, r, began, requester), own?.wentSince(r.action, requester, began - r.per_minutes * 60_000) ?? 0)]));
  }
  if (!needs.money) return { spent, ...past };
  const note = unknownNote(h.receipts, a, h.day, requester);
  const open = h.open.open.filter(({ r }) => r.action === a.action && r.currency === a.currency && (requester === undefined || r.on_behalf_of === requester));
  // Since 0.28: per argument of approval_sum_by, the calls with the same value (only names that this call has a key for).
  const sums = sumBy
    ? Object.fromEntries(sumBy.flatMap((name) => {
        const key = a.sum_keys && Object.prototype.hasOwnProperty.call(a.sum_keys, name) ? a.sum_keys[name]! : undefined;
        if (key === undefined) return [];
        const inLog = daySum(h.receipts, a, h.day, requester, inSum(name, key, requester));
        const withHeld = addDecimal(inLog, sumDecimals(open.filter(({ r }) => r.amount !== undefined && (requester !== undefined || !r.approved) && (!r.sum_keys || !Object.prototype.hasOwnProperty.call(r.sum_keys, name) || r.sum_keys[name] === key)).map((x) => x.r.amount!)));
        const mine = own ? own.atLeast(h.day, a, DaySums.group(requester, name, key), inLog) : inLog;
        return [[name, compareDecimal(withHeld, mine) > 0 ? withHeld : mine] as const];
      }))
    : undefined;
  const once = onceBy && paidBefore(h.receipts, h.ended!, h.now, onceBy, a, requester);
  if (!open.length) return { spent, sums, once, note, ...past };
  const more = sumDecimals(open.map((x) => x.r.amount ?? "0"));
  // The gateway's own sum has its own open calls already: the larger one, never both.
  const withOpen = addDecimal(logged, more);
  return { spent: compareDecimal(withOpen, spent) > 0 ? withOpen : spent, sums, once, note: [note, openNote(open, more, a.currency)].filter(Boolean).join(". "), ...past };
}
