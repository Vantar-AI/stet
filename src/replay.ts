// stet act replay (since 0.32, RECEIPTS.md "Replay"): what would a new mandate have said to the calls of this log? It uses the
// same decide and the same history.ts as the live check, and it writes nothing. What a receipt does not show (the values of
// the arguments) is never guessed: the answer is then "cannot tell".
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { argRulesHash } from "./argrules";
import { decide, sameCall, sumKeys, type ActInput, type Decision, type MandateDoc } from "./act";
import { stetDir } from "./config";
import { argsHash, mapTool, moneyArg, ruleArgs } from "./gateway";
import { historyFacts, ISO_UTC, limitFor, MAX_CALL_MS, onceName, ownKey, REPAIR, type HistoryCall } from "./history";
import { firstName, firstTimeRule, rateRules } from "./historyrules";
import { canonical, sha } from "./keys";
import { UNKNOWN_ACTION, type ToolMapEntry } from "./mandate";
import { modeFor } from "./onbehalf";
import { listProblem, type Payees } from "./payeelist";
import { tsMs, type Receipt } from "./receipts";
import { hasSumKey } from "./privacy";
import type { Reservation } from "./spend";
import { parseStrictJson } from "./strict-json";

type Args = Record<string, unknown>;
export interface ReplayedCall {
  line: number; // in the log, from 1
  id: string;
  ts: string;
  action: string;
  amount?: string;
  currency?: string;
  was: Decision;
  now?: Decision; // missing: cannot tell
  rule?: string;
  why: string;
}
export interface Replay {
  calls: number; // compared, and those that cannot be compared
  same: number;
  looser: ReplayedCall[]; // the new mandate lets more through: deny -> ask or allow, ask -> allow
  stricter: ReplayedCall[];
  cannot_tell: ReplayedCall[];
  not_compared: number; // stopped for a reason that is not the mandate (certificate, stop, drill, a log that cannot be written), or a repair of the log
}

/** Rules that say that the facts are missing, not that the mandate says no. */
const NO_FACTS = new Set(["no_amount", "no_arguments", "log_incomplete"]);
/** The codes of a stop that came from the mandate. */
const MANDATE_STOP = new Set(["mandate_deny", "approval_required", "bad_arguments", "mapped_action", "on_behalf_denied", "requester_cert_invalid", "requester_unsigned", "requester_not_allowed"]);
/** ... and the rules in them that are not about the call. */
const OTHER_STOP = new Set(["log_incomplete", "log_not_writable", "mandate_expired"]);
const RANK: Record<Decision, number> = { allow: 0, ask: 1, deny: 2 };

/** The saved arguments of calls: each .json file of a folder, by the hash that a receipt can have (the bytes, or the canonical form of the gateway). */
export function readArgsDir(dir: string): { byHash: Map<string, Args>; unread: string[] } {
  const byHash = new Map<string, Args>();
  const unread: string[] = [];
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json")).sort()) {
    try {
      if (!statSync(join(dir, f)).isFile()) throw new Error("not a file");
      const bytes = readFileSync(join(dir, f));
      const v = parseStrictJson(bytes.toString("utf8")) as unknown;
      if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error("not a JSON object");
      // `echo` and most editors put a line end after the text that was hashed.
      for (const h of [sha(bytes), sha(bytes.toString("utf8").trimEnd()), argsHash(v as Args)]) byHash.set(h, v as Args);
    } catch {
      unread.push(f);
    }
  }
  return { byHash, unread };
}

const isRepair = (r: Receipt) => typeof r.tool === "string" && r.tool.startsWith(REPAIR);

/** What a mandate reads from a call of the gateway. `unsure`: nobody can tell without the arguments; `noAmount`: then also not the amount. */
type Read = { action: string; amount?: string; currency?: string; deny?: { rule: string; why: string }; unsure?: string; noAmount?: boolean };
type Row = Receipt & { action: string };
/** A call that was judged. `ran` false: the new mandate stops it. `unsure`: nobody can tell, so the next calls are judged for each case. */
interface Done {
  line: number; // from 0
  began: number;
  ended: number;
  ran: boolean;
  unsure: boolean;
  r: Receipt; // as the new mandate would have left it; unsure: as allowed
  asked: Receipt; // the same with the approval of a person
  blank: boolean; // it ran and does not say who was paid: it can be any payment of before
}
type Held = { file: string; r: Reservation; written: number }[];
interface Answer { now?: Decision; rule?: string; why: string }
export interface ReplayOptions {
  from?: string;
  to?: string;
  args?: ReadonlyMap<string, Args>;
  toolMap?: ReadonlyMap<string, ToolMapEntry>;
  payees?: (action: string) => Payees | undefined;
  /** Mandates of before, by the sha256 of their file: a receipt names its mandate, and when that one reads the tool in the same way, the receipt shows what the new one reads. */
  before?: ReadonlyMap<string, { doc: MandateDoc; toolMap?: ReadonlyMap<string, ToolMapEntry> }>;
  /** Who signed this line (from 0). Like the live check, a gateway with its own key believes only its own receipts. */
  signer?: (line: number) => string;
}

/**
 * Ask mandate `m` about each call of the log, in the order in which the calls began, with the calls before it. It supposes:
 * a person approves each call that asks, and a call that the new mandate stops is not made. A call that was stopped then
 * stays out of the history. The caller has checked the signatures of the log.
 */
export function replay(root: string, receipts: readonly Receipt[], m: MandateDoc, o: ReplayOptions = {}): Replay {
  const out: Replay = { calls: 0, same: 0, looser: [], stricter: [], cannot_tell: [], not_compared: 0 };
  const guard = m.human_approval_over !== undefined || !!m.limits?.length; // the gateway looks for money names (gateway.ts)
  // The secret of the keyed values is made when it is missing. Here nothing is written: then a folder for this run has it.
  const keyRoot = hasSumKey(root) || !o.args?.size ? root : mkdtempSync(join(tmpdir(), "stet-replay-"));
  if (keyRoot !== root) mkdirSync(join(stetDir(keyRoot), "keys"), { recursive: true });
  try {
    let last = 0;
    const calls = receipts.flatMap((r, line) => {
      if (r?.kind !== "act") return [];
      const ended = Number.isNaN(tsMs(r.ts)) ? last : (last = tsMs(r.ts));
      const start = typeof r.started_at === "string" && ISO_UTC.test(r.started_at) ? Date.parse(r.started_at) : NaN;
      return [{ r, line, ended, began: start <= ended ? start : ended }];
    });
    // Two calls of one moment: the line says which one was first.
    calls.sort((a, b) => a.began - b.began || a.line - b.line);
    // Sums and windows need three days at most, and only calls of the same action. Who was paid needs the whole log, but only the calls with an equal value.
    const byAction = new Map<string, { all: Done[]; old: number; blank?: number }>();
    const anyAction: Done[] = []; // an action that nobody knows, and the repairs of the log
    const byKey = new Map<string, Done[]>();
    const rows: { line: number; row?: ReplayedCall; was: Decision }[] = [];
    for (const { r, line, began, ended } of calls) {
      const read = readCall(r);
      const action = read?.action ?? (typeof r.action === "string" ? r.action : UNKNOWN_ACTION);
      const a = read && read.deny === undefined ? argsOf(r) : undefined;
      // With the arguments: the keys that the new mandate writes, and none of the old one.
      const keys = a && "args" in a ? sumKeys(keyRoot, [m], { action, currency: read!.currency, args: a.args }) : r.sum_keys;
      const as: Receipt = { ...r, action, sum_keys: keys };
      if (!keys) delete as.sum_keys;
      if (read?.unsure !== undefined && keys === r.sum_keys) delete as.sum_keys; // the new mandate can take the values from other arguments
      if (read) for (const k of ["amount", "currency"] as const) {
        if (read[k] === undefined || read.noAmount) delete as[k];
        else as[k] = read[k];
      }
      const named = [...Object.entries(keys ?? {}).map((x) => JSON.stringify([action, ...x])), ...(r.args_sha256 !== undefined ? [JSON.stringify([action, r.args_sha256])] : [])];
      const same = byAction.get(action) ?? { all: [], old: 0 };
      byAction.set(action, same);
      let verdict: Answer | undefined;
      if (read) {
        while (same.old < same.all.length && same.all[same.old]!.began < began - 4 * MAX_CALL_MS) same.old++;
        const near = same.all.slice(same.old);
        const needsAll = firstTimeRule(m.history, action) !== undefined || m.limits?.some((l) => l.action === action && l.once_by);
        const far = needsAll && same.old ? [...new Set(named.flatMap((k) => byKey.get(k)?.filter((x) => x.began < began - 4 * MAX_CALL_MS) ?? []))] : [];
        const odd = anyAction.filter((x) => x.r.action !== action && x.began >= began - 4 * MAX_CALL_MS);
        const past = far.length || odd.length ? [...far, ...odd, ...near] : near;
        verdict = judge(as as Row, r, line, began, read, a, past, same.blank);
      }
      const ranThen = r.outcome !== "blocked";
      const now = verdict?.now;
      const allowed: Receipt = now === "allow" || (verdict && now === undefined) ? { ...as, decision: "allow" } : now === "deny" ? { ...as, outcome: "blocked" } : as;
      const asked: Receipt = { ...as, decision: "ask", approved_by: r.approved_by ?? "person:replay", approval: r.approval ?? ({ args_sha256: r.args_sha256 ?? "", approved_at: new Date(began).toISOString() } as unknown as Receipt["approval"]) };
      const done: Done = { line, began, ended, ran: ranThen && now !== "deny", unsure: ranThen && verdict !== undefined && now === undefined, r: now === "ask" && ranThen ? asked : allowed, asked, blank: false };
      const first = firstTimeRule(m.history, action);
      // Without the currency it can be a payment under each limit of the action.
      const lims = m.limits?.filter((l) => l.action === action && (as.currency === undefined || l.currency === as.currency)) ?? [];
      done.blank = done.ran && [...(first ? [firstName(first.first_time_by)] : []), ...lims.flatMap((l) => [...(l.once_by ? [onceName(l.once_by)] : []), ...(l.approval_sum_by ?? [])])].some((n) => ownKey(done.r.sum_keys, n) === undefined);
      if (done.blank) same.blank = line;
      same.all.push(done);
      if (action === UNKNOWN_ACTION || isRepair(r)) anyAction.push(done);
      if (done.ran) for (const k of named) {
        const of = byKey.get(k);
        if (of) of.push(done);
        else byKey.set(k, [done]);
      }
      const day = String(r.ts).slice(0, 10);
      if ((o.from !== undefined && day < o.from) || (o.to !== undefined && day > o.to)) continue;
      const was = r.decision as Decision;
      rows.push({ line, was, ...(verdict ? { row: { line: line + 1, id: r.id, ts: r.ts, action, ...(as.amount !== undefined ? { amount: as.amount, currency: as.currency } : {}), was, ...verdict } } : {}) });
    }
    for (const { row, was } of rows.sort((a, b) => a.line - b.line)) {
      if (!row) {
        out.not_compared++;
        continue;
      }
      out.calls++;
      if (row.now === undefined) out.cannot_tell.push(row);
      else if (row.now === was) out.same++;
      else (RANK[row.now] < RANK[was] ? out.looser : out.stricter).push(row);
    }
    return out;
  } finally {
    if (keyRoot !== root) rmSync(keyRoot, { recursive: true, force: true });
  }

  function saved(r: Receipt): Args | undefined {
    return typeof r.args_sha256 === "string" ? o.args?.get(r.args_sha256) : undefined;
  }
  /** The arguments as the rules name them, or why the gateway refuses them. */
  function argsOf(r: Receipt): { args: Args; allowed: string[] } | { why: string } | undefined {
    const raw = saved(r);
    if (!raw) return undefined;
    if (r.checked_by !== "gateway" || typeof r.tool !== "string") return { args: raw, allowed: [] }; // stet act check does not read the tool_map
    const a = ruleArgs(o.toolMap?.get(r.tool), raw);
    return "why" in a ? a : { args: a.args, allowed: [...a.allowed] };
  }

  /** What the new mandate reads from the call: action, amount, currency. Undefined: the mandate did not decide this one, or nobody can read it. */
  function readCall(r: Receipt): Read | undefined {
    const ran = r.outcome !== "blocked";
    const byMandate = ran || ((r.reason_code === undefined || MANDATE_STOP.has(r.reason_code)) && !OTHER_STOP.has(r.reason_rule ?? ""));
    if (!byMandate || r.drill !== undefined || typeof r.action !== "string" || r.action === UNKNOWN_ACTION || Number.isNaN(tsMs(r.ts)) || isRepair(r) || !(String(r.decision) in RANK)) return undefined;
    // stet act check and a hook name the action and the amount themselves. Only the gateway reads them through the tool_map.
    if (r.checked_by !== "gateway" || typeof r.tool !== "string") return { action: r.action, amount: r.amount, currency: r.currency };
    const e = o.toolMap?.get(r.tool);
    const raw = saved(r);
    const help = "save the arguments as files and give --args-dir, or give the mandate of that time with --against";
    if (raw) {
      const x = mapTool(o.toolMap as Map<string, ToolMapEntry> | undefined, r.tool, raw);
      if (!x.ok) return { action: x.action, deny: { rule: x.reason, why: x.why } };
      const money = !e && guard ? moneyArg(raw) : undefined;
      if (money !== undefined) return { action: x.action, deny: { rule: "unmapped_money", why: money === "" ? `the arguments of ${r.tool} are too deep or too large to check for money names` : `argument ${JSON.stringify(money)} looks like money, but ${r.tool} is not in the mandate's tool_map` } };
      return { action: x.action, amount: x.amount, currency: x.currency };
    }
    if (!e && o.toolMap && [...o.toolMap.values()].some((x) => x.action === r.tool)) return { action: r.tool, deny: { rule: "mapped_action", why: `the action ${r.tool} is reached only through the tools in the mandate's tool_map` } };
    const action = e?.action ?? r.tool;
    if (r.reason_code === "bad_arguments" || r.reason_code === "mapped_action") return { action, noAmount: true, unsure: `it was stopped because of its arguments, and the log does not have them: ${help}` };
    const then = typeof r.mandate_sha256 === "string" ? o.before?.get(r.mandate_sha256) : undefined;
    const readSame = then !== undefined && canonical(then.toolMap?.get(r.tool) ?? null) === canonical(e ?? null);
    // The entry also says which arguments the rules see, and under which name. The gateway looks at the names only for a mandate
    // with such a rule, and refuses a call that has the name of a rule and its own name.
    const seen = (doc: MandateDoc) => !!doc.arg_rules?.has(action) || firstTimeRule(doc.history, action) !== undefined || !!doc.limits?.some((l) => l.action === action && (l.approval_sum_by || l.once_by));
    if (seen(m) && !(readSame && (!e?.arg_names || seen(then.doc)))) return { action, noAmount: e?.amount_arg !== undefined, unsure: `the mandate has rules for the arguments of ${action}, and the log does not show what they see: ${help}` };
    if (e) {
      if (readSame) return { action, amount: r.amount, currency: r.currency };
      if (!e.amount_arg && !e.strict_args && !e.arg_names) return { action };
      return { action, noAmount: e.amount_arg !== undefined, unsure: `the mandate reads the arguments of ${r.tool} (tool_map), and the log does not have them: ${help}` };
    }
    const looked = readSame && (then.doc.human_approval_over !== undefined || !!then.doc.limits?.length);
    return guard && !looked ? { action, unsure: `${r.tool} is not in the tool_map, and the log does not show if an argument looks like money: ${help}` } : { action };
  }

  function held(x: Done, r: Receipt): Held[number] {
    return { file: `line ${x.line + 1}`, written: x.began, r: { v: 1, type: "stet-reservation", agent: r.agent, action: r.action!, ...(r.amount !== undefined && r.currency !== undefined ? { amount: r.amount, currency: r.currency } : {}), ...(r.on_behalf_of !== undefined ? { on_behalf_of: r.on_behalf_of } : {}), started_at: new Date(x.began).toISOString(), by: "gateway", ...(r.args_sha256 !== undefined ? { args_sha256: r.args_sha256 } : {}), ...(r.sum_keys ? { sum_keys: r.sum_keys } : {}), ...(r.decision === "ask" ? { approved: true as const } : {}) } };
  }

  /** Live, a call that still runs is known to the next one only by its reservation (reserveSpend in act.ts). */
  function reserved(r: Receipt): boolean {
    const lim = r.amount === undefined || /^[0.]+$/.test(r.amount) ? undefined : limitFor(m, r.action!, r.currency);
    return !!(lim?.max_per_day || lim?.approval_sum_by || lim?.once_by) || rateRules(m.history, r.action!).length > 0;
  }

  function judge(as: Row, r: Receipt, line: number, t: number, read: Read, a: ReturnType<typeof argsOf>, before: Done[], blank?: number): Answer {
    const action = as.action;
    const obo = typeof r.on_behalf_of === "string" ? r.on_behalf_of : undefined;
    if (r.reason_code === "on_behalf_denied" && obo === undefined) return { why: "the call named another agent in a way that nobody could read", rule: "on_behalf" };
    if (read.deny) return { now: "deny", ...read.deny };
    const mode = obo === undefined ? undefined : m.on_behalf === undefined ? "deny" : modeFor({ on_behalf: m.on_behalf, on_behalf_actions: m.on_behalf_actions }, action);
    if (mode === "deny") return { now: "deny", rule: "on_behalf_denied", why: `the mandate does not allow ${action} for another agent` };
    const both = mode === "both" || mode === "signed_only";
    if (mode !== undefined && (m.on_behalf_requires_signature || mode === "signed_only") && r.on_behalf_request === undefined) return { now: "deny", rule: "requester_unsigned", why: `the mandate needs a request that ${obo} signed` };
    if (read.unsure !== undefined) return { why: read.unsure, rule: "tool_map" };

    // The calls of before: with a receipt when this one began, or still open. A call that nobody can judge is left out, allowed, or approved.
    const began = new Date(t).toISOString();
    const day = began.slice(0, 10);
    const unsure = before.filter((x) => x.ran && x.unsure);
    const call: HistoryCall = { action, amount: as.amount, currency: as.currency, sum_keys: as.sum_keys, args_sha256: r.args_sha256, started_at: began };
    const me = o.signer?.(line);
    /** Is the same call still open? An ok closes it, so the worst case is that an unsure ok was stopped, and the best one that it ran. One that still runs keeps it open. */
    const openCall = (worst: boolean) => {
      const same = before.filter((x) => x.r.args_sha256 === r.args_sha256 && (!x.unsure || (x.ended > t ? worst : (x.r.outcome === "ok") !== worst)));
      return sameCall(same.filter((x) => x.ended <= t).sort((p, q) => p.line - q.line).map((x) => x.r), { open: same.filter((x) => x.ended > t && x.ran && reserved(x.r)).map((x) => held(x, x.r)) }, { action, amount: as.amount, args_sha256: r.args_sha256 }, t);
    };
    // An open call whose amount nobody can read is in no sum. Live, its amount is reserved.
    const dark = before.find((x) => x.unsure && x.ran && x.ended > t && t - x.began < MAX_CALL_MS && x.r.action === action && x.r.amount === undefined && m.limits?.some((l) => l.action === action && (l.max_per_day || l.approval_sum_by || l.once_by)));
    if (dark) return { why: `line ${dark.line + 1} still ran then, and the log does not say its amount`, rule: "earlier_call" };
    const look = (kind: "named" | "out" | "allowed" | "asked") => {
      const past: { line: number; r: Receipt; by: number }[] = [];
      const open: Held = [];
      for (const x of before) {
        if ((x.unsure && (kind === "out" || kind === "named")) || (x.blank && kind === "named")) continue;
        const v = x.unsure && kind === "asked" ? x.asked : x.r;
        if (x.ended <= t) past.push({ line: x.line, r: v, by: x.line });
        else if (x.ran && t - x.began < MAX_CALL_MS && reserved(v)) open.push(held(x, v));
      }
      for (let k = 1; k < past.length; k++)
        if (past[k]!.line < past[k - 1]!.line) {
          past.sort((p, q) => p.line - q.line);
          break;
        }
      const log = past.map((x) => x.r);
      const by = o.signer && new Map(past.map((x) => [x.r, x.by]));
      const f = historyFacts({ receipts: log, day, now: t, open: { open }, ended: { open }, approved: (x) => !by || o.signer!(by.get(x)!) === me }, m, call);
      return { f };
    };
    const allowed = look("allowed");
    const [left, asked] = unsure.length ? [look("out"), look("asked")] : [allowed, allowed];
    for (const { f } of [left, allowed]) if (f.uncounted || f.unread !== undefined) return { why: f.unread ?? `the receipt ${f.uncounted!.r.id} of that day does not say its amount`, rule: "log_incomplete" };

    // Argument rules: with the saved arguments as live. Without them only when the receipt was checked with the same rules.
    let doc = m;
    const fail: { strict?: Answer; loose?: Answer } = {};
    let listed = false;
    const rules = m.arg_rules?.get(action);
    const payees = o.payees?.(action);
    if (a && "why" in a && (rules || firstTimeRule(m.history, action) || m.limits?.some((l) => l.action === action && (l.approval_sum_by || l.once_by)))) return { now: "deny", rule: "bad_arguments", why: a.why };
    const args = a && "args" in a ? a : undefined;
    if (rules && [...rules.values()].some((x) => x.certified_agent) && args) return { why: `a rule of ${action} needs the certificate of another agent at that time`, rule: "argument_rule" };
    if (rules && !args) {
      const checked = Array.isArray(r.args_checked) ? r.args_checked : undefined;
      if (!checked || r.args_rules_sha256 !== argRulesHash(m.arg_rules_raw?.[action])) return { why: `the log has no arguments of this call, and the mandate has rules for them: save the arguments as files and give --args-dir`, rule: "argument_rule" };
      const bad = [...rules].filter(([n, x]) => !checked.includes(n) && x.payee_list === undefined);
      if (bad.length) fail.strict = fail.loose = { now: bad.some(([, x]) => x.on_fail !== "ask") ? "deny" : "ask", rule: "argument_rule", why: `the rule for ${bad.map(([n]) => JSON.stringify(n)).join(", ")} did not pass then` };
      // A payee list of today is not the one of then, and the log does not say who the payee was.
      const lists = [...rules.values()].flatMap((x) => (x.payee_list === undefined ? [] : [x.payee_list]));
      if (lists.length) {
        const over = lists.map((n) => listProblem(n, payees)).find((x) => x !== undefined);
        fail.strict = { now: "deny", rule: over === undefined ? "payee_list" : "payee_list_invalid", why: over ?? "the payee is not on the list" };
        if (over !== undefined) fail.loose = fail.strict;
      }
      listed = !!firstTimeRule(m.history, action)?.first_time_by.every((n) => rules.get(n)?.payee_list !== undefined);
      doc = { ...m, arg_rules: new Map([...m.arg_rules!].filter(([k]) => k !== action)) };
    }
    const answer = (f: Pick<ReturnType<typeof historyFacts>, "spent" | "sums" | "once" | "known" | "calls">, again: { why: string } | undefined, failed?: Answer): { decision: Decision; why: string; rule?: string } => {
      const input: ActInput = { action, amount: as.amount, currency: as.currency, args: args?.args, allowedArgs: args?.allowed, sums: f.sums, once: f.once, known: f.known, calls: f.calls, payees };
      let d: { decision: Decision; why: string; rule?: string } = decide(doc, input, day, f.spent, obo !== undefined);
      if (failed && RANK[failed.now!] > RANK[d.decision]) d = { decision: failed.now!, why: failed.why, rule: failed.rule };
      return again && d.decision === "allow" ? { decision: "ask", why: again.why, rule: "last_result_unknown" } : d;
    };
    // Without the arguments a value can be missing that a rule needs. Then it is the worst one, and the best one.
    const first = firstTimeRule(m.history, action);
    const lim = limitFor(m, action, as.currency);
    const noSums = (lim?.approval_sum_by ?? []).filter((x) => allowed.f.sums?.[x] === undefined);
    const lacks = !args && ((first !== undefined && allowed.f.known === undefined) || (lim?.once_by !== undefined && allowed.f.once === undefined) || noSums.length > 0);
    const fill = (f: typeof allowed.f, worst: boolean): typeof allowed.f =>
      !lacks ? f : { ...f, known: f.known ?? (first ? !worst : undefined), once: f.once ?? (lim?.once_by ? (worst ? { at: began, why: "the log does not say who was paid" } : {}) : undefined), ...(noSums.length ? { sums: { ...f.sums, ...Object.fromEntries(noSums.map((x) => [x, worst ? f.spent : "0"])) } } : {}) };
    // More calls before this one make each rule stricter; only an approved payment makes one looser (a known payee). So two answers hold all cases.
    const named = blank === undefined ? left : look("named");
    const [most, least, paid] = [fill(allowed.f, true), fill({ ...left.f, once: named.f.once, sums: named.f.sums }, false), fill(asked.f, false)];
    const maybePaid = blank !== undefined && most.once !== undefined && most.once.at === undefined;
    const strict = answer({ ...most, known: most.known && left.f.known, ...(maybePaid ? { once: { at: began, why: `line ${blank! + 1} can be the same payment` } } : {}) }, openCall(true), fail.strict);
    const easy = !unsure.length && blank === undefined && !listed && !lacks && fail.strict === fail.loose ? strict : answer({ ...least, known: paid.known === undefined ? undefined : paid.known || listed || blank !== undefined }, openCall(false), fail.loose);
    const d = strict;
    for (const x of [strict, easy]) if (x.decision === "deny" && NO_FACTS.has(x.rule ?? "") && !(x.rule === "no_arguments" && args)) return { why: `the receipt does not show what the mandate asks for: ${x.why}`, rule: x.rule };
    if (strict.decision !== easy.decision || (lacks && d.decision !== "deny")) { // lacks: the call can also have no value there, and that is a deny
      if (fail.strict !== fail.loose && !lacks) return { why: "the log does not say who the payee was, and the payee list of today decides: save the arguments as files and give --args-dir", rule: "payee_list" };
      if (lacks) return { why: "the mandate has a rule about earlier calls to the same payee, and the log does not say who the payee was: save the arguments as files and give --args-dir", rule: "no_arguments" };
      return { why: `the answer depends on an earlier call that cannot be compared (line ${(unsure.at(-1)?.line ?? blank!) + 1})`, rule: "earlier_call" };
    }
    if (d.decision !== "deny" && both) return { why: `the mandate of ${obo} decides too, and it is not in this log`, rule: "on_behalf" };
    if (d.decision !== "deny" && r.on_behalf_request !== undefined && (r.reason_code === "requester_unsigned" || r.reason_code === "requester_cert_invalid")) return { why: `the signed request or the certificate of ${obo} was not good then`, rule: "on_behalf" };
    return { now: d.decision, rule: d.rule, why: d.why };
  }
}
