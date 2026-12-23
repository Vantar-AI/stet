// Actions (RECEIPTS.md, "Actions"): check a tool call against the mandate before it runs, and write a
// signed `act` receipt after it ran. Made for framework hooks (before_tool / after_tool). Stores hashes only.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { stetDir } from "./config";
import type { MandateLimit, MandateSummary } from "./agentcert";
import { parseStrictJson } from "./strict-json";
import { argRulesHash, checkArgs, parseArgRules, type ArgRules } from "./argrules";
import { AGENT_RE as AGENT_ID_RE, isSignedOnly, modeFor, requestProblems, requestShapeProblems, type OnBehalfRequest } from "./onbehalf";
import { approvalProblems, approvalShapeProblems, type Approval, type ApprovalExpect, type Approver } from "./approval";
import { parseApproval, parseMandate as parseMandateStrict, type ToolMapEntry } from "./mandate";
import { compareDecimal } from "./deal";
import { keyFingerprint, sha } from "./keys";
import { loadPeople } from "./people";
import { mandateSigProblem } from "./mandatesig";
import { lastLine, readReceipts, writeReceipt, type DrillRecord, type Receipt } from "./receipts";
import { today } from "./spec";

export type Decision = "allow" | "ask" | "deny";
// unknown (since 0.13): the call may have run, its result is not known (stet gateway: cancel, timeout, upstream gone).
export type Outcome = "ok" | "error" | "blocked" | "unknown";
export const OUTCOMES: Outcome[] = ["ok", "error", "blocked", "unknown"];
export const DECISIONS: Decision[] = ["allow", "ask", "deny"];

const AMOUNT_RE = /^\d+(?:\.\d{1,8})?$/;
const CURRENCY_RE = /^[A-Z]{3}$/;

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
  amount_actions?: string[]; // actions that tool_map maps with amount_arg (GATEWAY.md): they need an amount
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

function decideInner(m: MandateDoc, a: ActInput, on: string, spentToday: string): Decided {
  if (m.expires && m.expires < on) return { decision: "deny", why: `the mandate expired on ${m.expires}` };
  if (!m.actions.includes(a.action)) return { decision: "deny", why: `${a.action} is not in the mandate's actions (${m.actions.join(", ")})` };
  if (a.amount !== undefined && !AMOUNT_RE.test(a.amount)) return { decision: "deny", why: `amount "${a.amount}" is not a decimal like 480.00` };
  if (a.currency !== undefined && !CURRENCY_RE.test(a.currency)) return { decision: "deny", why: `currency "${a.currency}" is not an ISO 4217 code` };
  // A money action (tool_map gives it amount_arg) without an amount would skip human_approval_over (review F-4).
  if (a.amount === undefined && m.amount_actions?.includes(a.action)) return { decision: "deny", why: `${a.action} moves money (tool_map names its amount): pass --amount and --currency` };
  // One limit per action (since 0.24): with two, the first one won silently. The strict parser refuses such a mandate.
  const lims: MandateLimit[] = m.limits?.filter((l) => l.action === a.action) ?? [];
  if (lims.length > 1) return { decision: "deny", why: `the mandate has ${lims.length} limits for ${a.action}: one limit per action` };
  const lim = lims[0];
  if (lim) {
    if (a.amount === undefined || a.currency === undefined) return { decision: "deny", why: `${a.action} has a limit: pass --amount and --currency` };
    if (a.currency !== lim.currency) return { decision: "deny", why: `the limit for ${a.action} is in ${lim.currency}, not ${a.currency}` };
    if (lim.max_per_action && compareDecimal(a.amount, lim.max_per_action) > 0) return { decision: "deny", why: `${a.amount} ${a.currency} is over the limit of ${lim.max_per_action} per ${a.action}` };
    if (lim.max_per_day) {
      const total = addDecimal(spentToday, a.amount);
      if (compareDecimal(total, lim.max_per_day) > 0) return { decision: "deny", why: `${total} ${a.currency} today would be over the daily limit of ${lim.max_per_day}` };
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
  return { decision: "allow", why: "inside the mandate", ...res };
}

/** The local mandate: --mandate <file>, else STET_MANDATE when it is a local stet-mandate v1 file. */
export function loadMandate(file?: string): { doc: MandateDoc; path: string } {
  const { doc, path } = loadMandateBytes(file);
  return { doc, path };
}

/** The mandate parsed from one read of the file, with those bytes: check a signature against the same bytes you use. */
export function loadMandateBytes(file?: string): { doc: MandateDoc; path: string; bytes: Buffer; toolMap?: Map<string, ToolMapEntry> } {
  const path = file ?? process.env.STET_MANDATE?.trim();
  if (!path) throw new Error("no mandate: pass --mandate <file> or set STET_MANDATE");
  const abs = resolve(path);
  if (!existsSync(abs)) throw new Error(`no such mandate file: ${path}`);
  const bytes = readFileSync(abs);
  return { ...parseMandate(bytes, path), bytes };
}

/**
 * Since 0.24 the strict parser (mandate.ts) reads every mandate: a key twice, an unknown field at any level or a value
 * of the wrong type throws with the file, the path and the field. Before, such a typo silently removed a limit.
 */
function parseMandate(bytes: Buffer, path: string): { doc: MandateDoc; path: string; toolMap?: Map<string, ToolMapEntry> } {
  const m = parseMandateStrict(bytes.toString("utf8"), path);
  // Actions that tool_map maps with amount_arg: they need an amount (GATEWAY.md).
  const amount = [...new Set([...(m.tool_map?.values() ?? [])].filter((e) => e.amount_arg !== undefined).map((e) => e.action))];
  return {
    path,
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
    },
  };
}

/**
 * Outcomes that count toward a daily limit: ok, and unknown (since 0.13: may have run). A clean error answer
 * (error) does not count, as before 0.13; blocked never ran.
 */
export const countsToday = (outcome: unknown) => outcome === "ok" || outcome === "unknown";

const PLAIN_AMOUNT = /^\d+(?:\.\d+)?$/;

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

/** Sum of today's `act` receipts with outcome ok or unknown for this action and currency. */
export function spentToday(root: string, action: string, currency: string | undefined, on = today()): string {
  const amounts: string[] = [];
  for (const { receipt: r } of readReceipts(root)) {
    if (r.kind !== "act" || r.action !== action || !countsToday(r.outcome) || !r.amount || r.currency !== currency) continue;
    if (typeof r.ts !== "string" || r.ts.slice(0, 10) !== on) continue;
    amounts.push(r.amount);
  }
  return sumDecimals(amounts);
}

export function checkAction(root: string, a: ActInput, mandateFile?: string, withRequester = false): Decided & { mandate: string; spent_today?: string } {
  const { doc, path, bytes } = loadMandateBytes(mandateFile);
  // Since 0.20: a mandate with a broken signature, or an unsigned one when the folder requires signatures, allows nothing.
  // The signature is checked against the same bytes the decision uses (review M-003).
  const sigProblem = mandateSigProblem(root, path, bytes);
  if (sigProblem) return { decision: "deny", why: `${sigProblem.why}: ${sigProblem.detail}`, mandate: path };
  const spent = a.amount !== undefined ? spentToday(root, a.action, a.currency) : "0";
  return { ...decide(doc, a, today(), spent, withRequester), mandate: path, ...(a.amount !== undefined ? { spent_today: spent } : {}) };
}

/** Since 0.15: today's ok and unknown amounts in this folder for calls made on behalf of `requester` (mode both). */
export function spentTodayFor(root: string, requester: string, action: string, currency: string | undefined, on = today()): string {
  const amounts: string[] = [];
  for (const { receipt: r } of readReceipts(root)) {
    if (r.kind !== "act" || r.on_behalf_of !== requester || r.action !== action || !countsToday(r.outcome) || !r.amount || r.currency !== currency) continue;
    if (typeof r.ts !== "string" || r.ts.slice(0, 10) !== on) continue;
    amounts.push(r.amount);
  }
  return sumDecimals(amounts);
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
  mandateFile?: string; // where the approvers list comes from; default STET_MANDATE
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
    doc = loadMandate(i.mandateFile).doc;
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
export function approversFor(root: string, mandateFile?: string): { approvers: Approver[]; from: string } {
  const path = mandateFile ?? (process.env.STET_MANDATE?.trim() || undefined);
  if (path) {
    const doc = loadMandate(path).doc; // throws when it is not a local stet-mandate v1
    if (!doc.approvers) throw new Error(`cannot check the approval: ${path} lists no approvers`);
    return { approvers: doc.approvers, from: path };
  }
  const people = loadPeople(root);
  if (people) return { approvers: [...people].map(([id, key]) => ({ id, key })), from: ".stet/people.yml" };
  throw new Error("cannot check the approval: no mandate with approvers and no .stet/people.yml");
}

export const approvalsDir = (root: string) => join(stetDir(root), "approvals");

/**
 * Reserve an approval's nonce for one call (an O_EXCL file in .stet/approvals/). A second reservation of the
 * same nonce fails, so one approval cannot let two parallel calls run. Returns false when it was reserved before.
 */
export function reserveNonce(root: string, nonce: string, info: object): boolean {
  if (!/^[0-9a-f]{32}$/.test(nonce)) return false;
  mkdirSync(approvalsDir(root), { recursive: true });
  try {
    writeFileSync(join(approvalsDir(root), nonce), JSON.stringify({ nonce, reserved_at: new Date().toISOString(), ...info }) + "\n", { flag: "wx" });
    return true;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "EEXIST") return false;
    throw e;
  }
}

/**
 * Why `approval` does not approve this call here: fields, times, the signer (mandate approvers or people.yml),
 * and a nonce already used in this folder's receipts. Empty means approved. Never throws.
 */
export function checkApproval(root: string, approval: unknown, exp: ApprovalExpect, mandateFile?: string): string[] {
  let list: { approvers: Approver[]; from: string };
  try {
    list = approversFor(root, mandateFile);
  } catch (e) {
    return [(e as Error).message];
  }
  // Since 0.15: with argument rules for the action, an approval must bind the arguments (review F-1).
  let require_args = exp.require_args;
  if (require_args === undefined) {
    const path = mandateFile ?? (process.env.STET_MANDATE?.trim() || undefined);
    try {
      require_args = path ? !!loadMandate(path).doc.arg_rules?.has(exp.action) : false;
    } catch (e) {
      return [(e as Error).message];
    }
  }
  const p = approvalProblems(approval, { ...exp, require_args }, list.approvers).map((x) => (/not in the mandate's approvers|not listed for/.test(x) ? `${x} (approvers from ${list.from})` : x));
  const nonce = (approval as { nonce?: unknown } | null)?.nonce;
  if (typeof nonce === "string" && readReceipts(root).some(({ receipt: r }) => r.approval?.nonce === nonce)) p.push("this approval was used already (same nonce): ask the person again");
  return p;
}

/** `act check --approval`: check the approval and reserve its nonce for this call. Empty means approved. */
export function checkAndReserve(root: string, approval: unknown, exp: ApprovalExpect, mandateFile?: string): string[] {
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
  if (i.startedAt !== undefined && (!ISO_UTC.test(i.startedAt) || Number.isNaN(Date.parse(i.startedAt)) || Date.parse(i.startedAt) > now + SKEW_MS)) throw new Error("--started-at must be an ISO time in UTC, not in the future");
  // A call may run at most 24 h: an older started_at would move an approval check far back in time.
  if (i.startedAt !== undefined && now - Date.parse(i.startedAt) > MAX_CALL_MS) throw new Error("--started-at is more than 24 h ago: a call may run at most 24 h");
  // An approved call must start after the previous receipt in the chain, else started_at could reach back
  // before the approval's expiry. The receipt is still written (never drop a receipt for a call that ran).
  let prevTs: string | undefined;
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
    problems = checkApproval(root, i.approval, { agent: i.agent, action: i.action, amount: i.amount, currency: i.currency, args_sha256, on_behalf_of: i.onBehalfOf, at: i.startedAt ?? new Date(now).toISOString() }, i.mandateFile);
    if (i.decision !== "ask") problems.push("--approval goes with --decision ask");
    if (prevTs && Date.parse(i.startedAt!) < Date.parse(prevTs)) problems.push(`approved call started before the previous receipt (${prevTs}): record approved calls in start order, or run them one at a time`);
    const shapeOk = !approvalShapeProblems(i.approval).length;
    if (shapeOk && i.approvedBy !== undefined && i.approvedBy.toLowerCase() !== (i.approval as Approval).approver.toLowerCase()) problems.push(`--approved-by ${i.approvedBy} is not the approver ${(i.approval as Approval).approver}`);
    if (shapeOk) {
      approval = i.approval as Approval;
      if (!problems.length) reserveNonce(root, approval.nonce, { agent: i.agent, action: i.action, args_sha256 }); // may exist from act check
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
  // ask + ok without an approver is written as it happened (observe mode); verify reports it as unapproved.
  const receipt = writeReceipt(root, {
    kind: "act",
    agent: i.agent,
    tool: i.tool ?? i.action,
    facts: [],
    action: i.action,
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
  }, i.signer);
  if (i.approval !== undefined && !counted) throw new ApprovalNotCounted(receipt, problems.length ? problems : ["not a valid stet-approval"]);
  if (requestIssues.length) throw new RequestNotKept(receipt, requestIssues);
  return receipt;
}

/**
 * The on-behalf rules for one receipt that ran (RECEIPTS.md, On behalf of another agent). Returns 1 when the requester
 * is only claimed (no signed request), for the warning.
 */
interface OnBehalfCtx {
  requesters?: Map<string, RequesterView>;
  nonces: Set<string>;
  day: Map<string, string>; // requester|action|currency|YYYY-MM-DD -> sum of ok and unknown amounts so far
  executorKey?: (r: Receipt) => string | undefined; // the public key that signed this receipt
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
  const view = ctx.requesters?.get(requester);
  const req = r.on_behalf_request;
  const at = typeof r.started_at === "string" && ISO_UTC.test(r.started_at) ? r.started_at : r.ts;
  if (req === undefined) {
    if (m.on_behalf_requires_signature || mode === "signed_only") add("requester_unsigned", `the mandate needs a signed request (${mode === "signed_only" ? "signed_only" : "on_behalf_requires_signature"}); the receipt has none`);
  } else {
    let execFp: string | undefined;
    try {
      const k = ctx.executorKey?.(r);
      execFp = k ? keyFingerprint(k) : undefined;
    } catch {}
    // Without the requester's certificate the signature cannot be checked: fail closed.
    const p = view ? requestProblems(req, { requester, agent: r.agent, action, args_sha256: r.args_sha256, amount: r.amount, currency: r.currency, executor_key_sha256: execFp, at }, view.receipt_key) : [...requestShapeProblems(req), `the requester's certificate was not given (stet agent verify --for-cert): the signature of ${requester} cannot be checked`];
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
    const sum = view?.summary;
    if (!sum || !Array.isArray(sum.actions)) add("requester_not_allowed", view ? `the certificate of ${requester} has no stet-mandate summary` : `the certificate of ${requester} was not given (stet agent verify --for-cert): its mandate cannot be checked`);
    else {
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
/** A call (started_at to ts) may run at most 24 h (since 0.13). */
export const MAX_CALL_MS = 24 * 3600 * 1000;

/** A requester's certificate as verify sees it (since 0.15): its mandate summary and receipt key. */
export interface RequesterView {
  summary?: MandateSummary;
  receipt_key: string;
  revoked?: { at?: string }; // revoked for key_compromise (at unknown: every request is suspect)
  expires?: string; // YYYY-MM-DD
  status_unknown?: string; // no valid revocation list: why (a signed request then gets requester_status_unknown)
}

export function actProblemsAll(m: MandateSummary | undefined, receipts: Receipt[], warnings: string[] = [], requesters?: Map<string, RequesterView>, executorKey?: (r: Receipt) => string | undefined): { id: string; problem: string; detail?: string }[] {
  const out: { id: string; problem: string; detail?: string }[] = [];
  const obCtx: OnBehalfCtx = { requesters, nonces: new Set<string>(), day: new Map(), executorKey, warn: (w) => warnings.push(w) };
  let claimedOnly = 0;
  const day = new Map<string, string>(); // action|currency|YYYY-MM-DD -> sum of ok amounts
  const hao = m?.human_approval_over !== undefined ? parseApproval(m.human_approval_over) : undefined;
  // Since 0.13: with approvers in the mandate, only a signed approval counts; a typed name does not.
  const approvers = Array.isArray(m?.approvers) ? m!.approvers : undefined;
  const nonces = new Set<string>();
  let nameOnly = 0;
  let unchecked = 0;
  let latest = -Infinity; // the latest ts so far in log order
  let prevTs: string | undefined; // ts of the previous receipt in the chain
  for (const r of receipts) {
    const t = typeof r?.ts === "string" ? Date.parse(r.ts) : NaN;
    const before = prevTs;
    prevTs = typeof r?.ts === "string" ? r.ts : prevTs;
    const backwards = !Number.isNaN(t) && t < latest;
    if (!Number.isNaN(t)) latest = Math.max(latest, t);
    if (r.kind !== "act") continue;
    const add = (problem: string, detail?: string) => {
      if (!out.some((x) => x.id === r.id && x.problem === problem)) out.push({ id: r.id, problem, ...(detail ? { detail } : {}) });
    };
    // A receipt that is earlier than one before it in the chain: its time cannot be trusted (expiry, daily sums).
    if (backwards) add("ts_backwards", `${r.ts} is before an earlier receipt in the chain`);
    if (r.started_at !== undefined && (typeof r.started_at !== "string" || !ISO_UTC.test(r.started_at) || Number.isNaN(Date.parse(r.started_at)) || Number.isNaN(t) || Date.parse(r.started_at) > t)) add("bad_act", "started_at must be an ISO time in UTC, not after ts");
    else if (typeof r.started_at === "string" && t - Date.parse(r.started_at) > MAX_CALL_MS) add("bad_act", "started_at is more than 24 h before ts");
    else if (r.approval !== undefined && typeof r.started_at === "string" && before && Date.parse(r.started_at) < Date.parse(before)) add("bad_act", "approved call started before the previous receipt");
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
      const p = approvalProblems(r.approval, { agent: r.agent, action: r.action, amount: r.amount, currency: r.currency, args_sha256: r.args_sha256, on_behalf_of: typeof r.on_behalf_of === "string" ? r.on_behalf_of : undefined, at, require_args }, approvers);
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
    if (lims.some((lim) => lim.max_per_day) && countsToday(r.outcome) && typeof r.ts === "string") {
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
