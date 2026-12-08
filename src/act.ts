// Actions (RECEIPTS.md, "Actions"): check a tool call against the mandate before it runs, and write a
// signed `act` receipt after it ran. Made for framework hooks (before_tool / after_tool). Stores hashes only.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { stetDir } from "./config";
import type { MandateLimit, MandateSummary } from "./agentcert";
import { approvalProblems, approvalShapeProblems, parseApprovers, type Approval, type ApprovalExpect, type Approver } from "./approval";
import { compareDecimal } from "./deal";
import { sha } from "./keys";
import { loadPeople } from "./people";
import { lastLine, readReceipts, writeReceipt, type Receipt } from "./receipts";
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
}

export interface MandateDoc extends MandateSummary {
  expires?: string;
  amount_actions?: string[]; // actions that tool_map maps with amount_arg (GATEWAY.md): they need an amount
}

/** Add two decimal strings exactly (no floats). */
function addDecimal(a: string, b: string): string {
  const [ai, af = ""] = a.split(".");
  const [bi, bf = ""] = b.split(".");
  const n = Math.max(af.length, bf.length);
  const x = BigInt(ai + af.padEnd(n, "0")) + BigInt(bi + bf.padEnd(n, "0"));
  const s = x.toString().padStart(n + 1, "0");
  return n ? `${s.slice(0, -n)}.${s.slice(-n)}` : s;
}

/** "250.00 USD" → { amount, currency }, else undefined. */
export function parseApproval(v: string): { amount: string; currency: string } | undefined {
  const m = /^(\d+(?:\.\d{1,8})?)\s+([A-Z]{3})$/.exec(v.trim());
  return m ? { amount: m[1]!, currency: m[2]! } : undefined;
}

/** The decision for one action (RECEIPTS.md, steps 1 to 6). `spentToday`: the sum of today's ok actions. */
export function decide(m: MandateDoc, a: ActInput, on = today(), spentToday = "0"): { decision: Decision; why: string } {
  if (m.expires && m.expires < on) return { decision: "deny", why: `the mandate expired on ${m.expires}` };
  if (!m.actions.includes(a.action)) return { decision: "deny", why: `${a.action} is not in the mandate's actions (${m.actions.join(", ")})` };
  if (a.amount !== undefined && !AMOUNT_RE.test(a.amount)) return { decision: "deny", why: `amount "${a.amount}" is not a decimal like 480.00` };
  if (a.currency !== undefined && !CURRENCY_RE.test(a.currency)) return { decision: "deny", why: `currency "${a.currency}" is not an ISO 4217 code` };
  // A money action (tool_map gives it amount_arg) without an amount would skip human_approval_over (review F-4).
  if (a.amount === undefined && m.amount_actions?.includes(a.action)) return { decision: "deny", why: `${a.action} moves money (tool_map names its amount): pass --amount and --currency` };
  const lim: MandateLimit | undefined = m.limits?.find((l) => l.action === a.action);
  if (lim) {
    if (a.amount === undefined || a.currency === undefined) return { decision: "deny", why: `${a.action} has a limit: pass --amount and --currency` };
    if (a.currency !== lim.currency) return { decision: "deny", why: `the limit for ${a.action} is in ${lim.currency}, not ${a.currency}` };
    if (lim.max_per_action && compareDecimal(a.amount, lim.max_per_action) > 0) return { decision: "deny", why: `${a.amount} ${a.currency} is over the limit of ${lim.max_per_action} per ${a.action}` };
    if (lim.max_per_day) {
      const total = addDecimal(spentToday, a.amount);
      if (compareDecimal(total, lim.max_per_day) > 0) return { decision: "deny", why: `${total} ${a.currency} today would be over the daily limit of ${lim.max_per_day}` };
    }
  }
  // human_approval_over (review G-005): when it cannot be compared, a person decides; when it does not parse, deny.
  if (m.human_approval_over !== undefined) {
    const h = parseApproval(m.human_approval_over);
    if (!h) return { decision: "deny", why: `human_approval_over "${m.human_approval_over}" is not "<amount> <currency>" like "250.00 USD"` };
    if (a.amount !== undefined) {
      if (!a.currency) return { decision: "ask", why: `${a.amount} has no currency, so it cannot be compared with ${m.human_approval_over}: a person must approve` };
      if (a.currency !== h.currency) return { decision: "ask", why: `human approval is set in ${h.currency}, the amount is in ${a.currency}: a person must approve` };
      if (compareDecimal(a.amount, h.amount) > 0) return { decision: "ask", why: `${a.amount} ${a.currency} is over ${m.human_approval_over}: a person must approve` };
    }
  }
  return { decision: "allow", why: "inside the mandate" };
}

/** The local mandate: --mandate <file>, else STET_MANDATE when it is a local stet-mandate v1 file. */
export function loadMandate(file?: string): { doc: MandateDoc; path: string } {
  const path = file ?? process.env.STET_MANDATE?.trim();
  if (!path) throw new Error("no mandate: pass --mandate <file> or set STET_MANDATE");
  const abs = resolve(path);
  if (!existsSync(abs)) throw new Error(`no such mandate file: ${path}`);
  const d = JSON.parse(readFileSync(abs, "utf8")) as Record<string, unknown>;
  if (d.type !== "stet-mandate" || d.v !== 1 || !Array.isArray(d.actions)) throw new Error(`${path} is not a stet-mandate v1`);
  return {
    path,
    doc: {
      actions: (d.actions as unknown[]).filter((x): x is string => typeof x === "string"),
      limits: Array.isArray(d.limits) ? (d.limits as MandateLimit[]) : undefined,
      human_approval_over: typeof d.human_approval_over === "string" ? d.human_approval_over : undefined,
      approvers: parseApprovers(d.approvers, path),
      expires: typeof d.expires === "string" ? d.expires : undefined,
      amount_actions: amountActions(d.tool_map),
    },
  };
}

/** Actions that the mandate's tool_map maps with amount_arg. The gateway checks tool_map in full. */
function amountActions(v: unknown): string[] | undefined {
  if (!v || typeof v !== "object" || Array.isArray(v)) return undefined;
  const out = Object.values(v as Record<string, unknown>).flatMap((e) => {
    const x = e as { action?: unknown; amount_arg?: unknown } | null;
    return x && typeof x.action === "string" && typeof x.amount_arg === "string" ? [x.action] : [];
  });
  return out.length ? [...new Set(out)] : undefined;
}

/**
 * Outcomes that count toward a daily limit: ok, and unknown (since 0.13: may have run). A clean error answer
 * (error) does not count, as before 0.13; blocked never ran.
 */
export const countsToday = (outcome: unknown) => outcome === "ok" || outcome === "unknown";

/** Sum of today's `act` receipts with outcome ok or unknown for this action and currency. */
export function spentToday(root: string, action: string, currency: string | undefined, on = today()): string {
  let total = "0";
  for (const { receipt: r } of readReceipts(root)) {
    if (r.kind !== "act" || r.action !== action || !countsToday(r.outcome) || !r.amount || r.currency !== currency) continue;
    if (typeof r.ts !== "string" || r.ts.slice(0, 10) !== on) continue;
    total = addDecimal(total, r.amount);
  }
  return total;
}

export function checkAction(root: string, a: ActInput, mandateFile?: string): { decision: Decision; why: string; mandate: string; spent_today?: string } {
  const { doc, path } = loadMandate(mandateFile);
  const spent = a.amount !== undefined ? spentToday(root, a.action, a.currency) : "0";
  return { ...decide(doc, a, today(), spent), mandate: path, ...(a.amount !== undefined ? { spent_today: spent } : {}) };
}

export interface RecordInput extends ActInput {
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
  const p = approvalProblems(approval, exp, list.approvers).map((x) => (/not in the mandate's approvers|not listed for/.test(x) ? `${x} (approvers from ${list.from})` : x));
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

/** Thrown after the receipt was written when the approval did not count (verify will report it). */
export class ApprovalNotCounted extends Error {
  constructor(public receipt: Receipt, public problems: string[]) {
    super(`receipt ${receipt.id} written, but the approval does not count: ${problems.join("; ")}`);
  }
}

export function recordAction(root: string, i: RecordInput): Receipt {
  if (!i.action) throw new Error("--action is required");
  if (!OUTCOMES.includes(i.outcome)) throw new Error(`--outcome must be one of ${OUTCOMES.join(", ")}`);
  if (!DECISIONS.includes(i.decision)) throw new Error(`--decision must be one of ${DECISIONS.join(", ")}`);
  if (i.amount !== undefined && !AMOUNT_RE.test(i.amount)) throw new Error("--amount must be a decimal like 480.00");
  if (i.currency !== undefined && !CURRENCY_RE.test(i.currency)) throw new Error("--currency must be an ISO 4217 code like USD");
  if ((i.amount === undefined) !== (i.currency === undefined)) throw new Error("--amount and --currency go together");
  for (const [k, v] of [["--args-sha256", i.argsSha256], ["--result-sha256", i.resultSha256]] as const) if (v !== undefined && !/^[0-9a-f]{64}$/.test(v)) throw new Error(`${k} must be a sha256 hex digest`);
  if (i.approvedBy !== undefined && !/^person:.+/.test(i.approvedBy)) throw new Error("--approved-by must be person:<email>");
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
  // The call ran (or was blocked): its receipt is always written. An approval that does not hold is kept as
  // evidence but does not count: approved_by stays empty, so verify reports the call as unapproved.
  let approval: Approval | undefined;
  let problems: string[] = [];
  if (i.approval !== undefined) {
    problems = checkApproval(root, i.approval, { agent: i.agent, action: i.action, amount: i.amount, currency: i.currency, args_sha256, at: i.startedAt ?? new Date(now).toISOString() }, i.mandateFile);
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
    ...(i.mandate ? { mandate: i.mandate.ref, mandate_sha256: i.mandate.sha256 } : {}),
  }, i.signer);
  if (i.approval !== undefined && !counted) throw new ApprovalNotCounted(receipt, problems.length ? problems : ["not a valid stet-approval"]);
  return receipt;
}

/**
 * Problems of `act` receipts against a certificate's mandate summary (used by stet agent verify, review G-006).
 * Checks each receipt that ran (outcome ok or error), and the daily sum per action and UTC day.
 */
/** A call (started_at to ts) may run at most 24 h (since 0.13). */
export const MAX_CALL_MS = 24 * 3600 * 1000;

export function actProblemsAll(m: MandateSummary | undefined, receipts: Receipt[], warnings: string[] = []): { id: string; problem: string; detail?: string }[] {
  const out: { id: string; problem: string; detail?: string }[] = [];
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
    // A signed approval: it must match this receipt, be signed by a listed approver, and be used once.
    let approved = false;
    if (r.approval !== undefined) {
      const at = typeof r.started_at === "string" && ISO_UTC.test(r.started_at) && Date.parse(r.started_at) <= t ? r.started_at : r.ts;
      const p = approvalProblems(r.approval, { agent: r.agent, action: r.action, amount: r.amount, currency: r.currency, args_sha256: r.args_sha256, at }, approvers);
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
    if (r.outcome === "blocked") continue; // the call did not run: evidence that the guard worked
    if (m && !m.actions.includes(r.action)) add("action_outside_mandate");
    if (r.decision === "deny") add("unapproved");
    if (r.decision === "ask") {
      if (approvers) {
        if (!approved) add("unapproved", r.approval === undefined ? "the mandate lists approvers: an ask needs a signed approval" : "the approval is not valid");
      } else if (!r.approved_by) add("unapproved");
      else if (r.approval === undefined) nameOnly++;
    }
    const okAmount = r.amount !== undefined && AMOUNT_RE.test(r.amount);
    if (hao && okAmount && r.decision === "allow" && (r.currency !== hao.currency || compareDecimal(r.amount!, hao.amount) > 0)) add("unapproved");
    const lim = m?.limits?.find((l) => l.action === r.action);
    if (!lim) continue;
    if (!okAmount || r.currency !== lim.currency) {
      add("over_limit");
      continue;
    }
    if (lim.max_per_action && compareDecimal(r.amount!, lim.max_per_action) > 0) add("over_limit");
    if (lim.max_per_day && countsToday(r.outcome) && typeof r.ts === "string") {
      const k = `${r.action}|${r.currency}|${r.ts.slice(0, 10)}`;
      const sum = addDecimal(day.get(k) ?? "0", r.amount!);
      day.set(k, sum);
      if (compareDecimal(sum, lim.max_per_day) > 0) add("over_limit");
    }
  }
  if (nameOnly) warnings.push(`approval_unsigned: ${nameOnly} receipt${nameOnly === 1 ? "" : "s"} with decision ask name${nameOnly === 1 ? "s" : ""} an approver without a signed approval (the mandate lists no approvers, so a typed name counts)`);
  if (unchecked) warnings.push(`approval_unsigned: ${unchecked} signed approval${unchecked === 1 ? " was" : "s were"} not checked against a key (the mandate lists no approvers)`);
  return out;
}
