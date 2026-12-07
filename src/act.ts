// Actions (RECEIPTS.md, "Actions"): check a tool call against the mandate before it runs, and write a
// signed `act` receipt after it ran. Made for framework hooks (before_tool / after_tool). Stores hashes only.
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { MandateLimit, MandateSummary } from "./agentcert";
import { compareDecimal } from "./deal";
import { sha } from "./keys";
import { readReceipts, writeReceipt, type Receipt } from "./receipts";
import { today } from "./spec";

export type Decision = "allow" | "ask" | "deny";
export type Outcome = "ok" | "error" | "blocked";
export const OUTCOMES: Outcome[] = ["ok", "error", "blocked"];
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

/** The decision for one action (RECEIPTS.md, steps 1 to 6). `spentToday`: the sum of today's ok actions. */
export function decide(m: MandateDoc, a: ActInput, on = today(), spentToday = "0"): { decision: Decision; why: string } {
  if (m.expires && m.expires < on) return { decision: "deny", why: `the mandate expired on ${m.expires}` };
  if (!m.actions.includes(a.action)) return { decision: "deny", why: `${a.action} is not in the mandate's actions (${m.actions.join(", ")})` };
  if (a.amount !== undefined && !AMOUNT_RE.test(a.amount)) return { decision: "deny", why: `amount "${a.amount}" is not a decimal like 480.00` };
  if (a.currency !== undefined && !CURRENCY_RE.test(a.currency)) return { decision: "deny", why: `currency "${a.currency}" is not an ISO 4217 code` };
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
  const hao = m.human_approval_over?.trim().split(/\s+/);
  if (hao && a.amount !== undefined) {
    const [limit, cur] = hao;
    if (limit && AMOUNT_RE.test(limit) && (!cur || cur === a.currency) && compareDecimal(a.amount, limit) > 0) return { decision: "ask", why: `${a.amount} ${a.currency ?? ""} is over ${m.human_approval_over}: a person must approve`.replace("  ", " ") };
    if (limit && cur && a.currency && cur !== a.currency && !lim) return { decision: "ask", why: `human approval is set in ${cur}, the amount is in ${a.currency}: a person must approve` };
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
      expires: typeof d.expires === "string" ? d.expires : undefined,
    },
  };
}

/** Sum of today's `act` receipts with outcome ok for this action and currency. */
export function spentToday(root: string, action: string, currency: string | undefined, on = today()): string {
  let total = "0";
  for (const { receipt: r } of readReceipts(root)) {
    if (r.kind !== "act" || r.action !== action || r.outcome !== "ok" || !r.amount || r.currency !== currency) continue;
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
  if (i.decision === "ask" && i.outcome === "ok" && !i.approvedBy) throw new Error("decision ask with outcome ok needs --approved-by person:<email>");
  return writeReceipt(root, {
    kind: "act",
    agent: i.agent,
    tool: i.tool ?? i.action,
    facts: [],
    action: i.action,
    amount: i.amount,
    currency: i.currency,
    args_sha256: i.args !== undefined ? sha(i.args) : i.argsSha256,
    result_sha256: i.result !== undefined ? sha(i.result) : i.resultSha256,
    outcome: i.outcome,
    decision: i.decision,
    approved_by: i.approvedBy,
  });
}

/** Problems of one `act` receipt against a certificate's mandate summary (used by stet agent verify). */
export function actProblems(m: MandateSummary | undefined, r: Receipt): string[] {
  if (r.kind !== "act") return [];
  const p: string[] = [];
  if (r.outcome === "blocked") return p; // the call did not run: evidence that the guard worked
  if (m && !m.actions.includes(r.action ?? "")) p.push("action_outside_mandate");
  const lim = m?.limits?.find((l) => l.action === r.action);
  if (lim && r.outcome === "ok") {
    if (!r.amount || r.currency !== lim.currency) p.push("over_limit");
    else if (lim.max_per_action && AMOUNT_RE.test(r.amount) && compareDecimal(r.amount, lim.max_per_action) > 0) p.push("over_limit");
  }
  if (r.outcome === "ok" && (r.decision === "deny" || (r.decision === "ask" && !r.approved_by))) p.push("unapproved");
  return p;
}
