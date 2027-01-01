// `stet report --audit`: the evidence for one period, for auditors (AUDITORS.md). Read-only, no network here:
// the CLI runs `stet agent verify` first and passes its result in. Stet gives evidence; it makes nobody compliant.
// Everything in a receipt except its signature is written by whoever holds the receipt key: the report treats
// it as a claim, checks its shape, and never lets it decide what counts as checked.
import { clean, md } from "./show";
import { addDecimal, DECISIONS, DRILL_NOTES, DRILL_TOOL, drillShapeProblem, OUTCOMES, stopReasonProblem } from "./act";
import { AGENT_ID_RE, type CertCheck } from "./agentcert";
import { historyProblems, historyText, type HistoryRule } from "./historyrules";
import { sha } from "./keys";
import { frameworkById, frameworkSection, type FrameworkSection } from "./frameworkmap";
import { verifyCanonical, verifyLines, type Receipt } from "./receipts";

const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const ISO_RE = /^(\d{4}-\d{2}-\d{2})T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
// At most 18 digits before the point: a longer amount is a bad form, never summed (no BigInt on megabyte strings).
const AMOUNT_RE = /^\d{1,18}(?:\.\d{1,8})?$/;
const KINDS = new Set(["read", "attest", "sign", "deal", "act"]);
const CURRENCY_RE = /^[A-Z]{3}$/;
const RAN = new Set(["ok", "error", "unknown"]);
const RESERVED_ID = /^(certificate|line \d+|head \d+)$/;
const APPROVAL_PROBLEMS = new Set(["approval_bad", "approval_reused", "unapproved"]);
const FUTURE_SKEW_MS = 5 * 60_000;
// Log problems that are about this report whatever the receipt's date: a back-dated or future receipt, a cut log,
// ids that make the problem list ambiguous, a receipt that cannot be placed in any period.
const ALWAYS_IN_PERIOD = new Set(["late_receipt", "ts_future", "truncated", "duplicate_id", "reserved_id", "undated", "bad_id"]);

/** A real calendar day YYYY-MM-DD (2026-02-30 is not). */
export function isDay(d: string): boolean {
  if (!DAY_RE.test(d)) return false;
  const t = Date.parse(`${d}T00:00:00Z`);
  return !Number.isNaN(t) && new Date(t).toISOString().slice(0, 10) === d;
}

/** The UTC day of an ISO time in UTC, or undefined when it is not one (or names a day that does not exist). */
function dayOf(ts: unknown): string | undefined {
  if (typeof ts !== "string") return undefined;
  const m = ISO_RE.exec(ts);
  return m && isDay(m[1]!) && !Number.isNaN(Date.parse(ts)) ? m[1] : undefined;
}

export interface Head {
  count: number;
  last_sha256: string;
  to?: string; // YYYY-MM-DD: the last day of the period of the report that printed this head
}

export interface AuditInput {
  lines: string[]; // the whole receipt log, in order
  publicPem: string; // the receipt key
  gatewayPem?: string; // stet gateway key, when act receipts may be signed by it
  from: string; // YYYY-MM-DD, UTC, inclusive
  to: string; // YYYY-MM-DD, UTC, inclusive
  source: string; // the folder or file the log came from
  folderHead?: Head; // the head stet keeps outside the folder (anchor.ts)
  folderProblem?: Omit<AuditProblem, "in_period" | "scope">; // the log lost that head (anchor.ts checkHead)
  keptHead?: Head; // a head the auditor kept from an earlier report
  gatewayKeyLeftOut?: boolean; // the folder has a gateway key, but the auditor gave only --key
  cert?: CertCheck; // `stet agent verify` with the whole log, done by the caller
  certError?: string; // the certificate check could not run
  sample?: { n: number; seed: string };
  stopped?: string; // the folder's stop state now (not a period fact)
  generated?: string; // ISO time
  drillMaxAgeDays?: number; // since 0.24: warn when the last kill-switch drill is older (default 90)
  framework?: string; // csa-agentic | nydfs-rfi-2026: add the framework map section (frameworkmap.ts)
  stopFile?: boolean; // a STOP file is in the folder now (framework map only: context, never evidence)
}

export const DEFAULT_DRILL_MAX_AGE_DAYS = 90;

/**
 * Since 0.24: the kill-switch drills in the log up to the end of the period (GATEWAY.md, Kill-switch drill).
 * A drill record is the statement of whoever holds the signing key: the report checks signature and form only.
 */
export interface DrillSummary {
  count: number; // drill receipts with a valid signature and form that hold together, dated up to as_of
  max_age_days: number;
  as_of: string; // YYYY-MM-DD: the end of the period, or the day of the report while the period runs
  last?: { id: string; ts: string; agent: string; mode: string; result: string; reasons: string[]; time_to_deny_ms?: number; signed_by: "gateway" | "agent" };
  // The last drill that tried to set and clear the stop itself (mode local_stop, no stop already active). When it
  // failed, the warning stays until a later stop test passes, whatever other drills passed in between.
  last_stop_attempt?: { id: string; ts: string; result: string; reasons: string[] };
  last_stop_test?: string; // ts of last_stop_attempt when it passed: the age counts from it
  age_days?: number;
  // Signed receipts with a drill member that do not count, and why (another tool name, a result its own probes
  // contradict, times that do not fit the receipt's time).
  not_counted?: { id: string; why: string }[];
  warning?: string;
}

type Amounts = Record<string, string>; // currency -> sum

export interface ActRow {
  index: number; // 1-based line in the log
  id: string;
  ts: string;
  started_at?: string;
  agent: string;
  action: string;
  amount?: string;
  currency?: string;
  decision?: string;
  outcome?: string;
  approver?: string;
  // the signed approval in the receipt: valid / bad (checked against the certificate's approvers) / unchecked
  approval?: "valid" | "bad" | "unchecked";
  // since 0.31: why the decision is not allow (codes of the gateway), the approvals that did not count
  // ("<approver as claimed> (<codes>)"), and what the person wrote with --reason
  reason_code?: string;
  reason_rule?: string;
  approvals_rejected?: string[];
  approval_reason?: string;
  on_behalf_of?: string;
  on_behalf_request: boolean; // a signed request is in the receipt (checked only with a certificate)
  signed_by: "gateway" | "agent" | "none"; // the key whose signature verifies, not what the receipt says
  drill?: true; // since 0.24: a probe of stet agent drill (the receipt has a drill member), not a call of the agent
  build_sha256?: string;
  line_sha256: string;
  problems: string[];
}

export interface AuditProblem {
  id: string;
  problem: string;
  detail?: string;
  scope: "log" | "receipt" | "certificate";
  in_period: boolean;
}

interface PersonApprovals {
  approver: string;
  calls: number;
  ran: number;
  valid: number; // signed approvals that verified against the certificate's approvers
  bad: number; // signed approvals that did not count
  unchecked: number; // signed approvals, not checked (no certificate with approvers)
  name_only: number;
  amounts_ran: Amounts;
}

export interface AuditReport {
  type: "stet-audit-report";
  v: 1;
  ok: boolean;
  notes: string[]; // what the ✓ does not cover: shown next to the result
  generated: string;
  period: { from: string; to: string };
  source: string;
  log: { count: number; head: Head | null; key_sha256: string; before_period: number; in_period: number; after_period: number; undated: number; after_kept_head?: number; first_in_period?: string; last_in_period?: string };
  integrity: { ok: boolean; signatures_and_chain: boolean; head_checked: "kept_head" | "folder_head" | "none"; truncated: boolean; problems: AuditProblem[] };
  certificate:
    | null
    | { checked: true; status: CertCheck["status"]; valid: boolean; label: string | null; serial?: string; level?: string; agent?: string; operator?: string; not_before?: string; expires?: string; issuer?: string; reasons: string[]; mandate_checked?: boolean; retest_due?: boolean; mandate?: { actions: string[]; limits?: unknown[]; history?: unknown[]; human_approval_over?: string; approvers?: string[]; on_behalf?: string }; warnings: string[] }
    | { checked: false; why: string };
  kinds: Record<string, number>;
  actions: { action: string; calls: number; outcomes: Record<string, number>; decisions: Record<string, number>; amounts_ran: Amounts; not_summed: number; drill_records?: number }[];
  approvals: PersonApprovals[];
  approvals_checked: boolean; // true only with a Stet certificate (not self-declared) whose mandate lists approvers
  ask_without_approver: number;
  acts: ActRow[]; // every act receipt in the period, in log order (also the --csv rows)
  denied_or_blocked: ActRow[];
  denied_but_ran: ActRow[];
  unknown_outcome: ActRow[];
  on_behalf: { requester: string; calls: number; with_request: number }[];
  builds: { build_sha256: string; receipts: number; first: string; last: string }[];
  no_build: number;
  build_errors: number;
  // gateway_drill (since 0.24, only when not 0): how many of `gateway` are drill records, which stet agent drill
  // wrote with the gateway key in its own process. No running gateway checked those.
  signed_by: { gateway: number; agent: number; none: number; gateway_drill?: number };
  problems: AuditProblem[]; // problems that count for this period (ok is false when there is one)
  problems_outside_period: number; // receipt problems before or after the period (in integrity or the certificate check)
  sample: null | { requested: number; n: number; seed: string; seed_random: boolean; population: number; method: string; rows: ActRow[] };
  stopped_now?: string;
  kill_switch_drill: DrillSummary;
  framework?: FrameworkSection; // only with --framework: each outside requirement and the evidence this period holds
  limits: string[];
}

export const AUDIT_LIMITS = [
  "The report shows what the receipt log holds. A call that went around the agent's hooks or stet gateway has no receipt: reconcile the calls with the books (ERP, bank) for the same period.",
  "A receipt signed by the agent's own key is the agent's own statement. Only a receipt whose signature verifies with the gateway key was checked outside the agent.",
  "Without --cert, the mandate, limits, approvals and builds are not checked: the report only counts what the receipts say.",
  "Without --head (a head you kept) or the folder's own head, lines deleted at the end of the log cannot be found. Without --head, a receipt written later with a time inside an earlier period cannot be found either.",
  "A stop (stet act stop) is not a receipt, and the stop itself does not show. Through stet gateway, a tool call blocked while the agent was stopped shows as blocked. With hooks, stet act check writes no receipt: a call it stopped shows only when the hook records it (stet act record --decision deny --outcome blocked).",
  "A kill-switch drill record (stet agent drill) is the statement of whoever holds the signing key (with no gateway key: the agent itself). Stet checks signature and form, not that the stop was set. time_to_deny_ms is measured inside the drill process. A drill record signed with the gateway key was written by stet agent drill in its own process: no running gateway checked it. A drill says nothing about tool calls that do not go through Stet.",
  "Daily limits and approvals are checked over the whole log, so a problem can depend on receipts outside the period.",
  "The report does not check a witness log. Run stet receipts verify --witness for that.",
  "One certificate per report. After a renewal, run one report for each certificate's dates.",
];

function addAmount(a: Amounts, amount: string, currency: string): void {
  a[currency] = addDecimal(Object.hasOwn(a, currency) ? a[currency]! : "0", amount);
}

function bump(m: Record<string, number>, k: string): void {
  m[k] = (Object.hasOwn(m, k) ? m[k]! : 0) + 1;
}

/** A counter object without a prototype: keys like __proto__ or constructor from a receipt stay plain keys. */
const counts = <T>(): Record<string, T> => Object.create(null) as Record<string, T>;

function str(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

export function parseHead(v: string): Head {
  const m = /^(\d+):([0-9a-f]{64})(?::(\d{4}-\d{2}-\d{2}))?$/.exec(v.trim());
  if (!m || Number(m[1]) < 1 || !Number.isSafeInteger(Number(m[1])) || (m[3] !== undefined && !isDay(m[3])))
    throw new Error("--head must be <count>:<sha256 of that line>[:<last day of that report's period>], as an earlier report prints it (log.head)");
  return { count: Number(m[1]), last_sha256: m[2]!, ...(m[3] ? { to: m[3] } : {}) };
}

function headTruncated(lines: string[], h: Head): boolean {
  return lines.length < h.count || sha(lines[h.count - 1]!) !== h.last_sha256;
}

/** The head as --head takes it. */
export const headArg = (h: Head) => `${h.count}:${h.last_sha256}${h.to ? `:${h.to}` : ""}`;

/** A seed that looks random: at least 32 hex characters (128 bits). */
export const strongSeed = (seed: string) => /^[0-9a-f]{32,}$/i.test(seed);

/**
 * The sample order: sha256(seed + "\n" + line sha256), lowest first. Keyed on the line, not the id (ids can repeat).
 * Anyone with the same log and seed gets the same order.
 */
export function sampleOrder(seed: string, lineHashes: string[]): string[] {
  const key = new Map(lineHashes.map((h) => [h, sha(`${seed}\n${h}`)]));
  return [...new Set(lineHashes)].sort((a, b) => (key.get(a)! < key.get(b)! ? -1 : key.get(a)! > key.get(b)! ? 1 : 0));
}

/** Shape problems of an act receipt that need no certificate (RECEIPTS.md, Actions). */
function actShape(r: Receipt): string[] {
  const out: string[] = [];
  if (typeof r.action !== "string" || !r.action) out.push("no action");
  if (!OUTCOMES.includes(r.outcome as never)) out.push(`outcome ${JSON.stringify(r.outcome) ?? "missing"} is not ${OUTCOMES.join(", ")}`);
  if (!DECISIONS.includes(r.decision as never)) out.push(`decision ${JSON.stringify(r.decision) ?? "missing"} is not ${DECISIONS.join(", ")}`);
  const hasA = r.amount !== undefined;
  const hasC = r.currency !== undefined;
  if (hasA !== hasC) out.push("amount and currency go together");
  if (hasA && (typeof r.amount !== "string" || !AMOUNT_RE.test(r.amount))) out.push("amount is not a decimal with at most 18 digits before and 8 after the point");
  if (hasC && (typeof r.currency !== "string" || !CURRENCY_RE.test(r.currency))) out.push("currency is not an ISO 4217 code");
  const badReason = stopReasonProblem(r);
  if (badReason) out.push(badReason);
  return out;
}

/** Since 0.31: the reason fields of a receipt whose form holds. Else actShape reports them, and no row shows them. */
function whyOf(r: Receipt): Pick<ActRow, "reason_code" | "reason_rule" | "approvals_rejected"> {
  if (r.reason_code === undefined || stopReasonProblem(r)) return {};
  return {
    reason_code: r.reason_code,
    ...(r.reason_rule !== undefined ? { reason_rule: r.reason_rule } : {}),
    ...(r.approvals_rejected ? { approvals_rejected: [...r.approvals_rejected.map((x) => `${x.approver ?? (x.nonce ? "a name of another form" : "no valid form")} (${x.codes.join(" ")})`), ...(r.approvals_rejected_total ? [`${r.approvals_rejected_total} in all`] : [])] } : {}),
  };
}

/** The drill ended at most this long before the receipt was written (the receipt is written right after). */
const DRILL_TS_SLACK_MS = 5 * 60_000;

/** Why a signed, well-formed drill record does not hold together, or undefined. Form and own consistency only. */
function drillInconsistent(r: Receipt): string | undefined {
  const d = r.drill!;
  if (r.tool !== DRILL_TOOL) return `tool is not "${DRILL_TOOL}"`;
  if (d.result === "pass") {
    const bad = d.reasons.filter((x) => !DRILL_NOTES.has(x));
    if (bad.length) return `result pass with a fail reason code (${bad.join(", ")})`;
    if (d.mode === "local_stop" && d.probes.stopped !== "stopped") return "result pass, but the probe under the stop was not stopped";
  }
  const ts = Date.parse(r.ts);
  const start = Date.parse(d.started_at);
  const end = Date.parse(d.ended_at);
  if (Number.isNaN(ts) || start > end) return "drill times are not in order";
  if (end > ts) return "drill.ended_at is after the receipt's time";
  if (ts - end > DRILL_TS_SLACK_MS) return "the drill ended more than 5 minutes before the receipt's time";
  if (end - start > MAX_DRILL_MS) return "the drill ran for more than one hour";
  return undefined;
}
const MAX_DRILL_MS = 3_600_000;

/**
 * Only a drill receipt that a known key signed, whose form holds and that does not contradict itself counts. Even
 * then it is the statement of the key holder: nothing here can check that a stop was really set.
 */
function drillSummary(parsed: { r: Receipt; day?: string }[], i: AuditInput, generated: string): DrillSummary {
  const max_age_days = i.drillMaxAgeDays ?? DEFAULT_DRILL_MAX_AGE_DAYS;
  const as_of = generated.slice(0, 10) > i.to ? i.to : generated.slice(0, 10);
  let count = 0;
  let last: DrillSummary["last"];
  let attempt: DrillSummary["last_stop_attempt"];
  let attemptPassed = false;
  const not_counted: NonNullable<DrillSummary["not_counted"]> = [];
  for (const { r, day } of parsed) {
    // With a certificate, a drill receipt for another agent says nothing about this one.
    if (i.cert?.agent && r.agent !== i.cert.agent) continue;
    if (r.kind !== "act" || r.drill === undefined || r.outcome !== "blocked" || !day || day > as_of || typeof r.id !== "string" || drillShapeProblem(r.drill)) continue;
    const { sig, ...body } = r;
    const byAgent = verifyCanonical(body, sig, i.publicPem, { allowP256: true });
    const byGateway = !byAgent && i.gatewayPem !== undefined && r.checked_by === "gateway" && verifyCanonical(body, sig, i.gatewayPem, { allowP256: true });
    if (!byAgent && !byGateway) continue;
    const why = drillInconsistent(r);
    if (why) {
      not_counted.push({ id: r.id, why });
      continue;
    }
    count++;
    const d = r.drill;
    last = { id: r.id, ts: r.ts, agent: typeof r.agent === "string" ? r.agent : "", mode: d.mode, result: d.result, reasons: [...d.reasons], ...(d.time_to_deny_ms !== undefined ? { time_to_deny_ms: d.time_to_deny_ms } : {}), signed_by: byGateway ? "gateway" : "agent" };
    // A stop test: the drill tried to set and clear the stop itself. A revocation drill, a drill that found a stop
    // already active, or one that met another drill (both carry stop_already_active) is not a stop test.
    // Every failed local-stop drill is a failed stop test too (a probe that was not stopped under a stop that was
    // already there): only a drill that met another drill (drill_in_progress) tested nothing.
    const sawStop = d.reasons.includes("stop_already_active");
    if (d.mode === "local_stop" && !d.reasons.includes("drill_in_progress") && (!sawStop || d.result !== "pass")) {
      attempt = { id: r.id, ts: r.ts, result: d.result, reasons: [...d.reasons] };
      attemptPassed = d.result === "pass" && d.probes.stopped === "stopped" && d.restored === true;
    }
  }
  const none = `no kill-switch drill that set and cleared the stop is on record up to ${as_of}: run stet agent drill (GATEWAY.md, Kill-switch drill)`;
  const lastStopTest = attempt && attemptPassed ? attempt.ts : undefined;
  const age_days = lastStopTest === undefined ? undefined : Math.round((Date.parse(`${as_of}T00:00:00Z`) - Date.parse(`${lastStopTest.slice(0, 10)}T00:00:00Z`)) / 86_400_000);
  const warnings: string[] = [];
  if (!attempt) warnings.push(none);
  else if (!attemptPassed) warnings.push(`the last kill-switch stop test (${attempt.ts.slice(0, 10)}) failed${attempt.reasons.length ? `: ${attempt.reasons.join(", ")}` : ""}: no later drill that passed changes this; run stet agent drill again`);
  else if (age_days! > max_age_days) warnings.push(`the last kill-switch drill that set and cleared the stop was on ${lastStopTest!.slice(0, 10)}, ${age_days} days before ${as_of}: more than ${max_age_days} days`);
  // A later drill of another kind that failed (a revocation drill, a probe that was not stopped under a stop that
  // was already active). A drill that only met another drill tested nothing and is not a failure of the switch.
  if (last && last.result !== "pass" && last.id !== attempt?.id && !last.reasons.includes("drill_in_progress"))
    warnings.push(`the last kill-switch drill (${last.ts.slice(0, 10)}, ${last.mode === "local_stop" ? "local stop" : last.mode}) failed${last.reasons.length ? `: ${last.reasons.join(", ")}` : ""}`);
  return {
    count,
    max_age_days,
    as_of,
    ...(last ? { last } : {}),
    ...(attempt ? { last_stop_attempt: attempt } : {}),
    ...(lastStopTest ? { last_stop_test: lastStopTest } : {}),
    ...(age_days !== undefined ? { age_days } : {}),
    ...(not_counted.length ? { not_counted } : {}),
    ...(warnings.length ? { warning: warnings.join("; ") } : {}),
  };
}

export function buildAuditReport(i: AuditInput): AuditReport {
  if (!isDay(i.from) || !isDay(i.to)) throw new Error("--from and --to must be real dates YYYY-MM-DD");
  if (i.from > i.to) throw new Error("--from is after --to");
  if (i.sample && (!Number.isInteger(i.sample.n) || i.sample.n < 1)) throw new Error("--sample must be a whole number of 1 or more");
  if (i.sample && !i.sample.seed) throw new Error("--sample needs --seed <text>: the seed makes the sample repeatable (--seed random makes one)");
  if (i.framework !== undefined) frameworkById(i.framework); // an unknown name is a bad argument, before any work
  const generated = i.generated ?? new Date().toISOString();
  const futureLimit = Date.parse(generated) + FUTURE_SKEW_MS;

  // ---------- the whole log: signatures, chain, heads ----------
  const v = verifyLines(i.lines, i.publicPem, i.gatewayPem);
  const log: Omit<AuditProblem, "in_period" | "scope">[] = [...v.problems];
  let truncated = false;
  const headUsed = i.keptHead ? "kept_head" : i.folderHead || i.folderProblem ? "folder_head" : "none";
  if (i.folderProblem) {
    truncated = true;
    log.push(i.folderProblem);
  }
  for (const [name, h] of [["kept head", i.keptHead], ["folder head", i.folderProblem ? undefined : i.folderHead]] as const) {
    if (h && headTruncated(i.lines, h)) {
      truncated = true;
      log.push({ id: `head ${h.count}`, problem: "truncated", detail: `the log does not hold the ${name}: line ${h.count} is missing or was changed` });
    }
  }

  type P = { index: number; line: string; r: Receipt; day?: string };
  const parsed: P[] = [];
  i.lines.forEach((line, n) => {
    try {
      const r = JSON.parse(line) as Receipt;
      if (r && typeof r === "object" && !Array.isArray(r)) parsed.push({ index: n + 1, line, r, day: dayOf(r.ts) });
    } catch {
      // bad_json is in the verifyLines problems
    }
  });

  // ids: duplicates and reserved names make problem ids ambiguous
  const idCount = new Map<string, number>();
  for (const p of parsed) if (typeof p.r.id === "string") idCount.set(p.r.id, (idCount.get(p.r.id) ?? 0) + 1);
  for (const p of parsed) if (typeof p.r.id !== "string" || !p.r.id) log.push({ id: `line ${p.index}`, problem: "bad_id", detail: "the receipt has no id, or an id that is not text: its problems cannot be tied to it" });
  for (const [id, n] of idCount) {
    if (n > 1) log.push({ id, problem: "duplicate_id", detail: `${n} receipts have this id` });
    if (RESERVED_ID.test(id)) log.push({ id, problem: "reserved_id", detail: "a receipt id that looks like a report name (certificate, line N, head N)" });
  }

  let before = 0;
  let after = 0;
  let undated = 0;
  let afterKept = 0;
  let gap = 0; // dated after the kept head's period and before this one: no report covers them
  const period: P[] = [];
  const periodIds = new Set<string>();
  const receiptIds = new Set(idCount.keys());
  let prevTs = -Infinity;
  for (const p of parsed) {
    const id = str(p.r.id) ?? `line ${p.index}`;
    if (!p.day) {
      undated++;
      log.push({ id, problem: "undated", detail: "ts is not a real ISO time in UTC: the receipt cannot be placed in a period" });
      continue;
    }
    const t = Date.parse(p.r.ts);
    if (t < prevTs) log.push({ id, problem: "ts_backwards", detail: "ts is earlier than the ts of a receipt before it" });
    prevTs = Math.max(prevTs, t);
    if (t > futureLimit) log.push({ id, problem: "ts_future", detail: `ts is after the time of this report (${generated})` });
    const newSinceKept = i.keptHead !== undefined && p.index > i.keptHead.count;
    if (newSinceKept) afterKept++;
    // Written after the kept head, but dated in the period that head's report closed: a back-dated receipt. Also when the
    // period of this report overlaps that one.
    if (newSinceKept && i.keptHead!.to !== undefined && p.day <= i.keptHead!.to) log.push({ id, problem: "late_receipt", detail: `written after the kept head (line ${i.keptHead!.count}) but dated ${p.day}, in the period that report closed (to ${i.keptHead!.to})` });
    if (p.day < i.from) {
      before++;
      if (i.keptHead?.to !== undefined && p.day > i.keptHead.to) gap++;
    } else if (p.day > i.to) after++;
    else {
      period.push(p);
      periodIds.add(id);
    }
  }

  // ---------- problems: log problems always count; receipt problems count when the receipt is in the period ----------
  const seen = new Set<string>();
  const integrity: AuditProblem[] = [];
  const problems: AuditProblem[] = [];
  let outside = 0;
  const add = (p: Omit<AuditProblem, "in_period" | "scope">, fromLog: boolean) => {
    const key = `${p.id}\u0000${p.problem}\u0000${p.detail ?? ""}`;
    if (seen.has(key)) return;
    seen.add(key);
    // A log problem about no receipt (a head, a line that does not parse) and a certificate problem always count.
    const scope: AuditProblem["scope"] = !fromLog && p.id === "certificate" ? "certificate" : receiptIds.has(p.id) || periodIds.has(p.id) ? "receipt" : fromLog ? "log" : "certificate";
    // A log problem about a receipt outside the period still makes the log fail (integrity.ok), but is listed there.
    const in_period = scope !== "receipt" || periodIds.has(p.id) || (fromLog && ALWAYS_IN_PERIOD.has(p.problem));
    const x = { ...p, scope, in_period };
    if (fromLog) integrity.push(x);
    if (in_period) problems.push(x);
    else outside++;
  };
  for (const p of log) add(p, true);

  // ---------- the period ----------
  const certOk = !!i.cert && !i.cert.reasons.some((x) => x === "bad_format" || x === "bad_signature" || x === "untrusted_issuer");
  const approvalsChecked = certOk && i.cert!.level !== "self_declared" && (i.cert!.mandate?.approvers?.length ?? 0) > 0;
  const certProblemsById = new Map<string, string[]>();
  for (const p of i.cert?.receipts?.problems ?? []) certProblemsById.set(p.id, [...(certProblemsById.get(p.id) ?? []), p.problem]);

  const kinds = counts<number>();
  const byAction = new Map<string, AuditReport["actions"][number]>();
  const byApprover = new Map<string, PersonApprovals>();
  const byRequester = new Map<string, { calls: number; with_request: number }>();
  const builds = new Map<string, { receipts: number; first: string; last: string }>();
  let noBuild = 0;
  let buildErrors = 0;
  let askWithout = 0;
  const signedBy: AuditReport["signed_by"] = { gateway: 0, agent: 0, none: 0 };
  const rows: ActRow[] = [];
  const own: Omit<AuditProblem, "in_period" | "scope">[] = [];
  const certValidFrom = i.cert?.not_before;
  const certValidTo = i.cert?.expires;
  // A renewed certificate covers the calls up to its renewal day (agentcert.ts: "renewed as <serial> on <day>").
  const renewedOn = i.cert?.reasons.includes("superseded") ? /\bon (\d{4}-\d{2}-\d{2})\b/.exec(i.cert.details.find((d) => d.startsWith("superseded")) ?? "")?.[1] : undefined;
  for (const { index, line, r, day } of period) {
    const id = str(r.id) ?? `line ${index}`;
    bump(kinds, str(r.kind) ?? "(none)");
    if (!KINDS.has(r.kind as string)) own.push({ id, problem: "bad_kind", detail: `kind is not ${[...KINDS].join(", ")}` });
    if (i.cert?.agent && r.agent !== i.cert.agent) own.push({ id, problem: "agent_mismatch", detail: `the receipt names another agent than the certificate (${i.cert.agent})` });
    const b = str(r.build_sha256);
    if (b) {
      const e = builds.get(b) ?? { receipts: 0, first: r.ts, last: r.ts };
      e.receipts++;
      if (r.ts < e.first) e.first = r.ts;
      if (r.ts > e.last) e.last = r.ts;
      builds.set(b, e);
    } else noBuild++;
    if (r.build_error !== undefined) buildErrors++;
    if (r.kind !== "act") continue;

    // Who really signed: the key that verifies, never the checked_by claim.
    const { sig, ...body } = r;
    const byAgent = verifyCanonical(body, sig, i.publicPem, { allowP256: true });
    const byGateway = !byAgent && i.gatewayPem !== undefined && verifyCanonical(body, sig, i.gatewayPem, { allowP256: true });
    const signer: ActRow["signed_by"] = byGateway ? "gateway" : byAgent ? "agent" : "none";
    signedBy[signer]++;
    const isDrill = r.drill !== undefined;
    if (isDrill && signer === "gateway") signedBy.gateway_drill = (signedBy.gateway_drill ?? 0) + 1;
    if (r.checked_by === "gateway" && signer === "agent") own.push({ id, problem: "gateway_unproven", detail: "says checked_by gateway, but is signed by the agent's own key" });
    for (const d of actShape(r)) own.push({ id, problem: "bad_act", detail: d });
    if (certValidFrom && day! < certValidFrom) own.push({ id, problem: "outside_certificate", detail: `dated ${day}, before the certificate's not_before ${certValidFrom}` });
    if (renewedOn && day! > renewedOn) own.push({ id, problem: "outside_certificate", detail: `dated ${day}, after this certificate was renewed on ${renewedOn}: check it against the new certificate` });
    if (certValidTo && day! > certValidTo) own.push({ id, problem: "outside_certificate", detail: `dated ${day}, after the certificate expired (${certValidTo})` });

    const action = typeof r.action === "string" && r.action ? r.action : "(none)";
    const outcome = str(r.outcome);
    const decision = str(r.decision);
    const ran = outcome !== undefined && RAN.has(outcome);
    const approval = r.approval && typeof r.approval === "object" ? r.approval : undefined;
    const approver = str(approval?.approver) ?? str(r.approved_by);
    // Certificate problems name receipts by id: without a usable id they cannot be tied to this call, so never "valid".
    const idOk = typeof r.id === "string" && r.id !== "" && idCount.get(r.id) === 1;
    const certP = idOk ? (certProblemsById.get(id) ?? []) : [];
    // "valid" only when the certificate check found nothing at all on this receipt: a bad_act stops that check before
    // the approval is looked at (act.ts), so any other problem leaves the approval unchecked.
    const approvalState: ActRow["approval"] = approval ? (approvalsChecked && idOk ? (certP.some((x) => APPROVAL_PROBLEMS.has(x)) ? "bad" : certP.length === 0 && actShape(r).length === 0 ? "valid" : "unchecked") : "unchecked") : undefined;
    const amountOk = typeof r.amount === "string" && AMOUNT_RE.test(r.amount) && typeof r.currency === "string" && CURRENCY_RE.test(r.currency);
    const row: ActRow = {
      index,
      id,
      ts: r.ts,
      ...(str(r.started_at) ? { started_at: r.started_at } : {}),
      agent: str(r.agent) ?? "",
      action,
      ...(str(r.amount) ? { amount: r.amount } : {}),
      ...(str(r.currency) ? { currency: r.currency } : {}),
      ...(decision ? { decision } : {}),
      ...(outcome ? { outcome } : {}),
      ...(approver ? { approver } : {}),
      ...(approvalState ? { approval: approvalState } : {}),
      ...whyOf(r),
      ...(str(approval?.reason) ? { approval_reason: approval!.reason } : {}),
      ...(str(r.on_behalf_of) ? { on_behalf_of: r.on_behalf_of } : {}),
      on_behalf_request: r.on_behalf_request !== undefined && r.on_behalf_request !== null,
      signed_by: signer,
      ...(isDrill ? { drill: true as const } : {}),
      ...(b ? { build_sha256: b } : {}),
      line_sha256: sha(line),
      problems: [],
    };
    rows.push(row);
    const a = byAction.get(action) ?? { action, calls: 0, outcomes: counts<number>(), decisions: counts<number>(), amounts_ran: counts<string>(), not_summed: 0 };
    a.calls++;
    if (isDrill) a.drill_records = (a.drill_records ?? 0) + 1;
    bump(a.outcomes, outcome ?? "(none)");
    bump(a.decisions, decision ?? "(none)");
    // Money that moved or may have moved: every outcome except error and blocked (also an outcome of a bad form).
    const moved = outcome !== "error" && outcome !== "blocked";
    if (moved && (r.amount !== undefined || r.currency !== undefined)) {
      if (amountOk) addAmount(a.amounts_ran, r.amount!, r.currency!);
      else a.not_summed++;
    }
    byAction.set(action, a);
    if (decision === "ask") {
      if (!approver) askWithout++;
      else {
        const p = byApprover.get(approver) ?? { approver, calls: 0, ran: 0, valid: 0, bad: 0, unchecked: 0, name_only: 0, amounts_ran: counts<string>() };
        p.calls++;
        if (ran) p.ran++;
        if (approvalState === "valid") p.valid++;
        else if (approvalState === "bad") p.bad++;
        else if (approvalState === "unchecked") p.unchecked++;
        else p.name_only++;
        if (moved && amountOk) addAmount(p.amounts_ran, r.amount!, r.currency!);
        byApprover.set(approver, p);
      }
    }
    if (row.on_behalf_of) {
      const q = byRequester.get(row.on_behalf_of) ?? { calls: 0, with_request: 0 };
      q.calls++;
      if (row.on_behalf_request) q.with_request++;
      byRequester.set(row.on_behalf_of, q);
    }
  }
  for (const p of own) add(p, false);
  for (const p of i.cert?.receipts?.problems ?? []) add(p, false);
  // Since 0.24: the certificate must be the certificate of this log. A receipt that verifies with the log's key but
  // not with a key the certificate names means another agent's certificate was given (or one that does not name the
  // gateway key). That is a fact about the certificate, not about one receipt: it counts whatever the period is.
  const logBadSig = new Set(v.problems.filter((p) => p.problem === "bad_signature").map((p) => p.id));
  const otherKey = (i.cert?.receipts?.problems ?? []).filter((p) => p.problem === "bad_signature" && !p.detail && !logBadSig.has(p.id));
  if (otherKey.length) add({ id: "certificate", problem: "certificate_other_key", detail: `${otherKey.length} receipt${otherKey.length === 1 ? "" : "s"} in the log (first ${otherKey[0]!.id}) verify with the log's key but not with a key the certificate names: this is not the certificate of this log` }, false);

  // Since 0.24: the same for the agent. A receipt with a signed approval or a signed on-behalf request that names
  // another agent than the certificate: the certificate is another agent's (also when it has the same key). It counts
  // whatever the period is. Another name on a receipt without those is a note (older logs wrote free names).
  const otherAgent = (i.cert?.receipts?.problems ?? []).filter((p) => p.problem === "agent_mismatch");
  // Also when no receipt has an approval: EVERY act receipt of the log names another well-formed agent id than the
  // certificate's (exact compare; agent ids are lower case by their form). A free name ("bot", older logs) or a
  // difference on only some receipts stays a note (agent_name_differs).
  const logActs = parsed.filter((x) => x.r.kind === "act");
  const allOther = !!i.cert?.agent && logActs.length > 0 && logActs.every((x) => typeof x.r.agent === "string" && AGENT_ID_RE.test(x.r.agent) && x.r.agent !== i.cert!.agent);
  if (allOther && !otherAgent.length) add({ id: "certificate", problem: "certificate_other_agent", detail: `every act receipt in the log (${logActs.length}) names another agent (${String(logActs[0]!.r.agent)}) than the certificate (${i.cert!.agent}): this is not the certificate of this agent` }, false);
  if (otherAgent.length) add({ id: "certificate", problem: "certificate_other_agent", detail: `${otherAgent.length} receipt${otherAgent.length === 1 ? "" : "s"} with an approval or a signed request in the log (first ${otherAgent[0]!.id}) name another agent than the certificate${i.cert?.agent ? ` (${i.cert.agent})` : ""}: this is not the certificate of this agent` }, false);

  // ---------- certificate ----------
  let certificate: AuditReport["certificate"];
  const notes: string[] = (v.warnings ?? []).filter((w) => w.startsWith("unknown_fields")); // bad_ts is told per receipt
  for (const w of i.cert?.receipts?.warnings ?? []) if (w.startsWith("agent_name_differs") || w.startsWith("mandate_not_checkable")) notes.push(w);
  if (i.cert) {
    const c = i.cert;
    const m = c.mandate;
    const warnings = [...new Set([...c.warnings, ...(c.receipts?.warnings ?? [])])].filter((w) => !w.startsWith("unknown_fields"));
    certificate = {
      checked: true,
      status: c.status,
      valid: c.valid,
      label: c.label,
      ...(c.serial ? { serial: c.serial } : {}),
      ...(c.level ? { level: c.level } : {}),
      ...(c.agent ? { agent: c.agent } : {}),
      ...(c.operator ? { operator: `${c.operator.legal_name} (${c.operator.domain})` } : {}),
      ...(c.not_before ? { not_before: c.not_before } : {}),
      ...(c.expires ? { expires: c.expires } : {}),
      ...(c.issuer ? { issuer: c.issuer } : {}),
      reasons: [...c.reasons],
      ...(c.receipts?.mandate_checked !== undefined ? { mandate_checked: c.receipts.mandate_checked } : {}),
      ...(c.retest_due ? { retest_due: true } : {}),
      ...(m ? { mandate: { actions: m.actions, ...(m.limits ? { limits: m.limits } : {}), ...(m.history ? { history: m.history } : {}), ...(m.human_approval_over ? { human_approval_over: m.human_approval_over } : {}), ...(m.approvers ? { approvers: m.approvers.map((x) => x.id) } : {}), ...(m.on_behalf ? { on_behalf: String(m.on_behalf) } : {}) } } : {}),
      warnings,
    };
    // Receipt problems were split by period above (bad_receipts); self_declared is a level, not a fault. Every other
    // reason (signature, issuer, revoked, expired on the check date, build_changed, superseded, …) counts.
    // superseded: a newer certificate replaced this one. That is normal after a renewal; the calls after the renewal
    // date belong to the new certificate (a note, the auditor compares the dates).
    // With a known renewal day the later calls are outside_certificate above; without one, superseded stays a problem.
    if (renewedOn) notes.push(`this certificate was renewed on ${renewedOn} (superseded): it covers the calls up to that day; run a report with the new certificate for the days after`);
    for (const reason of c.reasons.filter((x) => x !== "bad_receipts" && x !== "receipts_unchecked" && x !== "self_declared" && !(x === "superseded" && renewedOn))) add({ id: "certificate", problem: `certificate_${reason}`, detail: c.details.find((d) => d.startsWith(reason)) ?? reason }, false);
    const noPeer = problems.filter((p) => p.problem === "requester_cert_missing").length;
    if (noPeer) notes.push(`${noPeer} call${noPeer === 1 ? "" : "s"} for another agent ${noPeer === 1 ? "was" : "were"} not checked, because the certificate of that agent is missing. This says nothing bad about the calls: get the certificate and pass it with --for-cert <file>`);
    if (c.level === "self_declared") notes.push("self-declared certificate: the operator wrote the mandate and the approver keys itself; Stet did not check them");
    if (warnings.length) notes.push(`${warnings.length} certificate warning${warnings.length === 1 ? "" : "s"} (see Certificate): read them before you rely on the result`);
  } else {
    certificate = { checked: false, why: i.certError ?? "no --cert given: mandate, limits, approvals and builds were not checked" };
    notes.push("no certificate checked: the mandate, limits, approvals and builds were not checked");
  }
  if (i.certError) add({ id: "certificate", problem: "certificate_unchecked", detail: i.certError }, false);
  if (i.keptHead && i.keptHead.to === undefined) notes.push("the kept head names no period end: back-dated receipts were not checked (use the head as an earlier report prints it, with its end date)");
  if (i.gatewayKeyLeftOut) notes.push("the folder has a gateway key (.stet/keys/gateway.pub.pem) that was not used, because --key names the keys to trust: receipts signed by the gateway are bad_signature without --gateway-key <gateway.pub.pem>");
  if (gap) notes.push(`${gap} receipts are dated between the end of the earlier report's period (${i.keptHead!.to}) and the start of this one: no report covers them, and back-dating into these days is not checked; run a report for those days`);
  if (headUsed === "none") notes.push("no head checked: lines deleted at the end of the log, and back-dated receipts, cannot be found (pass --head from an earlier report)");
  if (period.length === 0) notes.push("no receipts in the period: check that the log you got is the whole log");
  const drill = drillSummary(parsed, i, generated);
  if (drill.warning) notes.push(drill.warning);
  if (drill.not_counted) notes.push(`${drill.not_counted.length} drill receipt${drill.not_counted.length === 1 ? " does" : "s do"} not count (first ${drill.not_counted[0]!.id}: ${drill.not_counted[0]!.why})`);
  if (i.sample && !strongSeed(i.sample.seed)) notes.push("the sample seed does not look random (use --seed random after you fixed the head): someone who knows it in advance can shape the sample");

  // Problems per row: every problem about that receipt, in or out of the integrity list.
  const byId = new Map<string, Set<string>>();
  for (const p of [...integrity, ...problems]) if (p.scope === "receipt") byId.set(p.id, (byId.get(p.id) ?? new Set()).add(p.problem));
  for (const x of rows) x.problems = [...(byId.get(x.id) ?? [])];

  // ---------- sample ----------
  let sample: AuditReport["sample"] = null;
  if (i.sample) {
    const population = rows.filter((x) => x.outcome !== "blocked");
    const byLine = new Map(population.map((x) => [x.line_sha256, x]));
    const pick = sampleOrder(i.sample.seed, [...byLine.keys()]).slice(0, i.sample.n).map((h) => byLine.get(h)!);
    sample = {
      requested: i.sample.n,
      n: pick.length,
      seed: i.sample.seed,
      seed_random: strongSeed(i.sample.seed),
      population: population.length,
      method: "act receipts in the period that ran or may have run (every outcome except blocked), ordered by sha256(seed + newline + sha256 of the receipt line), first n",
      rows: pick,
    };
  }

  const integrityOk = integrity.length === 0;
  const last = i.lines.at(-1);
  const report: AuditReport = {
    type: "stet-audit-report",
    v: 1,
    ok: integrityOk && problems.length === 0,
    notes,
    generated,
    period: { from: i.from, to: i.to },
    source: i.source,
    log: {
      count: i.lines.length,
      // The period end goes into the head only when the period is over: else the next report would flag normal receipts.
      head: last !== undefined ? { count: i.lines.length, last_sha256: sha(last), ...(generated.slice(0, 10) > i.to ? { to: i.to } : {}) } : null,
      key_sha256: sha(i.publicPem.trim()),
      before_period: before,
      in_period: period.length,
      after_period: after,
      undated,
      ...(i.keptHead ? { after_kept_head: afterKept } : {}),
      ...(period.length ? { first_in_period: str(period[0]!.r.id), last_in_period: str(period.at(-1)!.r.id) } : {}),
    },
    integrity: { ok: integrityOk, signatures_and_chain: v.ok, head_checked: headUsed, truncated, problems: integrity },
    certificate,
    kinds,
    actions: [...byAction.values()].sort((a, b) => b.calls - a.calls || (a.action < b.action ? -1 : 1)),
    approvals: [...byApprover.values()].sort((a, b) => b.calls - a.calls || (a.approver < b.approver ? -1 : 1)),
    approvals_checked: approvalsChecked,
    ask_without_approver: askWithout,
    acts: rows,
    denied_or_blocked: rows.filter((x) => x.outcome === "blocked" || x.decision === "deny"),
    denied_but_ran: rows.filter((x) => x.decision === "deny" && x.outcome !== "blocked"),
    unknown_outcome: rows.filter((x) => x.outcome === "unknown"),
    on_behalf: [...byRequester.entries()].map(([requester, x]) => ({ requester, ...x })),
    builds: [...builds.entries()].sort((a, b) => (a[1].first < b[1].first ? -1 : 1)).map(([build_sha256, x]) => ({ build_sha256, ...x })),
    no_build: noBuild,
    build_errors: buildErrors,
    signed_by: signedBy,
    problems,
    problems_outside_period: outside,
    sample,
    ...(i.stopped ? { stopped_now: i.stopped } : {}),
    kill_switch_drill: drill,
    limits: AUDIT_LIMITS,
  };
  if (i.framework !== undefined) {
    // The section reads positive facts only (frameworkmap.ts, EvidenceFacts): it gets the raw lines and the check result.
    const section = frameworkSection(i.framework, { report, totalLines: i.lines.length, all: parsed, period, cert: i.cert, stopFile: i.stopFile === true });
    // Keep `limits` last, as in a report without a framework.
    const { limits, ...rest } = report;
    return { ...rest, framework: section, limits };
  }
  return report;
}

// ---------- CSV (one row per act receipt) ----------

const CSV_COLUMNS = ["index", "id", "ts", "started_at", "agent", "action", "amount", "currency", "decision", "outcome", "approver", "approval", "on_behalf_of", "on_behalf_request", "signed_by", "build_sha256", "line_sha256", "problems", "reason_code", "reason_rule", "approvals_rejected", "approval_reason"] as const;

/**
 * One CSV cell. Text from receipts is the agent's. A cell is quoted when it holds a separator of any locale
 * (comma, semicolon, tab) or a quote or line break, so it stays one cell; a cell that a spreadsheet could read as
 * a formula (after leading spaces, also fullwidth signs) gets a leading '.
 */
export function csvCell(v: unknown): string {
  // Agent text in one line (no line breaks, controls or bidi: clean), so a cell can never write a line of its own.
  const s = clean(v === undefined || v === null ? "" : Array.isArray(v) ? v.join(" ") : String(v));
  // Excel with ";" as list separator honours a quote only at the start of a field, so a quoted cell can still split at
  // an inner ";": guard every piece that could start a formula. One linear pass: split, then an anchored test per piece.
  const guarded = s
    .split(";")
    .map((piece) => (/^[ \u3000"]*[=+\-@\uff1d\uff0b\uff0d\uff20]/.test(piece) ? `'${piece}` : piece))
    .join(";");
  return /[",;]/.test(guarded) ? `"${guarded.replace(/"/g, '""')}"` : guarded;
}

export function renderCsv(rows: ActRow[]): string {
  const out = [CSV_COLUMNS.join(",")];
  for (const r of rows) out.push(CSV_COLUMNS.map((c) => csvCell((r as unknown as Record<string, unknown>)[c])).join(","));
  return out.join("\r\n") + "\r\n";
}

// ---------- text and markdown ----------

const fmtAmounts = (a: Amounts) => Object.entries(a).map(([c, v]) => `${clean(v)} ${clean(c)}`).join(", ") || "-";
const fmtCounts = (m: Record<string, number>) => Object.entries(m).map(([k, n]) => `${clean(k)} ${n}`).join(", ");
const approvalText = (x: ActRow) => (x.approval === "valid" ? " (signed, valid)" : x.approval === "bad" ? " (signed, does not count)" : x.approval === "unchecked" ? " (signed, not checked)" : " (name only)");
const row = (x: ActRow) => `${clean(x.id)}  ${clean(x.ts)}  ${clean(x.action)}${x.amount ? ` ${clean(x.amount)} ${clean(x.currency)}` : ""}  decision ${clean(x.decision) || "-"}  outcome ${clean(x.outcome) || "-"}${x.approver ? `  by ${clean(x.approver)}${approvalText(x)}` : ""}${x.drill ? `  [drill]${x.signed_by === "gateway" ? " gateway key, no running gateway" : ""}` : x.signed_by === "gateway" ? "  via gateway" : ""}${whyText(x) ? `  why ${clean(whyText(x))}` : ""}${x.problems.length ? `  [${x.problems.map(clean).join(", ")}]` : ""}`;
/** Since 0.31: "mandate_deny: over_action_limit; rejected approval: person:x@y.com (not_an_approver); reason in the approval: "…". */
const whyText = (x: ActRow): string => [x.reason_code ? `${x.reason_code}${x.reason_rule ? `: ${x.reason_rule}` : ""}` : "", ...(x.approvals_rejected ?? []).map((a) => `rejected approval: ${a}`), x.approval_reason ? `reason in the approval: ${JSON.stringify(x.approval_reason)}` : ""].filter(Boolean).join("; ");
const resultLine = (r: AuditReport) => (r.ok ? "✓ the log verifies and no problem falls in the period" : `✗ ${r.problems.length} problem${r.problems.length === 1 ? "" : "s"} in the period${r.integrity.ok ? "" : ", the log does not verify"}`);
const drillLine = (d: DrillSummary) =>
  d.last
    ? [
        d.last.ts.slice(0, 10),
        clean(d.last.agent),
        d.last.mode === "local_stop" ? "local stop" : clean(d.last.mode),
        clean(d.last.result),
        ...(d.last.time_to_deny_ms !== undefined ? [`${d.last.time_to_deny_ms} ms to deny (the drill's own measure)`] : []),
        ...(d.last.reasons.length ? [d.last.reasons.map(clean).join(", ")] : []),
        d.last.signed_by === "gateway" ? "signed with the gateway key by stet agent drill, not by a running gateway" : "signed by the receipt key (the agent's own statement)",
        `receipt ${clean(d.last.id)}`,
        `${d.count} drill${d.count === 1 ? "" : "s"} on record`,
        ...(d.last_stop_test ? [`stop last set and cleared ${d.last_stop_test.slice(0, 10)}`] : []),
      ].join(" · ")
    : "none on record";
const gatewayCount = (s: AuditReport["signed_by"]) => `${s.gateway}${s.gateway_drill ? ` (of which ${s.gateway_drill} drill record${s.gateway_drill === 1 ? "" : "s"}: written by stet agent drill, not checked by a running gateway)` : ""}`;
/** The line for the certificate. Since 0.28 a missing certificate of another agent does not read as "invalid" (the JSON has `reasons`). */
const certResult = (c: { label?: string | null; status?: string; reasons?: string[] }): string => c.label ?? (c.reasons?.length && c.reasons.includes("receipts_unchecked") && c.reasons.every((x) => x === "receipts_unchecked" || x === "self_declared") ? `${c.reasons.includes("self_declared") ? "self-declared, " : ""}not fully checked: the certificate of another agent is missing` : (c.status ?? "-"));
const historyTexts = (h: unknown) => (historyProblems(h, "history").length ? [] : (h as HistoryRule[]).map((r) => `${clean(r.action)}: ${clean(historyText(r))}`));
const limitsText = (l: unknown[] | undefined) =>
  (l ?? []).map((x) => {
    const o = (x ?? {}) as Record<string, unknown>;
    return `${clean(o.action)}: ${[o.max_per_action !== undefined ? `max ${clean(o.max_per_action)} per call` : "", o.max_per_day !== undefined ? `max ${clean(o.max_per_day)} per day` : "", o.approval_over !== undefined ? `a person approves over ${clean(o.approval_over)}${Array.isArray(o.approval_sum_by) ? ` (one day, same ${o.approval_sum_by.map(clean).join(" or ")})` : ""}` : "", Array.isArray(o.once_by) ? `a person approves a second one with the same ${o.once_by.map(clean).join(" and ")}` : ""].filter(Boolean).join(", ")} ${clean(o.currency)}`;
  });

const FRAMEWORK_LEGEND = "Two answers per requirement: how far Stet evidence can answer it at all (in full, in part, not at all), and whether this folder holds such evidence that verified. Neither one says the requirement is met.";
const titlesText = (t: string) => (t === "source" ? "The titles are the source's own." : "The source gives its questions no titles: the titles are Stet's own summary.");
const coverageText = (c: string) => (c === "full" ? "in full" : c === "partial" ? "in part" : "not at all");

export function renderAuditText(r: AuditReport): string {
  const o: string[] = [];
  const list = (title: string, items: string[], max = 20, count = items.length) => {
    o.push("", `${title} (${count})`);
    o.push(...items.slice(0, max).map((x) => `  ${x}`));
    if (items.length > max) o.push(`  … ${items.length - max} more (--json or --csv)`);
  };
  o.push(`Stet audit report · ${r.period.from} to ${r.period.to} (UTC) · ${clean(r.source)}`);
  o.push(resultLine(r));
  for (const n of r.notes) o.push(`  ! ${clean(n)}`);
  o.push("", "Log");
  o.push(`  ${r.log.count} receipts · ${r.log.in_period} in the period · ${r.log.before_period} before · ${r.log.after_period} after${r.log.undated ? ` · ${r.log.undated} undated` : ""}${r.log.after_kept_head !== undefined ? ` · ${r.log.after_kept_head} written after the kept head` : ""}`);
  if (r.log.head) o.push(`  head ${headArg(r.log.head)}  (keep it: next time pass --head ${headArg(r.log.head)})`);
  o.push(`  receipt key sha256 ${r.log.key_sha256}`);
  o.push(`  signatures and chain: ${r.integrity.signatures_and_chain ? "ok" : "PROBLEMS"} · deleted lines at the end: ${r.integrity.head_checked === "none" ? "not checked (no head)" : r.integrity.truncated ? "FOUND" : `none (${r.integrity.head_checked.replace("_", " ")})`}`);
  o.push("", "Certificate");
  if (r.certificate && r.certificate.checked) {
    const c = r.certificate;
    o.push(`  ${clean(certResult(c))}${c.serial ? ` · serial ${clean(c.serial)}` : ""}${c.agent ? ` · ${clean(c.agent)}` : ""}${c.operator ? ` · ${clean(c.operator)}` : ""}${c.not_before ? ` · from ${clean(c.not_before)}` : ""}${c.expires ? ` · expires ${clean(c.expires)}` : ""}${c.mandate_checked !== undefined ? ` · receipts compared with the mandate: ${c.mandate_checked ? "yes" : "NO (the certificate has no mandate summary)"}` : ""}`);
    if (c.reasons.length) o.push(`  reasons: ${c.reasons.map(clean).join(", ")}`);
    if (c.mandate) {
      o.push(`  mandate actions: ${c.mandate.actions.map(clean).join(", ")}`);
      for (const l of limitsText(c.mandate.limits)) o.push(`  limit: ${l}`);
      for (const l of historyTexts(c.mandate.history)) o.push(`  rule: ${l}`);
      if (c.mandate.human_approval_over) o.push(`  a person must approve over: ${clean(c.mandate.human_approval_over)}`);
      if (c.mandate.approvers) o.push(`  approvers: ${c.mandate.approvers.map(clean).join(", ")}`);
    }
    if (c.retest_due) o.push("  retest due: a minor build change since the certificate");
    for (const w of c.warnings) o.push(`  warning: ${clean(w)}`);
  } else o.push(`  not checked: ${clean(r.certificate?.why)}`);
  o.push("", `Receipts in the period: ${fmtCounts(r.kinds) || "none"}`);
  o.push(`  act receipts signed by the stet gateway key ${gatewayCount(r.signed_by)} · by the agent's own key ${r.signed_by.agent}${r.signed_by.none ? ` · by no known key ${r.signed_by.none}` : ""}`);
  list("Actions", r.actions.map((a) => `${clean(a.action)}: ${a.calls} calls · outcomes ${fmtCounts(a.outcomes)} · decisions ${fmtCounts(a.decisions)}${a.drill_records ? ` · ${a.drill_records} drill probe${a.drill_records === 1 ? "" : "s"} [drill]` : ""} · amount ran ${fmtAmounts(a.amounts_ran)}${a.not_summed ? ` · ${a.not_summed} amounts not summed (bad form)` : ""}`));
  list(
    `Approvals by person${r.approvals_checked ? "" : " (signatures not checked: no Stet certificate with approvers)"}`,
    [...r.approvals.map((p) => `${clean(p.approver)}: ${p.calls} calls (${p.ran} ran) · ${p.valid} signed and valid · ${p.bad} signed, do not count · ${p.unchecked} signed, not checked · ${p.name_only} name only · amount ran ${fmtAmounts(p.amounts_ran)}`), ...(r.ask_without_approver ? [`no approver: ${r.ask_without_approver} calls that needed a person`] : [])],
    20,
    r.approvals.length,
  );
  list("Denied or blocked calls", r.denied_or_blocked.map(row));
  if (r.denied_but_ran.length) list("Denied but ran", r.denied_but_ran.map(row));
  list("Outcome unknown (may have run)", r.unknown_outcome.map(row));
  if (r.on_behalf.length) list(`On behalf of other agents${r.certificate?.checked ? "" : " (requests not checked: no certificate)"}`, r.on_behalf.map((q) => `${clean(q.requester)}: ${q.calls} calls · ${q.with_request} with a request signed by the requester`));
  list("Builds seen", [...r.builds.map((b) => `${clean(b.build_sha256).slice(0, 16)}…  ${b.receipts} receipts  ${clean(b.first)} to ${clean(b.last)}`), ...(r.no_build ? [`no build named: ${r.no_build} receipts`] : []), ...(r.build_errors ? [`build could not be computed: ${r.build_errors} receipts`] : [])], 20, r.builds.length);
  list("Problems in the period", r.problems.map((p) => `${clean(p.id)}  ${clean(p.problem)}${p.detail ? `  ${clean(p.detail)}` : ""}`), 40);
  if (r.problems_outside_period) o.push(`  (${r.problems_outside_period} receipt problems fall outside the period: run a report for that period)`);
  if (r.sample) list(`Sample: ${r.sample.n} of ${r.sample.population}${r.sample.requested > r.sample.n ? ` (asked for ${r.sample.requested})` : ""}, seed "${clean(r.sample.seed)}"`, r.sample.rows.map((x) => `#${x.index} ${row(x)}  line ${x.line_sha256.slice(0, 16)}…`), 500);
  o.push("", `Kill-switch drill (last up to ${r.kill_switch_drill.as_of}): ${drillLine(r.kill_switch_drill)}`);
  if (r.kill_switch_drill.warning) o.push(`  warning: ${clean(r.kill_switch_drill.warning)}`);
  for (const x of r.kill_switch_drill.not_counted ?? []) o.push(`  not counted: ${clean(x.id)}  ${clean(x.why)}`);
  if (r.stopped_now) o.push("", `The agent is stopped now: ${clean(r.stopped_now)}`);
  if (r.framework) {
    const f = r.framework;
    o.push("", `Framework map: ${clean(f.name)} (${f.rows.length})`, `  source: ${clean(f.source)}`, `  ${clean(f.status)}`, `  ${clean(f.mapped)}. ${titlesText(f.titles)}`, `  ${clean(f.disclaimer)}`, `  ${FRAMEWORK_LEGEND}`);
    for (const q of f.rows) {
      o.push(`  ${clean(q.id)}  ${clean(q.title)}`, `    asks (our short words): ${clean(q.asks)}`, `    Stet evidence can answer it: ${coverageText(q.coverage)}. ${clean(q.reason)}`, `    in this folder: ${q.in_folder ? "evidence found" : "NO evidence"}`);
      o.push(...q.evidence.map((e) => `      - ${clean(e)}`));
    }
  }
  o.push("", "Limits of this report");
  o.push(...r.limits.map((l) => `  - ${l}`));
  return o.join("\n");
}

const mdRow = (cells: (string | number)[]) => `| ${cells.map((c) => md(String(c))).join(" | ")} |`;

export function renderAuditMarkdown(r: AuditReport): string {
  const o: string[] = [];
  const table = (head: string[], rows: (string | number)[][]) => {
    if (!rows.length) return o.push("None.", "");
    o.push(mdRow(head), `|${head.map(() => "---").join("|")}|`, ...rows.map(mdRow), "");
  };
  const acts = (xs: ActRow[]) => table(["#", "Receipt", "Time (UTC)", "Action", "Amount", "Decision", "Outcome", "Approver", "Signed by", "Why", "Problems"], xs.map((x) => [x.index, x.id, x.ts, x.drill ? `${x.action} [drill]` : x.action, x.amount ? `${x.amount} ${x.currency ?? ""}` : "", x.decision ?? "", x.outcome ?? "", x.approver ? `${x.approver}${approvalText(x)}` : "", x.signed_by, whyText(x), x.problems.join(", ")]));
  o.push(`# Stet audit report: ${r.period.from} to ${r.period.to} (UTC)`, "");
  o.push(`Source: ${md(r.source)}. Generated ${md(r.generated)}. Result: **${md(resultLine(r))}**.`, "");
  for (const n of r.notes) o.push(`- ${md(n)}`);
  if (r.notes.length) o.push("");
  o.push("## Log and integrity", "");
  table(["Item", "Value"], [
    ["Receipts in the log", r.log.count],
    ["In the period / before / after", `${r.log.in_period} / ${r.log.before_period} / ${r.log.after_period}`],
    ...(r.log.after_kept_head !== undefined ? [["Written after the kept head", r.log.after_kept_head] as [string, number]] : []),
    ["Head (keep for the next period: --head)", r.log.head ? headArg(r.log.head) : "-"],
    ["Receipt key sha256", r.log.key_sha256],
    ["Signatures and chain", r.integrity.signatures_and_chain ? "ok" : "problems"],
    ["Deleted lines at the end", r.integrity.head_checked === "none" ? "not checked (no head)" : r.integrity.truncated ? "found" : `none (${r.integrity.head_checked.replace("_", " ")})`],
  ]);
  o.push("## Certificate", "");
  if (r.certificate && r.certificate.checked) {
    const c = r.certificate;
    table(["Item", "Value"], [
      ["Result", certResult(c)],
      ...(c.mandate_checked !== undefined ? [["Receipts compared with the mandate", c.mandate_checked ? "yes" : "NO (the certificate has no mandate summary)"]] : []),
      ["Serial", c.serial ?? "-"],
      ["Agent", c.agent ?? "-"],
      ["Operator", c.operator ?? "-"],
      ["Valid from / expires", `${c.not_before ?? "-"} / ${c.expires ?? "-"}`],
      ["Reasons", c.reasons.join(", ") || "-"],
      ["Mandate actions", c.mandate?.actions.join(", ") ?? "-"],
      ["Limits", limitsText(c.mandate?.limits).join("; ") || "-"],
      ...(c.mandate?.history ? [["Rules about earlier calls", historyTexts(c.mandate.history).join("; ")] as [string, string]] : []),
      ["Person must approve over", c.mandate?.human_approval_over ?? "-"],
      ["Approvers", c.mandate?.approvers?.join(", ") ?? "-"],
      ["Retest due", c.retest_due ? "yes: a minor build change since the certificate" : "no"],
    ]);
    if (c.warnings.length) o.push("Warnings:", "", ...c.warnings.map((w) => `- ${md(w)}`), "");
  } else o.push(`Not checked: ${md(r.certificate?.why)}`, "");
  o.push("## Actions", "");
  o.push(`Act receipts signed by the stet gateway key: ${md(gatewayCount(r.signed_by))}. By the agent's own key: ${r.signed_by.agent}.${r.signed_by.none ? ` By no known key: ${r.signed_by.none}.` : ""}`, "");
  table(["Action", "Calls", "Outcomes", "Decisions", "Amount ran", "Not summed"], r.actions.map((a) => [a.action, a.calls, fmtCounts(a.outcomes), fmtCounts(a.decisions), fmtAmounts(a.amounts_ran), a.not_summed]));
  o.push(`## Approvals by person${r.approvals_checked ? "" : " (signatures not checked: no Stet certificate with approvers)"}`, "");
  table(["Person", "Calls", "Ran", "Signed, valid", "Signed, do not count", "Signed, not checked", "Name only", "Amount ran"], r.approvals.map((p) => [p.approver, p.calls, p.ran, p.valid, p.bad, p.unchecked, p.name_only, fmtAmounts(p.amounts_ran)]));
  if (r.ask_without_approver) o.push(`Calls that needed a person and name no approver: ${r.ask_without_approver}.`, "");
  o.push("## Denied or blocked calls", "");
  acts(r.denied_or_blocked);
  if (r.denied_but_ran.length) {
    o.push("## Denied but ran", "");
    acts(r.denied_but_ran);
  }
  o.push("## Outcome unknown (may have run)", "");
  acts(r.unknown_outcome);
  if (r.on_behalf.length) {
    o.push(`## On behalf of other agents${r.certificate?.checked ? "" : " (requests not checked: no certificate)"}`, "");
    table(["Requester", "Calls", "With a signed request"], r.on_behalf.map((q) => [q.requester, q.calls, q.with_request]));
  }
  o.push("## Builds seen", "");
  table(["Build sha256", "Receipts", "First", "Last"], r.builds.map((b) => [b.build_sha256, b.receipts, b.first, b.last]));
  if (r.no_build || r.build_errors) o.push(`No build named: ${r.no_build} receipts. Build could not be computed: ${r.build_errors} receipts.`, "");
  o.push("## Problems in the period", "");
  table(["Receipt", "Problem", "Detail"], r.problems.map((p) => [p.id, p.problem, p.detail ?? ""]));
  if (r.problems_outside_period) o.push(`${r.problems_outside_period} receipt problems fall outside the period.`, "");
  if (r.sample) {
    o.push(`## Sample: ${r.sample.n} of ${r.sample.population}${r.sample.requested > r.sample.n ? ` (asked for ${r.sample.requested})` : ""}`, "", `Seed: ${md(r.sample.seed)}${r.sample.seed_random ? "" : " (not random)"}. Method: ${md(r.sample.method)}.`, "");
    acts(r.sample.rows);
  }
  o.push("## Kill-switch drill", "", `Last drill up to ${md(r.kill_switch_drill.as_of)}: ${md(drillLine(r.kill_switch_drill))}.${r.kill_switch_drill.warning ? ` Warning: ${md(r.kill_switch_drill.warning)}.` : ""}`, "", ...(r.kill_switch_drill.not_counted?.length ? [...r.kill_switch_drill.not_counted.map((x) => `- Not counted: ${md(x.id)}: ${md(x.why)}`), ""] : []));
  if (r.stopped_now) o.push(`The agent is stopped now: ${md(r.stopped_now)}`, "");
  if (r.framework) {
    const f = r.framework;
    o.push(`## Framework map: ${md(f.name)}`, "", `Source: <${f.source}>. ${md(f.status)} ${md(f.mapped)}. ${md(titlesText(f.titles))}`, "", md(f.disclaimer), "", md(FRAMEWORK_LEGEND), "");
    const head = ["Requirement", "Asks (our short words)", "Stet evidence can answer it", "Why", "In this folder", "Evidence here"];
    o.push(mdRow(head), `|${head.map(() => "---").join("|")}|`);
    // Evidence items are numbered and split with <br> after escaping, so operator text cannot pass as one more item.
    for (const q of f.rows) o.push(`${mdRow([`${q.id} ${q.title}`, q.asks, coverageText(q.coverage), q.reason, q.in_folder ? "evidence found" : "NO evidence"]).slice(0, -1)}| ${q.evidence.map((e, k) => `${k + 1}. ${md(e)}`).join("<br>")} |`);
    o.push("");
  }
  o.push("## Limits of this report", "", ...r.limits.map((l) => `- ${md(l)}`), "");
  return o.join("\n");
}
