// `stet report --audit`: the evidence for one period, for auditors (AUDITORS.md). Read-only, no network here:
// the CLI runs `stet agent verify` first and passes its result in. Stet gives evidence; it makes nobody compliant.
import { addDecimal } from "./act";
import type { CertCheck } from "./agentcert";
import { sha } from "./keys";
import { verifyLines, type Receipt } from "./receipts";

const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
const AMOUNT_RE = /^\d+(?:\.\d{1,8})?$/;
const CURRENCY_RE = /^[A-Z]{3}$/;
const RAN = new Set(["ok", "error", "unknown"]);

export interface Head {
  count: number;
  last_sha256: string;
}

export interface AuditInput {
  lines: string[]; // the whole receipt log, in order
  publicPem: string; // the receipt key
  gatewayPem?: string; // stet gateway key, when act receipts may be signed by it
  from: string; // YYYY-MM-DD, UTC, inclusive
  to: string; // YYYY-MM-DD, UTC, inclusive
  source: string; // the folder or file the log came from
  folderHead?: Head; // the head stet keeps outside the folder (anchor.ts)
  keptHead?: Head; // a head the auditor kept from an earlier period
  cert?: CertCheck; // `stet agent verify` with the whole log, done by the caller
  certError?: string; // the certificate check could not run
  sample?: { n: number; seed: string };
  stopped?: string; // the folder's stop state now (not a period fact)
  generated?: string; // ISO time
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
  approval_signed: boolean;
  on_behalf_of?: string;
  on_behalf_signed: boolean;
  checked_by: "gateway" | "agent";
  build_sha256?: string;
  line_sha256: string;
  problems: string[];
}

export interface AuditProblem {
  id: string;
  problem: string;
  detail?: string;
  in_period: boolean;
}

export interface AuditReport {
  type: "stet-audit-report";
  v: 1;
  ok: boolean;
  generated: string;
  period: { from: string; to: string };
  source: string;
  log: { count: number; head: Head | null; key_sha256: string; before_period: number; in_period: number; after_period: number; undated: number; first_in_period?: string; last_in_period?: string };
  integrity: { ok: boolean; signatures_and_chain: boolean; head_checked: "kept_head" | "folder_head" | "none"; truncated: boolean; problems: AuditProblem[] };
  certificate: null | { checked: true; status: CertCheck["status"]; valid: boolean; label: string | null; serial?: string; level?: string; agent?: string; operator?: string; expires?: string; issuer?: string; reasons: string[]; retest_due?: boolean; mandate?: { actions: string[]; limits?: unknown[]; human_approval_over?: string; approvers?: string[]; on_behalf?: string }; warnings: string[] } | { checked: false; why: string };
  kinds: Record<string, number>;
  actions: { action: string; calls: number; outcomes: Record<string, number>; decisions: Record<string, number>; amounts_ran: Amounts }[];
  approvals: { approver: string; calls: number; ran: number; signed: number; name_only: number; amounts_ran: Amounts }[];
  approvals_checked: boolean; // true only with a certificate: then the approver keys and nonces were checked
  ask_without_approver: number;
  acts: ActRow[]; // every act receipt in the period, in log order (also the --csv rows)
  denied_or_blocked: ActRow[];
  denied_but_ran: ActRow[];
  unknown_outcome: ActRow[];
  on_behalf: { requester: string; calls: number; signed: number }[];
  builds: { build_sha256: string; receipts: number; first: string; last: string }[];
  no_build: number;
  build_errors: number;
  checked_by: { gateway: number; agent: number };
  problems: AuditProblem[]; // receipt problems that fall in the period, plus problems that are not about one receipt
  sample: null | { n: number; seed: string; population: number; method: string; rows: ActRow[] };
  stopped_now?: string;
  limits: string[];
}

export const AUDIT_LIMITS = [
  "The report shows what the receipt log holds. A call that went around the agent's hooks or stet gateway has no receipt: reconcile the calls with the books (ERP, bank) for the same period.",
  "A receipt signed by the agent's own key is the agent's statement. Receipts with checked_by gateway were checked outside the agent.",
  "Without --cert, the mandate, limits, approvals and builds are not checked: the report only counts what the receipts say.",
  "Without --head (a head you kept) or the folder's own head, lines deleted at the end of the log cannot be found.",
  "A stop (stet act stop) is not a receipt. Calls blocked while the agent was stopped show as blocked; the stop itself does not show.",
  "Daily limits and approvals are checked over the whole log, so a problem can depend on receipts outside the period.",
];

function emptyAmounts(): Amounts {
  return {};
}

function addAmount(a: Amounts, amount: string | undefined, currency: string | undefined): void {
  if (typeof amount !== "string" || typeof currency !== "string" || !AMOUNT_RE.test(amount) || !CURRENCY_RE.test(currency)) return;
  a[currency] = addDecimal(a[currency] ?? "0", amount);
}

function bump(m: Record<string, number>, k: string): void {
  m[k] = (m[k] ?? 0) + 1;
}

function str(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

export function parseHead(v: string): Head {
  const m = /^(\d+):([0-9a-f]{64})$/.exec(v.trim());
  if (!m || Number(m[1]) < 1) throw new Error("--head must be <count>:<sha256 of that line>, for example 120:9f2c… (from an earlier report's log.head)");
  return { count: Number(m[1]), last_sha256: m[2]! };
}

function headTruncated(lines: string[], h: Head): boolean {
  return lines.length < h.count || sha(lines[h.count - 1]!) !== h.last_sha256;
}

/** Position of an id in the sample order: sha256(seed + "\n" + id). Anyone can repeat it. */
export function sampleOrder(seed: string, ids: string[]): string[] {
  return [...ids].sort((a, b) => {
    const x = sha(`${seed}\n${a}`);
    const y = sha(`${seed}\n${b}`);
    return x < y ? -1 : x > y ? 1 : a < b ? -1 : 1;
  });
}

export function buildAuditReport(i: AuditInput): AuditReport {
  if (!DAY_RE.test(i.from) || !DAY_RE.test(i.to) || Number.isNaN(Date.parse(`${i.from}T00:00:00Z`)) || Number.isNaN(Date.parse(`${i.to}T00:00:00Z`))) throw new Error("--from and --to must be dates YYYY-MM-DD");
  if (i.from > i.to) throw new Error("--from is after --to");
  if (i.sample && (!Number.isInteger(i.sample.n) || i.sample.n < 1)) throw new Error("--sample must be a whole number of 1 or more");
  if (i.sample && !i.sample.seed) throw new Error("--sample needs --seed <text>: the seed makes the sample repeatable");

  // Integrity of the whole log: signatures, chain, and the heads.
  const v = verifyLines(i.lines, i.publicPem, i.gatewayPem);
  const integrityProblems: Omit<AuditProblem, "in_period">[] = [...v.problems];
  let truncated = false;
  const headUsed = i.keptHead ? "kept_head" : i.folderHead ? "folder_head" : "none";
  for (const [name, h] of [["kept head", i.keptHead], ["folder head", i.folderHead]] as const) {
    if (h && headTruncated(i.lines, h)) {
      truncated = true;
      integrityProblems.push({ id: `head ${h.count}`, problem: "truncated", detail: `the log does not hold the ${name}: line ${h.count} is missing or was changed` });
    }
  }

  const parsed: { index: number; line: string; r: Receipt | undefined }[] = i.lines.map((line, n) => {
    try {
      const r = JSON.parse(line) as Receipt;
      return { index: n + 1, line, r: r && typeof r === "object" && !Array.isArray(r) ? r : undefined };
    } catch {
      return { index: n + 1, line, r: undefined };
    }
  });

  let before = 0;
  let after = 0;
  let undated = 0;
  const period: { index: number; line: string; r: Receipt }[] = [];
  const periodIds = new Set<string>();
  const outIds = new Set<string>();
  let prevTs = -Infinity;
  for (const p of parsed) {
    if (!p.r) continue;
    const ts = str(p.r.ts);
    const t = ts && ISO_RE.test(ts) ? Date.parse(ts) : NaN;
    if (Number.isNaN(t)) {
      undated++;
      // An undated receipt cannot be placed: it shows as a problem in every period.
      integrityProblems.push({ id: str(p.r.id) ?? `line ${p.index}`, problem: "undated", detail: "ts is not an ISO time in UTC" });
      continue;
    }
    if (t < prevTs) integrityProblems.push({ id: str(p.r.id) ?? `line ${p.index}`, problem: "ts_backwards", detail: "ts is earlier than the ts of a receipt before it" });
    prevTs = Math.max(prevTs, t);
    const day = ts!.slice(0, 10);
    if (day < i.from) {
      before++;
      if (typeof p.r.id === "string") outIds.add(p.r.id);
    } else if (day > i.to) {
      after++;
      if (typeof p.r.id === "string") outIds.add(p.r.id);
    } else {
      period.push({ index: p.index, line: p.line, r: p.r });
      if (typeof p.r.id === "string") periodIds.add(p.r.id);
    }
  }

  // A problem belongs to the period when its id is a receipt in the period, or when it is about no single receipt
  // outside the period (the certificate, a head, a line that does not parse).
  const inPeriod = (id: string) => periodIds.has(id) || !outIds.has(id);
  const seen = new Set<string>();
  const problems: AuditProblem[] = [];
  const addProblem = (p: Omit<AuditProblem, "in_period">, list: AuditProblem[]) => {
    const key = `${p.id}\u0000${p.problem}\u0000${p.detail ?? ""}`;
    if (seen.has(key)) return;
    seen.add(key);
    list.push({ ...p, in_period: inPeriod(p.id) });
  };
  const integrity: AuditProblem[] = [];
  for (const p of integrityProblems) addProblem(p, integrity);
  const certReceiptProblems = i.cert?.receipts?.problems ?? [];
  const certOnly: AuditProblem[] = [];
  for (const p of certReceiptProblems) addProblem(p, certOnly);
  const problemsById = new Map<string, string[]>();
  for (const p of [...integrity, ...certOnly]) problemsById.set(p.id, [...(problemsById.get(p.id) ?? []), p.problem]);
  problems.push(...integrity.filter((p) => p.in_period), ...certOnly.filter((p) => p.in_period));

  // Counts for the period.
  const kinds: Record<string, number> = {};
  const byAction = new Map<string, { calls: number; outcomes: Record<string, number>; decisions: Record<string, number>; amounts_ran: Amounts }>();
  const byApprover = new Map<string, { calls: number; ran: number; signed: number; name_only: number; amounts_ran: Amounts }>();
  const byRequester = new Map<string, { calls: number; signed: number }>();
  const builds = new Map<string, { receipts: number; first: string; last: string }>();
  let noBuild = 0;
  let buildErrors = 0;
  let askWithout = 0;
  const checkedBy = { gateway: 0, agent: 0 };
  const rows: ActRow[] = [];
  for (const { index, line, r } of period) {
    bump(kinds, str(r.kind) ?? "unknown");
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
    const action = str(r.action) ?? "(none)";
    const outcome = str(r.outcome);
    const decision = str(r.decision);
    const ran = outcome !== undefined && RAN.has(outcome);
    const approval = r.approval && typeof r.approval === "object" ? r.approval : undefined;
    const approver = str(approval?.approver) ?? str(r.approved_by);
    const row: ActRow = {
      index,
      id: str(r.id) ?? `line ${index}`,
      ts: r.ts,
      ...(str(r.started_at) ? { started_at: r.started_at } : {}),
      agent: str(r.agent) ?? "",
      action,
      ...(str(r.amount) ? { amount: r.amount } : {}),
      ...(str(r.currency) ? { currency: r.currency } : {}),
      ...(decision ? { decision } : {}),
      ...(outcome ? { outcome } : {}),
      ...(approver ? { approver } : {}),
      approval_signed: approval !== undefined,
      ...(str(r.on_behalf_of) ? { on_behalf_of: r.on_behalf_of } : {}),
      on_behalf_signed: r.on_behalf_request !== undefined && r.on_behalf_request !== null,
      checked_by: r.checked_by === "gateway" ? "gateway" : "agent",
      ...(b ? { build_sha256: b } : {}),
      line_sha256: sha(line),
      problems: problemsById.get(str(r.id) ?? "") ?? [],
    };
    rows.push(row);
    if (row.checked_by === "gateway") checkedBy.gateway++;
    else checkedBy.agent++;
    const a = byAction.get(action) ?? { calls: 0, outcomes: {}, decisions: {}, amounts_ran: emptyAmounts() };
    a.calls++;
    bump(a.outcomes, outcome ?? "(none)");
    bump(a.decisions, decision ?? "(none)");
    if (outcome === "ok" || outcome === "unknown") addAmount(a.amounts_ran, row.amount, row.currency);
    byAction.set(action, a);
    if (decision === "ask") {
      if (!approver) askWithout++;
      else {
        const p = byApprover.get(approver) ?? { calls: 0, ran: 0, signed: 0, name_only: 0, amounts_ran: emptyAmounts() };
        p.calls++;
        if (ran) p.ran++;
        if (approval) p.signed++;
        else p.name_only++;
        if (outcome === "ok" || outcome === "unknown") addAmount(p.amounts_ran, row.amount, row.currency);
        byApprover.set(approver, p);
      }
    }
    if (row.on_behalf_of) {
      const q = byRequester.get(row.on_behalf_of) ?? { calls: 0, signed: 0 };
      q.calls++;
      if (row.on_behalf_signed) q.signed++;
      byRequester.set(row.on_behalf_of, q);
    }
  }

  let sample: AuditReport["sample"] = null;
  if (i.sample) {
    const population = rows.filter((x) => x.outcome !== undefined && RAN.has(x.outcome));
    const byId = new Map(population.map((x) => [x.id, x]));
    const order = sampleOrder(i.sample.seed, [...byId.keys()]).slice(0, i.sample.n);
    sample = {
      n: i.sample.n,
      seed: i.sample.seed,
      population: population.length,
      method: "act receipts in the period that ran or may have run (outcome ok, error, unknown), ordered by sha256(seed + newline + receipt id), first n",
      rows: order.map((id) => byId.get(id)!),
    };
  }

  let certificate: AuditReport["certificate"];
  if (i.cert) {
    const c = i.cert;
    const m = c.mandate;
    certificate = {
      checked: true,
      status: c.status,
      valid: c.valid,
      label: c.label,
      ...(c.serial ? { serial: c.serial } : {}),
      ...(c.level ? { level: c.level } : {}),
      ...(c.agent ? { agent: c.agent } : {}),
      ...(c.operator ? { operator: `${c.operator.legal_name} (${c.operator.domain})` } : {}),
      ...(c.expires ? { expires: c.expires } : {}),
      ...(c.issuer ? { issuer: c.issuer } : {}),
      reasons: [...c.reasons],
      ...(c.retest_due ? { retest_due: true } : {}),
      ...(m ? { mandate: { actions: m.actions, ...(m.limits ? { limits: m.limits } : {}), ...(m.human_approval_over ? { human_approval_over: m.human_approval_over } : {}), ...(m.approvers ? { approvers: m.approvers.map((x) => x.id) } : {}), ...(m.on_behalf ? { on_behalf: String(m.on_behalf) } : {}) } } : {}),
      warnings: [...c.warnings, ...(c.receipts?.warnings ?? [])],
    };
    // Receipt problems were split by period above (bad_receipts); self_declared is a level, not a fault. Every other
    // reason (signature, issuer, revoked, expired on the check date, build_changed, …) counts for the period.
    const certReasons = c.reasons.filter((x) => x !== "bad_receipts" && x !== "self_declared");
    for (const reason of certReasons) problems.push({ id: "certificate", problem: `certificate_${reason}`, detail: c.details.find((d) => d.startsWith(reason)) ?? reason, in_period: true });
  } else certificate = { checked: false, why: i.certError ?? "no --cert given: mandate, limits, approvals and builds were not checked" };
  if (i.certError) problems.push({ id: "certificate", problem: "certificate_unchecked", detail: i.certError, in_period: true });

  const integrityOk = integrity.length === 0;
  const last = i.lines.at(-1);
  return {
    type: "stet-audit-report",
    v: 1,
    ok: integrityOk && problems.length === 0,
    generated: i.generated ?? new Date().toISOString(),
    period: { from: i.from, to: i.to },
    source: i.source,
    log: {
      count: i.lines.length,
      head: last !== undefined ? { count: i.lines.length, last_sha256: sha(last) } : null,
      key_sha256: sha(i.publicPem.trim()),
      before_period: before,
      in_period: period.length,
      after_period: after,
      undated,
      ...(period.length ? { first_in_period: str(period[0]!.r.id), last_in_period: str(period.at(-1)!.r.id) } : {}),
    },
    integrity: { ok: integrityOk, signatures_and_chain: v.ok, head_checked: headUsed, truncated, problems: integrity },
    certificate,
    kinds,
    actions: [...byAction.entries()].sort((a, b) => b[1].calls - a[1].calls || (a[0] < b[0] ? -1 : 1)).map(([action, x]) => ({ action, ...x })),
    approvals: [...byApprover.entries()].sort((a, b) => b[1].calls - a[1].calls || (a[0] < b[0] ? -1 : 1)).map(([approver, x]) => ({ approver, ...x })),
    approvals_checked: !!i.cert && !i.cert.reasons.some((x) => x === "bad_format" || x === "bad_signature" || x === "untrusted_issuer"),
    ask_without_approver: askWithout,
    acts: rows,
    denied_or_blocked: rows.filter((x) => x.outcome === "blocked" || x.decision === "deny"),
    denied_but_ran: rows.filter((x) => x.decision === "deny" && x.outcome !== "blocked"),
    unknown_outcome: rows.filter((x) => x.outcome === "unknown"),
    on_behalf: [...byRequester.entries()].map(([requester, x]) => ({ requester, ...x })),
    builds: [...builds.entries()].sort((a, b) => (a[1].first < b[1].first ? -1 : 1)).map(([build_sha256, x]) => ({ build_sha256, ...x })),
    no_build: noBuild,
    build_errors: buildErrors,
    checked_by: checkedBy,
    problems,
    sample,
    ...(i.stopped ? { stopped_now: i.stopped } : {}),
    limits: AUDIT_LIMITS,
  };
}

// ---------- CSV (one row per act receipt) ----------

const CSV_COLUMNS = ["index", "id", "ts", "started_at", "agent", "action", "amount", "currency", "decision", "outcome", "approver", "approval_signed", "on_behalf_of", "on_behalf_signed", "checked_by", "build_sha256", "line_sha256", "problems"] as const;

/** One CSV cell. Text from receipts is the agent's: cells that a spreadsheet would run as a formula get a leading '. */
export function csvCell(v: unknown): string {
  let s = v === undefined || v === null ? "" : Array.isArray(v) ? v.join(" ") : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function renderCsv(rows: ActRow[]): string {
  const out = [CSV_COLUMNS.join(",")];
  for (const r of rows) out.push(CSV_COLUMNS.map((c) => csvCell((r as unknown as Record<string, unknown>)[c])).join(","));
  return out.join("\r\n") + "\r\n";
}

// ---------- text and markdown ----------

const fmtAmounts = (a: Amounts) => Object.entries(a).map(([c, v]) => `${v} ${c}`).join(", ") || "-";
const fmtCounts = (m: Record<string, number>) => Object.entries(m).map(([k, n]) => `${k} ${n}`).join(", ");
/** Agent-written text in one line: no control characters (terminal escapes), no newlines. */
const clean = (s: string | undefined) => (s ?? "").replace(/[\u0000-\u001f\u007f-\u009f]/g, "?");
const row = (x: ActRow) => `${clean(x.id)}  ${clean(x.ts)}  ${clean(x.action)}${x.amount ? ` ${clean(x.amount)} ${clean(x.currency)}` : ""}  decision ${clean(x.decision) || "-"}  outcome ${clean(x.outcome) || "-"}${x.approver ? `  by ${clean(x.approver)}${x.approval_signed ? " (signed)" : " (name only)"}` : ""}${x.problems.length ? `  [${x.problems.join(", ")}]` : ""}`;

export function renderAuditText(r: AuditReport): string {
  const o: string[] = [];
  const list = (title: string, items: string[], max = 20, count = items.length) => {
    o.push("", `${title} (${count})`);
    o.push(...items.slice(0, max).map((x) => `  ${x}`));
    if (items.length > max) o.push(`  … ${items.length - max} more (--json or --csv)`);
  };
  o.push(`Stet audit report · ${r.period.from} to ${r.period.to} (UTC) · ${clean(r.source)}`);
  o.push(r.ok ? "✓ the log verifies and no problem falls in the period" : `✗ ${r.problems.length} problem${r.problems.length === 1 ? "" : "s"} in the period${r.integrity.ok ? "" : ", the log does not verify"}`);
  o.push("", "Log");
  o.push(`  ${r.log.count} receipts · ${r.log.in_period} in the period · ${r.log.before_period} before · ${r.log.after_period} after${r.log.undated ? ` · ${r.log.undated} undated` : ""}`);
  if (r.log.head) o.push(`  head ${r.log.head.count}:${r.log.head.last_sha256}  (keep it: next time pass --head ${r.log.head.count}:${r.log.head.last_sha256})`);
  o.push(`  receipt key sha256 ${r.log.key_sha256}`);
  o.push(`  signatures and chain: ${r.integrity.signatures_and_chain ? "ok" : "PROBLEMS"} · deleted lines at the end: ${r.integrity.head_checked === "none" ? "not checked (no head)" : r.integrity.truncated ? "FOUND" : `none (${r.integrity.head_checked.replace("_", " ")})`}`);
  o.push("", "Certificate");
  if (r.certificate && r.certificate.checked) {
    const c = r.certificate;
    o.push(`  ${c.label ?? c.status}${c.serial ? ` · serial ${clean(c.serial)}` : ""}${c.agent ? ` · ${clean(c.agent)}` : ""}${c.operator ? ` · ${clean(c.operator)}` : ""}${c.expires ? ` · expires ${c.expires}` : ""}`);
    if (c.reasons.length) o.push(`  reasons: ${c.reasons.join(", ")}`);
    if (c.mandate) o.push(`  mandate: actions ${c.mandate.actions.map(clean).join(", ")}${c.mandate.human_approval_over ? ` · approval over ${clean(c.mandate.human_approval_over)}` : ""}${c.mandate.approvers ? ` · approvers ${c.mandate.approvers.map(clean).join(", ")}` : ""}`);
    if (c.retest_due) o.push("  retest due: a minor build change since the certificate");
    for (const w of c.warnings.slice(0, 5)) o.push(`  warning: ${clean(w)}`);
  } else o.push(`  not checked: ${clean(r.certificate?.why)}`);
  o.push("", `Receipts in the period: ${fmtCounts(r.kinds) || "none"}`);
  o.push(`  act receipts checked by stet gateway ${r.checked_by.gateway} · by the agent itself ${r.checked_by.agent}`);
  list("Actions", r.actions.map((a) => `${clean(a.action)}: ${a.calls} calls · outcomes ${fmtCounts(a.outcomes)} · decisions ${fmtCounts(a.decisions)} · amount ran ${fmtAmounts(a.amounts_ran)}`));
  list(`Approvals by person${r.approvals_checked ? "" : " (not checked: no valid --cert)"}`, [
    ...r.approvals.map((p) => `${clean(p.approver)}: ${p.calls} calls (${p.ran} ran) · ${p.signed} signed · ${p.name_only} name only · amount ran ${fmtAmounts(p.amounts_ran)}`),
    ...(r.ask_without_approver ? [`no approver: ${r.ask_without_approver} calls that needed a person`] : []),
  ], 20, r.approvals.length);
  list("Denied or blocked calls", r.denied_or_blocked.map(row));
  if (r.denied_but_ran.length) list("Denied but ran", r.denied_but_ran.map(row));
  list("Outcome unknown (may have run)", r.unknown_outcome.map(row));
  if (r.on_behalf.length) list("On behalf of other agents", r.on_behalf.map((q) => `${clean(q.requester)}: ${q.calls} calls · ${q.signed} with a signed request`));
  list("Builds seen", [...r.builds.map((b) => `${b.build_sha256.slice(0, 16)}…  ${b.receipts} receipts  ${b.first} to ${b.last}`), ...(r.no_build ? [`no build named: ${r.no_build} receipts`] : []), ...(r.build_errors ? [`build could not be computed: ${r.build_errors} receipts`] : [])], 20, r.builds.length);
  list("Problems in the period", r.problems.map((p) => `${clean(p.id)}  ${p.problem}${p.detail ? `  ${clean(p.detail)}` : ""}`), 40);
  if (r.sample) list(`Sample: ${r.sample.n} of ${r.sample.population}, seed "${clean(r.sample.seed)}"`, r.sample.rows.map((x) => `#${x.index} ${row(x)}  line ${x.line_sha256.slice(0, 16)}…`), 200);
  if (r.stopped_now) o.push("", `The agent is stopped now: ${clean(r.stopped_now)}`);
  o.push("", "Limits of this report");
  o.push(...r.limits.map((l) => `  - ${l}`));
  return o.join("\n");
}

const md = (s: string | undefined) => clean(s).replace(/[\\|`*_<>[\]]/g, (c) => `\\${c}`);
const mdRow = (cells: (string | number)[]) => `| ${cells.map((c) => md(String(c))).join(" | ")} |`;

export function renderAuditMarkdown(r: AuditReport): string {
  const o: string[] = [];
  const table = (head: string[], rows: (string | number)[][]) => {
    if (!rows.length) return o.push("None.", "");
    o.push(mdRow(head), `|${head.map(() => "---").join("|")}|`, ...rows.map(mdRow), "");
  };
  const acts = (xs: ActRow[]) => table(["#", "Receipt", "Time (UTC)", "Action", "Amount", "Decision", "Outcome", "Approver", "Problems"], xs.map((x) => [x.index, x.id, x.ts, x.action, x.amount ? `${x.amount} ${x.currency ?? ""}` : "", x.decision ?? "", x.outcome ?? "", x.approver ? `${x.approver}${x.approval_signed ? " (signed)" : " (name only)"}` : "", x.problems.join(", ")]));
  o.push(`# Stet audit report: ${r.period.from} to ${r.period.to} (UTC)`, "");
  o.push(`Source: ${md(r.source)}. Generated ${r.generated}. Result: **${r.ok ? "the log verifies and no problem falls in the period" : `${r.problems.length} problems in the period${r.integrity.ok ? "" : ", the log does not verify"}`}**.`, "");
  o.push("## Log and integrity", "");
  table(["Item", "Value"], [
    ["Receipts in the log", r.log.count],
    ["In the period / before / after", `${r.log.in_period} / ${r.log.before_period} / ${r.log.after_period}`],
    ["Head (keep for the next period)", r.log.head ? `${r.log.head.count}:${r.log.head.last_sha256}` : "-"],
    ["Receipt key sha256", r.log.key_sha256],
    ["Signatures and chain", r.integrity.signatures_and_chain ? "ok" : "problems"],
    ["Deleted lines at the end", r.integrity.head_checked === "none" ? "not checked (no head)" : r.integrity.truncated ? "found" : `none (${r.integrity.head_checked.replace("_", " ")})`],
  ]);
  o.push("## Certificate", "");
  if (r.certificate && r.certificate.checked) {
    const c = r.certificate;
    table(["Item", "Value"], [
      ["Result", c.label ?? c.status],
      ["Serial", c.serial ?? "-"],
      ["Agent", c.agent ?? "-"],
      ["Operator", c.operator ?? "-"],
      ["Expires", c.expires ?? "-"],
      ["Reasons", c.reasons.join(", ") || "-"],
      ["Mandate actions", c.mandate?.actions.join(", ") ?? "-"],
      ["Person must approve over", c.mandate?.human_approval_over ?? "-"],
      ["Approvers", c.mandate?.approvers?.join(", ") ?? "-"],
    ]);
  } else o.push(`Not checked: ${md(r.certificate?.why)}`, "");
  o.push("## Actions", "");
  table(["Action", "Calls", "Outcomes", "Decisions", "Amount ran"], r.actions.map((a) => [a.action, a.calls, fmtCounts(a.outcomes), fmtCounts(a.decisions), fmtAmounts(a.amounts_ran)]));
  o.push(`## Approvals by person${r.approvals_checked ? "" : " (not checked: no valid certificate)"}`, "");
  table(["Person", "Calls", "Ran", "Signed", "Name only", "Amount ran"], r.approvals.map((p) => [p.approver, p.calls, p.ran, p.signed, p.name_only, fmtAmounts(p.amounts_ran)]));
  if (r.ask_without_approver) o.push(`Calls that needed a person and name no approver: ${r.ask_without_approver}.`, "");
  o.push("## Denied or blocked calls", "");
  acts(r.denied_or_blocked);
  if (r.denied_but_ran.length) {
    o.push("## Denied but ran", "");
    acts(r.denied_but_ran);
  }
  o.push("## Outcome unknown (may have run)", "");
  acts(r.unknown_outcome);
  o.push("## Builds seen", "");
  table(["Build sha256", "Receipts", "First", "Last"], r.builds.map((b) => [b.build_sha256, b.receipts, b.first, b.last]));
  if (r.no_build || r.build_errors) o.push(`No build named: ${r.no_build} receipts. Build could not be computed: ${r.build_errors} receipts.`, "");
  o.push("## Problems in the period", "");
  table(["Receipt", "Problem", "Detail"], r.problems.map((p) => [p.id, p.problem, p.detail ?? ""]));
  if (r.sample) {
    o.push(`## Sample: ${r.sample.n} of ${r.sample.population}`, "", `Seed: \`${md(r.sample.seed)}\`. Method: ${md(r.sample.method)}.`, "");
    acts(r.sample.rows);
  }
  o.push("## Limits of this report", "", ...r.limits.map((l) => `- ${md(l)}`), "");
  return o.join("\n");
}
