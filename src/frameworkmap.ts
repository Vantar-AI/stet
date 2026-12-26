// `stet report --audit --framework <id>`: which outside requirement each piece of Stet evidence answers.
// Two static maps from a requirement id to the Stet evidence for it. Sources (read 23.12.2026):
//   - csa-agentic: CSA Labs white paper "AICM Agentic Control Supplement: Domain-by-Domain Gap Analysis", 2026-03-27,
//     status: draft (labs.cloudsecurityalliance.org/agentic/agentic-aicm-supplement-gap-analysis-v1/). The page
//     defines 15 proposed controls; 7 are mapped below, the other 8 are not. Control titles are the page's own.
//   - nydfs-rfi-2026: NYDFS industry letter of 2026-12-03, request for information on consumer-facing agentic AI
//     (dfs.ny.gov/industry-guidance/industry-letters/il20261203-…). 26 questions to the industry, not rules; 5 are
//     mapped below. The letter gives its questions no titles: the titles here are Stet's own summary.
// `asks` is Stet's own short paraphrase, not the source text: read the source for the exact words.
// A row shows "evidence found" only from material that verified: a log whose signatures and chain hold, and a
// certificate that holds and is tied to that log. Material nobody checked is shown as context, in plain words.
// `coverage` is Stet's own view of how far Stet evidence can answer the requirement at all. No overclaim: `full`
// only when nothing of the requirement is left open. CSA and NYDFS do not review or endorse Stet.
// `in_folder` (per report) says if THIS log and certificate hold such evidence. A requirement never shows as backed
// because the feature exists. Review this table when a source changes.
import { certCheckFacts, type CertCheck } from "./agentcert";
import { approvalAmounts } from "./answers";
import type { AuditReport } from "./audit";
import { sha } from "./keys";
import type { Receipt } from "./receipts";

export type Coverage = "full" | "partial" | "none";
export const COVERAGES: Coverage[] = ["full", "partial", "none"];

export interface Requirement {
  id: string;
  title: string;
  asks: string; // paraphrase
  coverage: Coverage;
  reason: string; // one plain sentence
  source: string; // URL
}

export interface Framework {
  id: string;
  name: string;
  source: string;
  status: string; // what kind of document the source is
  total: number; // controls or questions in the source; only requirements.length of them are mapped
  unit: string; // what the source calls one entry
  titles: "source" | "stet"; // the titles are the source's own, or Stet's summary (the source has none)
  requirements: Requirement[];
}

const CSA = "https://labs.cloudsecurityalliance.org/agentic/agentic-aicm-supplement-gap-analysis-v1/";
const NYDFS = "https://www.dfs.ny.gov/industry-guidance/industry-letters/il20261203-Request-for-Information-Regarding-Consumer-Facing-Agentic-AI";

export const FRAMEWORK_DISCLAIMER =
  "This map is Stet's own reading. CSA and NYDFS do not review or endorse Stet. Stet gives evidence; it makes nobody compliant: the auditor decides if a requirement is met.";

export const FRAMEWORKS: Record<string, Framework> = {
  "csa-agentic": {
    id: "csa-agentic",
    name: "CSA AICM Agentic Control Supplement: Domain-by-Domain Gap Analysis (2026-03-27, draft)",
    source: CSA,
    status: "A draft white paper of CSA Labs with proposed controls. It is not a released CSA standard.",
    total: 15,
    unit: "controls",
    titles: "source",
    requirements: [
      {
        id: "IAM-AG-01",
        title: "Agent Identity Registration and Unique Identification",
        asks: "A unique, lasting id for each agent instance, kept in a central agent registry with its purpose, owning team, allowed tools and scope.",
        coverage: "partial",
        reason: "A Stet certificate in the public registry names the agent id, the operator, the declared purpose and the mandate (allowed actions and limits), but it covers one agent id and not each running instance, and a self-declared certificate is not in the registry.",
        source: CSA,
      },
      {
        id: "IAM-AG-02",
        title: "Scoped Permission Provisioning and Least-Privilege Enforcement",
        asks: "Permissions given per task, limited in time and to named tools and data, and taken back when the task ends.",
        coverage: "partial",
        reason: "The mandate limits the agent to named actions, argument rules, amounts per call and per day and an expiry date, but it is set for the life of the certificate and is not given and taken back per task.",
        source: CSA,
      },
      {
        id: "IAM-AG-03",
        title: "Delegation Chain Management and Non-Escalation",
        asks: "When an agent hands work to a sub-agent, the sub-agent gets a strict subset of the permissions, the chain never adds authority, and each step is logged (the guidance names cryptographic delegation tokens).",
        coverage: "none",
        reason: "Stet has no delegation chain: an agent cannot hand a part of its mandate to a sub-agent, and no token carries a chain of authority; on behalf of (one agent runs one call for a peer, checked against its own mandate or against both mandates) is a different thing and does not count here.",
        source: CSA,
      },
      {
        id: "IAM-AG-04",
        title: "Agent Decommissioning and Credential Revocation",
        asks: "All credentials and permissions of an agent are revoked within five minutes at most after its task ends or it is terminated.",
        coverage: "partial",
        reason: "A revoked certificate goes into a signed revocation list, and stet gateway and stet act check (only with --cert or STET_CERT) deny a revoked agent and read the registry again when their copy is older than 300 seconds by default (--status-max-age), but a published list stays good until its next_update (24 hours by default, 1 hour to 31 days) and nothing records when a revocation reached the agent, so Stet does not show a revocation within five minutes.",
        source: CSA,
      },
      {
        id: "LOG-AG-01",
        title: "Agent Behavioral Baseline and Drift Detection",
        asks: "A versioned baseline of the expected tool use, resource use, data access and plans of each agent, constant monitoring for drift from it, and alerts (the guidance sends them to a SIEM).",
        coverage: "none",
        reason: "Stet keeps no behavioural baseline, runs no drift detection and sends no alerts; it supplies only raw material for one, the signed act receipts of the calls that go through the agent's hooks or stet gateway, and with --cert this report flags calls outside the mandate and build changes after the fact.",
        source: CSA,
      },
      {
        id: "SEF-AG-01",
        title: "Agent Kill-Switch and Emergency Interruption",
        asks: "A kill switch that stops all activity of an agent at once, revokes its credentials, keeps the session artifacts for forensic review, can be used without technical access, and is tested at set intervals.",
        coverage: "partial",
        reason: "stet act stop and a certificate revocation make stet act check and stet gateway deny every later call, but only for calls that go through them, a stop is not a receipt, and this map reads no record of a kill-switch test.",
        source: CSA,
      },
      {
        id: "GRC-AG-01",
        title: "Agentic Action Risk Thresholds and Pre-Approval Gates",
        asks: "Written risk thresholds per action type, resource sensitivity and impact; an action approaching or exceeding a threshold pauses for a person's review; the thresholds are versioned and reviewed.",
        coverage: "partial",
        reason: "The mandate can make a call wait for a person (over an amount, on a failed argument rule with on_fail ask, or for a signed-only action), and the approver signs that one call with their own key, but the gate is an amount, an argument rule or a signed-only action and not a risk class per resource and impact, and the review of the thresholds is the company's own process.",
        source: CSA,
      },
    ],
  },
  "nydfs-rfi-2026": {
    id: "nydfs-rfi-2026",
    name: "NYDFS request for information on consumer-facing agentic AI (2026-12-03)",
    source: NYDFS,
    status: "A request for information with questions to the industry. It sets no rules, so no answer here means compliance.",
    total: 26,
    unit: "questions",
    titles: "stet",
    requirements: [
      {
        id: "Q11",
        title: "Tell an agent's action from a person's action",
        asks: "How far can an action by a person be told from an action by an agentic system, on what conditions, and how is that checked?",
        coverage: "partial",
        reason: "An act receipt is signed with the agent's receipt key or the gateway key and names the agent, and an approval is signed with a person's own key, but this holds only for calls that have a receipt, and a receipt signed by the agent's own key is the agent's own statement.",
        source: NYDFS,
      },
      {
        id: "Q12",
        title: "Records of what the agent relied on",
        asks: "How are the information, data and reasoning that an agent relied on documented and kept, by whom, and what cannot be captured?",
        coverage: "partial",
        reason: "Read receipts name the facts the agent read with their hashes, act receipts can hold hashes of the arguments and the result (both optional), and a receipt can hold one build hash whose manifest in the operator's folder names model, tools and prompt files, but Stet keeps hashes and not the data, and never the model's reasoning.",
        source: NYDFS,
      },
      {
        id: "Q15",
        title: "How an authorization is documented and kept",
        asks: "How is a consumer's authorization to an agentic system documented, passed on and kept as evidence, and what shows that it was not changed without the consumer's consent?",
        coverage: "partial",
        reason: "The mandate's hash is in the certificate and in the receipts, a person can sign the mandate, and a signed approval binds one person to one call, so a later change shows, but the mandate comes from the operator's responsible person: Stet has no flow in which a consumer gives or changes an authorization.",
        source: NYDFS,
      },
      {
        id: "Q17",
        title: "Who can stop an unauthorized action",
        asks: "What can detect, prevent or stop an unauthorized action of an agentic system, and who in the stack can do it?",
        coverage: "partial",
        reason: "stet gateway (a process outside the agent, with its own key) denies calls outside the mandate and makes a call wait for a person, the operator can stop the agent, and the issuer can revoke its certificate, but only for calls that go through the gateway or the agent's hooks, and only a certificate that names the gateway key shows that the key is not the operator's second key.",
        source: NYDFS,
      },
      {
        id: "Q20",
        title: "Monitoring of vendors' agents",
        asks: "Can entities at different levels of the stack monitor the AI agents their vendors use, and what makes that hard?",
        coverage: "partial",
        reason: "A customer can verify a vendor agent's certificate and status in the public registry and can check a copy of its receipt log with this report without access to the vendor's machine, but only when the vendor hands over the log, and Stet has no live monitoring feed.",
        source: NYDFS,
      },
    ],
  },
};

export const FRAMEWORK_IDS = Object.keys(FRAMEWORKS);

/** The framework for an id, or an error that lists the ids. */
export function frameworkById(id: string): Framework {
  if (!Object.hasOwn(FRAMEWORKS, id)) throw new Error(`--framework ${JSON.stringify(id)} is not known: use ${FRAMEWORK_IDS.join(" or ")}`);
  return FRAMEWORKS[id]!;
}

/** What audit.ts hands over: the report, the raw lines and the certificate check. Nothing here is a judgement yet. */
export interface EvidenceInput {
  report: Omit<AuditReport, "framework">;
  totalLines: number; // lines in the whole log (also lines that do not parse)
  all: { line: string; r: Receipt }[]; // every line that parses as an object, whatever its date
  period: { line: string; r: Receipt }[]; // of those, the lines dated in the period
  cert?: CertCheck; // the result of stet agent verify on the whole log (carries its CertCheckFacts)
  stopFile: boolean;
}

/** Receipt problems that are about what the agent did, not about whose log or certificate this is. */
const BEHAVIOUR_PROBLEMS = new Set(["action_outside_mandate", "approval_bad", "approval_reused", "args_rules_mismatch", "args_unchecked", "bad_act", "on_behalf_denied", "over_limit", "requester_cert_missing", "requester_not_allowed", "requester_status_unknown", "requester_unsigned", "ts_backwards", "unapproved", "not_via_gateway"]);
const SKEW_MS = 5 * 60_000;
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;

/**
 * Every fact the framework section may use, built in one place (evidenceFacts). Each field is TRUE or above 0 only
 * after the verification step named in its comment succeeded. `in_folder` reads only these fields; no term reads a
 * warning text, a missing reason or an empty problem list. The `ctx_` fields are context for the evidence text only.
 */
export interface EvidenceFacts {
  // ----- the log, checked with the keys given to the report -----
  log_verified: boolean; // receipts.verifyLines over the whole log: every signature and the hash chain hold
  lines: number; // lines in the whole log
  acts: number; // period act receipts whose own signature verified (audit.ts verifyCanonical), without the receipts of a kill-switch drill (isDrillReceipt: a drill is not a call); 0 unless log_verified
  blocked: number; // of `acts`: outcome blocked or decision deny
  denied_ran: number; // of `acts`: decision deny, outcome not blocked
  asks: number; // of `acts`: decision ask
  hashed_acts: number; // of `acts`: holds args_sha256 or result_sha256
  reads: number; // period read receipts; 0 unless log_verified (verifyLines checked their signatures)
  fact_reads: number; // of `reads`: names at least one fact with a sha256
  builds: number; // distinct build hashes in period receipts without the drill receipts; 0 unless log_verified
  // ----- the certificate, from the steps of stet agent verify (agentcert.ts CertCheckFacts) -----
  cert_checked: boolean; // a certificate check ran and returned its facts
  cert_self_declared: boolean; // the certificate's level is self_declared
  cert_signature: boolean; // verifySealed: with the trusted issuer key (Stet) or with agent.receipt_key (self-declared)
  cert_issuer_trusted: boolean; // Stet: trustedKey found the issuer key under the roots for the issue date
  cert_in_log: boolean; // Stet: verifyLog succeeded AND the log holds an issue or renew entry with this certificate's hash
  cert_list_verified: boolean; // Stet: verifyRevocations succeeded (and the list's log head fits the log)
  cert_in_dates: boolean; // not_before <= the check day <= expires, compared here
  cert_tied: boolean; // log_verified, at least one line, and EVERY line of the whole log: names the certificate's agent, was accepted by the certificate check with one of the certificate's keys, and carries no other mandate hash
  cert_passed: boolean; // the check's own verdict is valid (or self_declared), or each of its reasons is one this map can back with a fact (behaviour-only receipt problems; a renewal after the last call of the period)
  cert_usable: boolean; // signature, tie, dates and verdict hold; for Stet also issuer, log entry and list_fresh (a verified list of any other age shows nothing about today)
  stet_cert: boolean; // cert_usable and not self-declared
  mandate_complete: boolean; // cert_usable, the check counted 0 hidden fields that were not disclosed, and the certificate carries a mandate summary
  mandate_signed: boolean; // mandate_complete and the check returned a mandate signature that verified
  gates: number; // mandate_complete: rules that make a call wait for a person (amount, on_fail ask rules, signed-only actions)
  valid_approvals: number; // of `asks`, with stet_cert and the audit's approvals check on: approvals the audit marked valid
  // ----- revocation -----
  revocation_usable: boolean; // Stet certificate with signature, issuer, log entry and tie, whose verdict is valid or differs only by expired / revoked (each backed below), behaviour-only receipt problems, or a covered renewal
  list_fresh: boolean; // cert_list_verified, next_update is after the check time, and `updated` is not after the clock
  revoked_by_list: boolean; // cert_list_verified and the list names this serial
  revoked_by_log: boolean; // verifyLog succeeded and the log holds a revoke entry for this serial
  revoked: boolean; // revocation_usable and (revoked_by_list or revoked_by_log)
  // ----- the gateway -----
  gateway_acts: number; // of `acts`, with stet_cert: lines the certificate check accepted with the gateway key THE CERTIFICATE names
  gateway_proven: boolean; // gateway_acts > 0, the certificate names a gateway key (its fingerprint was computed), and every act line of the whole log that says checked_by gateway was accepted with that key
  gateway_status: number; // of `gateway_acts`, with gateway_proven: receipts that name the revocation list their decision used
  // ----- context only (never decides in_folder) -----
  ctx_period_receipts: number;
  ctx_drills: number; // period receipts of a kill-switch drill whose signature verified (isDrillReceipt): in no count above
  ctx_odd_drills: number; // period act receipts whose signature verified, with a `drill` member that is not of a drill: counted as calls
  ctx_act_lines: number; // act lines in the period, verified or not, without ctx_drills
  ctx_cert_agent_acts: number; // with cert_tied: period acts accepted with the certificate's receipt key
  ctx_cert_gateway_acts: number; // with cert_tied: period acts accepted with the certificate's gateway key
  ctx_report_gateway_acts: number; // period acts that verified with the key passed as gateway key to the report
  ctx_blocked: { agent: number; gateway: number; report_gateway: number }; // the same three counts over the denied or blocked calls only
  ctx_foreign_lines: number; // lines that name another agent than the certificate
  ctx_unbound_lines: number; // lines the certificate check did not accept, or with another mandate hash
  ctx_gateway_named: boolean;
  ctx_gateway_claims: number; // whole log: act lines that say checked_by gateway
  ctx_gateway_accepted: number; // whole log: of those claims, lines accepted with the certificate's gateway key
  ctx_check_day: string; // the day the certificate check judged dates and next_update on (the last day of the period, or today)
  ctx_hidden_fields: number;
  ctx_list: { given: boolean; updated?: string; next_update?: string };
  ctx_log_given: boolean;
  ctx_log_verified: boolean;
  ctx_renewed_on?: string;
  ctx_reasons: string[];
  ctx_receipt_problems: string[];
  ctx_status: { claims: number; by_cert_gateway: number; future: number; oldest_seconds?: number };
  ctx_gate_amount?: string; // with mandate_complete: the amount above which a person must approve
  ctx_gate_ask_rules: number; // with mandate_complete: actions with an argument rule that asks a person
  ctx_gate_signed_only: number; // with mandate_complete: signed-only actions
  ctx_approval_objects: number; // approval objects in period act lines that are not counted as valid
  ctx_stop_file: boolean; // a STOP file is in the folder now; nobody signs it
}

/**
 * The receipt of a kill-switch drill: what `stet agent drill` writes, and nothing else. `drill` is a free member of a
 * signed receipt, so on its own it must not take a call out of the counts.
 */
function isDrillReceipt(r: Receipt | undefined): boolean {
  const d = (r as { drill?: unknown } | undefined)?.drill;
  return !!d && typeof d === "object" && !Array.isArray(d) && r!.tool === "stet agent drill" && r!.outcome === "blocked";
}

export function evidenceFacts(i: EvidenceInput): EvidenceFacts {
  const r = i.report;
  const c = i.cert;
  const cf = c ? certCheckFacts(c) : undefined;
  const log_verified = r.integrity.signatures_and_chain === true;
  const raw = new Map(i.period.map((p) => [sha(p.line), p.r]));
  const verifiedRows = log_verified ? r.acts.filter((x) => x.signed_by === "agent" || x.signed_by === "gateway") : [];
  // The receipt of a drill: no call was made, so it is in no count of calls. Every other receipt is a call.
  const drillSha = new Set(verifiedRows.filter((x) => isDrillReceipt(raw.get(x.line_sha256))).map((x) => x.line_sha256));
  const signedRows = verifiedRows.filter((x) => !drillSha.has(x.line_sha256));
  const rowSha = new Set(signedRows.map((x) => x.line_sha256));
  const isBlocked = (x: (typeof signedRows)[number]) => x.outcome === "blocked" || x.decision === "deny";
  const reads = log_verified ? i.period.filter((p) => p.r.kind === "read") : [];

  // ----- certificate -----
  const reasons: string[] = c?.reasons ?? [];
  const self = cf?.self_declared === true;
  const day = cf ? new Date(cf.check_ms).toISOString().slice(0, 10) : "";
  const cert_in_dates = !!c && !!cf && typeof c.not_before === "string" && typeof c.expires === "string" && c.not_before <= day && day <= c.expires;
  const lineOk = (p: { line: string; r: Receipt }) => typeof c?.agent === "string" && p.r.agent === c.agent && cf!.accepted.has(sha(p.line)) && (p.r.mandate_sha256 === undefined || p.r.mandate_sha256 === cf!.mandate_sha256);
  const tiedLines = cf ? i.all.filter(lineOk).length : 0;
  const cert_tied = !!cf && log_verified && cf.receipts_given && i.totalLines > 0 && tiedLines === i.totalLines;
  const problems = [...new Set((c?.receipts?.problems ?? []).map((p) => p.problem))];
  const renewalCovers = cf?.log.renewed_on !== undefined && r.acts.every((x) => x.ts.slice(0, 10) <= cf.log.renewed_on!);
  const revoked_by_list = cf?.revocation.verified === true && cf.revocation.listed === true;
  const revoked_by_log = cf?.log.verified === true && cf.log.revoke_entry === true;
  // A reason this map can back with a fact of its own. Any other reason, also one a later version adds, is not backed.
  const backed = (x: string, forRevocation: boolean) =>
    ((x === "bad_receipts" || x === "receipts_unchecked") && problems.length > 0 && problems.every((p) => BEHAVIOUR_PROBLEMS.has(p) || p === "mandate_hidden")) ||
    (x === "superseded" && renewalCovers) ||
    (self && x === "self_declared") ||
    (forRevocation && x === "expired" && !!c && typeof c.expires === "string" && day > c.expires) ||
    (forRevocation && x === "revoked" && (revoked_by_list || revoked_by_log));
  const passed = (forRevocation: boolean) => !!c && (c.valid === true || c.status === "self_declared" || (reasons.length > 0 && reasons.every((x) => backed(x, forRevocation))));
  const cert_signature = cf?.signature_verified === true;
  const cert_in_log = cf?.log.verified === true && cf.log.issue_entry === true;
  const cert_list_verified = cf?.revocation.verified === true;
  const stetBase = !self && cert_signature && cf?.issuer_trusted === true && cert_in_log && cert_tied;
  const cert_passed = passed(false);
  const nu = cf?.revocation.next_update;
  const up = cf?.revocation.updated;
  const list_fresh = cert_list_verified && typeof nu === "string" && typeof up === "string" && Date.parse(nu) >= cf!.check_ms && Date.parse(up) <= Date.now() + SKEW_MS;
  const cert_usable = cert_in_dates && cert_passed && (self ? cert_signature && cert_tied : stetBase && list_fresh);
  const stet_cert = cert_usable && !self;
  const m = cert_usable && cf!.hidden_fields === 0 ? c!.mandate : undefined;
  const mandate_complete = m !== undefined;
  const rules = m?.arg_rules && typeof m.arg_rules === "object" ? Object.values(m.arg_rules) : [];
  const asksPerson = (a: unknown) => !!a && typeof a === "object" && Object.values(a).some((rule) => !!rule && typeof rule === "object" && (rule as { on_fail?: unknown }).on_fail === "ask");
  const askRules = rules.filter(asksPerson).length;
  const signedOnly = Object.values(m?.on_behalf_actions ?? {}).filter((x) => x === "signed_only").length;
  const overs = m ? approvalAmounts(m) : [];
  const gates = m ? (overs.length ? 1 : 0) + askRules + signedOnly : 0;
  const valid_approvals = stet_cert && r.approvals_checked === true ? signedRows.filter((x) => x.decision === "ask" && x.approval === "valid").length : 0;

  // ----- revocation -----
  const revocation_usable = stetBase && passed(true);

  // ----- gateway: which of the CERTIFICATE's keys accepted each line -----
  const certSigner = (lineSha: string) => (cert_tied ? cf!.accepted.get(lineSha) : undefined);
  const gatewayRows = stet_cert ? signedRows.filter((x) => certSigner(x.line_sha256) === "gateway") : [];
  const claimLines = i.all.filter((p) => p.r.kind === "act" && p.r.checked_by === "gateway");
  const claims = claimLines.length;
  const accepted = cf ? claimLines.filter((p) => cf.accepted.get(sha(p.line)) === "gateway").length : 0;
  const gateway_proven = gatewayRows.length > 0 && cf!.gateway_key_sha256 !== undefined && accepted === claims;
  // A status that names a list: a plain object with a list time that parses and a list hash.
  const statusOf = (x: Receipt) => {
    const st = x.status && typeof x.status === "object" && !Array.isArray(x.status) ? (x.status as unknown as Record<string, unknown>) : undefined;
    const at = st && typeof st.list_updated === "string" && ISO_UTC.test(st.list_updated) ? Date.parse(st.list_updated) : NaN;
    return st && !Number.isNaN(at) && typeof st.list_sha256 === "string" && /^[0-9a-f]{64}$/.test(st.list_sha256) ? at : undefined;
  };
  const ctx_status: EvidenceFacts["ctx_status"] = { claims: 0, by_cert_gateway: 0, future: 0 };
  for (const x of signedRows) {
    const rr = raw.get(x.line_sha256);
    const at = rr ? statusOf(rr) : undefined;
    if (at === undefined) continue;
    ctx_status.claims++;
    if (gateway_proven && certSigner(x.line_sha256) === "gateway") ctx_status.by_cert_gateway++;
    const decided = Date.parse(typeof rr!.started_at === "string" && ISO_UTC.test(rr!.started_at) ? rr!.started_at : x.ts);
    const listAge = (decided - at) / 1000;
    if (!Number.isFinite(listAge) || listAge < 0) ctx_status.future++;
    else ctx_status.oldest_seconds = Math.max(ctx_status.oldest_seconds ?? 0, listAge);
  }

  return {
    log_verified,
    lines: i.totalLines,
    acts: signedRows.length,
    blocked: signedRows.filter(isBlocked).length,
    denied_ran: signedRows.filter((x) => x.decision === "deny" && x.outcome !== "blocked").length,
    asks: signedRows.filter((x) => x.decision === "ask").length,
    hashed_acts: [...rowSha].filter((h) => typeof raw.get(h)?.args_sha256 === "string" || typeof raw.get(h)?.result_sha256 === "string").length,
    reads: reads.length,
    fact_reads: reads.filter((p) => Array.isArray(p.r.facts) && p.r.facts.some((x) => !!x && typeof x === "object" && typeof x.sha256 === "string" && x.sha256 !== "")).length,
    builds: log_verified ? new Set(i.period.filter((p) => typeof p.r.build_sha256 === "string" && p.r.build_sha256 !== "" && !drillSha.has(sha(p.line))).map((p) => p.r.build_sha256)).size : 0,
    cert_checked: !!c && !!cf,
    cert_self_declared: self,
    cert_signature,
    cert_issuer_trusted: cf?.issuer_trusted === true,
    cert_in_log,
    cert_list_verified,
    cert_in_dates,
    cert_tied,
    cert_passed,
    cert_usable,
    stet_cert,
    mandate_complete,
    mandate_signed: mandate_complete && c!.mandate_signature !== undefined,
    gates,
    valid_approvals,
    revocation_usable,
    list_fresh,
    revoked_by_list,
    revoked_by_log,
    revoked: revocation_usable && (revoked_by_list || revoked_by_log),
    gateway_acts: gatewayRows.length,
    gateway_proven,
    gateway_status: ctx_status.by_cert_gateway,
    ctx_period_receipts: i.period.length,
    ctx_drills: drillSha.size,
    ctx_odd_drills: signedRows.filter((x) => (raw.get(x.line_sha256) as { drill?: unknown } | undefined)?.drill !== undefined).length,
    ctx_act_lines: r.acts.length - drillSha.size,
    ctx_cert_agent_acts: signedRows.filter((x) => certSigner(x.line_sha256) === "agent").length,
    ctx_cert_gateway_acts: signedRows.filter((x) => certSigner(x.line_sha256) === "gateway").length,
    ctx_report_gateway_acts: signedRows.filter((x) => x.signed_by === "gateway").length,
    ctx_blocked: {
      agent: signedRows.filter((x) => isBlocked(x) && certSigner(x.line_sha256) === "agent").length,
      gateway: signedRows.filter((x) => isBlocked(x) && certSigner(x.line_sha256) === "gateway").length,
      report_gateway: signedRows.filter((x) => isBlocked(x) && x.signed_by === "gateway").length,
    },
    ctx_foreign_lines: typeof c?.agent === "string" ? i.totalLines - i.all.filter((p) => p.r.agent === c.agent).length : 0,
    ctx_unbound_lines: i.totalLines - tiedLines,
    ctx_gateway_named: cf?.gateway_key_sha256 !== undefined,
    ctx_gateway_claims: claims,
    ctx_gateway_accepted: accepted,
    ctx_check_day: day,
    ctx_hidden_fields: cf?.hidden_fields ?? 0,
    ctx_list: { given: cf?.revocation.given === true, updated: up, next_update: nu },
    ctx_log_given: cf?.log.given === true,
    ctx_log_verified: cf?.log.verified === true,
    ctx_renewed_on: cf?.log.renewed_on,
    ctx_reasons: reasons,
    ctx_receipt_problems: problems,
    ctx_status,
    ctx_gate_amount: overs.length ? overs.join(" or ") : undefined,
    ctx_gate_ask_rules: askRules,
    ctx_gate_signed_only: signedOnly,
    ctx_approval_objects: r.acts.filter((x) => x.approval !== undefined).length - valid_approvals,
    ctx_stop_file: i.stopFile,
  };
}

export interface FrameworkRow extends Requirement {
  in_folder: boolean; // this log and certificate hold VERIFIED evidence for the requirement
  evidence: string[]; // what was found here, what is present but not checked, and what is missing
}

export interface FrameworkSection {
  framework: string;
  name: string;
  source: string;
  status: string;
  mapped: string; // "7 of 15 controls": the map is not the whole source
  titles: "source" | "stet";
  disclaimer: string;
  rows: FrameworkRow[];
}

/** "1 act receipt" / "3 act receipts". */
const n = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;
const age = (s: number) => (s < 120 ? `${Math.round(s)} seconds` : s < 7200 ? `${Math.round(s / 60)} minutes` : s < 172800 ? `${Math.round(s / 3600)} hours` : `${Math.round(s / 86400)} days`);

/**
 * The framework section of an audit report: each requirement with the evidence this period holds. Read-only.
 * `in_folder` reads only EvidenceFacts fields (see there for the verification step behind each one). The report and
 * the certificate result are read here only to write the context text. Text in `evidence` can hold operator-written
 * names (the renderers clean them).
 */
export function frameworkSection(id: string, i: EvidenceInput): FrameworkSection {
  const f = frameworkById(id);
  const r = i.report;
  const F = evidenceFacts(i);
  const cert = r.certificate && r.certificate.checked ? r.certificate : undefined;
  const self = F.cert_self_declared;
  const mandate = F.mandate_complete ? i.cert?.mandate : undefined;

  // ----- why a certificate is not used: the first step that did not succeed -----
  const noCert = r.certificate && !r.certificate.checked ? `no certificate checked (${r.certificate.why})` : "no certificate checked";
  const certName = cert ? `certificate ${cert.serial ?? "(no serial)"} for ${cert.agent ?? "(no agent)"}${cert.operator ? `, operator ${cert.operator}` : ""}` : "";
  const because = (forRevocation: boolean): string | undefined =>
    !cert
      ? undefined
      : !F.cert_checked
        ? "the certificate check gave no result for this file: nothing in it is used"
        : !F.cert_signature
          ? "the certificate's signature did not verify: nothing in it is used"
          : !self && !F.cert_issuer_trusted
            ? "the certificate's issuer key is not trusted: nothing in it is used"
            : !self && !F.cert_in_log
              ? `${!F.ctx_log_given ? "the issuer's log was not read (pass --log, or run without --offline)" : !F.ctx_log_verified ? "the issuer's log did not verify" : "the verified log holds no entry for this certificate"}: nothing shows that the certificate is in the log, so nothing in it is used`
              : !F.log_verified
                ? "the receipt log does not verify, so the certificate is not tied to this log: nothing in it is used"
                : F.lines === 0
                  ? "the certificate is not tied to this log: the log has no receipts to check it against"
                  : !F.cert_tied
                    ? `the certificate is not tied to this log: ${F.ctx_foreign_lines ? `${F.ctx_foreign_lines} of ${n(F.lines, "receipt")} in the whole log ${F.ctx_foreign_lines === 1 ? "names" : "name"} another agent than the certificate` : `${F.ctx_unbound_lines} of ${n(F.lines, "receipt")} in the whole log ${F.ctx_unbound_lines === 1 ? "does" : "do"} not verify with a key the certificate names, or ${F.ctx_unbound_lines === 1 ? "names" : "name"} another mandate`}`
                    : forRevocation
                      ? undefined
                      : !self && !F.cert_list_verified
                        ? `${F.ctx_list.given ? "the revocation list did not verify" : "no revocation list was read"}: nothing shows that the certificate is still in force, so nothing in it is used`
                        : !self && !F.list_fresh && !F.revoked_by_list && !F.revoked_by_log
                          ? `the revocation list is not fresh on the check date: nothing shows that the certificate is still in force (${F.ctx_list.next_update === undefined ? `updated ${F.ctx_list.updated}, it names no next_update` : `updated ${F.ctx_list.updated}, next update ${F.ctx_list.next_update}`}), so nothing in it is used`
                        : !F.cert_passed || !F.cert_in_dates
                          ? `the certificate does not hold for this period (${F.ctx_reasons.join(", ") || "its dates"}): it is not used as evidence`
                          : undefined;
  const unused = because(false);
  const periodNote = F.ctx_period_receipts === 0 ? ["no receipts in the period"] : F.ctx_act_lines === 0 ? ["no calls in the period"] : [];
  const renewalLine = F.ctx_renewed_on ? [`replaced on ${F.ctx_renewed_on}: covers the calls up to that day`] : [];
  const warningLines = cert?.warnings.length ? [`the certificate check adds: ${[...new Set(cert.warnings)].join("; ")}`] : [];
  const certLines = !cert
    ? [noCert]
    : unused
      ? [`${certName}: present, not used`, ...renewalLine, unused, ...periodNote, ...warningLines]
      : [
          `${certName}: ${cert.label ?? (self ? "self-declared" : cert.status)}${F.ctx_reasons.length ? ` (${F.ctx_reasons.join(", ")})` : ""}`,
          F.lines === 1 ? "tied to this log: the 1 receipt of the whole log names its agent and verifies with a key it names" : `tied to this log: all ${F.lines} receipts of the whole log name its agent and verify with a key it names`,
          ...(self ? [] : [`its signature, its issuer key, its entry in the issuer's log and the revocation list verified; the list is fresh on the check date ${F.ctx_check_day}; a revocation after that day does not show with these files`]),
          ...renewalLine,
          ...periodNote,
          ...(F.ctx_receipt_problems.length ? [`the certificate's receipt check found problems in the whole log (${F.ctx_receipt_problems.join(", ")}): see Problems in the period, and run a report for the days outside it`] : []),
          ...warningLines,
        ];
  const selfNote = "the operator wrote this mandate itself; Stet did not check it";
  const hiddenLine = `${n(F.ctx_hidden_fields, "field")} of the certificate ${F.ctx_hidden_fields === 1 ? "is" : "are"} hidden and not disclosed: the mandate view is not complete, so it is not used as evidence`;
  const mandateLines = mandate
    ? [`mandate in the ${self ? "self-declared " : ""}certificate: ${n(mandate.actions.length, "action")}, ${n(mandate.limits?.length ?? 0, "limit")}, argument rules for ${n(mandate.arg_rules && typeof mandate.arg_rules === "object" ? Object.keys(mandate.arg_rules).length : 0, "action")}${cert!.expires ? `, certificate expires ${cert!.expires}` : ""}`, ...renewalLine, ...(self ? [selfNote] : [])]
    : !cert
      ? [`${noCert}: no mandate seen`]
      : unused
        ? [...renewalLine, unused]
        : F.ctx_hidden_fields > 0
          ? [hiddenLine]
          : ["the certificate names no mandate"];
  const sig = F.mandate_signed ? i.cert?.mandate_signature : undefined;
  const sigLine = sig ? `mandate signed by ${sig.signed_by} at ${sig.signed_at}${sig.key_confirmed ? " (the issuer confirmed the key)" : " (key not confirmed by an issuer: the operator's word)"}` : "no mandate signature that verifies";

  // ----- the log -----
  const brokenLog = "the log does not verify (see Log and integrity): nothing in it is counted as evidence";
  const unsigned = F.ctx_act_lines - F.acts;
  // Who signed: named by the certificate's keys when the certificate is tied to the log, never by which flag carried a key.
  const signersOf = (c: { agent: number; gateway: number; report_gateway: number }) =>
    F.cert_tied
      ? `${c.agent} with the certificate's receipt key (the agent's own statement), ${c.gateway} with the gateway key the certificate names`
      : `with the keys given to this report; no certificate that holds says whose keys they are${c.report_gateway ? ` (${c.report_gateway} with the key passed as gateway key)` : ""}`;
  const signers = signersOf({ agent: F.ctx_cert_agent_acts, gateway: F.ctx_cert_gateway_acts, report_gateway: F.ctx_report_gateway_acts });
  const drillNote = F.ctx_drills ? [`${n(F.ctx_drills, "kill-switch drill record")} in the period (${F.ctx_drills === 1 ? "a receipt" : "receipts"} of stet agent drill, blocked, with a drill member): ${F.ctx_drills === 1 ? "not a call" : "not calls"}, not counted`] : [];
  if (F.ctx_odd_drills) drillNote.push(`${n(F.ctx_odd_drills, "receipt")} ${F.ctx_odd_drills === 1 ? "carries" : "carry"} a drill member that does not fit a drill (counted as ${F.ctx_odd_drills === 1 ? "a call" : "calls"})`);
  const logLines = !F.log_verified
    ? [brokenLog, ...(F.ctx_act_lines ? [`${n(F.ctx_act_lines, "act line")} present in the period, not counted`] : [])]
    : [F.acts ? `${n(F.acts, "act receipt")} in the period ${F.acts === 1 ? "verifies" : "verify"}: ${signers}` : F.ctx_drills ? "no act receipts of calls in the period" : F.ctx_period_receipts ? "no act receipts in the period" : "no receipts in the period", ...(unsigned ? [`${n(unsigned, "act line")} signed by no known key: not counted`] : []), ...drillNote];
  const approvalLines = [
    `${n(F.asks, "call")} needed a person: ${n(F.valid_approvals, "signed approval")} checked and valid`,
    ...(F.ctx_approval_objects ? [`${n(F.ctx_approval_objects, "approval object")} in the receipts, not checked${F.stet_cert ? " or not valid" : ""}: not counted${F.stet_cert ? "" : " (a check needs a Stet certificate that holds, is tied to this log and lists the approvers)"}`] : []),
    ...(r.approvals.some((p) => p.name_only > 0) || r.ask_without_approver ? [`${r.approvals.reduce((s, p) => s + p.name_only, 0)} with a name only, ${r.ask_without_approver} without an approver`] : []),
  ];
  const blockedLine = F.log_verified ? `${n(F.blocked, "denied or blocked call")} in the period${F.blocked ? `, signed ${signersOf(F.ctx_blocked)}` : ""}${F.denied_ran ? `; ${F.denied_ran} denied but ran` : ""}` : brokenLog;
  const gatewayLine = !F.log_verified
    ? brokenLog
    : F.gateway_proven
      ? `${n(F.gateway_acts, "act receipt")} in the period ${F.gateway_acts === 1 ? "verifies" : "verify"} with the gateway key the Stet certificate names (matched by the key itself, not by the flag that carried it); every line of the whole log that says checked_by gateway (${F.ctx_gateway_claims}) is signed by that key`
      : F.stet_cert && F.ctx_gateway_named
        ? `no gateway evidence: ${F.ctx_gateway_claims} of the whole log's act lines say checked_by gateway, ${F.ctx_gateway_accepted} of them verify with the gateway key the Stet certificate names, ${F.gateway_acts} in the period`
        : `no gateway evidence: ${F.stet_cert ? "the Stet certificate names no gateway key" : "no Stet certificate that holds names a gateway key"}${F.ctx_report_gateway_acts ? `; ${n(F.ctx_report_gateway_acts, "act receipt")} ${F.ctx_report_gateway_acts === 1 ? "verifies" : "verify"} with the key passed as gateway key, which is context, not evidence of a check outside the agent` : ""}`;
  const stopLine = F.ctx_stop_file ? "a stop file is present now; it is not signed, so it is not evidence" : "no stop file is present now, and a past stop leaves no receipt";
  const st = F.ctx_status;
  const statusLines = !F.log_verified
    ? [brokenLog]
    : [
        st.claims
          ? `${n(st.claims, "act receipt")} ${st.claims === 1 ? "names" : "name"} the revocation list ${st.claims === 1 ? "its" : "their"} decision used: ${F.gateway_status} signed by the gateway key the Stet certificate names, ${st.claims - F.gateway_status} not${F.gateway_status === st.claims ? "" : " (the signer's own claim: context, not evidence)"}${st.oldest_seconds !== undefined ? `; the oldest list was ${age(st.oldest_seconds)} old at the decision, as the receipts say` : ""}`
          : `no act receipt ${F.ctx_drills ? "of a call " : ""}names the revocation list its decision used: the age of the list is not known`,
        ...(st.future ? [`${n(st.future, "act receipt")} ${st.future === 1 ? "names" : "name"} a list dated after the decision: not used for the age`] : []),
      ];
  const revUnused = because(true);
  const failedNote = F.ctx_reasons.filter((x) => x !== "revoked" && x !== "bad_receipts" && x !== "receipts_unchecked").length ? `; the certificate itself failed: ${F.ctx_reasons.filter((x) => x !== "revoked" && x !== "bad_receipts" && x !== "receipts_unchecked").join(", ")}` : "";
  const revocationLine = !cert
    ? `${noCert}: revocation not checked`
    : self
      ? "a self-declared certificate has no revocation list"
      : revUnused
        ? revUnused
        : F.ctx_list.given && !F.cert_list_verified
          ? "the revocation list did not verify: not evidence"
          : !F.revocation_usable
          ? `the certificate does not hold for this period (${F.ctx_reasons.join(", ")}): its revocation status is not used as evidence`
          : F.revoked_by_list
            ? `revocation list read and verified: the certificate is REVOKED${F.revoked_by_log ? " (also a revoke entry in the issuer's log)" : ""}${failedNote}`
            : F.revoked_by_log
              ? `revoke entry in the issuer's verified log: the certificate is REVOKED${F.cert_list_verified ? " (the revocation list that was read is older and does not name it yet)" : ""}${failedNote}`
              : !F.cert_list_verified
                ? `${F.ctx_list.given ? "the revocation list did not verify" : "no revocation list was read"}: not evidence`
                : F.list_fresh
                  ? `revocation list read and verified (updated ${F.ctx_list.updated}, next update ${F.ctx_list.next_update}): not revoked on the check date${failedNote}`
                  : F.ctx_list.next_update === undefined
                    ? `the revocation list (updated ${F.ctx_list.updated}) names no next_update: its age is not known, not evidence`
                    : `the revocation list is not fresh on the check date (updated ${F.ctx_list.updated}, next update ${F.ctx_list.next_update}): not evidence`;
  const revokedLine = F.revoked ? [`the certificate is revoked (${F.revoked_by_list ? "revocation list read and verified" : "revoke entry in the issuer's verified log"})`] : [];
  const gateParts = [F.ctx_gate_amount ? `over ${F.ctx_gate_amount}` : "", F.ctx_gate_ask_rules ? `on a failed argument rule for ${n(F.ctx_gate_ask_rules, "action")}` : "", F.ctx_gate_signed_only ? `for ${n(F.ctx_gate_signed_only, "signed-only action")}` : ""].filter(Boolean);

  const ev: Record<string, () => { in_folder: boolean; evidence: string[] }> = {
    "IAM-AG-01": () => ({
      in_folder: F.stet_cert,
      evidence: [...certLines, ...(cert && !unused && self ? ["a self-declared certificate is the operator's own statement and is not in the Stet registry"] : [])],
    }),
    "IAM-AG-02": () => ({ in_folder: F.mandate_complete, evidence: mandateLines }),
    "IAM-AG-03": () => {
      const onBehalf = r.on_behalf.reduce((s, q) => s + q.calls, 0);
      return { in_folder: false, evidence: ["Stet writes no delegation chain evidence", ...(onBehalf ? [`${n(onBehalf, "call")} made on behalf of other agents (see On behalf of other agents): context, not delegation`] : [])] };
    },
    "IAM-AG-04": () => ({
      in_folder: (F.revocation_usable && (F.list_fresh || F.revoked)) || F.gateway_status > 0,
      evidence: [revocationLine, ...statusLines, "no receipt shows how long a revocation took to reach the agent"],
    }),
    "LOG-AG-01": () => ({
      in_folder: false,
      evidence: ["no record of a baseline, a drift check or an alert in this folder", `raw material only: ${logLines.join("; ")}`],
    }),
    "SEF-AG-01": () => ({
      in_folder: F.revoked,
      evidence: [...revokedLine, stopLine, blockedLine, ...drillNote, "this map reads no record of a kill-switch test"],
    }),
    "GRC-AG-01": () => ({
      in_folder: F.gates > 0 || F.valid_approvals > 0,
      evidence: [
        F.gates > 0 ? `the mandate makes a call wait for a person ${gateParts.join(", ")}${mandate!.approvers?.length ? ` (${n(mandate!.approvers.length, "approver")} with a key)` : " (no approver keys)"}` : mandate ? "the mandate has no rule that makes a call wait for a person" : mandateLines.at(-1)!,
        ...(mandate && self ? [selfNote] : []),
        ...(F.log_verified ? approvalLines : [brokenLog]),
      ],
    }),
    Q11: () => ({ in_folder: F.acts > 0, evidence: [...logLines, ...(F.log_verified ? approvalLines : [])] }),
    Q12: () => ({
      in_folder: F.hashed_acts > 0 || F.fact_reads > 0 || F.builds > 0,
      evidence: F.log_verified
        ? [`${n(F.fact_reads, "read receipt")} of ${F.reads} ${F.fact_reads === 1 ? "names" : "name"} a fact with its hash`, `${n(F.hashed_acts, "act receipt")} of ${F.acts} ${F.hashed_acts === 1 ? "holds" : "hold"} a hash of the arguments or the result`, `${n(F.builds, "build hash", "build hashes")} seen; ${r.no_build} receipts name no build`, "no record of the model's reasoning: Stet writes none"]
        : [brokenLog],
    }),
    Q15: () => ({ in_folder: F.mandate_signed || F.valid_approvals > 0, evidence: [...mandateLines, sigLine, ...(F.log_verified ? approvalLines : [brokenLog])] }),
    Q17: () => ({
      in_folder: F.blocked > 0 || F.gateway_proven || F.revoked,
      evidence: [blockedLine, ...drillNote, ...(F.log_verified ? [gatewayLine] : []), stopLine, ...revokedLine],
    }),
    Q20: () => ({
      in_folder: F.acts > 0 && F.stet_cert,
      evidence: [...certLines, ...logLines, `deleted lines at the end: ${r.integrity.head_checked === "none" ? "not checked (no head)" : r.integrity.truncated ? "FOUND" : "none"}`, ...(cert && !unused && self ? ["a self-declared certificate tells a customer nothing that the vendor did not write itself"] : [])],
    }),
  };
  return {
    framework: f.id,
    name: f.name,
    source: f.source,
    status: f.status,
    mapped: `${f.requirements.length} of ${f.total} ${f.unit} of the source are mapped`,
    titles: f.titles,
    disclaimer: FRAMEWORK_DISCLAIMER,
    rows: f.requirements.map((q) => ({ ...q, ...ev[q.id]!() })),
  };
}
