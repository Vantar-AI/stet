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
import type { CertCheck } from "./agentcert";
import type { AuditReport } from "./audit";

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
        reason: "Stet keeps no behavioural baseline, runs no drift detection, sends no alerts and has no SIEM export format; it supplies only raw material for one, the signed act receipts of the calls that go through the agent's hooks or stet gateway, and with --cert this report flags calls outside the mandate and build changes after the fact.",
        source: CSA,
      },
      {
        id: "SEF-AG-01",
        title: "Agent Kill-Switch and Emergency Interruption",
        asks: "A kill switch that stops all activity of an agent at once, revokes its credentials, keeps the session artifacts for forensic review, can be used without technical access, and is tested at set intervals.",
        coverage: "partial",
        reason: "stet act stop and a certificate revocation make stet act check and stet gateway deny every later call, but only for calls that go through them, a stop is not a receipt, and Stet records no kill-switch test.",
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

/**
 * Facts the report itself does not keep (audit.ts collects them). Every count here comes from receipts whose own
 * signature verified with the receipt key or the gateway key; the section still uses them only when the whole log
 * verifies.
 */
export interface FrameworkFacts {
  // The certificate's own receipt check (stet agent verify with this log): how many lines it read, and how many do
  // not verify with the key the certificate names or name another mandate. Absent: no certificate checked.
  // `gateway`: receipts the check found signed by the gateway key THE CERTIFICATE names. `problems`: distinct names.
  certReceipts?: { ok: boolean; count: number; not_bound: number; gateway: number; problems: string[] };
  lines: number; // lines in the whole log
  agentLines: number; // of those, lines that parse and name the certificate's agent (0 without a certificate)
  renewedOn?: string; // the day a newer certificate replaced this one, when the check names it
  mandateSignature?: CertCheck["mandate_signature"];
  argRuleActions: number; // actions with argument rules in the certificate's mandate
  askRuleActions: number; // of those, actions with a rule that makes the call wait for a person (on_fail ask)
  signedOnlyActions: number; // actions that run only for a signed request or with a person's approval
  // act receipts in the period that name the revocation list their decision used (status, since 0.21): a status
  // object with a list time that parses and a list hash. The receipt's signer wrote it: a signed claim.
  status: { receipts: number; gateway: number; future: number; oldest_seconds?: number };
  hashedActs: number; // act receipts that hold args_sha256 or result_sha256
  factReads: number; // read receipts that name at least one fact
  stopFile: boolean; // a STOP file is in the folder now. Anyone who can write the folder can make one: context only.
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

/** "1 act receipt names" / "3 act receipts name". */
const n = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;
const age = (s: number) => (s < 120 ? `${Math.round(s)} seconds` : s < 7200 ? `${Math.round(s / 60)} minutes` : s < 172800 ? `${Math.round(s / 3600)} hours` : `${Math.round(s / 86400)} days`);

/** Certificate reasons that leave its signature, issuer, log entry, domain and build intact. Any other reason: nothing in the file is used. */
const AUTHENTIC_WITH = ["self_declared", "bad_receipts", "not_yet_valid", "expired", "revoked", "superseded"];

/**
 * The framework section of an audit report: each requirement with the evidence this period holds. Read-only, pure.
 * The rule: `in_folder` is true ONLY from material that verified, and each term is a positive check.
 *   - Log evidence: the whole log's signatures and chain hold, and the receipt's own signature verifies with the
 *     folder's receipt key (or the gateway key given to the report). Such a receipt is the signer's own statement.
 *   - The certificate is used only when every reason of its check is on a short allow-list (so an unknown or new
 *     reason fails closed), and it is tied to this log: at least one line, EVERY line of the whole log names the
 *     certificate's agent, and the certificate's receipt check lists no line that fails its key or mandate hash.
 *   - Mandate evidence needs a certificate with no failed check of its own (a renewed certificate only when every
 *     call of the period is dated up to the renewal day).
 *   - Revocation evidence needs a list that was read, verified and is not stale. The check gives no field that says
 *     "verified": it is read from the reasons (allow-list above, so bad_revocation_list fails) and from the absence
 *     of the "revocation not checked" warning, which the check writes whenever it had no list.
 *   - Gateway evidence needs the count the certificate check itself made with the gateway key the certificate names.
 *   - An approval counts only when it was checked and is valid. A stop file is never evidence (nobody signs it).
 * Everything else is context, said in plain words. Text in `evidence` can hold operator-written names (the
 * renderers clean them).
 */
export function frameworkSection(id: string, r: Omit<AuditReport, "framework">, facts: FrameworkFacts): FrameworkSection {
  const f = frameworkById(id);
  const cert = r.certificate && r.certificate.checked ? r.certificate : undefined;
  const logOk = r.integrity.signatures_and_chain === true;
  const signed = r.acts.filter((x) => x.signed_by === "agent" || x.signed_by === "gateway");
  const acts = logOk ? signed.length : 0;
  const byGateway = logOk ? signed.filter((x) => x.signed_by === "gateway").length : 0;
  const isBlocked = (x: (typeof signed)[number]) => x.outcome === "blocked" || x.decision === "deny";
  const blocked = logOk ? signed.filter(isBlocked).length : 0;
  const blockedByGateway = logOk ? signed.filter((x) => isBlocked(x) && x.signed_by === "gateway").length : 0;
  const deniedRan = logOk ? signed.filter((x) => x.decision === "deny" && x.outcome !== "blocked").length : 0;
  const asks = logOk ? signed.filter((x) => x.decision === "ask").length : 0;

  // ----- the certificate: is the file authentic, is it this log's certificate, does it hold for the period? -----
  const reasons: string[] = cert?.reasons ?? [];
  const selfDeclared = !!cert && cert.level === "self_declared" && reasons.includes("self_declared");
  const authentic = !!cert && reasons.every((x) => AUTHENTIC_WITH.includes(x));
  const cr = facts.certReceipts;
  const sameAgent = facts.lines > 0 && facts.agentLines === facts.lines;
  const tied = authentic && logOk && !!cr && cr.count > 0 && cr.not_bound === 0 && sameAgent;
  // A renewed certificate covers the calls up to its renewal day: it holds only when every call of the period is that old.
  const renewed = reasons.includes("superseded");
  const renewalCovers = renewed && facts.renewedOn !== undefined && r.acts.every((x) => x.ts.slice(0, 10) <= facts.renewedOn!);
  const failed = reasons.filter((x) => x !== "bad_receipts" && x !== "self_declared" && !(x === "superseded" && renewalCovers));
  const certGood = tied && failed.length === 0;
  const stetCert = certGood && !selfDeclared && cert!.level !== undefined;
  const mandate = certGood ? cert!.mandate : undefined;
  // Revocation: an expired or revoked certificate still has a status worth showing; any other failed check stops it.
  const stale = cert?.warnings.find((w) => w.startsWith("status_stale"));
  const listRead = !!cert && !cert.warnings.some((w) => w.startsWith("revocation not checked"));
  const listOk = tied && !selfDeclared && failed.every((x) => x === "expired" || x === "revoked") && listRead && stale === undefined;
  const revoked = listOk && reasons.includes("revoked");
  // The gateway key the certificate names: the certificate check counted the receipts that key signed (whole log).
  const certGateway = stetCert ? cr!.gateway : 0;
  const gatewayProven = byGateway > 0 && certGateway > 0;
  const validApprovals = stetCert && r.approvals_checked === true ? signed.filter((x) => x.decision === "ask" && x.approval === "valid").length : 0;
  const approvalObjects = r.acts.filter((x) => x.approval !== undefined).length - validApprovals;
  const nameOnly = r.approvals.reduce((s, p) => s + p.name_only, 0);
  const onBehalf = r.on_behalf.reduce((s, q) => s + q.calls, 0);

  // ----- lines -----
  const noCert = r.certificate && !r.certificate.checked ? `no certificate checked (${r.certificate.why})` : "no certificate checked";
  const certName = cert ? `certificate ${cert.serial ?? "(no serial)"} for ${cert.agent ?? "(no agent)"}${cert.operator ? `, operator ${cert.operator}` : ""}` : "";
  const notTied = !cert
    ? undefined
    : !authentic
      ? `the certificate has a failed check (${reasons.filter((x) => !AUTHENTIC_WITH.includes(x)).join(", ")}): nothing in it is used`
      : !logOk
        ? "the log does not verify, so the certificate is not tied to this log: nothing in it is used"
        : !cr || cr.count === 0 || facts.lines === 0
          ? "the certificate is not tied to this log: the log has no receipts to check it against"
          : !sameAgent
            ? `the certificate is not tied to this log: ${facts.lines - facts.agentLines} of ${n(facts.lines, "receipt")} in the whole log ${facts.lines - facts.agentLines === 1 ? "names" : "name"} another agent than the certificate`
            : cr.not_bound !== 0
              ? `the certificate is not tied to this log: ${n(cr.not_bound, "receipt")} in the whole log ${cr.not_bound === 1 ? "does" : "do"} not verify with the key or the mandate it names`
              : undefined;
  const renewalLine = renewed ? [facts.renewedOn ? `replaced on ${facts.renewedOn}: covers the calls up to that day` : "replaced by a newer certificate on a day the check does not name"] : [];
  const failedLine = failed.length ? [`the certificate does not hold for this period (${failed.join(", ")}): it is not used as evidence`] : [];
  const certLines = !cert
    ? [noCert]
    : notTied
      ? [`${certName}: present, not used`, notTied]
      : [
          `${certName}: ${cert.label ?? (selfDeclared ? "self-declared" : cert.status)}${reasons.length ? ` (${reasons.join(", ")})` : ""}`,
          `tied to this log: all ${n(facts.lines, "receipt")} of the whole log name its agent, and none fails the key it names`,
          ...renewalLine,
          ...failedLine,
          ...(cr!.ok ? [] : [`the certificate's receipt check found problems in the whole log (${cr!.problems.join(", ")}): see Problems in the period, and run a report for the days outside it`]),
        ];
  const selfNote = "the operator wrote this mandate itself; Stet did not check it";
  const mandateLines = mandate
    ? [
        `mandate in the ${selfDeclared ? "self-declared " : ""}certificate: ${n(mandate.actions.length, "action")}, ${n(mandate.limits?.length ?? 0, "limit")}, argument rules for ${n(facts.argRuleActions, "action")}${cert!.expires ? `, certificate expires ${cert!.expires}` : ""}`,
        ...renewalLine,
        ...(selfDeclared ? [selfNote] : []),
      ]
    : !cert
      ? [`${noCert}: no mandate seen`]
      : notTied
        ? [notTied]
        : failed.length
          ? [...renewalLine, `the certificate does not hold for this period (${failed.join(", ")}): its mandate is not used as evidence`]
          : ["the certificate names no mandate"];
  const sig = certGood ? facts.mandateSignature : undefined;
  const sigLine = sig ? `mandate signed by ${sig.signed_by} at ${sig.signed_at}${sig.key_confirmed ? " (the issuer confirmed the key)" : " (key not confirmed by an issuer: the operator's word)"}` : "no mandate signature that verifies";
  const brokenLog = "the log does not verify (see Log and integrity): nothing in it is counted as evidence";
  const unsigned = r.acts.length - signed.length;
  const logLines = !logOk
    ? [brokenLog, ...(r.acts.length ? [`${n(r.acts.length, "act line")} present in the period, not counted`] : [])]
    : [acts ? `${n(acts, "act receipt")} in the period ${acts === 1 ? "verifies" : "verify"}: ${byGateway} with the gateway key given to this report, ${acts - byGateway} with the agent's own key` : "no act receipts in the period", ...(unsigned ? [`${n(unsigned, "act line")} signed by no known key: not counted`] : [])];
  const approvalLines = [
    `${n(asks, "call")} needed a person: ${n(validApprovals, "signed approval")} checked and valid`,
    ...(approvalObjects ? [`${n(approvalObjects, "approval object")} in the receipts, not checked${stetCert ? " or not valid" : ""}: not counted${stetCert ? "" : " (a check needs a Stet certificate that holds, is tied to this log and lists the approvers)"}`] : []),
    ...(nameOnly || r.ask_without_approver ? [`${nameOnly} with a name only, ${r.ask_without_approver} without an approver`] : []),
  ];
  const blockedLine = logOk ? `${n(blocked, "denied or blocked call")} in the period${blocked ? ` (${blocked - blockedByGateway} signed by the agent's own key: the agent's own statement; ${blockedByGateway} with the gateway key given to this report)` : ""}${deniedRan ? `, ${deniedRan} denied but ran` : ""}` : brokenLog;
  const gatewayLine = !logOk
    ? brokenLog
    : `${n(byGateway, "act receipt")} in the period ${byGateway === 1 ? "verifies" : "verify"} with the gateway key given to this report${
        certGateway > 0
          ? `; the Stet certificate names a gateway key, and its check counted ${n(certGateway, "receipt")} of the whole log signed by that key`
          : byGateway
            ? ": a key the operator or the auditor supplied; no Stet certificate that holds names it, so it is context, not evidence of a check outside the agent"
            : ""
      }`;
  const stopLine = facts.stopFile ? "a stop file is present now; it is not signed, so it is not evidence" : "no stop file is present now, and a past stop leaves no receipt";
  const st = facts.status;
  // A status is evidence only from a gateway the Stet certificate names; an agent-signed status is the agent's own claim.
  const statusProven = logOk && gatewayProven && st.gateway > 0;
  const statusLines = !logOk
    ? [brokenLog]
    : [
        st.receipts
          ? `${n(st.receipts, "act receipt")} ${st.receipts === 1 ? "names" : "name"} the revocation list ${st.receipts === 1 ? "its" : "their"} decision used: ${st.gateway} with the gateway key given to this report${statusProven ? " (the Stet certificate names a gateway key)" : ""}, ${st.receipts - st.gateway} signed by the agent's own key${statusProven ? "" : "; without a gateway key that a Stet certificate names, these are the signer's own claims: context, not evidence"}${st.oldest_seconds !== undefined ? `; the oldest list was ${age(st.oldest_seconds)} old at the decision, as the receipts say` : ""}`
          : "no act receipt names the revocation list its decision used: the age of the list is not known",
        ...(st.future ? [`${n(st.future, "act receipt")} ${st.future === 1 ? "names" : "name"} a list dated after the decision: not used for the age`] : []),
      ];
  const otherFailed = failed.filter((x) => x !== "revoked");
  const failedNote = otherFailed.length ? `; the certificate itself failed: ${otherFailed.join(", ")}` : "";
  const revocationLine = !cert
    ? `${noCert}: revocation not checked`
    : reasons.includes("bad_revocation_list")
      ? "the revocation list did not verify: not evidence"
      : notTied
        ? notTied
        : selfDeclared
          ? "a self-declared certificate has no revocation list"
          : !failed.every((x) => x === "expired" || x === "revoked")
            ? `the certificate does not hold for this period (${failed.join(", ")}): its revocation status is not used as evidence`
            : !listRead
              ? "revocation not checked for this certificate (no revocation list was read)"
              : stale
                ? `the revocation list is stale, so it is not evidence (${stale})`
                : `revocation list read and verified for the certificate: ${revoked ? "REVOKED" : "not revoked"} on the check date${failedNote}`;
  const gateParts = mandate ? [mandate.human_approval_over ? `over ${mandate.human_approval_over}` : "", facts.askRuleActions ? `on a failed argument rule for ${n(facts.askRuleActions, "action")}` : "", facts.signedOnlyActions ? `for ${n(facts.signedOnlyActions, "signed-only action")}` : ""].filter(Boolean) : [];

  const ev: Record<string, () => { in_folder: boolean; evidence: string[] }> = {
    "IAM-AG-01": () => ({
      in_folder: stetCert,
      evidence: [...certLines, ...(cert && !notTied && selfDeclared ? ["a self-declared certificate is the operator's own statement and is not in the Stet registry"] : [])],
    }),
    "IAM-AG-02": () => ({ in_folder: mandate !== undefined, evidence: mandateLines }),
    "IAM-AG-03": () => ({
      in_folder: false,
      evidence: ["Stet writes no delegation chain evidence", ...(onBehalf ? [`${n(onBehalf, "call")} made on behalf of other agents (see On behalf of other agents): context, not delegation`] : [])],
    }),
    "IAM-AG-04": () => ({
      in_folder: listOk || statusProven,
      evidence: [revocationLine, ...statusLines, "no receipt shows how long a revocation took to reach the agent"],
    }),
    "LOG-AG-01": () => ({
      in_folder: false,
      evidence: ["no baseline, drift check, alert or SIEM record in this folder: Stet writes none", `raw material only: ${logLines.join("; ")}`],
    }),
    "SEF-AG-01": () => ({
      in_folder: revoked,
      evidence: [...(revoked ? ["the certificate is revoked (revocation list read and verified)"] : []), stopLine, blockedLine, "no record of a kill-switch test in this folder: Stet writes none"],
    }),
    "GRC-AG-01": () => ({
      in_folder: gateParts.length > 0 || validApprovals > 0,
      evidence: [
        gateParts.length ? `the mandate makes a call wait for a person ${gateParts.join(", ")}${mandate!.approvers?.length ? ` (${n(mandate!.approvers.length, "approver")} with a key)` : " (no approver keys)"}` : mandate ? "the mandate has no rule that makes a call wait for a person" : mandateLines.at(-1)!,
        ...(mandate && selfDeclared ? [selfNote] : []),
        ...(logOk ? approvalLines : [brokenLog]),
      ],
    }),
    Q11: () => ({ in_folder: acts > 0, evidence: [...logLines, ...(logOk ? approvalLines : [])] }),
    Q12: () => {
      const reads = logOk && Object.hasOwn(r.kinds, "read") ? r.kinds.read! : 0;
      const builds = logOk ? r.builds.length : 0;
      const hashed = logOk ? facts.hashedActs : 0;
      const factReads = logOk ? facts.factReads : 0;
      return {
        in_folder: hashed > 0 || factReads > 0 || builds > 0,
        evidence: logOk
          ? [`${n(factReads, "read receipt")} of ${reads} ${factReads === 1 ? "names" : "name"} a fact with its hash`, `${n(hashed, "act receipt")} of ${acts} ${hashed === 1 ? "holds" : "hold"} a hash of the arguments or the result`, `${n(builds, "build hash", "build hashes")} seen; ${r.no_build} receipts name no build`, "no record of the model's reasoning: Stet writes none"]
          : [brokenLog],
      };
    },
    Q15: () => ({ in_folder: sig !== undefined || validApprovals > 0, evidence: [...mandateLines, sigLine, ...(logOk ? approvalLines : [brokenLog])] }),
    Q17: () => ({
      in_folder: blocked > 0 || gatewayProven || revoked,
      evidence: [blockedLine, ...(logOk ? [gatewayLine] : []), stopLine, ...(revoked ? ["the certificate is revoked (revocation list read and verified)"] : [])],
    }),
    Q20: () => ({
      in_folder: acts > 0 && stetCert,
      evidence: [...certLines, ...logLines, `deleted lines at the end: ${r.integrity.head_checked === "none" ? "not checked (no head)" : r.integrity.truncated ? "FOUND" : "none"}`, ...(cert && !notTied && selfDeclared ? ["a self-declared certificate tells a customer nothing that the vendor did not write itself"] : [])],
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
