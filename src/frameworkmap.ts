// `stet report --audit --framework <id>`: which outside requirement each piece of Stet evidence answers.
// Two static maps from a requirement id to the Stet evidence for it. Sources (read 23.12.2026):
//   - csa-agentic: CSA Labs white paper "agentic AICM supplement gap analysis v1", 2026-03-27, status: draft
//     (labs.cloudsecurityalliance.org/agentic/agentic-aicm-supplement-gap-analysis-v1/). The page defines 15 proposed
//     controls; the 7 below are the ones Stet has something to say about. The others are not mapped.
//   - nydfs-rfi-2026: NYDFS industry letter of 2026-12-03, request for information on consumer-facing agentic AI
//     (dfs.ny.gov/industry-guidance/industry-letters/il20261203-…). These are questions to the industry, not rules.
// `asks` is Stet's own short paraphrase, not the source text: read the source for the exact words.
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
  requirements: Requirement[];
}

const CSA = "https://labs.cloudsecurityalliance.org/agentic/agentic-aicm-supplement-gap-analysis-v1/";
const NYDFS = "https://www.dfs.ny.gov/industry-guidance/industry-letters/il20261203-Request-for-Information-Regarding-Consumer-Facing-Agentic-AI";

export const FRAMEWORK_DISCLAIMER =
  "This map is Stet's own reading. CSA and NYDFS do not review or endorse Stet. Stet gives evidence; it makes nobody compliant: the auditor decides if a requirement is met.";

export const FRAMEWORKS: Record<string, Framework> = {
  "csa-agentic": {
    id: "csa-agentic",
    name: "CSA agentic AICM supplement, gap analysis v1 (2026-03-27)",
    source: CSA,
    status: "A draft white paper of CSA Labs with proposed controls. It is not a released CSA standard.",
    requirements: [
      {
        id: "IAM-AG-01",
        title: "Agent identity registration and unique identification",
        asks: "A unique, lasting id for each agent instance, kept in a central agent registry with its purpose, owning team, allowed tools and scope.",
        coverage: "partial",
        reason: "A Stet certificate in the public registry names the agent id, the operator, the declared purpose and the mandate (allowed actions and limits), but it covers one agent id and not each running instance, and a self-declared certificate is not in the registry.",
        source: CSA,
      },
      {
        id: "IAM-AG-02",
        title: "Scoped permission provisioning and least privilege",
        asks: "Permissions given per task, limited in time and to named tools and data, and taken back when the task ends.",
        coverage: "partial",
        reason: "The mandate limits the agent to named actions, argument rules, amounts per call and per day and an expiry date, but it is set for the life of the certificate and is not given and taken back per task.",
        source: CSA,
      },
      {
        id: "IAM-AG-03",
        title: "Delegation chain management and non-escalation",
        asks: "When an agent hands work to a sub-agent, the sub-agent gets a strict subset of the permissions, the chain never adds authority, and each step is logged (the guidance names cryptographic delegation tokens).",
        coverage: "none",
        reason: "Stet has no delegation chain: an agent cannot hand a part of its mandate to a sub-agent, and no token carries a chain of authority; on behalf of (one agent runs one call for a peer, checked against its own mandate or against both mandates) is a different thing and does not count here.",
        source: CSA,
      },
      {
        id: "IAM-AG-04",
        title: "Agent decommissioning and credential revocation",
        asks: "All credentials and permissions of an agent are revoked within five minutes at most after its task ends or it is terminated.",
        coverage: "partial",
        reason: "A revoked certificate goes into a signed revocation list that stet act check and stet gateway deny on, but a list stays good until its next_update (24 hours by default, 1 hour to 31 days), so Stet does not show a revocation within five minutes.",
        source: CSA,
      },
      {
        id: "LOG-AG-01",
        title: "Agent behavioural baseline and drift detection",
        asks: "A baseline of the expected tool use, resource use, data access and plans of each agent, constant monitoring for drift, and alerts (the guidance sends them to a SIEM).",
        coverage: "partial",
        reason: "Signed act receipts record each tool call, and this report flags calls outside the mandate and build changes, but Stet keeps no behavioural baseline, sends no alerts and has no SIEM export format.",
        source: CSA,
      },
      {
        id: "SEF-AG-01",
        title: "Agent kill switch and emergency interruption",
        asks: "A kill switch that stops all activity of an agent at once, revokes its credentials, keeps the session data, can be used without technical access, and is tested at set intervals.",
        coverage: "partial",
        reason: "stet act stop and a certificate revocation make stet act check and stet gateway deny every later call, but only for calls that go through them, a stop is not a receipt, and Stet records no kill-switch test.",
        source: CSA,
      },
      {
        id: "GRC-AG-01",
        title: "Action risk thresholds and pre-approval gates",
        asks: "Written risk thresholds per action type, resource and impact; an action at or over a threshold pauses for a person's review; the thresholds are versioned and reviewed.",
        coverage: "partial",
        reason: "The mandate sets an amount above which a person must approve, and the approver signs that one call with their own key, but the threshold is an amount only, and the review of the thresholds is the company's own process.",
        source: CSA,
      },
    ],
  },
  "nydfs-rfi-2026": {
    id: "nydfs-rfi-2026",
    name: "NYDFS request for information on consumer-facing agentic AI (2026-12-03)",
    source: NYDFS,
    status: "A request for information with questions to the industry. It sets no rules, so no answer here means compliance.",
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
        reason: "Read receipts name the facts the agent read with their hashes, act receipts hold hashes of the arguments and the result, and the build fingerprint names model, tools and prompts, but Stet keeps hashes and not the data, and never the model's reasoning.",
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
        reason: "stet gateway (outside the agent) denies calls outside the mandate and asks a person above the amount, the operator can stop the agent, and the issuer can revoke its certificate, but only for calls that go through the gateway or the agent's hooks.",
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

/** Facts from the period that the report itself does not keep (audit.ts collects them). */
export interface FrameworkFacts {
  mandateSignature?: CertCheck["mandate_signature"];
  argRuleActions: number; // actions with argument rules in the certificate's mandate
  // act receipts in the period that name the revocation list their decision used (status, since 0.21), and the
  // oldest such list at decision time. Written by the receipt's signer: a claim, as every receipt field.
  status: { receipts: number; oldest_seconds?: number };
}

export interface FrameworkRow extends Requirement {
  in_folder: boolean; // this log and certificate hold evidence for the requirement
  evidence: string[]; // what was found here, or what is missing
}

export interface FrameworkSection {
  framework: string;
  name: string;
  source: string;
  status: string;
  disclaimer: string;
  rows: FrameworkRow[];
}

const n = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;
const age = (s: number) => (s < 120 ? `${Math.round(s)} seconds` : s < 7200 ? `${Math.round(s / 60)} minutes` : s < 172800 ? `${Math.round(s / 3600)} hours` : `${Math.round(s / 86400)} days`);

/**
 * The framework section of an audit report: each requirement with the evidence this period holds. Read-only, pure.
 * `in_folder` is true only when the log or the checked certificate holds something; text in `evidence` can hold
 * operator-written names (the renderers clean them).
 */
export function frameworkSection(id: string, r: Omit<AuditReport, "framework">, facts: FrameworkFacts): FrameworkSection {
  const f = frameworkById(id);
  const cert = r.certificate && r.certificate.checked ? r.certificate : undefined;
  const stetIssued = !!cert && cert.status === "certified";
  // The certificate's own signature holds: only then is what it says about the mandate evidence of anything.
  const certHolds = !!cert && !cert.reasons.some((x) => x === "bad_format" || x === "bad_signature" || x === "untrusted_issuer");
  const mandate = certHolds ? cert!.mandate : undefined;
  const acts = r.acts.length;
  const logOk = r.integrity.signatures_and_chain;
  const asks = r.acts.filter((x) => x.decision === "ask").length;
  const signedApprovals = r.approvals.reduce((s, p) => s + p.valid + p.unchecked, 0);
  const validApprovals = r.approvals.reduce((s, p) => s + p.valid, 0);
  const nameOnly = r.approvals.reduce((s, p) => s + p.name_only, 0);
  const onBehalf = r.on_behalf.reduce((s, q) => s + q.calls, 0);
  const revoked = !!cert && cert.reasons.includes("revoked");
  const revocationChecked = !!cert && stetIssued && !cert.warnings.some((w) => w.startsWith("revocation not checked"));
  const stale = cert?.warnings.find((w) => w.startsWith("status_stale"));

  const noCert = r.certificate && !r.certificate.checked ? `no certificate checked (${r.certificate.why})` : "no certificate checked";
  const certLine = cert ? `certificate ${cert.serial ?? "(no serial)"} for ${cert.agent ?? "(no agent)"}${cert.operator ? `, operator ${cert.operator}` : ""}: ${cert.label ?? cert.status}${cert.reasons.length ? ` (${cert.reasons.join(", ")})` : ""}` : noCert;
  const mandateLine = mandate
    ? `mandate in the ${stetIssued ? "" : "self-declared "}certificate: ${n(mandate.actions.length, "action")}, ${n(mandate.limits?.length ?? 0, "limit")}, argument rules for ${n(facts.argRuleActions, "action")}${cert!.expires ? `, certificate expires ${cert!.expires}` : ""}`
    : cert
      ? "the certificate does not hold, or names no mandate"
      : `${noCert}: no mandate seen`;
  const sigLine = facts.mandateSignature
    ? `mandate signed by ${facts.mandateSignature.signed_by} at ${facts.mandateSignature.signed_at}${facts.mandateSignature.key_confirmed ? " (the issuer confirmed the key)" : " (key not confirmed by an issuer: the operator's word)"}`
    : "no mandate signature that verifies";
  const logLine = acts ? `${n(acts, "act receipt")} in the period (${r.signed_by.gateway} signed by the stet gateway key, ${r.signed_by.agent} by the agent's own key${r.signed_by.none ? `, ${r.signed_by.none} by no known key` : ""}); signatures and chain: ${logOk ? "ok" : "PROBLEMS"}` : "no act receipts in the period";
  const approvalLine = `${n(asks, "call")} needed a person: ${n(signedApprovals, "signed approval")} (${validApprovals} checked and valid), ${nameOnly} with a name only, ${r.ask_without_approver} without an approver`;
  const blockedLine = `${n(r.denied_or_blocked.length, "denied or blocked call")} in the period${r.denied_but_ran.length ? `, ${r.denied_but_ran.length} denied but ran` : ""}`;
  const stopLine = r.stopped_now ? `the agent is stopped now: ${r.stopped_now}` : "no stop is set now, and a past stop leaves no receipt";
  const statusLine = facts.status.receipts
    ? `${n(facts.status.receipts, "act receipt")} name the revocation list their decision used${facts.status.oldest_seconds !== undefined ? `; the oldest list was ${age(facts.status.oldest_seconds)} old at the decision (as the receipts say)` : ""}`
    : "no act receipt names the revocation list its decision used: the age of the list is not known";

  const ev: Record<string, () => { in_folder: boolean; evidence: string[] }> = {
    "IAM-AG-01": () => ({
      in_folder: stetIssued && certHolds,
      evidence: [certLine, ...(cert && !stetIssued ? ["a self-declared certificate is the operator's own statement and is not in the Stet registry"] : [])],
    }),
    "IAM-AG-02": () => ({ in_folder: !!mandate, evidence: [mandateLine, ...(mandate && !stetIssued ? ["the operator wrote this mandate itself; Stet did not check it"] : [])] }),
    "IAM-AG-03": () => ({
      in_folder: false,
      evidence: ["Stet writes no delegation chain evidence", ...(onBehalf ? [`${n(onBehalf, "call")} made on behalf of other agents (see On behalf of other agents): shown for context, not delegation`] : [])],
    }),
    "IAM-AG-04": () => ({
      in_folder: revocationChecked || facts.status.receipts > 0,
      evidence: [
        cert ? (revocationChecked ? `revocation list checked for the certificate: ${revoked ? "REVOKED" : "not revoked"} on the check date` : "revocation not checked for this certificate") : `${noCert}: revocation not checked`,
        ...(stale ? [stale] : []),
        statusLine,
        "no receipt shows how long a revocation took to reach the agent",
      ],
    }),
    "LOG-AG-01": () => ({ in_folder: acts > 0 && logOk, evidence: [logLine, `${n(r.builds.length, "build")} seen in the period`, "no baseline, alert or SIEM record in this folder: Stet writes none"] }),
    "SEF-AG-01": () => ({
      in_folder: !!r.stopped_now || revoked,
      evidence: [stopLine, ...(revoked ? ["the certificate is revoked"] : []), blockedLine, "no record of a kill-switch test in this folder: Stet writes none"],
    }),
    "GRC-AG-01": () => ({
      in_folder: !!mandate?.human_approval_over || signedApprovals > 0,
      evidence: [
        mandate?.human_approval_over ? `the mandate says a person must approve over ${mandate.human_approval_over}${mandate.approvers?.length ? ` (${n(mandate.approvers.length, "approver")} with a key)` : " (no approver keys)"}` : mandate ? "the mandate sets no approval amount" : `${cert ? "no mandate seen" : noCert}: the approval amount is not known`,
        approvalLine,
        ...(r.approvals_checked ? [] : signedApprovals ? ["the approval signatures were not checked: that needs a Stet certificate whose mandate lists the approvers"] : []),
      ],
    }),
    Q11: () => ({ in_folder: acts > 0 && logOk, evidence: [logLine, `${n(signedApprovals, "approval")} signed with a person's own key (${validApprovals} checked and valid)`] }),
    Q12: () => {
      const reads = Object.hasOwn(r.kinds, "read") ? r.kinds.read! : 0;
      return { in_folder: (reads > 0 || acts > 0) && logOk, evidence: [`${n(reads, "read receipt")} (facts the agent read, with hashes) and ${n(acts, "act receipt")} (argument and result hashes) in the period; signatures and chain: ${logOk ? "ok" : "PROBLEMS"}`, `${n(r.builds.length, "build")} seen; ${r.no_build} receipts name no build`, "no record of the model's reasoning: Stet writes none"] };
    },
    Q15: () => ({ in_folder: !!facts.mandateSignature || signedApprovals > 0, evidence: [mandateLine, sigLine, approvalLine] }),
    Q17: () => ({
      in_folder: r.denied_or_blocked.length > 0 || r.signed_by.gateway > 0 || !!r.stopped_now,
      evidence: [blockedLine, `${n(r.signed_by.gateway, "act receipt")} signed by the stet gateway key (checked outside the agent)`, stopLine, ...(revoked ? ["the certificate is revoked"] : [])],
    }),
    Q20: () => ({
      in_folder: acts > 0 && logOk && stetIssued && certHolds,
      evidence: [certLine, logLine, `deleted lines at the end: ${r.integrity.head_checked === "none" ? "not checked (no head)" : r.integrity.truncated ? "FOUND" : "none"}`, ...(cert && !stetIssued ? ["a self-declared certificate tells a customer nothing that the vendor did not write itself"] : [])],
    }),
  };
  return {
    framework: f.id,
    name: f.name,
    source: f.source,
    status: f.status,
    disclaimer: FRAMEWORK_DISCLAIMER,
    rows: f.requirements.map((q) => ({ ...q, ...ev[q.id]!() })),
  };
}
