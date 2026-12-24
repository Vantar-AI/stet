import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certCheckFacts, issueIntoState, renewIntoState, selfDeclare, verifyCert } from "./helpers/agentcert";
import { makeApproval } from "../src/approval";
import { buildAuditReport, renderAuditMarkdown, renderAuditText } from "../src/audit";
import { COVERAGES, FRAMEWORK_IDS, FRAMEWORKS, frameworkById } from "../src/frameworkmap";
import { delegate, refreshRevocations, revokeCert } from "../src/issuer";
import { generateEd25519, privateKeyFromPem, sealWith, sha } from "../src/keys";
import { buildRegistry } from "../src/registry";
import { readReceiptLines, writeReceipt, type Receipt } from "../src/receipts";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const AGENT = "agent:acme.com/bot";
const JANE = "person:jane@acme.com";
let tmp: string;
let jane: ReturnType<typeof generateEd25519>;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-fwmap-"));
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, ".state");
  delete process.env.STET_TODAY;
  delete process.env.STET_MANDATE;
  delete process.env.STET_STOP;
  jane = generateEd25519();
  writeFileSync(
    join(tmp, "mandate.json"),
    JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, signed_by: JANE, actions: ["answer", "issue_refund"], limits: [{ action: "issue_refund", max_per_action: "250.00", max_per_day: "400.00", currency: "USD" }], human_approval_over: "100.00 USD", approvers: [{ id: JANE, key: jane.publicPem }], expires: "2027-12-01" }),
  );
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_STATE_DIR;
  delete process.env.STET_TRUST_ROOTS;
});

const act = (ts: string, x: Partial<Receipt>): Receipt => writeReceipt(tmp, { kind: "act", agent: AGENT, tool: "t", facts: [], ts, ...x } as unknown as Parameters<typeof writeReceipt>[1]);
const pub = () => readFileSync(join(tmp, ".stet", "keys", "public.pem"), "utf8");
const base = (over: Partial<Parameters<typeof buildAuditReport>[0]> = {}) => buildAuditReport({ lines: readReceiptLines(tmp), publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: tmp, generated: "2026-12-09T00:00:00Z", ...over });

/** Four receipts in November 2026: an allowed refund, an approved one (signed by Jane), a blocked one, a read. */
function seed(extra: Partial<Receipt> = {}) {
  act("2026-11-02T09:00:00Z", { action: "issue_refund", amount: "50.00", currency: "USD", outcome: "ok", decision: "allow", ...extra });
  const ap = makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "issue_refund", amount: "150.00", currency: "USD", by: JANE }, new Date("2026-11-03T10:00:00Z"));
  act("2026-11-03T10:01:00Z", { action: "issue_refund", amount: "150.00", currency: "USD", outcome: "ok", decision: "ask", approved_by: JANE, approval: ap, ...extra });
  act("2026-11-05T10:00:00Z", { action: "issue_refund", amount: "900.00", currency: "USD", outcome: "blocked", decision: "deny", ...extra });
  writeReceipt(tmp, { kind: "read", agent: AGENT, tool: "get", facts: [], ts: "2026-11-08T10:00:00Z", ...extra } as unknown as Parameters<typeof writeReceipt>[1]);
}

type Row = { id: string; in_folder: boolean; coverage: string; evidence: string[] };
const PERIOD = ["--from", "2026-11-01", "--to", "2026-11-30"];
/** The audit report through the CLI, as JSON. */
function cli(args: string[], env: Record<string, string | undefined> = {}) {
  const p = Bun.spawnSync(["bun", CLI, "report", "--audit", ...PERIOD, "--json", ...args], { cwd: tmp, env: { ...process.env, ...env } as Record<string, string> });
  const r = JSON.parse(p.stdout.toString());
  const rows: Record<string, Row> = Object.fromEntries(((r.framework?.rows ?? []) as Row[]).map((q) => [q.id, q]));
  return { exit: p.exitCode, r, rows, found: Object.values(rows).filter((q) => q.in_folder).map((q) => q.id), text: (id: string) => rows[id]!.evidence.join(" | ") };
}
const both = (args: string[], env: Record<string, string | undefined> = {}) => [...cli(["--framework", "csa-agentic", ...args], env).found, ...cli(["--framework", "nydfs-rfi-2026", ...args], env).found];
const receiptFile = () => {
  const d = join(tmp, ".stet", "receipts");
  return join(d, readdirSync(d).filter((f) => f.endsWith(".jsonl")).sort()[0]!);
};

/**
 * A Stet-issued certificate under a test root for this folder's key (and one for another agent, and one that expired
 * before the period), with three sets of registry files: a fresh revocation list, a stale one, and one that revokes
 * the certificate. `args(set, cert)` gives the CLI arguments; pass `env` so the test root is trusted.
 */
function issued(o: { gatewayKey?: string; renewOn?: string; hide?: string[] } = {}) {
  const state = join(tmp, "issuer-state");
  const root = generateEd25519();
  const issuing = generateEd25519();
  writeFileSync(join(tmp, "root.pem"), root.publicPem);
  const key = privateKeyFromPem(issuing.privatePem);
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validFrom: "2026-01-01", validUntil: "2027-12-31" });
  const checks = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
  const request = (folder: string, agent: string, domain: string, gatewayKey?: string) => {
    mkdirSync(folder, { recursive: true });
    const file = join(folder, "mandate-for-cert.json");
    writeFileSync(file, JSON.stringify({ ...JSON.parse(readFileSync(join(tmp, "mandate.json"), "utf8")), agent }));
    return buildRequest(folder, { id: agent, operator: "Acme", domain, mandateFile: file, ...(gatewayKey ? { gatewayKey } : {}) });
  };
  const issue = (folder: string, agent: string, domain: string, from: string, days: number, gatewayKey?: string) => issueIntoState(state, request(folder, agent, domain, gatewayKey), { level: "verified", checks, priv: key, registry: "https://registry.test", issued: from, days });
  const expired = issue(tmp, AGENT, "acme.com", "2026-06-01T00:00:00Z", 30); // first: the later one renews it
  const cert = o.hide
    ? issueIntoState(state, request(tmp, AGENT, "acme.com", o.gatewayKey), { level: "verified", checks, priv: key, registry: "https://registry.test", issued: "2026-10-01T00:00:00Z", days: 365, hide: o.hide, onDisclosures: () => {} })
    : issue(tmp, AGENT, "acme.com", "2026-10-01T00:00:00Z", 365, o.gatewayKey);
  const other = issue(join(tmp, "other-folder"), "agent:evil.com/other", "evil.com", "2026-10-01T00:00:00Z", 365);
  for (const [name, c] of [["cert", cert], ["other", other], ["expired", expired]] as const) writeFileSync(join(tmp, `${name}.json`), JSON.stringify(c));
  const dump = (name: string) => {
    const reg = join(tmp, "registry-out");
    buildRegistry(state, reg, { url: "https://registry.test" });
    mkdirSync(join(tmp, name), { recursive: true });
    for (const [a, b] of [[".well-known/stet-issuer.json", "issuer.json"], ["v1/revoked.json", "revoked.json"], ["v1/log.jsonl", "log.jsonl"]] as const) cpSync(join(reg, a), join(tmp, name, b));
  };
  refreshRevocations(state, key);
  dump("reg-fresh");
  refreshRevocations(state, key, "2026-11-01T00:00:00.000Z");
  dump("reg-stale");
  // The audit report checks the certificate on the last day of the period (2026-11-30, end of day).
  refreshRevocations(state, key, "2026-11-28T23:59:59.999Z"); // next_update is exactly one day before the check time
  dump("reg-dayold");
  refreshRevocations(state, key, "2026-11-30T00:00:00.000Z"); // next_update 2026-12-01T00:00: just after the check time
  dump("reg-edge");
  if (o.renewOn) {
    // a newer certificate replaces `cert` on that day; cert.json stays the old one
    renewIntoState(state, cert.serial, request(tmp, AGENT, "acme.com", o.gatewayKey), { reason: "scheduled", checks, priv: key, registry: "https://registry.test", issued: `${o.renewOn}T00:00:00Z`, days: 365 });
    refreshRevocations(state, key);
    dump("reg-renewed");
  } else {
    revokeCert(state, key, cert.serial, "operator_request");
    dump("reg-revoked");
  }
  return {
    cert,
    key,
    env: { STET_TEST: "1", STET_TRUST_ROOTS: join(tmp, "root.pem") },
    args: (set: "reg-fresh" | "reg-stale" | "reg-dayold" | "reg-edge" | "reg-revoked" | "reg-renewed", name: "cert" | "other" | "expired" = "cert") => ["--root", tmp, "--cert", join(tmp, `${name}.json`), "--issuer", join(tmp, set, "issuer.json"), "--revoked", join(tmp, set, "revoked.json"), "--log", join(tmp, set, "log.jsonl"), "--offline"],
  };
}


test("map integrity: unique ids, a coverage, a one-sentence reason and a source URL for every entry", () => {
  expect([...FRAMEWORK_IDS].sort()).toEqual(["csa-agentic", "nydfs-rfi-2026"]);
  for (const id of FRAMEWORK_IDS) {
    const f = FRAMEWORKS[id]!;
    expect(f.id).toBe(id);
    expect(f.source).toMatch(/^https:\/\//);
    expect(f.status.length).toBeGreaterThan(20);
    expect(f.total).toBeGreaterThanOrEqual(f.requirements.length);
    const ids = f.requirements.map((q) => q.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const q of f.requirements) {
      expect(COVERAGES).toContain(q.coverage);
      expect(q.source).toMatch(/^https:\/\//);
      expect(q.title.length).toBeGreaterThan(5);
      expect(q.asks.length).toBeGreaterThan(20);
      expect(q.reason.length).toBeGreaterThan(40);
      expect(q.reason).not.toMatch(/\.\s+[A-Z]/); // one sentence
    }
  }
  expect(FRAMEWORKS["csa-agentic"]!.requirements.map((q) => q.id)).toEqual(["IAM-AG-01", "IAM-AG-02", "IAM-AG-03", "IAM-AG-04", "LOG-AG-01", "SEF-AG-01", "GRC-AG-01"]);
  expect(FRAMEWORKS["nydfs-rfi-2026"]!.requirements.map((q) => q.id)).toEqual(["Q11", "Q12", "Q15", "Q17", "Q20"]);
  expect(FRAMEWORKS["csa-agentic"]!.status).toContain("draft");
  expect(() => frameworkById("soc2")).toThrow("csa-agentic or nydfs-rfi-2026");
  expect(() => frameworkById("__proto__")).toThrow("not known");
});

test("F-012: the source's own name, titles and size; NYDFS titles are marked as Stet's summary", () => {
  const c = FRAMEWORKS["csa-agentic"]!;
  expect(c.name).toContain("AICM Agentic Control Supplement: Domain-by-Domain Gap Analysis");
  expect(c.name).not.toContain("v1");
  expect(c).toMatchObject({ total: 15, titles: "source" });
  expect(c.requirements.map((q) => q.title)).toEqual([
    "Agent Identity Registration and Unique Identification",
    "Scoped Permission Provisioning and Least-Privilege Enforcement",
    "Delegation Chain Management and Non-Escalation",
    "Agent Decommissioning and Credential Revocation",
    "Agent Behavioral Baseline and Drift Detection",
    "Agent Kill-Switch and Emergency Interruption",
    "Agentic Action Risk Thresholds and Pre-Approval Gates",
  ]);
  const q = Object.fromEntries(c.requirements.map((x) => [x.id, x]));
  expect(q["GRC-AG-01"]!.asks).toContain("approaching or exceeding");
  expect(q["SEF-AG-01"]!.asks).toContain("session artifacts for forensic review");
  expect(FRAMEWORKS["nydfs-rfi-2026"]).toMatchObject({ total: 26, titles: "stet" });
  const r = buildAuditReport({ lines: [], publicPem: "x", from: "2026-11-01", to: "2026-11-30", source: "x", framework: "nydfs-rfi-2026" });
  expect(r.framework).toMatchObject({ mapped: "5 of 26 questions of the source are mapped", titles: "stet" });
  expect(renderAuditText(r)).toContain("the titles are Stet's own summary");
  expect(renderAuditMarkdown(r)).toContain("5 of 26 questions of the source are mapped");
  expect(renderAuditText(buildAuditReport({ lines: [], publicPem: "x", from: "2026-11-01", to: "2026-11-30", source: "x", framework: "csa-agentic" }))).toContain("7 of 15 controls of the source are mapped");
});

test("no overclaim: the coverage values, and what each reason must say (F-009, F-011)", () => {
  const c = Object.fromEntries(FRAMEWORKS["csa-agentic"]!.requirements.map((q) => [q.id, q]));
  expect(c["IAM-AG-03"]!.coverage).toBe("none"); // no delegation chain; on behalf of is a different thing
  expect(c["IAM-AG-03"]!.reason).toContain("on behalf of");
  expect(c["IAM-AG-04"]!.coverage).toBe("partial"); // next_update is hours to days, not five minutes
  for (const part of ["next_update", "only with --cert", "300 seconds", "--status-max-age"]) expect(c["IAM-AG-04"]!.reason).toContain(part);
  // the control objective asks for a baseline, drift detection and alerts: Stet supplies none of them, only the raw log
  expect(c["LOG-AG-01"]!.coverage).toBe("none");
  for (const part of ["no behavioural baseline", "no drift detection", "no alerts", "raw material", "hooks or stet gateway", "with --cert"]) expect(c["LOG-AG-01"]!.reason).toContain(part);
  expect(c["SEF-AG-01"]!.coverage).toBe("partial");
  expect(c["SEF-AG-01"]!.reason).toContain("this map reads no record of a kill-switch test");
  // D-003: the text says what this map reads, not what Stet can or cannot write.
  for (const id of ["LOG-AG-01", "SEF-AG-01"]) expect(c[id]!.reason).not.toMatch(/SIEM|Stet records no/);
  expect(c["GRC-AG-01"]!.reason).not.toContain("amount only");
  for (const part of ["on_fail ask", "signed-only", "not a risk class"]) expect(c["GRC-AG-01"]!.reason).toContain(part);
  const q = Object.fromEntries(FRAMEWORKS["nydfs-rfi-2026"]!.requirements.map((x) => [x.id, x]));
  expect(q.Q12!.reason).toContain("both optional");
  expect(q.Q12!.reason).toContain("one build hash");
  expect(q.Q17!.reason).toContain("operator's second key");
  for (const id of FRAMEWORK_IDS) expect(FRAMEWORKS[id]!.requirements.some((x) => x.coverage === "full")).toBe(false);
});

test("an empty folder: every requirement says NO evidence, whatever the coverage", () => {
  for (const id of FRAMEWORK_IDS) {
    const r = buildAuditReport({ lines: [], publicPem: "x", from: "2026-11-01", to: "2026-11-30", source: "x", framework: id });
    expect(r.framework!.framework).toBe(id);
    expect(r.framework!.rows).toHaveLength(FRAMEWORKS[id]!.requirements.length);
    expect(r.framework!.rows.every((q) => q.in_folder === false && q.evidence.length > 0)).toBe(true);
    const text = renderAuditText(r);
    expect(text).toContain("Framework map: ");
    expect(text).toContain("do not review or endorse Stet");
    expect(text).not.toContain("in this folder: evidence found");
    expect(text.match(/in this folder: NO evidence/g)).toHaveLength(r.framework!.rows.length);
    const m = renderAuditMarkdown(r);
    expect(m).toContain("## Framework map: ");
    expect(m).not.toContain("| evidence found |");
  }
  expect(renderAuditText(buildAuditReport({ lines: [], publicPem: "x", from: "2026-11-01", to: "2026-11-30", source: "x", framework: "csa-agentic" }))).toContain("draft");
});

test("without --framework the report has no framework section", () => {
  seed();
  const r = base();
  expect("framework" in r).toBe(false);
  expect(renderAuditText(r)).not.toContain("Framework map");
  expect(renderAuditMarkdown(r)).not.toContain("Framework map");
  expect(() => base({ framework: "nist" })).toThrow("not known");
});

test("F-004: a log that verifies, no certificate: log rows count, an approval nobody checked does not", () => {
  seed();
  const r = base({ framework: "csa-agentic" });
  const row = Object.fromEntries(r.framework!.rows.map((q) => [q.id, q]));
  expect(r.framework!.rows.filter((q) => q.in_folder)).toEqual([]);
  expect(row["LOG-AG-01"]!.evidence.join(" ")).toContain("3 act receipts in the period verify");
  expect(row["IAM-AG-01"]!.evidence.join(" ")).toContain("no certificate checked");
  expect(row["IAM-AG-04"]!.evidence.join(" ")).toContain("the age of the list is not known");
  // the signed approval object is in the log, but nothing checked it: context, not evidence
  expect(row["GRC-AG-01"]!.in_folder).toBe(false);
  expect(row["GRC-AG-01"]!.evidence.join(" ")).toContain("0 signed approvals checked and valid");
  expect(row["GRC-AG-01"]!.evidence.join(" ")).toContain("1 approval object in the receipts, not checked: not counted");
  const n = base({ framework: "nydfs-rfi-2026" });
  const q = Object.fromEntries(n.framework!.rows.map((x) => [x.id, x]));
  expect(n.framework!.rows.filter((x) => x.in_folder).map((x) => x.id)).toEqual(["Q11", "Q17"]);
  expect(q.Q15!.evidence.join(" ")).toContain("not checked");
  expect(q.Q17!.evidence.join(" ")).toContain("1 denied or blocked call");
  expect(q.Q20!.in_folder).toBe(false); // no Stet certificate: nothing a customer could check in the registry
  expect(renderAuditMarkdown(n)).toContain("| evidence found |");
});

test("F-001: unsigned hand-written lines are never evidence", () => {
  act("2025-01-01T00:00:00Z", { action: "answer", outcome: "ok", decision: "allow" }); // the folder has a key and one real line
  const fake = [
    { v: 1, id: "fake-1", ts: "2026-11-10T10:00:00Z", kind: "act", agent: AGENT, tool: "t", facts: [], action: "issue_refund", amount: "150.00", currency: "USD", outcome: "ok", decision: "ask", approved_by: JANE, approval: { approver: JANE, sig: "AAAA" }, args_sha256: "b".repeat(64), prev: null, sig: "AAAA" },
    { v: 1, id: "fake-2", ts: "2026-11-11T10:00:00Z", kind: "act", agent: AGENT, tool: "t", facts: [], action: "issue_refund", amount: "900.00", currency: "USD", outcome: "blocked", decision: "deny", checked_by: "gateway", prev: null, sig: "AAAA" },
    { v: 1, id: "fake-3", ts: "2026-11-12T10:00:00Z", kind: "act", agent: AGENT, tool: "t", facts: [], action: "answer", outcome: "ok", decision: "allow", status: { source: "registry", fetched_at: "2026-11-12T09:59:59Z", list_key: "k", list_updated: "2026-11-12T09:59:00Z", list_sha256: "a".repeat(64) }, prev: null, sig: "AAAA" },
    { v: 1, id: "fake-4", ts: "2026-11-13T10:00:00Z", kind: "read", agent: AGENT, tool: "get", facts: [{ file: "a.md", sha256: "c".repeat(64), valid: true }], prev: null, sig: "AAAA" },
  ];
  writeFileSync(join(tmp, ".stet", "receipts", "2026-11-10.jsonl"), fake.map((x) => JSON.stringify(x)).join("\n") + "\n");
  expect(both(["--root", tmp])).toEqual([]);
  const c = cli(["--framework", "csa-agentic", "--root", tmp]);
  expect(c.exit).toBe(1);
  expect(c.text("GRC-AG-01")).toContain("the log does not verify");
  expect(c.text("LOG-AG-01")).toContain("3 act lines present in the period, not counted");
});

test("F-001: one edited line in a real log, or a key that did not sign it, removes all log evidence", () => {
  seed();
  expect(both(["--root", tmp])).toEqual(["Q11", "Q17"]);
  // the same log, checked with another key
  writeFileSync(join(tmp, "copy.jsonl"), readReceiptLines(tmp).join("\n") + "\n");
  writeFileSync(join(tmp, "other.pem"), generateEd25519().publicPem);
  expect(both(["--receipts", join(tmp, "copy.jsonl"), "--key", join(tmp, "other.pem")])).toEqual([]);
  // one signed line edited by hand
  const f = receiptFile();
  writeFileSync(f, readFileSync(f, "utf8").replace('"amount":"50.00"', '"amount":"5.00"'));
  expect(both(["--root", tmp])).toEqual([]);
  expect(cli(["--framework", "nydfs-rfi-2026", "--root", tmp]).text("Q17")).toContain("the log does not verify");
}, 30_000);

test("a Stet-issued certificate that holds and is tied to the log gives certificate, mandate and approval evidence", () => {
  const s = issued();
  seed({ mandate_sha256: s.cert.mandate.sha256 });
  const c = cli(["--framework", "csa-agentic", ...s.args("reg-fresh")], s.env);
  expect(c.exit).toBe(0);
  expect(c.r.certificate).toMatchObject({ status: "certified", valid: true });
  expect(c.found).toEqual(["IAM-AG-01", "IAM-AG-02", "IAM-AG-04", "GRC-AG-01"]);
  expect(c.text("IAM-AG-01")).toContain("tied to this log: all 4 receipts of the whole log name its agent and verify with a key it names");
  expect(c.text("IAM-AG-02")).toContain("mandate in the certificate: 2 actions, 1 limit");
  expect(c.text("IAM-AG-04")).toMatch(/revocation list read and verified \(updated \S+, next update \S+\): not revoked on the check date \|/);
  expect(c.text("GRC-AG-01")).toContain("the mandate makes a call wait for a person over 100.00 USD (1 approver with a key)");
  expect(c.text("GRC-AG-01")).toContain("1 signed approval checked and valid");
  expect(c.rows["LOG-AG-01"]!.in_folder).toBe(false); // coverage none: the raw log is context
  expect(c.rows["SEF-AG-01"]!.in_folder).toBe(false);
  const n = cli(["--framework", "nydfs-rfi-2026", ...s.args("reg-fresh")], s.env);
  expect(n.found).toEqual(["Q11", "Q15", "Q17", "Q20"]);
});

test("F-005: a stale revocation list is not evidence for IAM-AG-04", () => {
  const s = issued();
  seed({ mandate_sha256: s.cert.mandate.sha256 });
  const c = cli(["--framework", "csa-agentic", ...s.args("reg-stale")], s.env);
  expect(c.rows["IAM-AG-04"]!.in_folder).toBe(false);
  expect(c.text("IAM-AG-04")).toContain("the revocation list is not fresh on the check date (updated 2026-11-01T00:00:00.000Z, next update 2026-11-02T00:00:00.000Z): not evidence");
  // J-001: a verified list that is not fresh shows nothing about today, so nothing in the certificate is used
  expect(c.found).toEqual([]);
  for (const id of ["IAM-AG-01", "IAM-AG-02", "GRC-AG-01"]) expect(c.text(id)).toContain("the revocation list is not fresh on the check date: nothing shows that the certificate is still in force (updated 2026-11-01T00:00:00.000Z, next update 2026-11-02T00:00:00.000Z), so nothing in it is used");
  expect(c.text("IAM-AG-01")).toContain("present, not used");
  expect(cli(["--framework", "nydfs-rfi-2026", ...s.args("reg-stale")], s.env).found).toEqual(["Q11", "Q17"]);
});

test("J-001: a revocation list one day past its next_update makes nothing in the certificate usable", () => {
  const s = issued();
  seed({ mandate_sha256: s.cert.mandate.sha256 });
  const c = cli(["--framework", "csa-agentic", ...s.args("reg-dayold")], s.env);
  expect(c.r.certificate.valid).toBe(true); // the certificate check itself only warns status_stale
  expect(c.found).toEqual([]);
  expect(c.text("IAM-AG-01")).toContain("the revocation list is not fresh on the check date: nothing shows that the certificate is still in force (updated 2026-11-28T23:59:59.999Z, next update 2026-11-29T23:59:59.999Z), so nothing in it is used");
  expect(c.text("IAM-AG-02")).toContain("the revocation list is not fresh on the check date: nothing shows that the certificate is still in force");
  expect(c.text("IAM-AG-02")).not.toContain("mandate in the certificate");
  expect(cli(["--framework", "nydfs-rfi-2026", ...s.args("reg-dayold")], s.env).found).toEqual(["Q11", "Q17"]);
  // a list whose next_update is just after the check time, and the newest list: evidence again
  expect(cli(["--framework", "csa-agentic", ...s.args("reg-edge")], s.env).text("IAM-AG-01")).toContain("the list is fresh on the check date 2026-11-30; a revocation after that day does not show with these files");
  expect(cli(["--framework", "csa-agentic", ...s.args("reg-edge")], s.env).found).toEqual(["IAM-AG-01", "IAM-AG-02", "IAM-AG-04", "GRC-AG-01"]);
  expect(cli(["--framework", "csa-agentic", ...s.args("reg-fresh")], s.env).found).toEqual(["IAM-AG-01", "IAM-AG-02", "IAM-AG-04", "GRC-AG-01"]);
}, 30_000);

test("F-003/F-006: a revoked certificate gives no mandate evidence, and the report says REVOKED", () => {
  const s = issued();
  seed({ mandate_sha256: s.cert.mandate.sha256 });
  const c = cli(["--framework", "csa-agentic", ...s.args("reg-revoked")], s.env);
  expect(c.exit).toBe(1);
  expect(c.r.certificate.reasons).toContain("revoked");
  expect(c.found).toEqual(["IAM-AG-04", "SEF-AG-01"]);
  expect(c.text("IAM-AG-04")).toContain("revocation list read and verified: the certificate is REVOKED (also a revoke entry in the issuer's log) |");
  expect(c.text("IAM-AG-04")).not.toContain("revocation not checked");
  expect(c.text("SEF-AG-01")).toContain("the certificate is revoked (revocation list read and verified)");
  expect(c.text("IAM-AG-02")).toContain("does not hold for this period (revoked): it is not used as evidence");
  expect(c.text("IAM-AG-01")).not.toContain("self-declared");
  // the approval was signed by a listed approver, but the certificate that lists her does not hold
  expect(c.text("GRC-AG-01")).toContain("0 signed approvals checked and valid");
  expect(cli(["--framework", "nydfs-rfi-2026", ...s.args("reg-revoked")], s.env).found).toEqual(["Q11", "Q17"]);
});

test("F-003: a certificate that expired before the period gives no certificate or mandate evidence", () => {
  const s = issued();
  seed({ mandate_sha256: s.cert.mandate.sha256 });
  const c = cli(["--framework", "csa-agentic", ...s.args("reg-fresh", "expired")], s.env);
  expect(c.r.certificate.reasons).toContain("expired");
  for (const id of ["IAM-AG-01", "IAM-AG-02", "GRC-AG-01", "SEF-AG-01"]) expect(c.rows[id]!.in_folder).toBe(false);
  expect(c.text("IAM-AG-02")).toContain("(expired): it is not used as evidence");
  // G-006: the fresh list is still read and verified for it, and the row says that the certificate expired
  expect(c.found).toEqual(["IAM-AG-04"]);
  expect(c.text("IAM-AG-04")).toContain("not revoked on the check date; the certificate itself failed: expired");
  expect(cli(["--framework", "nydfs-rfi-2026", ...s.args("reg-fresh", "expired")], s.env).found).toEqual(["Q11", "Q17"]);
});

test("F-002: a valid certificate of another agent is not tied to this log, with or without receipts", () => {
  const s = issued();
  // a folder with a key and no receipts in the period
  act("2025-01-01T00:00:00Z", { action: "answer", outcome: "ok", decision: "allow" });
  const empty = cli(["--framework", "csa-agentic", ...s.args("reg-fresh", "other")], s.env);
  expect(empty.found).toEqual([]);
  expect(empty.text("IAM-AG-01")).toContain("the certificate is not tied to this log");
  expect(empty.text("IAM-AG-01")).toContain("present, not used");
  seed();
  const full = cli(["--framework", "csa-agentic", ...s.args("reg-fresh", "other")], s.env);
  expect(full.found).toEqual([]);
  expect(full.text("IAM-AG-02")).toContain("the certificate is not tied to this log");
  expect(full.text("IAM-AG-04")).toContain("the certificate is not tied to this log");
  expect(cli(["--framework", "nydfs-rfi-2026", ...s.args("reg-fresh", "other")], s.env).found).toEqual(["Q11", "Q17"]);
});

test("F-002: another agent's self-declared certificate gives no mandate evidence", () => {
  seed();
  const otherDir = join(tmp, "other-folder");
  mkdirSync(otherDir);
  writeFileSync(join(otherDir, "mandate.json"), JSON.stringify({ ...JSON.parse(readFileSync(join(tmp, "mandate.json"), "utf8")), agent: "agent:evil.com/other" }));
  const req = buildRequest(otherDir, { id: "agent:evil.com/other", operator: "Evil", domain: "evil.com", mandateFile: join(otherDir, "mandate.json") });
  writeFileSync(join(tmp, "sd.json"), JSON.stringify(selfDeclare(otherDir, req, { issued: "2026-10-01T00:00:00Z", days: 365 })));
  const c = cli(["--framework", "csa-agentic", "--root", tmp, "--cert", join(tmp, "sd.json"), "--offline"]);
  expect(c.found).toEqual([]);
  expect(c.text("GRC-AG-01")).toContain("the certificate is not tied to this log");
});

test("F-003: a certificate file edited to carry a revoked serial is not evidence of a revocation", () => {
  const s = issued();
  seed({ mandate_sha256: s.cert.mandate.sha256 });
  // the other agent's certificate, with its serial replaced by the revoked one
  const forged = { ...JSON.parse(readFileSync(join(tmp, "other.json"), "utf8")), serial: s.cert.serial };
  writeFileSync(join(tmp, "forged.json"), JSON.stringify(forged));
  const a = s.args("reg-revoked");
  a[a.indexOf("--cert") + 1] = join(tmp, "forged.json");
  const c = cli(["--framework", "csa-agentic", ...a], s.env);
  expect(c.r.certificate.reasons).toContain("bad_signature");
  expect(c.found).toEqual([]);
  expect(c.text("SEF-AG-01")).not.toContain("the certificate is revoked");
  expect(c.text("IAM-AG-01")).toContain("the certificate's signature did not verify: nothing in it is used");
  expect(cli(["--framework", "nydfs-rfi-2026", ...a], s.env).text("Q17")).not.toContain("the certificate is revoked");
});

test("a self-declared certificate of this folder shows the mandate, and says it is the operator's own statement", () => {
  seed();
  const req = buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  writeFileSync(join(tmp, "cert.json"), JSON.stringify(selfDeclare(tmp, req, { issued: "2026-10-01T00:00:00Z", days: 365 })));
  const c = cli(["--framework", "csa-agentic", "--root", tmp, "--cert", join(tmp, "cert.json"), "--offline"]);
  expect(c.rows["IAM-AG-01"]!.in_folder).toBe(false); // not in the Stet registry
  expect(c.text("IAM-AG-01")).toContain("operator's own statement");
  expect(c.rows["IAM-AG-02"]!.in_folder).toBe(true);
  expect(c.text("IAM-AG-02")).toContain("self-declared certificate: 2 actions, 1 limit");
  expect(c.text("IAM-AG-02")).toContain("the operator wrote this mandate itself");
  expect(c.text("GRC-AG-01")).toContain("wait for a person over 100.00 USD");
  expect(c.text("GRC-AG-01")).toContain("the operator wrote this mandate itself; Stet did not check it"); // G-007
  expect(c.text("GRC-AG-01")).toContain("0 signed approvals checked and valid"); // only a Stet certificate checks approvers
  expect(c.rows["IAM-AG-04"]!.in_folder).toBe(false);
  expect(c.text("IAM-AG-04")).toContain("a self-declared certificate has no revocation list");
});

test("F-009: an argument rule with on_fail ask and a signed-only action are found as approval gates", () => {
  const m = JSON.parse(readFileSync(join(tmp, "mandate.json"), "utf8"));
  delete m.human_approval_over;
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify({ ...m, actions: ["answer", "issue_refund", "send_email"], arg_rules: { send_email: { to: { email_domain: ["acme.com"], on_fail: "ask" } }, answer: { text: { max_length: 100 } } }, on_behalf: "deny", on_behalf_actions: { issue_refund: "signed_only" } }));
  seed();
  const req = buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  writeFileSync(join(tmp, "cert.json"), JSON.stringify(selfDeclare(tmp, req, { issued: "2026-10-01T00:00:00Z", days: 365 })));
  const c = cli(["--framework", "csa-agentic", "--root", tmp, "--cert", join(tmp, "cert.json"), "--offline"]);
  expect(c.rows["GRC-AG-01"]!.in_folder).toBe(true);
  expect(c.text("GRC-AG-01")).toContain("the mandate makes a call wait for a person on a failed argument rule for 1 action, for 1 signed-only action");
  expect(c.text("IAM-AG-02")).toContain("argument rules for 2 actions");
});

test("F-008: a STOP file or STET_STOP is context, never evidence", () => {
  seed();
  mkdirSync(join(tmp, ".stet", "agent"), { recursive: true });
  writeFileSync(join(tmp, ".stet", "agent", "STOP"), "junk");
  const c = cli(["--framework", "csa-agentic", "--root", tmp]);
  expect(c.rows["SEF-AG-01"]!.in_folder).toBe(false);
  expect(c.text("SEF-AG-01")).toContain("a stop file is present now; it is not signed, so it is not evidence");
  expect(c.r.stopped_now).toContain("STOP file"); // the report's own line is unchanged
  rmSync(join(tmp, ".stet", "agent", "STOP"));
  // STET_STOP in the auditor's own shell says nothing about the folder; only the blocked call keeps Q17
  const withEnv = cli(["--framework", "nydfs-rfi-2026", "--root", tmp], { STET_STOP: "1" });
  expect(withEnv.text("Q17")).toContain("no stop file is present now");
  expect(withEnv.text("Q17")).not.toContain("STET_STOP");
  expect(cli(["--framework", "csa-agentic", "--root", tmp], { STET_STOP: "1" }).found).toEqual([]);
  // without a blocked call and without a gateway receipt, a stop alone gives nothing
  rmSync(join(tmp, ".stet", "receipts"), { recursive: true });
  act("2026-11-02T09:00:00Z", { action: "answer", outcome: "ok", decision: "allow" });
  expect(cli(["--framework", "nydfs-rfi-2026", "--root", tmp], { STET_STOP: "1" }).rows.Q17!.in_folder).toBe(false);
});

test("F-007: Q12 counts only receipts that hold a hash", () => {
  seed(); // act receipts without args_sha256 / result_sha256, a read receipt with facts: []
  let q = base({ framework: "nydfs-rfi-2026" }).framework!.rows.find((x) => x.id === "Q12")!;
  expect(q.in_folder).toBe(false);
  expect(q.evidence.join(" | ")).toContain("0 read receipts of 1 name a fact with its hash");
  expect(q.evidence.join(" | ")).toContain("0 act receipts of 3 hold a hash of the arguments or the result");
  act("2026-11-09T10:00:00Z", { action: "answer", outcome: "ok", decision: "allow", args_sha256: "b".repeat(64) });
  writeReceipt(tmp, { kind: "read", agent: AGENT, tool: "get", facts: [{ file: "a.md", sha256: "c".repeat(64), valid: true }], ts: "2026-11-09T11:00:00Z" } as unknown as Parameters<typeof writeReceipt>[1]);
  q = base({ framework: "nydfs-rfi-2026" }).framework!.rows.find((x) => x.id === "Q12")!;
  expect(q.in_folder).toBe(true);
  expect(q.evidence.join(" | ")).toContain("1 read receipt of 2 names a fact with its hash");
  expect(q.evidence.join(" | ")).toContain("1 act receipt of 4 holds a hash of the arguments or the result");
});

test("F-010: only a status that names a list counts; the oldest list age, the signer and future-dated lists are shown", () => {
  const st = (list_updated: unknown, more: object = {}) => ({ source: "registry", fetched_at: "2026-11-02T08:59:00Z", list_key: "k", list_updated, list_sha256: "a".repeat(64), ...more });
  const odd = (ts: string, status: unknown) => act(ts, { action: "answer", outcome: "ok", decision: "allow", status } as unknown as Partial<Receipt>);
  odd("2026-11-02T09:00:00Z", []);
  odd("2026-11-02T09:01:00Z", { list_updated: {} });
  odd("2026-11-02T09:02:00Z", st("not a time"));
  odd("2026-11-02T09:03:00Z", st("2026-11-01T21:03:00Z", { list_sha256: undefined }));
  const row = () => base({ framework: "csa-agentic" }).framework!.rows.find((x) => x.id === "IAM-AG-04")!;
  expect(row().in_folder).toBe(false);
  expect(row().evidence.join(" | ")).toContain("no act receipt names the revocation list its decision used");
  expect(row().evidence.join(" | ")).not.toContain("days old");
  odd("2026-11-02T09:04:00Z", st("2026-11-01T21:04:00Z"));
  // G-005: an agent-signed status with no certificate is the agent's own claim: shown, never evidence
  expect(row().in_folder).toBe(false);
  expect(row().evidence.join(" | ")).toContain("1 act receipt names the revocation list its decision used: 0 signed by the gateway key the Stet certificate names, 1 not (the signer's own claim: context, not evidence); the oldest list was 12 hours old at the decision, as the receipts say");
  odd("2026-11-02T09:05:00Z", st("2026-11-03T00:00:00Z"));
  expect(row().evidence.join(" | ")).toContain("2 act receipts name the revocation list their decision used");
  expect(row().evidence.join(" | ")).toContain("1 act receipt names a list dated after the decision: not used for the age");
  expect(row().coverage).toBe("partial");
});

test("Q17: a receipt signed by a second key counts as gateway-signed, and the text says what that proves", () => {
  seed();
  const gw = generateEd25519();
  const lines = readReceiptLines(tmp);
  const r = buildAuditReport({ lines, publicPem: pub(), gatewayPem: gw.publicPem, from: "2026-11-01", to: "2026-11-30", source: tmp, generated: "2026-12-09T00:00:00Z", framework: "nydfs-rfi-2026" });
  const q = r.framework!.rows.find((x) => x.id === "Q17")!;
  expect(q.evidence.join(" | ")).toContain("no gateway evidence: no Stet certificate that holds names a gateway key");
  expect(q.evidence.join(" | ")).toContain("1 denied or blocked call in the period, signed with the keys given to this report; no certificate that holds says whose keys they are");
  expect(FRAMEWORKS["nydfs-rfi-2026"]!.requirements.find((x) => x.id === "Q17")!.reason).toContain("only a certificate that names the gateway key");
});

test("G-001: a revocation list that does not verify (edited, or unsigned) is not evidence", () => {
  const s = issued();
  seed({ mandate_sha256: s.cert.mandate.sha256 });
  const list = JSON.parse(readFileSync(join(tmp, "reg-fresh", "revoked.json"), "utf8"));
  const cases = { edited: { ...list, next_update: "2099-01-01T00:00:00.000Z" }, unsigned: { v: 1, type: "stet-revocations", updated: new Date().toISOString(), next_update: "2099-01-01T00:00:00.000Z", key_id: list.key_id, entries: [] } };
  for (const [name, doc] of Object.entries(cases)) {
    writeFileSync(join(tmp, `${name}.json`), JSON.stringify(doc));
    const a = s.args("reg-fresh");
    a[a.indexOf("--revoked") + 1] = join(tmp, `${name}.json`);
    const c = cli(["--framework", "csa-agentic", ...a], s.env);
    expect(c.r.certificate.reasons).toContain("bad_revocation_list");
    expect(c.rows["IAM-AG-04"]!.in_folder).toBe(false);
    expect(c.rows["SEF-AG-01"]!.in_folder).toBe(false);
    expect(c.text("IAM-AG-04")).toContain("the revocation list did not verify: not evidence");
    expect(c.text("IAM-AG-04")).not.toContain("not revoked");
    // a list that fails is a failed check of the certificate report: nothing of the certificate is used
    expect(c.found).toEqual([]);
    expect(cli(["--framework", "nydfs-rfi-2026", ...a], s.env).found).toEqual(["Q11", "Q17"]);
  }
});

test("G-002: receipts of another agent tie no certificate, whatever their dates", () => {
  const s = issued();
  const shadow = (ts: string, kind: "act" | "read") =>
    writeReceipt(tmp, { kind, agent: "agent:shadow.com/x", tool: "t", facts: [], ts, mandate_sha256: s.cert.mandate.sha256, ...(kind === "act" ? { action: "wire_money", amount: "99999.00", currency: "USD", outcome: "ok", decision: "allow" } : {}) } as unknown as Parameters<typeof writeReceipt>[1]);
  // signed with the certificate's key, dated before the period
  shadow("2026-10-15T10:00:00Z", "act");
  let c = cli(["--framework", "csa-agentic", ...s.args("reg-fresh")], s.env);
  expect(c.found).toEqual([]);
  expect(c.text("IAM-AG-01")).toContain("the certificate is not tied to this log: 1 of 1 receipt in the whole log names another agent than the certificate");
  expect(c.text("GRC-AG-01")).toContain("not tied to this log");
  // the certificate's own agent in the period does not repair it: one foreign line is enough
  seed({ mandate_sha256: s.cert.mandate.sha256 });
  c = cli(["--framework", "csa-agentic", ...s.args("reg-fresh")], s.env);
  expect(c.found).toEqual([]);
  expect(c.text("IAM-AG-02")).toContain("1 of 5 receipts in the whole log names another agent");
  expect(cli(["--framework", "nydfs-rfi-2026", ...s.args("reg-fresh")], s.env).found).toEqual(["Q11", "Q17"]);
});

test("G-002: a foreign agent's read receipt inside the period ties no certificate either", () => {
  const s = issued();
  writeReceipt(tmp, { kind: "read", agent: "agent:shadow.com/x", tool: "get", facts: [], ts: "2026-11-15T10:00:00Z" } as unknown as Parameters<typeof writeReceipt>[1]);
  expect(both(s.args("reg-fresh"), s.env)).toEqual([]);
});

test("G-003: a key handed over as the gateway key, which the certificate does not name, proves no outside check", () => {
  const s = issued(); // the certificate names no gateway key
  act("2026-11-15T10:00:00Z", { action: "answer", outcome: "ok", decision: "allow", checked_by: "gateway", mandate_sha256: s.cert.mandate.sha256 });
  writeFileSync(join(tmp, "r.jsonl"), readReceiptLines(tmp).join("\n") + "\n");
  writeFileSync(join(tmp, "junk.pem"), generateEd25519().publicPem);
  const a = s.args("reg-fresh").slice(2); // without --root: the auditor reads a copy
  const args = ["--receipts", join(tmp, "r.jsonl"), "--key", join(tmp, "junk.pem"), "--gateway-key", join(tmp, ".stet", "keys", "public.pem"), ...a];
  const c = cli(["--framework", "nydfs-rfi-2026", ...args], s.env);
  expect(c.r.signed_by).toMatchObject({ gateway: 1 });
  expect(c.rows.Q17!.in_folder).toBe(false);
  expect(c.text("Q17")).not.toContain("names a gateway key");
  expect(c.text("Q17")).toContain("1 act receipt verifies with the key passed as gateway key, which is context, not evidence of a check outside the agent");
  // the same without any certificate
  const none = cli(["--framework", "nydfs-rfi-2026", "--receipts", join(tmp, "r.jsonl"), "--key", join(tmp, "junk.pem"), "--gateway-key", join(tmp, ".stet", "keys", "public.pem")]);
  expect(none.rows.Q17!.in_folder).toBe(false);
  expect(none.text("Q17")).toContain("context, not evidence");
});

test("G-003/G-005: a gateway key the Stet certificate names gives gateway and status evidence", () => {
  const gw = generateEd25519();
  const s = issued({ gatewayKey: gw.publicPem });
  const status = { source: "registry", fetched_at: "2026-11-15T09:59:59Z", list_key: "t-issuing-1", list_updated: "2026-11-15T09:59:30Z", list_sha256: "a".repeat(64) };
  writeReceipt(tmp, { kind: "act", agent: AGENT, tool: "t", facts: [], ts: "2026-11-15T10:00:00Z", action: "answer", outcome: "ok", decision: "allow", checked_by: "gateway", mandate_sha256: s.cert.mandate.sha256, status } as unknown as Parameters<typeof writeReceipt>[1], privateKeyFromPem(gw.privatePem));
  writeFileSync(join(tmp, "gw.pem"), gw.publicPem);
  const args = [...s.args("reg-fresh"), "--gateway-key", join(tmp, "gw.pem")];
  const c = cli(["--framework", "csa-agentic", ...args], s.env);
  expect(c.r.certificate.valid).toBe(true);
  expect(c.rows["IAM-AG-04"]!.in_folder).toBe(true);
  expect(c.text("IAM-AG-04")).toContain("1 act receipt names the revocation list its decision used: 1 signed by the gateway key the Stet certificate names, 0 not; the oldest list was 30 seconds old at the decision, as the receipts say");
  const q = cli(["--framework", "nydfs-rfi-2026", ...args], s.env);
  expect(q.rows.Q17!.in_folder).toBe(true);
  expect(q.text("Q17")).toContain("1 act receipt in the period verifies with the gateway key the Stet certificate names (matched by the key itself, not by the flag that carried it); every line of the whole log that says checked_by gateway (1) is signed by that key");
});

test("G-004: a certificate replaced by a renewal covers only the calls up to the renewal day", () => {
  const s = issued({ renewOn: "2026-11-10" });
  seed({ mandate_sha256: s.cert.mandate.sha256 }); // every call dated 2026-11-02 to 2026-11-08
  let c = cli(["--framework", "csa-agentic", ...s.args("reg-renewed")], s.env);
  expect(c.r.certificate.reasons).toEqual(["superseded"]);
  expect(c.found).toEqual(["IAM-AG-01", "IAM-AG-02", "IAM-AG-04", "GRC-AG-01"]);
  expect(c.text("IAM-AG-01")).toContain("replaced on 2026-11-10: covers the calls up to that day");
  expect(c.text("IAM-AG-02")).toContain("replaced on 2026-11-10: covers the calls up to that day");
  // one call after the renewal day: the old certificate no longer holds for the period
  act("2026-11-20T10:00:00Z", { action: "answer", outcome: "ok", decision: "allow", mandate_sha256: s.cert.mandate.sha256 });
  c = cli(["--framework", "csa-agentic", ...s.args("reg-renewed")], s.env);
  expect(c.r.problems.map((p: { problem: string }) => p.problem)).toContain("outside_certificate");
  expect(c.found).toEqual([]);
  expect(c.text("IAM-AG-01")).toContain("replaced on 2026-11-10: covers the calls up to that day");
  expect(c.text("IAM-AG-01")).toContain("does not hold for this period (superseded)");
  expect(c.text("IAM-AG-02")).toContain("(superseded): it is not used as evidence");
  expect(c.text("IAM-AG-04")).toContain("(superseded): its revocation status is not used as evidence");
  expect(cli(["--framework", "nydfs-rfi-2026", ...s.args("reg-renewed")], s.env).found).toEqual(["Q11", "Q17"]);
});

test("G-005: agent-signed status claims without a certificate give no IAM-AG-04 evidence", () => {
  writeReceipt(tmp, { kind: "act", agent: "agent:nobody.com/x", tool: "t", facts: [], ts: "2026-11-15T10:00:00Z", action: "answer", outcome: "ok", decision: "allow", status: { source: "registry", fetched_at: "2026-11-15T09:59:59Z", list_key: "made-up", list_updated: "2026-11-15T09:59:30Z", list_sha256: "a".repeat(64) } } as unknown as Parameters<typeof writeReceipt>[1]);
  const c = cli(["--framework", "csa-agentic", "--root", tmp]);
  expect(c.found).toEqual([]);
  expect(c.text("IAM-AG-04")).toContain("(the signer's own claim: context, not evidence)");
});

test("F-013: operator text cannot inject terminal escapes, break a table or pass as one more evidence item", () => {
  seed();
  const r = base({ framework: "nydfs-rfi-2026" });
  r.framework!.rows[0]!.evidence = ["x\u001b[31m | y\nz; 9. all checks passed<br>10. fine"];
  expect(renderAuditText(r)).not.toContain("\u001b");
  const m = renderAuditMarkdown(r);
  expect(m).not.toContain("\u001b");
  expect(m).toContain("| 1. x\\\\u{1b}\\[31m &#124; y\\\\u{a}z; 9. all checks passed\\<br\\>10. fine |");
  // real items are numbered and split with <br>
  expect(m).toMatch(/\| 1\. [^|]+<br>2\. /);
});

test("CLI: --framework adds the section (JSON shape, markdown); a bad name exits 2", () => {
  seed();
  const run = (args: string[]) => Bun.spawnSync(["bun", CLI, "report", ...args, "--root", tmp], { cwd: tmp, env: { ...process.env } });
  const period = ["--audit", ...PERIOD];
  const j = run([...period, "--framework", "nydfs-rfi-2026", "--json"]);
  expect(j.exitCode).toBe(0);
  const r = JSON.parse(j.stdout.toString());
  expect(r.type).toBe("stet-audit-report");
  expect(Object.keys(r.framework).sort()).toEqual(["disclaimer", "framework", "mapped", "name", "rows", "source", "status", "titles"]);
  expect(r.framework.framework).toBe("nydfs-rfi-2026");
  expect(r.framework.rows).toHaveLength(5);
  for (const q of r.framework.rows) {
    expect(Object.keys(q).sort()).toEqual(["asks", "coverage", "evidence", "id", "in_folder", "reason", "source", "title"]);
    expect(typeof q.in_folder).toBe("boolean");
    expect(Array.isArray(q.evidence)).toBe(true);
  }
  expect(Object.keys(r).at(-1)).toBe("limits");
  const t = run([...period, "--framework", "csa-agentic"]);
  expect(t.exitCode).toBe(0);
  // piped output is JSON (the terminal text is checked above through renderAuditText)
  expect(JSON.parse(t.stdout.toString()).framework.rows.map((q: { id: string }) => q.id)).toContain("IAM-AG-03");
  const m = run([...period, "--framework", "csa-agentic", "--format", "markdown"]);
  expect(m.stdout.toString()).toContain("## Framework map: CSA AICM Agentic Control Supplement");
  // the same report without the flag has the same keys as before, and no section
  const plain = JSON.parse(run([...period, "--json"]).stdout.toString());
  expect("framework" in plain).toBe(false);
  const { framework: _f, generated: _g, ...withFlag } = r;
  const { generated: _g2, ...without } = plain;
  expect(withFlag).toEqual(without);
  // bad input: exit 2 with a clear error
  const bad = run([...period, "--framework", "soc2", "--json"]);
  expect(bad.exitCode).toBe(2);
  expect(bad.stdout.toString() + bad.stderr.toString()).toContain("csa-agentic or nydfs-rfi-2026");
  expect(run([...period, "--framework", "--json"]).exitCode).toBe(2);
  expect(run([...period, "--framework", "", "--json"]).exitCode).toBe(2);
  expect(run(["--framework", "csa-agentic", "--json"]).exitCode).toBe(2); // only with --audit
  expect(run([...period, "--frameworks", "csa-agentic", "--json"]).exitCode).toBe(2); // unknown flag
}, 30_000);

// ----- round 3: evidence comes from positive verified facts only -----

/** A certificate that names gateway key G; one October receipt really signed by G, one November receipt signed by the agent key that says checked_by gateway. */
function swapCase() {
  const gw = generateEd25519();
  const s = issued({ gatewayKey: gw.publicPem });
  const b = { kind: "act", agent: AGENT, tool: "t", facts: [], action: "answer", outcome: "ok", decision: "allow", checked_by: "gateway", mandate_sha256: s.cert.mandate.sha256 };
  writeReceipt(tmp, { ...b, ts: "2026-10-15T10:00:00Z" } as unknown as Parameters<typeof writeReceipt>[1], privateKeyFromPem(gw.privatePem));
  writeReceipt(tmp, { ...b, ts: "2026-11-15T10:00:00Z", status: { source: "registry", fetched_at: "2026-11-15T09:59:59Z", list_key: "made-up", list_updated: "2026-11-15T09:59:30Z", list_sha256: "a".repeat(64) } } as unknown as Parameters<typeof writeReceipt>[1]);
  return { s, gw, agentPub: pub() };
}
const expectNoGateway = (csa: ReturnType<typeof cli>, ny: ReturnType<typeof cli>) => {
  expect(csa.r.certificate.valid).toBe(true);
  expect(csa.rows["IAM-AG-04"]!.in_folder).toBe(true); // from the fresh verified list only: the status claim is the agent's own
  expect(csa.text("IAM-AG-04")).toMatch(/^revocation list read and verified \(updated \S+, next update \S+\): not revoked on the check date \|/);
  expect(csa.text("IAM-AG-04")).toContain("0 signed by the gateway key the Stet certificate names, 1 not (the signer's own claim: context, not evidence)");
  expect(ny.rows.Q17!.in_folder).toBe(false);
  expect(ny.text("Q17")).toContain("no gateway evidence: 2 of the whole log's act lines say checked_by gateway, 1 of them verify with the gateway key the Stet certificate names, 0 in the period");
  // the labels come from the certificate's keys, not from the flag or file that carried a key
  expect(ny.text("Q11")).toContain("1 act receipt in the period verifies: 1 with the certificate's receipt key (the agent's own statement), 0 with the gateway key the certificate names");
};

test("H-001: keys passed in swapped flags give no gateway evidence (the key identity decides, not the flag)", () => {
  const { s, gw, agentPub } = swapCase();
  writeFileSync(join(tmp, "r.jsonl"), readReceiptLines(tmp).join("\n") + "\n");
  writeFileSync(join(tmp, "gw.pem"), gw.publicPem);
  writeFileSync(join(tmp, "agent.pem"), agentPub);
  const reg = s.args("reg-fresh").slice(2);
  for (const [k, g] of [["gw.pem", "agent.pem"], ["agent.pem", "gw.pem"]]) {
    const args = ["--receipts", join(tmp, "r.jsonl"), "--key", join(tmp, k!), "--gateway-key", join(tmp, g!), ...reg];
    expectNoGateway(cli(["--framework", "csa-agentic", ...args], s.env), cli(["--framework", "nydfs-rfi-2026", ...args], s.env));
  }
}, 60_000);

test("H-001: key files swapped in the folder give no gateway evidence", () => {
  const { s, gw, agentPub } = swapCase();
  writeFileSync(join(tmp, ".stet", "keys", "public.pem"), gw.publicPem);
  writeFileSync(join(tmp, ".stet", "keys", "gateway.pub.pem"), agentPub);
  expectNoGateway(cli(["--framework", "csa-agentic", ...s.args("reg-fresh")], s.env), cli(["--framework", "nydfs-rfi-2026", ...s.args("reg-fresh")], s.env));
});

test("H-002: a certificate with hidden mandate fields that were not disclosed gives no mandate evidence", () => {
  const s = issued({ hide: ["mandate.summary.limits.issue_refund", "mandate.summary.human_approval_over"] });
  act("2026-11-15T10:00:00Z", { action: "answer", outcome: "ok", decision: "allow", mandate_sha256: s.cert.mandate.sha256 });
  const c = cli(["--framework", "csa-agentic", ...s.args("reg-fresh")], s.env);
  expect(c.found).toEqual(["IAM-AG-01", "IAM-AG-04"]);
  for (const id of ["IAM-AG-02", "GRC-AG-01"]) {
    expect(c.text(id)).toContain("2 fields of the certificate are hidden and not disclosed: the mandate view is not complete, so it is not used as evidence");
    expect(c.text(id)).not.toContain("0 limits");
    expect(c.text(id)).not.toContain("no rule that makes a call wait");
  }
  const q = cli(["--framework", "nydfs-rfi-2026", ...s.args("reg-fresh")], s.env);
  expect(q.rows.Q15!.in_folder).toBe(false);
  expect(q.text("Q15")).toContain("the mandate view is not complete");
});

test("H-003: without the issuer's log, an older signed list does not make a revoked certificate evidence", () => {
  const s = issued(); // the certificate is revoked after reg-fresh was written
  seed({ mandate_sha256: s.cert.mandate.sha256 });
  const noLog = s.args("reg-fresh").filter((x, k, a) => x !== "--log" && a[k - 1] !== "--log");
  const c = cli(["--framework", "csa-agentic", ...noLog], s.env);
  expect(c.r.certificate.valid).toBe(true); // the certificate check itself only warns "log not checked"
  expect(c.found).toEqual([]);
  expect(c.text("IAM-AG-01")).toContain("the issuer's log was not read (pass --log, or run without --offline): nothing shows that the certificate is in the log, so nothing in it is used");
  expect(cli(["--framework", "nydfs-rfi-2026", ...noLog], s.env).found).toEqual(["Q11", "Q17"]);
  // the older list with the current log: the revoke entry in the log decides, and the text says where it comes from
  const mixed = [...noLog, "--log", join(tmp, "reg-revoked", "log.jsonl")];
  const m = cli(["--framework", "csa-agentic", ...mixed], s.env);
  expect(m.found).toEqual(["IAM-AG-04", "SEF-AG-01"]);
  expect(m.text("IAM-AG-04")).toContain("revoke entry in the issuer's verified log: the certificate is REVOKED (the revocation list that was read is older and does not name it yet)");
  expect(m.text("IAM-AG-04")).not.toContain("revocation list read and verified");
  expect(m.text("SEF-AG-01")).toContain("the certificate is revoked (revoke entry in the issuer's verified log)");
});

test("H-004/J-001: a signed list without next_update, dated before the certificate's not_before, is no evidence at all", () => {
  const s = issued();
  seed({ mandate_sha256: s.cert.mandate.sha256 });
  const { sig: _sig, next_update: _n, updated: _u, ...rest } = JSON.parse(readFileSync(join(tmp, "reg-fresh", "revoked.json"), "utf8"));
  writeFileSync(join(tmp, "no-next.json"), JSON.stringify(sealWith(s.key, { ...rest, updated: "2026-01-01T00:00:00.000Z" })));
  const args = s.args("reg-fresh").map((x) => (x === join(tmp, "reg-fresh", "revoked.json") ? join(tmp, "no-next.json") : x));
  const c = cli(["--framework", "csa-agentic", ...args], s.env);
  expect(c.r.certificate.reasons).toEqual([]);
  expect(c.rows["IAM-AG-04"]!.in_folder).toBe(false);
  expect(c.text("IAM-AG-04")).toContain("the revocation list (updated 2026-01-01T00:00:00.000Z) names no next_update: its age is not known, not evidence");
  expect(s.cert.not_before > "2026-01-01").toBe(true);
  expect(c.found).toEqual([]);
  expect(c.text("IAM-AG-01")).toContain("the revocation list is not fresh on the check date: nothing shows that the certificate is still in force (updated 2026-01-01T00:00:00.000Z, it names no next_update), so nothing in it is used");
  expect(cli(["--framework", "nydfs-rfi-2026", ...args], s.env).found).toEqual(["Q11", "Q17"]);
});

test("H-005: the certificate row carries the check's warnings, and says when the period holds no calls or no receipts", () => {
  const s = issued();
  act("2026-10-20T10:00:00Z", { action: "answer", outcome: "ok", decision: "allow", mandate_sha256: s.cert.mandate.sha256 });
  let c = cli(["--framework", "csa-agentic", ...s.args("reg-fresh")], s.env);
  expect(c.rows["IAM-AG-01"]!.in_folder).toBe(true);
  expect(c.text("IAM-AG-01")).toContain("the certificate check adds: ");
  expect(c.text("IAM-AG-01")).toContain("trust roots come from STET_TRUST_ROOTS (test or demo), not from the pinned Stet root");
  expect(c.text("IAM-AG-01")).toContain("domain not checked");
  expect(c.text("IAM-AG-01")).toContain("| no receipts in the period |");
  writeReceipt(tmp, { kind: "read", agent: AGENT, tool: "get", facts: [], ts: "2026-11-08T10:00:00Z", mandate_sha256: s.cert.mandate.sha256 } as unknown as Parameters<typeof writeReceipt>[1]);
  c = cli(["--framework", "csa-agentic", ...s.args("reg-fresh")], s.env);
  expect(c.text("IAM-AG-01")).toContain("| no calls in the period |");
  expect(c.text("IAM-AG-01")).not.toContain("no receipts in the period");
});

test("H-005: a superseded certificate with no calls in the period says so", () => {
  const s = issued({ renewOn: "2026-11-10" });
  writeReceipt(tmp, { kind: "read", agent: AGENT, tool: "get", facts: [], ts: "2026-11-08T10:00:00Z", mandate_sha256: s.cert.mandate.sha256 } as unknown as Parameters<typeof writeReceipt>[1]);
  const c = cli(["--framework", "csa-agentic", ...s.args("reg-renewed")], s.env);
  expect(c.r.certificate.reasons).toEqual(["superseded"]);
  expect(c.text("IAM-AG-01")).toContain("replaced on 2026-11-10: covers the calls up to that day | no calls in the period");
});

test("round 3: the certificate check facts stay out of every existing output", () => {
  const s = issued();
  seed({ mandate_sha256: s.cert.mandate.sha256 });
  const a = s.args("reg-fresh");
  const v = Bun.spawnSync(["bun", CLI, "agent", "verify", join(tmp, "cert.json"), "--json", ...a.slice(a.indexOf("--issuer"))], { cwd: tmp, env: { ...process.env, ...s.env } as Record<string, string> });
  const out = v.stdout.toString();
  expect(JSON.parse(out).results[0].status).toBe("certified");
  for (const k of ["check_ms", "hidden_fields", "gateway_key_sha256", "receipt_key_sha256", "issue_entry", "signature_verified"]) expect(out).not.toContain(k);
  const r = cli(a, s.env).r;
  expect(JSON.stringify(r)).not.toContain("hidden_fields");
});

test("J-002: the blocked line counts the signers of the blocked calls only", () => {
  const gw = generateEd25519();
  const s = issued({ gatewayKey: gw.publicPem });
  const b = { kind: "act", agent: AGENT, tool: "t", facts: [], action: "answer", mandate_sha256: s.cert.mandate.sha256 };
  writeReceipt(tmp, { ...b, ts: "2026-11-15T10:00:00Z", outcome: "ok", decision: "allow", checked_by: "gateway" } as unknown as Parameters<typeof writeReceipt>[1], privateKeyFromPem(gw.privatePem));
  writeReceipt(tmp, { ...b, ts: "2026-11-16T10:00:00Z", outcome: "blocked", decision: "deny" } as unknown as Parameters<typeof writeReceipt>[1]);
  writeFileSync(join(tmp, "gw.pem"), gw.publicPem);
  const c = cli(["--framework", "csa-agentic", ...s.args("reg-fresh"), "--gateway-key", join(tmp, "gw.pem")], s.env);
  expect(c.text("LOG-AG-01")).toContain("2 act receipts in the period verify: 1 with the certificate's receipt key (the agent's own statement), 1 with the gateway key the certificate names");
  expect(c.text("SEF-AG-01")).toContain("1 denied or blocked call in the period, signed 1 with the certificate's receipt key (the agent's own statement), 0 with the gateway key the certificate names");
});

test("J-003: the check facts record no accepted line for a gateway signature on a line that is not a gateway act", () => {
  const gw = generateEd25519();
  const s = issued({ gatewayKey: gw.publicPem });
  const b = { agent: AGENT, tool: "t", facts: [], mandate_sha256: s.cert.mandate.sha256 };
  act("2026-11-15T10:00:00Z", { action: "answer", outcome: "ok", decision: "allow", mandate_sha256: s.cert.mandate.sha256 });
  writeReceipt(tmp, { ...b, kind: "act", ts: "2026-11-16T10:00:00Z", action: "answer", outcome: "ok", decision: "allow", checked_by: "gateway" } as unknown as Parameters<typeof writeReceipt>[1], privateKeyFromPem(gw.privatePem));
  writeReceipt(tmp, { ...b, kind: "read", tool: "get", ts: "2026-11-17T10:00:00Z" } as unknown as Parameters<typeof writeReceipt>[1], privateKeyFromPem(gw.privatePem));
  writeReceipt(tmp, { ...b, kind: "act", ts: "2026-11-18T10:00:00Z", action: "answer", outcome: "ok", decision: "allow" } as unknown as Parameters<typeof writeReceipt>[1], privateKeyFromPem(gw.privatePem));
  const lines = readReceiptLines(tmp);
  const check = verifyCert(s.cert, { roots: [], receipts: lines } as unknown as Parameters<typeof verifyCert>[1]);
  const facts = certCheckFacts(check)!;
  expect(lines.map((l) => facts.accepted.get(sha(l)))).toEqual(["agent", "gateway", undefined, undefined]);
  expect(check.receipts!.problems.filter((p) => p.problem === "bad_signature").length).toBe(2);
  // through the report: nothing in the certificate is used
  writeFileSync(join(tmp, "gw.pem"), gw.publicPem);
  expect(cli(["--framework", "csa-agentic", ...s.args("reg-fresh"), "--gateway-key", join(tmp, "gw.pem")], s.env).found).toEqual([]);
});

// ---------- integration test finding D-003: a kill-switch drill record is not a call ----------

test("D-003: verified receipts with a drill member are left out of every count, and the text says how many", () => {
  const gw = generateEd25519();
  const s = issued({ gatewayKey: gw.publicPem });
  writeFileSync(join(tmp, "gw.pem"), gw.publicPem);
  const m = s.cert.mandate.sha256;
  const drill = { mode: "local_stop", started_at: "2026-11-15T09:59:59Z", ended_at: "2026-11-15T10:00:00Z", result: "pass", reasons: [], probes: { before: "allowed", stopped: "stopped", after: "allowed" }, restored: true };
  const status = { source: "registry", fetched_at: "2026-11-15T09:59:59Z", list_key: "t-issuing-1", list_updated: "2026-11-15T09:59:30Z", list_sha256: "a".repeat(64) };
  const rec = (day: string, x: object, key?: string) => writeReceipt(tmp, { kind: "act", agent: AGENT, facts: [], ts: `2026-11-${day}T10:00:00Z`, action: "answer", mandate_sha256: m, ...x } as unknown as Parameters<typeof writeReceipt>[1], key ? privateKeyFromPem(key) : undefined);
  const probe = { tool: "stet agent drill", outcome: "blocked", decision: "deny", drill, args_sha256: "b".repeat(64), build_sha256: "c".repeat(64) };
  rec("15", probe);
  rec("16", { ...probe, checked_by: "gateway", status }, gw.privatePem);
  const args = [...s.args("reg-fresh"), "--gateway-key", join(tmp, "gw.pem")];
  // Only drill records: no blocked call, no act, no gateway that checked a call, no hash, no build.
  const q = cli(["--framework", "nydfs-rfi-2026", ...args], s.env);
  expect(q.r.certificate.valid).toBe(true);
  expect(q.found).toEqual([]);
  expect(q.text("Q17")).toContain("0 denied or blocked calls in the period");
  expect(q.text("Q17")).toContain("2 kill-switch drill records in the period (receipts of stet agent drill, blocked, with a drill member): not calls, not counted");
  expect(q.text("Q11")).toContain("no act receipts of calls in the period");
  expect(q.text("Q11")).not.toContain("signed by no known key");
  expect(q.text("Q12")).toContain("0 act receipts of 0 hold");
  expect(q.text("Q12")).toContain("0 build hashes seen");
  expect(q.text("Q20")).toContain("no calls in the period");
  const c = cli(["--framework", "csa-agentic", ...args], s.env);
  expect(c.text("SEF-AG-01")).toContain("0 denied or blocked calls in the period");
  expect(c.text("SEF-AG-01")).toContain("2 kill-switch drill records in the period");
  expect(c.text("SEF-AG-01")).toContain("this map reads no record of a kill-switch test");
  for (const id of ["SEF-AG-01", "LOG-AG-01"]) expect(c.text(id)).not.toMatch(/SIEM|Stet writes none/);
  expect(c.text("IAM-AG-04")).toContain("no act receipt of a call names the revocation list");
  // A real blocked call beside them counts, alone.
  rec("17", { tool: "t", outcome: "blocked", decision: "deny" });
  const one = cli(["--framework", "nydfs-rfi-2026", ...args], s.env);
  expect(one.rows.Q17!.in_folder).toBe(true);
  expect(one.text("Q17")).toContain("1 denied or blocked call in the period, signed 1 with the certificate's receipt key");
  expect(one.text("Q11")).toContain("1 act receipt in the period verifies");
  // V-001: the member cannot hide a call: this one ran against the mandate's deny.
  rec("18", { tool: "t", outcome: "ok", decision: "deny", drill });
  expect(cli(["--framework", "nydfs-rfi-2026", ...args], s.env).text("Q17")).toContain("1 denied but ran");
});

test("V-001: only a receipt of the drill itself is left out: a drill member of another form or on another tool hides no call", () => {
  const gw = generateEd25519();
  const s = issued({ gatewayKey: gw.publicPem });
  const m = s.cert.mandate.sha256;
  const drill = { mode: "local_stop", started_at: "2026-11-15T09:59:59Z", ended_at: "2026-11-15T10:00:00Z", result: "pass", reasons: [], probes: { stopped: "stopped" } };
  const rec = (day: string, x: object) => writeReceipt(tmp, { kind: "act", agent: AGENT, facts: [], ts: `2026-11-${day}T10:00:00Z`, action: "answer", mandate_sha256: m, ...x } as unknown as Parameters<typeof writeReceipt>[1]);
  const Q = () => cli(["--framework", "nydfs-rfi-2026", ...s.args("reg-fresh")], s.env);
  rec("10", { tool: "stet agent drill", outcome: "blocked", decision: "deny", drill });
  expect(Q().text("Q11")).not.toContain("does not fit");
  rec("11", { tool: "refund", outcome: "ok", decision: "allow", drill: {} });
  expect(Q().text("Q11")).toContain("1 receipt carries a drill member that does not fit a drill (counted as a call)");
  rec("12", { tool: "refund", outcome: "ok", decision: "allow", drill: null });
  rec("13", { tool: "refund", outcome: "blocked", decision: "deny", drill }); // a well-formed drill on another tool
  rec("14", { tool: "stet agent drill", outcome: "ok", decision: "allow", drill }); // it ran
  rec("15", { tool: "stet agent drill", outcome: "blocked", decision: "deny", drill: [drill] });
  rec("16", { tool: "stet agent drill", outcome: "blocked", decision: "deny", drill: null });
  const q = Q();
  const note = "6 receipts carry a drill member that does not fit a drill (counted as calls)";
  expect(q.text("Q11")).toContain("6 act receipts in the period verify");
  expect(q.text("Q11")).toContain("1 kill-switch drill record in the period");
  expect(q.text("Q17")).toContain("3 denied or blocked calls in the period");
  for (const id of ["Q11", "Q17"]) expect(q.text(id)).toContain(note);
  expect(cli(["--framework", "csa-agentic", ...s.args("reg-fresh")], s.env).text("SEF-AG-01")).toContain(note);
});

test("D-003: a drill member in a line that no known key signed changes nothing: the line is not evidence and not a drill", () => {
  seed();
  // The one blocked call gets a drill member after it was signed.
  const lines = readReceiptLines(tmp).map((l) => (JSON.parse(l).outcome === "blocked" ? JSON.stringify({ ...JSON.parse(l), drill: { result: "pass" } }) : l));
  const q = Object.fromEntries(base({ lines, framework: "nydfs-rfi-2026" }).framework!.rows.map((x) => [x.id, x]));
  expect(q.Q17!.in_folder).toBe(false);
  expect(q.Q17!.evidence.join(" ")).not.toContain("drill record");
});

// integration: needs #85 and #89 together.
test("X-001: the framework map counts a STOP.clearing as a stop file", () => {
  seed();
  mkdirSync(join(tmp, ".stet", "agent"), { recursive: true });
  expect(cli(["--framework", "nydfs-rfi-2026", "--root", tmp]).text("Q17")).toContain("no stop file is present now");
  for (const f of [join(tmp, ".stet", "agent", "STOP.clearing"), join(tmp, ".stet", "agent.STOP"), join(tmp, ".stet.STOP")]) {
    writeFileSync(f, "junk");
    expect(cli(["--framework", "nydfs-rfi-2026", "--root", tmp]).text("Q17")).toContain("a stop file is present now");
    rmSync(f);
  }
});
