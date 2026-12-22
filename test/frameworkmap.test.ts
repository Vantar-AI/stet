import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, selfDeclare } from "../src/agentcert";
import { makeApproval } from "../src/approval";
import { buildAuditReport, renderAuditMarkdown, renderAuditText } from "../src/audit";
import { COVERAGES, FRAMEWORK_IDS, FRAMEWORKS, frameworkById } from "../src/frameworkmap";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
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
});

const act = (ts: string, x: Partial<Receipt>): Receipt => writeReceipt(tmp, { kind: "act", agent: AGENT, tool: "t", facts: [], ts, ...x } as unknown as Parameters<typeof writeReceipt>[1]);
const pub = () => readFileSync(join(tmp, ".stet", "keys", "public.pem"), "utf8");
const base = (over: Partial<Parameters<typeof buildAuditReport>[0]> = {}) => buildAuditReport({ lines: readReceiptLines(tmp), publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: tmp, generated: "2026-12-09T00:00:00Z", ...over });

function seed() {
  act("2026-11-02T09:00:00Z", { action: "issue_refund", amount: "50.00", currency: "USD", outcome: "ok", decision: "allow" });
  const ap = makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "issue_refund", amount: "150.00", currency: "USD", by: JANE }, new Date("2026-11-03T10:00:00Z"));
  act("2026-11-03T10:01:00Z", { action: "issue_refund", amount: "150.00", currency: "USD", outcome: "ok", decision: "ask", approved_by: JANE, approval: ap });
  act("2026-11-05T10:00:00Z", { action: "issue_refund", amount: "900.00", currency: "USD", outcome: "blocked", decision: "deny" });
  writeReceipt(tmp, { kind: "read", agent: AGENT, tool: "get", facts: [], ts: "2026-11-08T10:00:00Z" } as unknown as Parameters<typeof writeReceipt>[1]);
}

test("map integrity: unique ids, a coverage, a one-sentence reason and a source URL for every entry", () => {
  expect(FRAMEWORK_IDS.sort()).toEqual(["csa-agentic", "nydfs-rfi-2026"]);
  for (const id of FRAMEWORK_IDS) {
    const f = FRAMEWORKS[id]!;
    expect(f.id).toBe(id);
    expect(f.source).toMatch(/^https:\/\//);
    expect(f.status.length).toBeGreaterThan(20);
    const ids = f.requirements.map((q) => q.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const q of f.requirements) {
      expect(COVERAGES).toContain(q.coverage);
      expect(q.source).toMatch(/^https:\/\//);
      expect(q.title.length).toBeGreaterThan(5);
      expect(q.asks.length).toBeGreaterThan(20);
      expect(q.reason.length).toBeGreaterThan(40);
      // one sentence: it ends without a full stop and holds none inside ("0.21" style numbers aside)
      expect(q.reason).not.toMatch(/\.\s+[A-Z]/);
    }
  }
  expect(FRAMEWORKS["csa-agentic"]!.requirements.map((q) => q.id)).toEqual(["IAM-AG-01", "IAM-AG-02", "IAM-AG-03", "IAM-AG-04", "LOG-AG-01", "SEF-AG-01", "GRC-AG-01"]);
  expect(FRAMEWORKS["nydfs-rfi-2026"]!.requirements.map((q) => q.id)).toEqual(["Q11", "Q12", "Q15", "Q17", "Q20"]);
  expect(FRAMEWORKS["csa-agentic"]!.status).toContain("draft");
  expect(() => frameworkById("soc2")).toThrow("csa-agentic or nydfs-rfi-2026");
  expect(() => frameworkById("__proto__")).toThrow("not known");
});

test("no overclaim: the coverage values the project agreed on", () => {
  const c = Object.fromEntries(FRAMEWORKS["csa-agentic"]!.requirements.map((q) => [q.id, q]));
  expect(c["IAM-AG-03"]!.coverage).toBe("none"); // no delegation chain; on behalf of is a different thing
  expect(c["IAM-AG-03"]!.reason).toContain("on behalf of");
  expect(c["IAM-AG-04"]!.coverage).toBe("partial"); // next_update is hours to days, not five minutes
  expect(c["IAM-AG-04"]!.reason).toContain("next_update");
  expect(c["LOG-AG-01"]!.coverage).toBe("partial");
  expect(c["LOG-AG-01"]!.reason).toContain("no SIEM export");
  expect(c["SEF-AG-01"]!.coverage).toBe("partial");
  expect(c["SEF-AG-01"]!.reason).toContain("no kill-switch test");
  // nothing is claimed in full today
  for (const id of FRAMEWORK_IDS) expect(FRAMEWORKS[id]!.requirements.some((q) => q.coverage === "full")).toBe(false);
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

test("a folder with receipts but no certificate: log evidence counts, certificate evidence does not", () => {
  seed();
  const r = base({ framework: "csa-agentic" });
  const row = Object.fromEntries(r.framework!.rows.map((q) => [q.id, q]));
  expect(row["LOG-AG-01"]!.in_folder).toBe(true);
  expect(row["LOG-AG-01"]!.evidence.join(" ")).toContain("3 act receipts in the period");
  expect(row["LOG-AG-01"]!.coverage).toBe("partial"); // evidence here never lifts the coverage
  expect(row["IAM-AG-01"]!.in_folder).toBe(false);
  expect(row["IAM-AG-01"]!.evidence.join(" ")).toContain("no certificate checked");
  expect(row["IAM-AG-02"]!.in_folder).toBe(false);
  expect(row["IAM-AG-03"]!.in_folder).toBe(false);
  expect(row["IAM-AG-04"]!.in_folder).toBe(false);
  expect(row["IAM-AG-04"]!.evidence.join(" ")).toContain("the age of the list is not known");
  expect(row["SEF-AG-01"]!.in_folder).toBe(false);
  // a signed approval is in the log, but nothing checked it
  expect(row["GRC-AG-01"]!.in_folder).toBe(true);
  expect(row["GRC-AG-01"]!.evidence.join(" ")).toContain("1 signed approval (0 checked and valid)");
  expect(row["GRC-AG-01"]!.evidence.join(" ")).toContain("were not checked");
  const n = base({ framework: "nydfs-rfi-2026", stopped: "stopped at 2026-12-01T00:00:00Z" });
  const q = Object.fromEntries(n.framework!.rows.map((x) => [x.id, x]));
  expect(q.Q11!.in_folder).toBe(true);
  expect(q.Q12!.evidence.join(" ")).toContain("1 read receipt");
  expect(q.Q15!.in_folder).toBe(true);
  expect(q.Q17!.in_folder).toBe(true);
  expect(q.Q17!.evidence.join(" ")).toContain("1 denied or blocked call");
  expect(q.Q20!.in_folder).toBe(false); // no Stet certificate: nothing a customer could check in the registry
  expect(renderAuditMarkdown(n)).toContain("| evidence found |");
});

test("a self-declared certificate shows the mandate, and says it is the operator's own statement", () => {
  seed();
  const req = buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  writeFileSync(join(tmp, "cert.json"), JSON.stringify(selfDeclare(tmp, req, { issued: "2026-10-01T00:00:00Z", days: 365 })));
  const p = Bun.spawnSync(["bun", CLI, "report", "--audit", "--from", "2026-11-01", "--to", "2026-11-30", "--cert", join(tmp, "cert.json"), "--offline", "--framework", "csa-agentic", "--json", "--root", tmp], { cwd: tmp, env: { ...process.env } });
  const r = JSON.parse(p.stdout.toString());
  const row = Object.fromEntries((r.framework.rows as { id: string; in_folder: boolean; evidence: string[] }[]).map((q) => [q.id, q]));
  expect(row["IAM-AG-01"]!.in_folder).toBe(false); // not in the Stet registry
  expect(row["IAM-AG-01"]!.evidence.join(" ")).toContain("operator's own statement");
  expect(row["IAM-AG-02"]!.in_folder).toBe(true);
  expect(row["IAM-AG-02"]!.evidence.join(" ")).toContain("self-declared certificate: 2 actions, 1 limit");
  expect(row["GRC-AG-01"]!.evidence.join(" ")).toContain("a person must approve over 100.00 USD");
  expect(row["IAM-AG-04"]!.in_folder).toBe(false);
});

test("the oldest revocation list a decision used is shown, as the receipts say", () => {
  act("2026-11-02T09:00:00Z", { action: "answer", outcome: "ok", decision: "allow", status: { source: "registry", fetched_at: "2026-11-02T08:59:00Z", list_key: "k", list_updated: "2026-11-01T21:00:00Z", list_sha256: "a".repeat(64) } });
  const r = base({ framework: "csa-agentic" });
  const q = r.framework!.rows.find((x) => x.id === "IAM-AG-04")!;
  expect(q.in_folder).toBe(true);
  expect(q.evidence.join(" ")).toContain("the oldest list was 12 hours old at the decision (as the receipts say)");
  expect(q.coverage).toBe("partial");
});

test("operator text in the framework section cannot inject terminal escapes or break a table", () => {
  seed();
  const r = base({ framework: "nydfs-rfi-2026", stopped: "x\u001b[31m | y\nz" });
  expect(renderAuditText(r)).not.toContain("\u001b");
  const m = renderAuditMarkdown(r);
  expect(m).not.toContain("\u001b");
  expect(m).toContain("the agent is stopped now\\: x?\\[31m \\| y?z |");
});

test("CLI: --framework adds the section (JSON shape, text, markdown); a bad name exits 2", () => {
  seed();
  const run = (args: string[]) => Bun.spawnSync(["bun", CLI, "report", ...args, "--root", tmp], { cwd: tmp, env: { ...process.env } });
  const period = ["--audit", "--from", "2026-11-01", "--to", "2026-11-30"];
  const j = run([...period, "--framework", "nydfs-rfi-2026", "--json"]);
  expect(j.exitCode).toBe(0);
  const r = JSON.parse(j.stdout.toString());
  expect(r.type).toBe("stet-audit-report");
  expect(Object.keys(r.framework).sort()).toEqual(["disclaimer", "framework", "name", "rows", "source", "status"]);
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
  expect(m.stdout.toString()).toContain("## Framework map: CSA agentic AICM supplement");
  // the same report without the flag is unchanged apart from the section
  const plain = JSON.parse(run([...period, "--json"]).stdout.toString());
  expect("framework" in plain).toBe(false);
  // bad input: exit 2 with a clear error
  const bad = run([...period, "--framework", "soc2", "--json"]);
  expect(bad.exitCode).toBe(2);
  expect(bad.stdout.toString() + bad.stderr.toString()).toContain("csa-agentic or nydfs-rfi-2026");
  expect(run([...period, "--framework", "--json"]).exitCode).toBe(2);
  expect(run([...period, "--framework", "", "--json"]).exitCode).toBe(2);
  expect(run(["--framework", "csa-agentic", "--json"]).exitCode).toBe(2); // only with --audit
  expect(run([...period, "--frameworks", "csa-agentic", "--json"]).exitCode).toBe(2); // unknown flag
});
