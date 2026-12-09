import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, selfDeclare } from "../src/agentcert";
import { verifyTarget } from "../src/agentverify";
import { makeApproval } from "../src/approval";
import { buildAuditReport, csvCell, parseHead, renderAuditMarkdown, renderAuditText, renderCsv, sampleOrder } from "../src/audit";
import { generateEd25519, privateKeyFromPem, sha } from "../src/keys";
import { readReceiptLines, writeReceipt, type Receipt } from "../src/receipts";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const AGENT = "agent:acme.com/bot";
const JANE = "person:jane@acme.com";
let tmp: string;
let jane: ReturnType<typeof generateEd25519>;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-audit-"));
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

/** An act receipt at a chosen time (writeReceipt takes ts from the body; files are per day, so write in time order). */
const act = (ts: string, x: Partial<Receipt>): Receipt => writeReceipt(tmp, { kind: "act", agent: AGENT, tool: "t", facts: [], ts, ...x } as unknown as Parameters<typeof writeReceipt>[1]);
const pub = () => readFileSync(join(tmp, ".stet", "keys", "public.pem"), "utf8");
const base = (over: Partial<Parameters<typeof buildAuditReport>[0]> = {}) => buildAuditReport({ lines: readReceiptLines(tmp), publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: tmp, generated: "2026-12-09T00:00:00Z", ...over });

function seed() {
  const ids = {} as Record<"before" | "small" | "signed" | "nameOnly" | "blocked" | "unknown" | "denyRan" | "read" | "after", string>;
  ids.before = act("2026-10-31T23:59:59Z", { action: "answer", outcome: "ok", decision: "allow" }).id;
  ids.small = act("2026-11-02T09:00:00Z", { action: "issue_refund", amount: "50.00", currency: "USD", outcome: "ok", decision: "allow" }).id;
  const ap = makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "issue_refund", amount: "150.00", currency: "USD", by: JANE }, new Date("2026-11-03T10:00:00Z"));
  ids.signed = act("2026-11-03T10:01:00Z", { action: "issue_refund", amount: "150.00", currency: "USD", outcome: "ok", decision: "ask", approved_by: JANE, approval: ap, started_at: "2026-11-03T10:00:30Z" }).id;
  ids.nameOnly = act("2026-11-04T10:00:00Z", { action: "issue_refund", amount: "120.00", currency: "USD", outcome: "ok", decision: "ask", approved_by: "person:bob@acme.com" }).id;
  ids.blocked = act("2026-11-05T10:00:00Z", { action: "issue_refund", amount: "900.00", currency: "USD", outcome: "blocked", decision: "deny" }).id;
  ids.unknown = act("2026-11-06T10:00:00Z", { action: "issue_refund", amount: "10.00", currency: "USD", outcome: "unknown", decision: "allow" }).id;
  ids.denyRan = act("2026-11-07T10:00:00Z", { action: "issue_refund", amount: "5.00", currency: "USD", outcome: "error", decision: "deny" }).id;
  ids.read = writeReceipt(tmp, { kind: "read", agent: AGENT, tool: "get", facts: [], ts: "2026-11-08T10:00:00Z" } as unknown as Parameters<typeof writeReceipt>[1]).id;
  ids.after = act("2026-12-01T00:00:00Z", { action: "answer", outcome: "ok", decision: "allow" }).id;
  return ids;
}

test("period split, actions, approvals by person, denied, blocked and unknown calls", () => {
  const ids = seed();
  const r = base();
  expect(r.log).toMatchObject({ count: 9, before_period: 1, in_period: 7, after_period: 1, undated: 0, first_in_period: ids.small, last_in_period: ids.read });
  expect(r.integrity.ok).toBe(true);
  expect(r.kinds).toEqual({ act: 6, read: 1 });
  const refund = r.actions.find((a) => a.action === "issue_refund")!;
  expect(refund.calls).toBe(6);
  // ok + unknown count as money that moved; blocked and error do not
  expect(refund.amounts_ran).toEqual({ USD: "330.00" });
  expect(refund.outcomes).toEqual({ ok: 3, blocked: 1, unknown: 1, error: 1 });
  expect(r.approvals).toEqual([
    { approver: "person:bob@acme.com", calls: 1, ran: 1, signed: 0, name_only: 1, amounts_ran: { USD: "120.00" } },
    { approver: JANE, calls: 1, ran: 1, signed: 1, name_only: 0, amounts_ran: { USD: "150.00" } },
  ]);
  expect(r.approvals_checked).toBe(false);
  expect(r.denied_or_blocked.map((x) => x.id)).toEqual([ids.blocked, ids.denyRan]);
  expect(r.denied_but_ran.map((x) => x.id)).toEqual([ids.denyRan]);
  expect(r.unknown_outcome.map((x) => x.id)).toEqual([ids.unknown]);
  expect(r.acts).toHaveLength(6);
  expect(r.acts.every((x) => x.line_sha256.length === 64)).toBe(true);
  expect(r.certificate).toMatchObject({ checked: false });
  // without a certificate nothing judges the calls: ok means the log verifies
  expect(r.ok).toBe(true);
  expect(r.log.head!.count).toBe(9);
  expect(r.integrity.head_checked).toBe("none");
});

test("integrity: a changed line, a deleted tail against a kept head, and the folder head", () => {
  seed();
  const lines = readReceiptLines(tmp);
  const head = parseHead(`${lines.length}:${sha(lines.at(-1)!)}`);
  // deleted tail: the log is shorter than the head the auditor kept
  const cut = buildAuditReport({ lines: lines.slice(0, -1), publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x", keptHead: head });
  expect(cut.integrity.truncated).toBe(true);
  expect(cut.ok).toBe(false);
  expect(cut.problems.map((p) => p.problem)).toContain("truncated");
  // the folder head kept outside the folder finds it too
  const cut2 = buildAuditReport({ lines: lines.slice(0, -1), publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x", folderHead: head });
  expect(cut2.integrity).toMatchObject({ truncated: true, head_checked: "folder_head" });
  // a changed amount breaks the signature of that receipt (and the chain of the next)
  const tampered = lines.map((l, i) => (i === 2 ? l.replace('"150.00"', '"15.00"') : l));
  const t = buildAuditReport({ lines: tampered, publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x", keptHead: head });
  expect(t.integrity.signatures_and_chain).toBe(false);
  expect(t.problems.map((p) => p.problem).sort()).toEqual(["bad_signature", "broken_chain"]);
  // a problem outside the period stays in integrity, not in the period list
  const early = lines.map((l, i) => (i === 0 ? l.replace('"answer"', '"answer2"') : l));
  const e = buildAuditReport({ lines: early, publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x" });
  expect(e.integrity.problems.find((p) => p.problem === "bad_signature")!.in_period).toBe(false);
  expect(e.problems.map((p) => p.problem)).toEqual(["broken_chain"]); // the next line is in the period
  expect(e.ok).toBe(false); // the log as a whole does not verify
  expect(() => parseHead("12:abc")).toThrow("--head");
  expect(() => parseHead("0:" + "a".repeat(64))).toThrow("--head");
});

test("undated and backwards receipts, a line that is not JSON, bad arguments", () => {
  seed();
  const lines = [...readReceiptLines(tmp), "not json"];
  const r = buildAuditReport({ lines, publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x" });
  expect(r.integrity.problems.map((p) => p.problem)).toContain("bad_json");
  expect(r.ok).toBe(false);
  expect(() => base({ from: "2026-11-31x" })).toThrow("dates");
  expect(() => base({ from: "2026-12-01", to: "2026-11-01" })).toThrow("after");
  expect(() => base({ sample: { n: 0, seed: "s" } })).toThrow("whole number");
  expect(() => base({ sample: { n: 2, seed: "" } })).toThrow("--seed");
});

test("with the certificate: mandate problems in the period count, problems outside do not", async () => {
  const req = buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  const cert = selfDeclare(tmp, req, { issued: "2026-10-01T00:00:00Z", days: 365 });
  const certFile = join(tmp, "cert.json");
  writeFileSync(certFile, JSON.stringify(cert));
  const ids = seed();
  const out = act("2026-12-02T00:00:00Z", { action: "delete_account", outcome: "ok", decision: "allow" }).id; // outside the period
  const lines = readReceiptLines(tmp);
  const file = join(tmp, "r.jsonl");
  writeFileSync(file, lines.join("\n") + "\n");
  const check = (await verifyTarget(certFile, { offline: true, receiptsFile: file })).results[0]!;
  const r = buildAuditReport({ lines, publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x", cert: check });
  expect(r.certificate).toMatchObject({ checked: true, agent: AGENT, reasons: ["bad_receipts", "self_declared"] });
  expect(r.problems.some((x) => x.id === "certificate")).toBe(false);
  const p = (id: string) => r.problems.filter((x) => x.id === id).map((x) => x.problem).sort();
  expect(p(ids.small)).toEqual([]);
  expect(p(ids.signed)).toEqual([]);
  expect(p(ids.nameOnly)).toEqual(["unapproved"]); // the mandate lists approvers: a typed name does not count
  expect(p(ids.denyRan)).toEqual(["unapproved"]);
  expect(p(ids.blocked)).toEqual([]);
  expect(r.problems.some((x) => x.id === out)).toBe(false);
  expect(r.acts.find((x) => x.id === ids.nameOnly)!.problems).toContain("unapproved");
  expect(r.approvals_checked).toBe(true);
  expect(r.ok).toBe(false);
  // an invalid certificate is a problem in every period
  const bad = buildAuditReport({ lines, publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x", cert: { ...check, status: "invalid", reasons: ["bad_signature", "revoked"] } });
  expect(bad.problems.filter((x) => x.id === "certificate").map((x) => x.problem)).toEqual(["certificate_bad_signature", "certificate_revoked"]);
  expect(bad.approvals_checked).toBe(false);
  const err = buildAuditReport({ lines, publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x", certError: "registry down" });
  expect(err.ok).toBe(false);
  expect(err.certificate).toMatchObject({ checked: false, why: "registry down" });
});

test("the sample is repeatable, drawn from calls that ran, and names its population", () => {
  seed();
  const a = base({ sample: { n: 3, seed: "FY2026-audit" } });
  const b = base({ sample: { n: 3, seed: "FY2026-audit" } });
  expect(a.sample!.rows.map((x) => x.id)).toEqual(b.sample!.rows.map((x) => x.id));
  expect(a.sample!.population).toBe(5); // 6 act receipts in the period, 1 blocked
  expect(a.sample!.rows.every((x) => x.outcome !== "blocked")).toBe(true);
  expect(base({ sample: { n: 50, seed: "s" } }).sample!.rows).toHaveLength(5);
  expect(sampleOrder("x", ["a", "b", "c"])).toEqual(sampleOrder("x", ["c", "b", "a"]));
});

test("CSV: quoting and no spreadsheet formulas from agent text", () => {
  expect(csvCell("=HYPERLINK(\"x\")")).toBe(`"'=HYPERLINK(""x"")"`);
  expect(csvCell("+1")).toBe("'+1");
  expect(csvCell("-1")).toBe("'-1");
  expect(csvCell("@x")).toBe("'@x");
  expect(csvCell("a,b")).toBe('"a,b"');
  expect(csvCell(["x", "y"])).toBe("x y");
  expect(csvCell(undefined)).toBe("");
  expect(csvCell(true)).toBe("true");
  seed();
  const csv = renderCsv(base().acts);
  const rows = csv.trim().split("\r\n");
  expect(rows).toHaveLength(7);
  expect(rows[0]!.startsWith("index,id,ts")).toBe(true);
});

test("text and markdown: agent text cannot inject terminal escapes or break tables", () => {
  act("2026-11-02T09:00:00Z", { action: "pay|\u001b[31mred\nx", outcome: "blocked", decision: "deny" });
  const r = base();
  const text = renderAuditText(r);
  expect(text).not.toContain("\u001b");
  const md = renderAuditMarkdown(r);
  expect(md).toContain("pay\\|?\\[31mred?x");
  expect(md).not.toContain("\u001b");
  expect(md).toContain("## Limits of this report");
});

test("CLI: report --audit in a folder, from a file, with csv and markdown; bad input exits 2", () => {
  seed();
  const run = (args: string[]) => Bun.spawnSync(["bun", CLI, "report", "--audit", ...args, "--root", tmp], { cwd: tmp, env: { ...process.env } });
  const j = run(["--from", "2026-11-01", "--to", "2026-11-30", "--json", "--csv", join(tmp, "acts.csv")]);
  expect(j.exitCode).toBe(0);
  const r = JSON.parse(j.stdout.toString());
  expect(r).toMatchObject({ type: "stet-audit-report", ok: true, log: { in_period: 7 }, integrity: { head_checked: "folder_head", truncated: false } });
  expect(readFileSync(join(tmp, "acts.csv"), "utf8").split("\r\n").length).toBe(8);
  const file = join(tmp, "copy.jsonl");
  writeFileSync(file, readReceiptLines(tmp).slice(0, -1).join("\n") + "\n");
  const f = run(["--from", "2026-11-01", "--to", "2026-11-30", "--json", "--receipts", file, "--key", join(tmp, ".stet", "keys", "public.pem"), "--head", `${r.log.head.count}:${r.log.head.last_sha256}`]);
  expect(f.exitCode).toBe(1);
  expect(JSON.parse(f.stdout.toString()).integrity.truncated).toBe(true);
  const m = run(["--from", "2026-11-01", "--to", "2026-11-30", "--format", "markdown"]);
  expect(m.stdout.toString()).toContain("# Stet audit report: 2026-11-01 to 2026-11-30");
  expect(run(["--to", "2026-11-30", "--json"]).exitCode).toBe(2);
  expect(run(["--from", "2026-11-01", "--to", "2026-11-30", "--receipts", file, "--json"]).exitCode).toBe(2);
  expect(run(["--from", "2026-11-01", "--to", "2026-11-30", "--head", "x", "--json"]).exitCode).toBe(2);
});
