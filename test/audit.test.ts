import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, selfDeclare } from "../src/agentcert";
import { verifyTarget } from "../src/agentverify";
import { makeApproval } from "../src/approval";
import { buildAuditReport, csvCell, isDay, parseHead, renderAuditMarkdown, renderAuditText, renderCsv, sampleOrder } from "../src/audit";
import type { CertCheck } from "../src/agentcert";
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
  // without a certificate a signed approval is "not checked", never "signed and valid"
  expect(r.approvals).toEqual([
    { approver: "person:bob@acme.com", calls: 1, ran: 1, valid: 0, bad: 0, unchecked: 0, name_only: 1, amounts_ran: { USD: "120.00" } },
    { approver: JANE, calls: 1, ran: 1, valid: 0, bad: 0, unchecked: 1, name_only: 0, amounts_ran: { USD: "150.00" } },
  ]);
  expect(r.approvals_checked).toBe(false);
  expect(r.denied_or_blocked.map((x) => x.id)).toEqual([ids.blocked, ids.denyRan]);
  expect(r.denied_but_ran.map((x) => x.id)).toEqual([ids.denyRan]);
  expect(r.unknown_outcome.map((x) => x.id)).toEqual([ids.unknown]);
  expect(r.acts).toHaveLength(6);
  expect(r.acts.every((x) => x.line_sha256.length === 64 && x.signed_by === "agent")).toBe(true);
  expect(r.certificate).toMatchObject({ checked: false });
  // without a certificate nothing judges the calls: ok means the log verifies, and the notes say what is not covered
  expect(r.ok).toBe(true);
  expect(r.notes.join(" ")).toContain("no certificate checked");
  expect(r.notes.join(" ")).toContain("no head checked");
  expect(r.log.head!.count).toBe(9);
});

test("integrity: a changed line, a deleted tail against a kept head, and the folder head", () => {
  seed();
  const lines = readReceiptLines(tmp);
  const head = parseHead(`${lines.length}:${sha(lines.at(-1)!)}`);
  const cut = buildAuditReport({ lines: lines.slice(0, -1), publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x", keptHead: head });
  expect(cut.integrity.truncated).toBe(true);
  expect(cut.ok).toBe(false);
  expect(cut.problems.map((p) => p.problem)).toContain("truncated");
  const cut2 = buildAuditReport({ lines: lines.slice(0, -1), publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x", folderHead: head });
  expect(cut2.integrity).toMatchObject({ truncated: true, head_checked: "folder_head" });
  const tampered = lines.map((l, i) => (i === 2 ? l.replace('"150.00"', '"15.00"') : l));
  const t = buildAuditReport({ lines: tampered, publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x", keptHead: head });
  expect(t.integrity.signatures_and_chain).toBe(false);
  expect(t.problems.map((p) => p.problem).sort()).toEqual(["bad_signature", "broken_chain"]);
  // a signature problem outside the period: the log is broken, so ok is false, but the period list stays clean
  const early = lines.map((l, i) => (i === 0 ? l.replace('"answer"', '"answer2"') : l));
  const e = buildAuditReport({ lines: early, publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x" });
  expect(e.integrity.problems.map((p) => p.problem)).toEqual(["bad_signature", "broken_chain"]);
  expect(e.problems.map((p) => p.problem)).toEqual(["broken_chain"]);
  expect(e.problems_outside_period).toBe(1);
  expect(e.integrity.problems.find((p) => p.problem === "bad_signature")!.in_period).toBe(false); // R2-005
  expect(e.ok).toBe(false);
  expect(() => parseHead("12:abc")).toThrow("--head");
  expect(() => parseHead("0:" + "a".repeat(64))).toThrow("--head");
});

test("R-003: a back-dated receipt written after the kept head, and a future ts, are problems", () => {
  act("2026-10-31T10:00:00Z", { action: "answer", outcome: "ok", decision: "allow" });
  const lines0 = readReceiptLines(tmp);
  const kept = { count: lines0.length, last_sha256: sha(lines0.at(-1)!), to: "2026-10-31" };
  // later, the agent writes a payment dated in the closed period (same day file, so the chain still verifies)
  act("2026-10-31T11:00:00Z", { action: "issue_refund", amount: "99999.00", currency: "USD", outcome: "ok", decision: "deny" });
  act("2026-11-02T00:00:00Z", { action: "answer", outcome: "ok", decision: "allow" });
  const r = base({ keptHead: kept });
  expect(r.integrity.signatures_and_chain).toBe(true);
  expect(r.problems.map((p) => p.problem)).toContain("late_receipt");
  expect(r.log.after_kept_head).toBe(2);
  expect(r.ok).toBe(false);
  expect(r.integrity.problems.find((p) => p.problem === "late_receipt")!.in_period).toBe(true);
  // R2-002: the earlier report closed 10-30 only: a receipt dated 10-31 is in a gap, not late
  const gap = base({ keptHead: { ...kept, to: "2026-10-30" } });
  expect(gap.problems.map((p) => p.problem)).not.toContain("late_receipt");
  expect(gap.notes.join(" ")).toContain("2 receipts are dated between");
  // a head without its period end: no late check, and a note says so
  const bare = base({ keptHead: { count: kept.count, last_sha256: kept.last_sha256 } });
  expect(bare.problems.map((p) => p.problem)).not.toContain("late_receipt");
  expect(bare.notes.join(" ")).toContain("names no period end");
  expect(parseHead(`${kept.count}:${kept.last_sha256}:2026-10-31`)).toEqual(kept);
  expect(() => parseHead(`${kept.count}:${kept.last_sha256}:2026-10-32`)).toThrow("--head");
  // a receipt dated after the report time
  act("2099-01-01T00:00:00Z", { action: "answer", outcome: "ok", decision: "allow" });
  const f = base();
  expect(f.problems.map((p) => p.problem)).toContain("ts_future");
  expect(f.ok).toBe(false);
});

test("R-001: checked_by gateway counts only when the gateway key signed", () => {
  const gw = generateEd25519();
  // the agent claims the gateway with its own key
  act("2026-11-02T00:00:00Z", { action: "pay", amount: "10.00", currency: "USD", outcome: "ok", decision: "allow", checked_by: "gateway" });
  // a real gateway receipt
  writeReceipt(tmp, { kind: "act", agent: AGENT, tool: "t", facts: [], ts: "2026-11-03T00:00:00Z", action: "pay", amount: "10.00", currency: "USD", outcome: "ok", decision: "allow", checked_by: "gateway" } as unknown as Parameters<typeof writeReceipt>[1], privateKeyFromPem(gw.privatePem));
  const r = base({ gatewayPem: gw.publicPem });
  expect(r.signed_by).toEqual({ gateway: 1, agent: 1, none: 0 });
  expect(r.acts.map((x) => x.signed_by)).toEqual(["agent", "gateway"]);
  expect(r.problems.map((p) => p.problem)).toEqual(["gateway_unproven"]);
  expect(r.ok).toBe(false);
});

test("R-004/R-005: duplicate and reserved ids are log problems; the sample keys on the line", () => {
  act("2026-10-02T00:00:00Z", { id: "certificate", action: "answer", outcome: "ok", decision: "allow" });
  act("2026-11-02T00:00:00Z", { id: "dup", action: "pay", amount: "1.00", currency: "USD", outcome: "ok", decision: "allow" });
  act("2026-11-03T00:00:00Z", { id: "dup", action: "pay", amount: "9999.00", currency: "USD", outcome: "ok", decision: "allow" });
  const r = base({ sample: { n: 5, seed: "a".repeat(32) } });
  const probs = r.integrity.problems.map((p) => `${p.id}:${p.problem}`);
  expect(probs).toContain("dup:duplicate_id");
  expect(probs).toContain("certificate:reserved_id");
  expect(r.ok).toBe(false);
  expect(r.sample!.population).toBe(2);
  expect(r.sample!.rows).toHaveLength(2);
  // a certificate problem with id "certificate" still counts although a receipt outside the period has that id
  const cert = { valid: true, status: "certified", label: "x", level: "verified", reasons: [], details: [], warnings: [], receipts: { ok: false, count: 3, problems: [{ id: "certificate", problem: "mandate_hidden" }] } } as unknown as CertCheck;
  const c = base({ cert });
  expect(c.problems.some((p) => p.problem === "mandate_hidden")).toBe(true);
});

test("R-007: act receipts of a bad form are problems without a certificate, and their amounts are not summed silently", () => {
  act("2026-11-02T00:00:00Z", { action: "pay", amount: "1.000000001", currency: "USD", outcome: "ok", decision: "allow" });
  act("2026-11-02T01:00:00Z", { action: "pay", amount: "5.00", currency: "usd", outcome: "ok", decision: "allow" });
  act("2026-11-02T02:00:00Z", { action: "pay", amount: "7.00", outcome: "success", decision: "allow" } as unknown as Partial<Receipt>);
  act("2026-11-02T03:00:00Z", { action: "pay", amount: "10.00", currency: "USD", outcome: "ok", decision: "allow" });
  const r = base({ sample: { n: 10, seed: "b".repeat(32) } });
  const pay = r.actions[0]!;
  expect(pay.amounts_ran).toEqual({ USD: "10.00" });
  expect(pay.not_summed).toBe(3);
  expect(new Set(r.problems.filter((p) => p.problem === "bad_act").map((p) => p.id)).size).toBe(3);
  expect(r.ok).toBe(false);
  // an unknown outcome may have run: it is in the sample population
  expect(r.sample!.population).toBe(4);
});

test("undated, bad JSON, a null line, and bad arguments", () => {
  seed();
  const lines = [...readReceiptLines(tmp), "not json", "null", '{"id":"x","ts":"2026-11-31T00:00:00Z"}'];
  const r = buildAuditReport({ lines, publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x" });
  const p = r.integrity.problems.map((x) => x.problem);
  expect(p.filter((x) => x === "bad_json")).toHaveLength(2);
  expect(p).toContain("undated"); // 2026-11-31 does not exist
  expect(r.ok).toBe(false);
  expect(isDay("2026-02-30")).toBe(false);
  expect(isDay("2028-02-29")).toBe(true);
  expect(() => base({ from: "2026-02-30" })).toThrow("real dates");
  expect(() => base({ from: "2026-12-01", to: "2026-11-01" })).toThrow("after");
  expect(() => base({ sample: { n: 0, seed: "s" } })).toThrow("whole number");
  expect(() => base({ sample: { n: 2, seed: "" } })).toThrow("--seed");
});

test("an empty log or an empty period gives a note, not a silent ✓", () => {
  const r = buildAuditReport({ lines: [], publicPem: "x", from: "2026-11-01", to: "2026-11-30", source: "x" });
  expect(r.notes.join(" ")).toContain("no receipts in the period");
  expect(renderAuditText(r)).toContain("! no receipts in the period");
});

test("with the certificate: mandate problems in the period count, problems outside do not", async () => {
  const req = buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  const cert = selfDeclare(tmp, req, { issued: "2026-10-01T00:00:00Z", days: 365 });
  const certFile = join(tmp, "cert.json");
  writeFileSync(certFile, JSON.stringify(cert));
  const ids = seed();
  const out = act("2026-12-02T00:00:00Z", { action: "delete_account", outcome: "ok", decision: "allow" }).id;
  const lines = readReceiptLines(tmp);
  const file = join(tmp, "r.jsonl");
  writeFileSync(file, lines.join("\n") + "\n");
  const check = (await verifyTarget(certFile, { offline: true, receiptsFile: file })).results[0]!;
  const r = buildAuditReport({ lines, publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x", cert: check, generated: "2026-12-09T00:00:00Z" });
  expect(r.certificate).toMatchObject({ checked: true, agent: AGENT, reasons: ["bad_receipts", "self_declared"] });
  expect(r.problems.some((x) => x.id === "certificate")).toBe(false);
  const p = (id: string) => r.problems.filter((x) => x.id === id).map((x) => x.problem).sort();
  expect(p(ids.small)).toEqual([]);
  expect(p(ids.signed)).toEqual([]);
  expect(p(ids.nameOnly)).toEqual(["unapproved"]);
  expect(p(ids.denyRan)).toEqual(["unapproved"]);
  expect(p(ids.blocked)).toEqual([]);
  expect(r.problems.some((x) => x.id === out)).toBe(false);
  expect(r.problems_outside_period).toBeGreaterThan(0);
  expect(r.acts.find((x) => x.id === ids.nameOnly)!.problems).toContain("unapproved");
  // R-008: self-declared: the operator chose the approver keys, so approvals are not "valid"
  expect(r.approvals_checked).toBe(false);
  expect(r.acts.find((x) => x.id === ids.signed)!.approval).toBe("unchecked");
  expect(r.notes.join(" ")).toContain("self-declared");
  expect(r.ok).toBe(false);
  // a Stet certificate with approvers: approvals are checked, a bad one does not count as signed
  const stet = { ...check, level: "verified", status: "certified", valid: true, reasons: [], receipts: { ...check.receipts!, problems: [...check.receipts!.problems, { id: ids.signed, problem: "approval_reused" }] } } as CertCheck;
  const s2 = buildAuditReport({ lines, publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x", cert: stet, generated: "2026-12-09T00:00:00Z" });
  expect(s2.approvals_checked).toBe(true);
  expect(s2.approvals.find((x) => x.approver === JANE)).toMatchObject({ valid: 0, bad: 1 });
  // reasons other than receipts and the level count for the period
  const bad = buildAuditReport({ lines, publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x", cert: { ...check, status: "invalid", reasons: ["bad_signature", "revoked"] } });
  expect(bad.problems.filter((x) => x.id === "certificate").map((x) => x.problem)).toEqual(["certificate_bad_signature", "certificate_revoked"]);
  // R-010: calls before the certificate's not_before
  const late = buildAuditReport({ lines, publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x", cert: { ...stet, not_before: "2026-11-05" } });
  expect(late.problems.filter((x) => x.problem === "outside_certificate").length).toBe(3); // 11-02, 11-03, 11-04
  const err = buildAuditReport({ lines, publicPem: pub(), from: "2026-11-01", to: "2026-11-30", source: "x", certError: "registry down" });
  expect(err.ok).toBe(false);
  expect(err.certificate).toMatchObject({ checked: false, why: "registry down" });
});

test("R-009: certificate warnings show in text and markdown", () => {
  seed();
  const cert = { valid: true, status: "certified", label: "Stet Certified Agent: Verified", level: "verified", reasons: [], details: [], warnings: ["revocation not checked (offline)"], mandate: { actions: ["pay"], limits: [{ action: "pay", max_per_action: "250.00", currency: "USD" }] }, receipts: { ok: true, count: 9, problems: [] } } as unknown as CertCheck;
  const r = base({ cert });
  expect(r.notes.join(" ")).toContain("1 certificate warning");
  expect(renderAuditText(r)).toContain("warning: revocation not checked (offline)");
  expect(renderAuditText(r)).toContain("limit: pay: max 250.00 per call USD");
  expect(renderAuditMarkdown(r)).toContain("- revocation not checked (offline)");
});

test("the sample is repeatable, drawn from calls that ran, and names its population", () => {
  seed();
  const s = "c".repeat(32);
  const a = base({ sample: { n: 3, seed: s } });
  const b = base({ sample: { n: 3, seed: s } });
  expect(a.sample!.rows.map((x) => x.id)).toEqual(b.sample!.rows.map((x) => x.id));
  expect(a.sample!.population).toBe(5);
  expect(a.sample!.rows.every((x) => x.outcome !== "blocked")).toBe(true);
  const big = base({ sample: { n: 50, seed: s } }).sample!;
  expect(big).toMatchObject({ n: 5, requested: 50 });
  expect(sampleOrder("x", ["a", "b", "c"])).toEqual(sampleOrder("x", ["c", "b", "a"]));
  // a seed that is not random is named in the notes
  expect(base({ sample: { n: 1, seed: "FY2026" } }).notes.join(" ")).toContain("seed does not look random");
  expect(a.notes.join(" ")).not.toContain("seed does not look random");
});

test("CSV: quoting for comma and semicolon locales, no spreadsheet formulas from agent text", () => {
  expect(csvCell('=HYPERLINK("x")')).toBe(`"'=HYPERLINK(""x"")"`);
  expect(csvCell("+1")).toBe("'+1");
  expect(csvCell("-1")).toBe("'-1");
  expect(csvCell("@x")).toBe("'@x");
  expect(csvCell(" =1")).toBe("' =1");
  expect(csvCell("＝1")).toBe("'＝1");
  // R2-001: semicolon Excel splits inside quotes; every piece that would start a formula is guarded
  expect(csvCell("x;=HYPERLINK(A1);")).toBe(`"x;'=HYPERLINK(A1);"`);
  expect(csvCell("x; +1\t@y")).toBe(`"x;' +1\\u{9}@y"`); // tabs and line breaks are visible (one line per row)
  expect(csvCell('x;"=1+1')).toBe(`"x;'""=1+1"`); // R3-002: a quote after the split
  expect(csvCell('"=1')).toBe(`"'""=1"`);
  expect(csvCell("a,b")).toBe('"a,b"');
  expect(csvCell("a\tb")).toBe("a\\u{9}b");
  expect(csvCell("a\nssh-ed25519 AAAA\n")).toBe("a\\u{a}ssh-ed25519 AAAA\\u{a}"); // S-004: no line of its own
  expect(csvCell(["x", "y"])).toBe("x y");
  expect(csvCell(undefined)).toBe("");
  expect(csvCell(true)).toBe("true");
  seed();
  const rows = renderCsv(base().acts).trim().split("\r\n");
  expect(rows).toHaveLength(7);
  expect(rows[0]!.startsWith("index,id,ts")).toBe(true);
});

test("R-002/R-018: agent text cannot inject terminal escapes, bidi controls or break tables", () => {
  act("2026-11-02T09:00:00Z", { action: "pay|\u001b[31mred\nx\u202e", outcome: "blocked\u001b[1A", decision: "deny\u001b]8;;http://x\u0007" } as unknown as Partial<Receipt>);
  writeReceipt(tmp, { kind: "act\u001b[2J", agent: AGENT, tool: "t", facts: [], ts: "2026-11-03T00:00:00Z" } as unknown as Parameters<typeof writeReceipt>[1]);
  const r = base();
  const text = renderAuditText(r);
  expect(text).not.toContain("\u001b");
  expect(text).not.toContain("‮");
  const md = renderAuditMarkdown(r);
  expect(md).not.toContain("\u001b");
  expect(md).toContain("pay&#124;\\\\u{1b}\\[31mred\\\\u{a}x\\\\u{202e}");
  expect(md).toContain("## Limits of this report");
});

test("CLI: report --audit in a folder, from a file, with csv and markdown; bad input exits 2", () => {
  seed();
  const run = (args: string[]) => Bun.spawnSync(["bun", CLI, "report", "--audit", ...args, "--root", tmp], { cwd: tmp, env: { ...process.env } });
  const j = run(["--from", "2026-11-01", "--to", "2026-11-30", "--json", "--csv", join(tmp, "acts.csv"), "--sample", "2", "--seed", "random"]);
  expect(j.exitCode).toBe(0);
  const r = JSON.parse(j.stdout.toString());
  expect(r).toMatchObject({ type: "stet-audit-report", ok: true, log: { in_period: 7 }, integrity: { head_checked: "folder_head", truncated: false }, sample: { n: 2, seed_random: true } });
  expect(readFileSync(join(tmp, "acts.csv"), "utf8").split("\r\n").length).toBe(8);
  // a copy with a BOM and CRLF line ends still verifies; a shorter copy is found with the kept head
  const file = join(tmp, "copy.jsonl");
  writeFileSync(file, "﻿" + readReceiptLines(tmp).join("\r\n") + "\r\n");
  const keyFile = join(tmp, ".stet", "keys", "public.pem");
  const full = run(["--from", "2026-11-01", "--to", "2026-11-30", "--json", "--receipts", file, "--key", keyFile, "--head", `${r.log.head.count}:${r.log.head.last_sha256}`]);
  expect(JSON.parse(full.stdout.toString()).integrity.ok).toBe(true);
  writeFileSync(file, readReceiptLines(tmp).slice(0, -1).join("\n") + "\n");
  const f = run(["--from", "2026-11-01", "--to", "2026-11-30", "--json", "--receipts", file, "--key", keyFile, "--head", `${r.log.head.count}:${r.log.head.last_sha256}`]);
  expect(f.exitCode).toBe(1);
  expect(JSON.parse(f.stdout.toString()).integrity.truncated).toBe(true);
  const m = run(["--from", "2026-11-01", "--to", "2026-11-30", "--format", "markdown"]);
  expect(m.stdout.toString()).toContain("# Stet audit report: 2026-11-01 to 2026-11-30");
  // with --cert through the CLI
  const req = buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  writeFileSync(join(tmp, "cert.json"), JSON.stringify(selfDeclare(tmp, req, { issued: "2026-10-01T00:00:00Z", days: 365 })));
  const c = run(["--from", "2026-11-01", "--to", "2026-11-30", "--json", "--cert", join(tmp, "cert.json"), "--offline"]);
  expect(c.exitCode).toBe(1);
  expect(JSON.parse(c.stdout.toString()).certificate.checked).toBe(true);
  expect(run(["--to", "2026-11-30", "--json"]).exitCode).toBe(2);
  expect(run(["--from", "2026-11-01", "--to", "2026-11-30", "--receipts", file, "--json"]).exitCode).toBe(2);
  expect(run(["--from", "2026-11-01", "--to", "2026-11-30", "--head", "x", "--json"]).exitCode).toBe(2);
  expect(run(["--from", "2026-11-01", "--to", "2026-11-30", "--sample", "--json"]).exitCode).toBe(2);
}, 30_000);

test("R2-003: a receipt without a usable id is bad_id, and its approval is never valid", () => {
  const ap = makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "issue_refund", amount: "500.00", currency: "USD", by: JANE }, new Date("2026-11-03T10:00:00Z"));
  act("2026-11-03T10:01:00Z", { id: 12345, action: "issue_refund", amount: "500.00", currency: "USD", outcome: "ok", decision: "ask", approved_by: JANE, approval: ap } as unknown as Partial<Receipt>);
  const cert = { valid: true, status: "certified", label: "x", level: "verified", reasons: [], details: [], warnings: [], mandate: { actions: ["issue_refund"], approvers: [{ id: JANE, key: jane.publicPem }] }, receipts: { ok: false, count: 1, problems: [{ id: 12345 as unknown as string, problem: "approval_bad" }] } } as unknown as CertCheck;
  const r = base({ cert });
  expect(r.problems.map((p) => p.problem)).toContain("bad_id");
  expect(r.acts[0]!.approval).toBe("unchecked");
  expect(r.approvals[0]).toMatchObject({ valid: 0, unchecked: 1 });
  expect(r.ok).toBe(false);
});

test("R2-004: a renewed (superseded) certificate is a note, not a problem", () => {
  seed();
  const cert = { valid: false, status: "invalid", label: null, level: "verified", reasons: ["superseded"], details: ["superseded: renewed as serial 2 on 2026-11-30: verify that certificate"], warnings: [], receipts: { ok: true, count: 9, problems: [] } } as unknown as CertCheck;
  const r = base({ cert });
  expect(r.problems).toEqual([]);
  expect(r.notes.join(" ")).toContain("renewed on 2026-11-30 (superseded)");
  expect(r.log.head!.to).toBe("2026-11-30"); // generated 2026-12-09: the period is over
  // R3-001: calls after the renewal day are outside this certificate
  const early = base({ cert: { ...cert, details: ["superseded: renewed as serial 2 on 2026-11-04: verify that certificate"] } });
  expect(early.problems.filter((p) => p.problem === "outside_certificate").map((p) => p.detail!.slice(6, 16))).toEqual(["2026-11-05", "2026-11-06", "2026-11-07"]);
  // no renewal day known: superseded stays a problem
  const unknown = base({ cert: { ...cert, details: ["superseded: renewed"] } });
  expect(unknown.problems.map((p) => p.problem)).toContain("certificate_superseded");
  // a report made before its period ends prints no period end in the head
  expect(base({ generated: "2026-11-20T00:00:00Z" }).log.head!.to).toBeUndefined();
});

test("R2-006: CLI refuses --format without markdown and --seed without --sample", () => {
  seed();
  const run = (args: string[]) => Bun.spawnSync(["bun", CLI, "report", "--audit", "--from", "2026-11-01", "--to", "2026-11-30", ...args, "--json", "--root", tmp], { cwd: tmp, env: { ...process.env } });
  expect(run(["--format", "html"]).exitCode).toBe(2);
  expect(run(["--format"]).exitCode).toBe(2);
  expect(run(["--seed", "random"]).exitCode).toBe(2);
  expect(run(["--cert", ""]).exitCode).toBe(2);
  expect(run(["--head", ""]).exitCode).toBe(2);
}, 30_000);

test("S-001: a forged approval on a receipt of a bad form is never valid", () => {
  const other = generateEd25519();
  const ap = makeApproval(privateKeyFromPem(other.privatePem), { agent: AGENT, action: "issue_refund", amount: "240.00", currency: "USD", by: JANE }, new Date("2026-11-03T10:00:00Z"));
  const id = act("2026-11-03T10:01:00Z", { action: "issue_refund", amount: "240.00", currency: "USD", outcome: "done", decision: "ask", approved_by: JANE, approval: ap } as unknown as Partial<Receipt>).id;
  // the certificate check stops at bad_act, before the approval: it reports no approval problem
  const cert = { valid: false, status: "invalid", label: null, level: "verified", reasons: ["bad_receipts"], details: [], warnings: [], agent: AGENT, mandate: { actions: ["issue_refund"], approvers: [{ id: JANE, key: jane.publicPem }] }, receipts: { ok: false, count: 1, problems: [{ id, problem: "bad_act" }] } } as unknown as CertCheck;
  const r = base({ cert });
  expect(r.acts[0]!.approval).toBe("unchecked");
  expect(r.approvals[0]).toMatchObject({ valid: 0, unchecked: 1 });
  // and without any certificate problem, a bad form alone also keeps it unchecked
  const r2 = base({ cert: { ...cert, receipts: { ok: true, count: 1, problems: [] } } as unknown as CertCheck });
  expect(r2.acts[0]!.approval).toBe("unchecked");
});

test("S-002: a huge amount is a bad form, not a crash", () => {
  act("2026-11-02T00:00:00Z", { action: "pay", amount: "9".repeat(100_000), currency: "USD", outcome: "ok", decision: "allow" });
  act("2026-11-02T01:00:00Z", { action: "pay", amount: "1".repeat(18) + ".5", currency: "USD", outcome: "ok", decision: "allow" });
  const r = base();
  expect(r.actions[0]!.amounts_ran).toEqual({ USD: "111111111111111111.5" });
  expect(r.actions[0]!.not_summed).toBe(1);
  expect(r.problems.map((p) => p.problem)).toContain("bad_act");
});

test("S-003: CSV of long whitespace runs is linear", () => {
  const t0 = performance.now();
  csvCell("a" + "\t".repeat(300_000) + "=1");
  csvCell("a;" + " ".repeat(300_000) + "x");
  expect(performance.now() - t0).toBeLessThan(1000);
});

test("S-006: kind __proto__ or constructor is counted and flagged; a receipt of another agent is agent_mismatch", () => {
  writeReceipt(tmp, { kind: "__proto__", agent: AGENT, tool: "t", facts: [], ts: "2026-11-02T00:00:00Z" } as unknown as Parameters<typeof writeReceipt>[1]);
  writeReceipt(tmp, { kind: "constructor", agent: AGENT, tool: "t", facts: [], ts: "2026-11-02T01:00:00Z" } as unknown as Parameters<typeof writeReceipt>[1]);
  act("2026-11-02T02:00:00Z", { agent: "agent:evil.com/x", action: "pay", outcome: "ok", decision: "allow", outcome_: 1 } as unknown as Partial<Receipt>);
  const cert = { valid: true, status: "certified", label: "x", level: "verified", reasons: [], details: [], warnings: [], agent: AGENT, receipts: { ok: true, count: 3, problems: [] } } as unknown as CertCheck;
  const r = base({ cert });
  expect(r.kinds["__proto__"]).toBe(1);
  expect(r.kinds["constructor"]).toBe(1);
  const probs = r.problems.map((p) => p.problem);
  expect(probs.filter((p) => p === "bad_kind")).toHaveLength(2);
  expect(probs).toContain("agent_mismatch");
  expect(r.ok).toBe(false);
});

test("S-007: invisible characters are replaced and markdown makes no links from agent text", () => {
  act("2026-11-02T00:00:00Z", { action: "see https://evil.example/fix www.evil.example @boss", approved_by: "person:ja؜ne­ㅤ@acme.com", decision: "ask", outcome: "ok" } as unknown as Partial<Receipt>);
  const md = renderAuditMarkdown(base());
  expect(md).not.toContain("https://evil");
  expect(md).toContain("https\\://evil");
  expect(md).toContain("www\\.evil");
  expect(md).toContain("&#64;<wbr>boss");
  expect(renderAuditText(base())).toContain("person:ja\\u{61c}ne\\u{ad}\\u{3164}@acme.com");
});

test("S-004: --csv never overwrites a file or follows a symlink", () => {
  seed();
  const { symlinkSync, existsSync } = require("node:fs");
  const victim = join(tmp, "victim.txt");
  symlinkSync(victim, join(tmp, "acts.csv"));
  const p = Bun.spawnSync(["bun", CLI, "report", "--audit", "--from", "2026-11-01", "--to", "2026-11-30", "--csv", join(tmp, "acts.csv"), "--json", "--root", tmp], { cwd: tmp, env: { ...process.env } });
  expect(p.exitCode).toBe(2);
  expect(existsSync(victim)).toBe(false);
}, 30_000);

test("F148: a receipt written after the kept head is late in an overlapping period too", () => {
  act("2026-10-31T10:00:00Z", { action: "answer", outcome: "ok", decision: "allow" });
  const kept = { count: 1, last_sha256: sha(readReceiptLines(tmp)[0]!), to: "2026-10-31" };
  const late = act("2026-10-31T11:00:00Z", { action: "issue_refund", amount: "5.00", currency: "USD", outcome: "ok", decision: "allow" }).id;
  act("2026-11-02T00:00:00Z", { action: "answer", outcome: "ok", decision: "allow" });
  for (const from of ["2026-10-01", "2026-10-31", "2026-11-01"]) {
    const r = base({ from, keptHead: kept });
    expect([from, r.ok, r.problems.filter((p) => p.problem === "late_receipt").map((p) => p.id)]).toEqual([from, false, [late]]);
  }
  // Nothing is late for a head whose period ended before, or a head after the receipt.
  expect(base({ from: "2026-10-01", keptHead: { ...kept, to: "2026-10-30" } }).ok).toBe(true);
  expect(base({ from: "2026-10-01", keptHead: { count: 2, last_sha256: sha(readReceiptLines(tmp)[1]!), to: "2026-10-31" } }).ok).toBe(true);
});

test("F151: report --audit in a folder uses --key, and says when the folder's gateway key is left out", () => {
  act("2026-11-02T00:00:00Z", { action: "answer", outcome: "ok", decision: "allow" });
  const own = join(tmp, ".stet", "keys", "public.pem");
  const other = join(tmp, "other.pem");
  writeFileSync(other, generateEd25519().publicPem);
  const cli = (...args: string[]) => {
    const r = Bun.spawnSync(["bun", CLI, "report", "--audit", "--from", "2026-11-01", "--to", "2026-11-30", "--root", tmp, "--json", ...args], { env: { ...process.env } });
    return { code: r.exitCode, json: JSON.parse(r.stdout.toString()) };
  };
  expect(cli()).toMatchObject({ code: 0, json: { ok: true } });
  expect(cli("--key", own)).toMatchObject({ code: 0, json: { ok: true } });
  const wrong = cli("--key", other);
  expect(wrong).toMatchObject({ code: 1, json: { ok: false, log: { key_sha256: sha(readFileSync(other, "utf8").trim()) } } });
  expect(wrong.json.problems.map((p: { problem: string }) => p.problem)).toEqual(["bad_signature"]);
  writeFileSync(join(tmp, ".stet", "keys", "gateway.pub.pem"), generateEd25519().publicPem);
  expect(cli("--key", own).json.notes.join(" ")).toContain("--gateway-key");
  expect(cli().json.notes.join(" ")).not.toContain("--gateway-key");
}, 30_000);
