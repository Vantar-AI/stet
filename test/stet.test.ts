import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, appendFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { attest, sign } from "../src/attest";
import { check } from "../src/check";
import { verifyReceipts, writeReceipt } from "../src/receipts";
import { renewQueue } from "../src/renew";
import { readFact, scan } from "../src/scan";
import { getFact, searchFacts } from "../src/serve";
import { validity } from "../src/spec";

let root: string;
const ON = "2026-11-30";

const fact = (name: string, stet: string | null, body = "Body text.", extra = "") =>
  writeFileSync(join(root, name), stet === null ? `---\ntitle: ${name}\n${extra}---\n${body}\n` : `---\ntitle: ${name}\n${extra}stet:\n${stet}\n---\n${body}\n`);

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "stet-"));
  process.env.STET_TODAY = ON;
  process.env.STET_AGENT = "";
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

const valid = `  status: checked\n  source: https://x.test/a\n  checked_by: agent:test\n  checked_on: 2026-11-01\n  expires: 2027-01-31\n  risk: low`;

test("validity rules", () => {
  fact("ok.md", valid);
  fact("expired.md", valid.replace("2027-01-31", "2026-11-29"));
  fact("nosrc.md", valid.replace("  source: https://x.test/a\n", ""));
  fact("high.md", valid.replace("risk: low", "risk: high"));
  fact("highsigned.md", valid.replace("risk: low", "risk: high").replace("agent:test", "person:anna@x.test"));
  fact("none.md", null);
  const by = Object.fromEntries(scan(root).map((f) => [f.path, validity(f.cert, ON)]));
  expect(by["ok.md"]).toEqual({ valid: true });
  expect(by["expired.md"]).toEqual({ valid: false, reason: "expired" });
  expect(by["nosrc.md"]).toEqual({ valid: false, reason: "no_source" });
  expect(by["high.md"]).toEqual({ valid: false, reason: "needs_sign" });
  expect(by["highsigned.md"]).toEqual({ valid: true });
  expect(by["none.md"]).toEqual({ valid: false, reason: "no_cert" });
});

test("check finds expired, conflicts, stale markers, bad certs", () => {
  fact("a.md", `${valid}\n  subject: pro-price\n  value: USD 49`);
  fact("b.md", `${valid}\n  subject: pro-price\n  value: USD 59`);
  fact("old.md", valid.replace("2027-01-31", "2026-10-01"));
  fact("stale.md", valid, "SUPERSEDED by the new pricing page.");
  fact("bad.md", "  status: maybe");
  fact("none.md", null);
  const findings = check(scan(root), { on: ON });
  const codes = (file: string) => findings.filter((f) => f.file === file).map((f) => f.code);
  expect(codes("a.md")).toContain("CONFLICT");
  expect(codes("b.md")).toContain("CONFLICT");
  expect(codes("old.md")).toContain("EXPIRED");
  expect(codes("stale.md")).toContain("STALE_MARKER");
  expect(codes("bad.md")).toEqual(["BAD_CERT"]);
  expect(findings.find((f) => f.file === "none.md")?.level).toBe("info");
  expect(check(scan(root), { on: ON, strict: true }).find((f) => f.file === "none.md")?.level).toBe("error");
  for (const f of findings) expect(f.fix.length).toBeGreaterThan(10);
});

test("attest keeps other frontmatter and body; high risk needs a person", () => {
  fact("price.md", null, "Pro plan: USD 49 per month.", "description: pricing\n");
  const abs = join(root, "price.md");
  const c1 = attest(root, abs, { by: "agent:claude", result: "confirmed", evidence: "matched pricing page", source: "https://x.test/pricing", risk: "high", owner: "anna@x.test" });
  expect(c1.status).toBe("pending_sign");
  expect(c1.expires).toBe("2026-12-30");
  const text = readFileSync(abs, "utf8");
  expect(text).toContain("description: pricing");
  expect(text).toContain("Pro plan: USD 49 per month.");
  expect(validity(readFact(root, abs).cert, ON)).toEqual({ valid: false, reason: "needs_sign" });
  expect(() => sign(root, abs, "agent:claude")).toThrow();
  const c2 = sign(root, abs, "person:anna@x.test");
  expect(c2.status).toBe("checked");
  expect(validity(readFact(root, abs).cert, ON)).toEqual({ valid: true });
});

test("attest needs evidence and a source; refuted marks unconfirmed", () => {
  fact("f.md", null);
  const abs = join(root, "f.md");
  expect(() => attest(root, abs, { by: "agent:x", result: "confirmed", evidence: "" })).toThrow();
  expect(() => attest(root, abs, { by: "agent:x", result: "confirmed", evidence: "looked" })).toThrow(/source/);
  attest(root, abs, { by: "agent:x", result: "confirmed", evidence: "looked", source: "doc.pdf" });
  const c = attest(root, abs, { by: "agent:x", result: "refuted", evidence: "page now says otherwise" });
  expect(c.status).toBe("unconfirmed");
  expect(c.note).toContain("refuted");
});

test("verified mode withholds invalid facts and writes receipts", () => {
  fact("good.md", valid, "The office opens at 9am.");
  fact("old.md", valid.replace("2027-01-31", "2026-10-01"), "The office opens at 8am.");
  const r = searchFacts(root, "office opens", { agent: "agent:test" });
  expect(r.facts.map((f) => f.file)).toEqual(["good.md"]);
  expect(r.withheld).toMatchObject([{ file: "old.md", reason: "expired" }]);
  const a = searchFacts(root, "office opens", { mode: "annotate", agent: "agent:test" });
  expect(a.facts.length).toBe(2);
  expect(getFact(root, "old.md").facts.length).toBe(0);
  expect(() => getFact(root, "../etc/passwd")).toThrow();
  expect(verifyReceipts(root)).toEqual({ ok: true, count: 3, problems: [] });
});

test("receipt tampering is detected", () => {
  fact("good.md", valid);
  writeReceipt(root, { kind: "read", agent: "a", tool: "t", facts: [] });
  writeReceipt(root, { kind: "read", agent: "a", tool: "t", facts: [] });
  const dir = join(root, ".stet/receipts");
  const file = join(dir, readdirSync(dir)[0]!);
  const lines = readFileSync(file, "utf8").trim().split("\n");
  writeFileSync(file, [lines[0]!.replace('"agent":"a"', '"agent":"b"'), lines[1]].join("\n") + "\n");
  const v = verifyReceipts(root);
  expect(v.ok).toBe(false);
  expect(v.problems.map((p) => p.problem).sort()).toEqual(["bad_signature", "broken_chain"]);
  appendFileSync(file, "");
});

test("renew queue: high risk and expired first, exact next step", () => {
  fact("none.md", null);
  fact("old.md", valid.replace("2027-01-31", "2026-10-01"));
  fact("high.md", valid.replace("risk: low", "risk: high").replace("checked", "pending_sign"));
  const q = renewQueue(scan(root), { on: ON });
  expect(q.map((t) => [t.file, t.why])).toEqual([["high.md", "needs_sign"], ["old.md", "expired"], ["none.md", "no_cert"]]);
  expect(q[0]!.next).toContain("stet sign high.md");
  expect(q[1]!.next).toContain("stet attest old.md");
});
