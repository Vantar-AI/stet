import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildFactsDoc, factsUrl, fetchFactsDoc, verifyFactsDoc, type FactsDoc } from "../src/publish";
import { readReceipts, sha, verifyLines, verifyReceipts, writeReceipt } from "../src/receipts";
import { parseCertificate } from "../src/spec";
import { getFact, searchFacts } from "../src/serve";
import { attest, sign } from "../src/attest";
import { check } from "../src/check";
import { scan } from "../src/scan";
import { buildReport, renderHtml, renderText } from "../src/report";

let root: string;
const VEC = join(import.meta.dir, "vectors", "receipts");
const lines = (f: string) => readFileSync(join(VEC, f), "utf8").split("\n").filter(Boolean);
const pub = () => readFileSync(join(VEC, "public.pem"), "utf8");

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "stet-v02-"));
  process.env.STET_TODAY = "2026-12-01";
  delete process.env.STET_MANDATE;
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
  delete process.env.STET_MANDATE;
});

test("receipt test vectors: valid passes, tampered and broken chain fail", () => {
  expect(verifyLines(lines("valid.jsonl"), pub())).toEqual({ ok: true, count: 3, problems: [] });
  expect(verifyLines(lines("tampered.jsonl"), pub()).problems.map((p) => p.problem)).toEqual(["bad_signature"]);
  expect(verifyLines(lines("broken-chain.jsonl"), pub()).problems.map((p) => p.problem)).toEqual(["broken_chain"]);
  expect(verifyLines(["not json"], pub()).problems[0]!.problem).toBe("bad_json");
});

test("receipt vectors match the JSON schema's required fields", () => {
  const schema = JSON.parse(readFileSync(join(import.meta.dir, "..", "schema", "receipt.v1.schema.json"), "utf8"));
  for (const line of lines("valid.jsonl")) {
    const r = JSON.parse(line);
    for (const k of schema.required as string[]) expect(r).toHaveProperty(k);
    for (const k of Object.keys(r)) expect(Object.keys(schema.properties)).toContain(k);
  }
});

test("mandate: a ref is recorded, a local file is also hashed, and both are signed", () => {
  const mandateFile = join(root, "mandate.json");
  writeFileSync(mandateFile, JSON.stringify({ agent: "agent:support-bot", may: ["answer"], max_usd: 0 }));
  process.env.STET_MANDATE = "https://acme.example/mandates/1";
  const a = writeReceipt(root, { kind: "read", agent: "agent:x", tool: "get", facts: [] });
  process.env.STET_MANDATE = mandateFile;
  const b = writeReceipt(root, { kind: "read", agent: "agent:x", tool: "get", facts: [] });
  delete process.env.STET_MANDATE;
  const c = writeReceipt(root, { kind: "read", agent: "agent:x", tool: "get", facts: [] });
  expect(a.mandate).toBe("https://acme.example/mandates/1");
  expect(a.mandate_sha256).toBeUndefined();
  expect(b.mandate_sha256).toBe(sha(readFileSync(mandateFile)));
  expect(c.mandate).toBeUndefined();
  expect(verifyReceipts(root).ok).toBe(true);
  // changing the mandate after the fact breaks the signature
  const all = readReceipts(root).map((r) => r.line);
  all[0] = all[0]!.replace("mandates/1", "mandates/2");
  expect(verifyLines(all, readFileSync(join(root, ".stet", "keys", "public.pem"), "utf8")).ok).toBe(false);
});

test("public must be a boolean", () => {
  expect(parseCertificate({ status: "checked", public: "yes" }).errors).toContain("public must be true or false");
  expect(parseCertificate({ status: "checked", public: true }).cert?.public).toBe(true);
});

function brain(): string {
  const dir = join(root, "brain");
  cpSync(join(import.meta.dir, "..", "examples", "brain"), dir, { recursive: true });
  return dir;
}

test("publish: only valid facts marked public, signed", () => {
  const dir = brain();
  const { doc, skipped } = buildFactsDoc(dir, "acme.example");
  expect(doc.facts.map((f) => f.path).sort()).toEqual(["faq/hours.md", "policies/refunds.md", "pricing/pro-plan.md"]);
  expect(skipped).toEqual([]);
  expect(verifyFactsDoc(doc, { origin: "acme.example" }).ok).toBe(true);
  // a public fact that expired is skipped, not published
  const late = buildFactsDoc(dir, "acme.example", "2026-12-21");
  expect(late.skipped).toEqual([
    { file: "policies/refunds.md", reason: "expired" },
    { file: "pricing/pro-plan.md", reason: "expired" },
  ]);
});

test("verify: tampered content, tampered value, wrong key, wrong origin, expired since publish", () => {
  const dir = brain();
  const { doc } = buildFactsDoc(dir, "acme.example");
  const copy = (): FactsDoc => JSON.parse(JSON.stringify(doc));

  const t1 = copy();
  t1.facts[0]!.content = "Pro plan: USD 9 per month.";
  expect(verifyFactsDoc(t1).problems.some((p) => p.startsWith("bad_hash"))).toBe(true);

  const t2 = copy();
  t2.facts.find((f) => f.subject === "pro-plan-price")!.value = "USD 9 per month";
  expect(verifyFactsDoc(t2).problems.some((p) => p.startsWith("bad_signature"))).toBe(true);

  const other = mkdtempSync(join(tmpdir(), "stet-other-"));
  const otherKey = buildFactsDoc(other, "evil.example").doc.key;
  rmSync(other, { recursive: true, force: true });
  expect(verifyFactsDoc(copy(), { key: otherKey }).problems.some((p) => p.startsWith("key_mismatch"))).toBe(true);
  expect(verifyFactsDoc(copy(), { origin: "evil.example" }).problems.some((p) => p.startsWith("origin_mismatch"))).toBe(true);

  const later = verifyFactsDoc(copy(), { on: "2026-12-21" });
  expect(later.ok).toBe(true);
  expect(later.facts.find((f) => f.path === "pricing/pro-plan.md")).toMatchObject({ valid: false, reason: "expired" });
});

test("fetch over HTTP from a served .well-known file", async () => {
  const dir = brain();
  const server: ReturnType<typeof Bun.serve> = Bun.serve({
    port: 0,
    fetch: (req: Request): Response => (new URL(req.url).pathname === "/.well-known/stet.json" ? Response.json(buildFactsDoc(dir, `127.0.0.1:${server.port}`).doc) : new Response("no", { status: 404 })),
  });
  try {
    const { url, doc } = await fetchFactsDoc(`http://127.0.0.1:${server.port}/.well-known/stet.json`);
    const v = verifyFactsDoc(doc, { origin: new URL(url).host });
    expect(v.ok).toBe(true);
    expect(v.facts.length).toBe(3);
    await expect(fetchFactsDoc(`http://127.0.0.1:${server.port}/nope`)).rejects.toThrow("HTTP 404");
  } finally {
    server.stop(true);
  }
  expect(factsUrl("acme.example")).toBe("https://acme.example/.well-known/stet.json");
});

test("conflicting valid facts are withheld from search, get and publish", () => {
  const dir = join(root, "broken");
  cpSync(join(import.meta.dir, "..", "examples", "broken"), dir, { recursive: true });
  for (const f of ["faq/hours.md", "faq/hours-old.md"]) {
    const p = join(dir, f);
    writeFileSync(p, readFileSync(p, "utf8").replace("  risk: low\n", "  risk: low\n  public: true\n"));
  }
  const s = searchFacts(dir, "support", { agent: "agent:t", receipts: false });
  expect(s.facts).toEqual([]);
  expect(s.withheld.map((w) => w.reason)).toEqual(["conflict", "conflict"]);
  const g = getFact(dir, "faq/hours.md", { agent: "agent:t" });
  expect(g.withheld).toMatchObject([{ file: "faq/hours.md", reason: "conflict" }]);
  expect(readReceipts(dir).at(-1)!.receipt.facts[0]).toMatchObject({ valid: false, reason: "conflict" });
  expect(getFact(dir, "faq/hours.md", { agent: "agent:t", mode: "annotate", receipts: false }).facts[0]).toMatchObject({ valid: false, reason: "conflict" });
  const { doc, skipped } = buildFactsDoc(dir, "acme.example");
  expect(doc.facts).toEqual([]);
  expect(skipped.map((x) => x.reason)).toEqual(["conflict", "conflict"]);
  // resolving it: mark the old one superseded, the other is served again
  const old = join(dir, "faq/hours-old.md");
  writeFileSync(old, readFileSync(old, "utf8").replace("  risk: low\n", "  risk: low\n  superseded_by: faq/hours.md\n"));
  expect(searchFacts(dir, "support", { agent: "agent:t", receipts: false }).facts.map((f) => f.file)).toEqual(["faq/hours.md"]);
});

test("real use: long frontmatter lines stay on one line; refuted facts cannot be signed and do not ask for a signature", () => {
  const long = "x".repeat(150);
  const p = join(root, "note.md");
  writeFileSync(p, `---\nname: note\ndescription: "${long} end"\nmetadata:\n  type: project\n---\n\nBody.\n`);
  attest(root, p, { by: "agent:t", result: "refuted", evidence: "the source says otherwise", source: "https://x.test", risk: "high", owner: "o" });
  const text = readFileSync(p, "utf8");
  expect(text).toContain(`description: "${long} end"`);
  expect(text).toContain("metadata:\n  type: project");
  expect(text.endsWith("---\n\nBody.\n")).toBe(true); // blank line after the frontmatter is kept
  expect(() => sign(root, p, "person:o@x.test")).toThrow("unconfirmed");
  const codes = check(scan(root), {}).filter((f) => f.file === "note.md").map((f) => f.code);
  expect(codes).toEqual(["UNCONFIRMED"]);
});

test("report: groups what needs action, escapes HTML, counts receipts", () => {
  const dir = join(root, "broken");
  cpSync(join(import.meta.dir, "..", "examples", "broken"), dir, { recursive: true });
  writeFileSync(join(dir, "x.md"), `---\ntitle: x\nstet:\n  status: checked\n  source: "<script>alert(1)</script>"\n  checked_by: agent:t\n  checked_on: 2026-11-01\n  expires: 2026-11-02\n  risk: low\n---\nx\n`);
  searchFacts(dir, "pro plan", { agent: "agent:bot" });
  const r = buildReport(dir);
  expect(r.ok).toBe(false);
  expect(r.needs_sign.map((x) => x.file)).toEqual(["policies/refunds.md"]);
  expect(r.conflicts[0]!.subject).toBe("support-hours");
  expect(r.expired.map((x) => x.file).sort()).toEqual(["pricing/pro-plan.md", "x.md"]);
  expect(r.receipts).toMatchObject({ count: 1, chain_ok: true, invalid_served: 0 });
  const html = renderHtml(r);
  expect(html).not.toContain("<script>alert(1)</script>");
  expect(html).toContain("&lt;script&gt;");
  expect(String(renderText(r))).toContain("Waiting for a person to sign (1)");
});
