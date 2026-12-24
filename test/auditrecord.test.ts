import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { createHash, generateKeyPairSync } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { recordAction } from "../src/act";
import { makeApproval } from "../src/approval";
import {
  canonicalize,
  canonicalPreimage,
  computeEventHash,
  exportRecords,
  manifestFor,
  normalizeString,
  recordLine,
  validateManifest,
  verifyRecords,
  type AuditRecord,
} from "../src/auditrecord";
import { generateEd25519, keyFingerprint, privateKeyFromPem, sha } from "../src/keys";
import { publicKeyPem, readReceipts, writeReceipt } from "../src/receipts";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const VECTORS = join(import.meta.dir, "vectors", "audit-record-contract", "vectors.ts");
const sha256 = (s: string) => createHash("sha256").update(Buffer.from(s, "utf8")).digest("hex");

// ---------------------------------------------------------------------------
// Known-answer digests (contract 1.0.0, Conformance; vectors KAT_HASH_CG and KAT_HASH_2X)
// ---------------------------------------------------------------------------

const CG = { session_id: "55555555-5555-5555-5555-555555555555", invoked_by_principal_id: null, purpose_declared: "reconcile June invoices", flagged: false };
const KAT_CORE = {
  event_id: "99999999-9999-9999-9999-999999999999",
  occurred_at: "2026-06-06T12:00:00.000Z",
  principal_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  event_type: "tool_call",
  tool_name: "export",
  outcome: "deferred",
  previous_hash: null,
};
// The canonical preimage printed in the specification, byte for byte (Conformance, "Two-extension known-answer test").
const SPEC_PREIMAGE_2X =
  '{"event_id":"99999999-9999-9999-9999-999999999999","event_type":"tool_call","extensions":{"caller-governance":{"flagged":false,"invoked_by_principal_id":null,"purpose_declared":"reconcile June invoices","session_id":"55555555-5555-5555-5555-555555555555"},"runtime-security":{"drift_status":"confirmed","evidence_hash":"sha256:b2c547e2c8f17eafc72ef5c2d4d7b6b4d0f7437ab52bae573a9af14ff5e2d9be","policy_id":"example.org/runtime-drift@3","quarantine_decision":"quarantine","severity":"high"}},"occurred_at":"2026-06-06T12:00:00.000Z","outcome":"deferred","previous_hash":null,"principal_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","tool_name":"export"}';

test("KAT: the two-extension record gives the specification's preimage byte for byte and f733fed9…2f064", () => {
  const rec = {
    ...KAT_CORE,
    extensions: {
      // insertion order differs from the sorted order on purpose
      "runtime-security": { severity: "high", quarantine_decision: "quarantine", policy_id: "example.org/runtime-drift@3", evidence_hash: "sha256:b2c547e2c8f17eafc72ef5c2d4d7b6b4d0f7437ab52bae573a9af14ff5e2d9be", drift_status: "confirmed" },
      "caller-governance": CG,
    },
  };
  expect(canonicalPreimage(rec)).toBe(SPEC_PREIMAGE_2X);
  expect(sha256(SPEC_PREIMAGE_2X)).toBe("f733fed9cc757165f810b778e4baba1f51a45504988e937707aaab4361b2f064");
  expect(computeEventHash(rec)).toBe("f733fed9cc757165f810b778e4baba1f51a45504988e937707aaab4361b2f064");
});

test("KAT: the single-extension caller-governance record gives d494769c…48b4", () => {
  const rec = { ...KAT_CORE, extensions: { "caller-governance": CG } };
  // The single-extension preimage is the two-extension one without the runtime-security entry.
  expect(canonicalPreimage(rec)).toBe(SPEC_PREIMAGE_2X.replace(/,"runtime-security":\{[^}]*\}/, ""));
  expect(computeEventHash(rec)).toBe("d494769c1ae442ea88dd190068747abf63c0568a3b856f85791b1a50a99d48b4");
});

// ---------------------------------------------------------------------------
// The 30 upstream vectors, run against src/auditrecord.ts (test/vectors/audit-record-contract/README.md)
// ---------------------------------------------------------------------------

test("audit-record-contract vectors: 30 of 30 pass against Stet's canonicalizer and verifier", async () => {
  // A path in a variable: tsc does not follow it (the upstream file is kept unchanged and is not strict-clean).
  const mod = (await import(VECTORS)) as { VECTORS: { id: string; expect: "conformant" | "nonconformant"; evaluate: () => { ok: boolean; failures: string[] } }[] };
  const failed: string[] = [];
  for (const v of mod.VECTORS) {
    const r = v.evaluate();
    if ((v.expect === "conformant") !== r.ok) failed.push(`${v.id}: ${r.failures.join("; ") || "accepted"}`);
  }
  expect(failed).toEqual([]);
  expect(mod.VECTORS.length).toBe(30);
});

// ---------------------------------------------------------------------------
// Canonical form: the rules the vectors do not pin
// ---------------------------------------------------------------------------

test("canonical form: bare numbers and arrays are refused (§2.3), booleans and null are kept", () => {
  expect(() => canonicalize({ a: 1 })).toThrow("bare number");
  expect(() => canonicalize({ a: 1.5 })).toThrow("bare number");
  expect(() => canonicalize({ a: ["x"] })).toThrow("array");
  expect(canonicalize({ b: true, a: null, c: false })).toBe('{"a":null,"b":true,"c":false}');
  expect(canonicalize({ a: "" })).not.toBe(canonicalize({ a: null }));
});

test("canonical form: minimal escaping, literal non-ASCII, U+0020-only trim, NFC, length cap", () => {
  expect(canonicalize({ a: 'q"b\\s' })).toBe('{"a":"q\\"b\\\\s"}');
  expect(canonicalize({ a: "é 😀/" })).toBe('{"a":"é 😀/"}'); // no \u escapes, no \/ escape
  expect(normalizeString("  x  ")).toBe("x");
  expect(normalizeString(" x　")).toBe(" x　"); // NBSP and ideographic space are content
  expect(normalizeString("é")).toBe("é");
  for (const bad of ["\t", "\r", "\u0000", "\u007f", "\u0085", "\u009f", "\ud800", "x\udc00", "\udbff"]) expect(() => normalizeString(`a${bad}b`)).toThrow();
  expect(normalizeString("x".repeat(8192))).toHaveLength(8192);
  expect(() => normalizeString("x".repeat(8193))).toThrow("longer than");
  expect(normalizeString(` ${"x".repeat(8192)} `)).toHaveLength(8192); // the cap is measured after the trim
});

test("canonical form: keys sorted at every level, registry keys must be printable ASCII, depth is capped", () => {
  expect(canonicalize({ b: { d: "1", c: "2" }, a: "3", B: "4" })).toBe('{"B":"4","a":"3","b":{"c":"2","d":"1"}}');
  expect(() => canonicalize({ "ké": "x" })).toThrow("printable ASCII");
  expect(() => canonicalize({ 'a"': "x" })).toThrow("printable ASCII");
  let deep: Record<string, unknown> = { a: "x" };
  for (let i = 0; i < 70; i++) deep = { a: deep };
  expect(() => canonicalize(deep)).toThrow("nesting");
});

test("manifest (C-REC-7): ours is structured; a bare one, another algorithm or another form is refused", () => {
  expect(validateManifest(manifestFor())).toEqual({ ok: true, failures: [] });
  expect(validateManifest({}).ok).toBe(false);
  expect(validateManifest({ ...manifestFor(), chain_algorithm: "sha-1" }).ok).toBe(false);
  expect(validateManifest({ ...manifestFor(), canonical_form_version: "audit-record-contract/2" }).ok).toBe(false);
  expect(validateManifest({ ...manifestFor(), canonical_form_version: "gif-audit/2" }).ok).toBe(true); // same form (spec, Compatibility)
});

// ---------------------------------------------------------------------------
// End to end: act receipts -> records -> verify -> tamper
// ---------------------------------------------------------------------------

const AGENT = "agent:acme.com/bot";
const JANE = "person:jane@acme.com";
let tmp: string;
let jane: ReturnType<typeof generateEd25519>;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-arc-"));
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, "state");
  delete process.env.STET_MANDATE;
  delete process.env.STET_TODAY;
  jane = generateEd25519();
  writeFileSync(
    join(tmp, "mandate.json"),
    JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer", "issue_refund"], limits: [{ action: "issue_refund", max_per_action: "250.00", currency: "USD" }], human_approval_over: "100.00 USD", approvers: [{ id: JANE, key: jane.publicPem }], signed_by: JANE }),
  );
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_STATE_DIR;
});

/** Five act receipts (ok, ask with a signed approval, error, unknown, blocked) and one read receipt in between. */
function makeLog() {
  const args = '{"order":"A-1"}';
  recordAction(tmp, { agent: AGENT, action: "answer", tool: "reply", args: "hi", result: "hello", outcome: "ok", decision: "allow" });
  writeReceipt(tmp, { kind: "read", agent: AGENT, tool: "search", facts: [] });
  const approval = makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "issue_refund", amount: "150.00", currency: "USD", argsSha256: sha(args), by: JANE });
  recordAction(tmp, { agent: AGENT, action: "issue_refund", tool: "refund", amount: "150.00", currency: "USD", args, outcome: "ok", decision: "ask", approval, mandateFile: join(tmp, "mandate.json") });
  recordAction(tmp, { agent: AGENT, action: "issue_refund", tool: "refund", amount: "20.00", currency: "USD", outcome: "error", decision: "allow" });
  recordAction(tmp, { agent: AGENT, action: "issue_refund", tool: "refund", amount: "30.00", currency: "USD", outcome: "unknown", decision: "allow" });
  recordAction(tmp, { agent: AGENT, action: "delete_account", outcome: "blocked", decision: "deny" });
  return readReceipts(tmp).map((r) => r.line);
}

test("export: one record per act receipt, outcome bound per the mapping, a chain that verifies", () => {
  const lines = makeLog();
  const pub = publicKeyPem(tmp);
  const x = exportRecords(lines, { publicPem: pub });
  expect(x.records).toHaveLength(5);
  expect(x.skipped).toEqual([{ kind: "read", count: 1 }]);
  expect(x.records.map((r) => [r.extensions["stet-mandate"]!.call_outcome, r.extensions["stet-mandate"]!.decision, r.outcome])).toEqual([
    ["ok", "allow", "allowed"],
    ["ok", "ask", "allowed"],
    ["error", "allow", "allowed"],
    ["unknown", "allow", "allowed"],
    ["blocked", "deny", "denied"],
  ]);
  const [first, approved] = x.records;
  expect(first!.previous_hash).toBeNull();
  expect(first!.event_type).toBe("tool_call");
  expect(first!.tool_name).toBe("reply");
  expect(first!.principal_id).toBe(AGENT);
  expect(first!.occurred_at).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  const receipt1 = JSON.parse(lines[0]!);
  expect(first!.event_id).toBe(receipt1.id);
  expect(first!.extensions["stet-mandate"]).toMatchObject({ receipt_id: receipt1.id, receipt_sha256: sha(lines[0]!), receipt_key_sha256: keyFingerprint(pub), args_sha256: sha("hi"), result_sha256: sha("hello"), checked_by: "agent", amount: null, mandate: null });
  const ext = approved!.extensions["stet-mandate"]!;
  expect(ext).toMatchObject({ amount: "150.00", currency: "USD", approved_by: JANE, approval_signer: JANE, approval_key_sha256: keyFingerprint(jane.publicPem) });
  expect(ext.approval_sha256).toMatch(/^[0-9a-f]{64}$/);
  // No numbers anywhere: every extension value is a string or null.
  for (const r of x.records) for (const v of Object.values(r.extensions["stet-mandate"]!)) expect(v === null || typeof v === "string").toBe(true);
  // The line is the canonical form of the whole record, and the export is deterministic.
  expect(x.lines[0]).toBe(recordLine(first!));
  expect(exportRecords(lines, { publicPem: pub }).lines).toEqual(x.lines);
  const v = verifyRecords(x.lines, { manifest: manifestFor(), receipts: { lines, publicPem: pub } });
  expect(v.problems).toEqual([]);
  expect(v).toMatchObject({ ok: true, chain_ok: true, count: 5, head: x.records[4]!.event_hash, proposed_extensions: ["stet-mandate"] });
  expect(v.warnings.map((w) => w.warning)).toEqual(["extension_proposed"]);
  // --strict: stet-mandate is not registered yet, so C-REC-1 fails; the §2.6 verdict does not change.
  const strict = verifyRecords(x.lines, { manifest: manifestFor(), strict: true });
  expect(strict.ok).toBe(false);
  expect(strict.chain_ok).toBe(true);
  expect(strict.problems.map((p) => p.problem)).toEqual(Array(5).fill("bad_extension"));
});

test("tamper: one changed byte breaks the hash; a removed record breaks the chain; a re-sealed rewrite fails only against the receipts", () => {
  const lines = makeLog();
  const pub = publicKeyPem(tmp);
  const x = exportRecords(lines, { publicPem: pub });
  // One byte: 150.00 -> 151.00 in the approved refund.
  const bad = [...x.lines];
  bad[1] = bad[1]!.replace('"amount":"150.00"', '"amount":"151.00"');
  expect(bad[1]).not.toBe(x.lines[1]);
  const v1 = verifyRecords(bad);
  expect(v1.chain_ok).toBe(false);
  expect(v1.problems.map((p) => p.problem)).toEqual(["bad_hash"]);
  // Remove the second record: the third no longer links.
  const v2 = verifyRecords([x.lines[0]!, ...x.lines.slice(2)]);
  expect(v2.problems.map((p) => p.problem)).toEqual(["broken_chain"]);
  // Remove the head: the new first record has a previous_hash.
  expect(verifyRecords(x.lines.slice(1)).problems.map((p) => p.problem)).toEqual(["broken_chain"]);
  // An attacker who rewrites a record and re-seals the whole chain passes §2.6. The signed receipts catch it.
  const recs = x.lines.map((l) => JSON.parse(l) as AuditRecord);
  recs[4]!.outcome = "allowed";
  recs[4]!.extensions["stet-mandate"]!.call_outcome = "ok";
  let prev: string | null = null;
  for (const r of recs) {
    r.previous_hash = prev;
    r.event_hash = computeEventHash(r);
    prev = r.event_hash;
  }
  const resealed = recs.map(recordLine);
  expect(verifyRecords(resealed).chain_ok).toBe(true);
  const v3 = verifyRecords(resealed, { receipts: { lines, publicPem: pub } });
  expect(v3.ok).toBe(false);
  expect(v3.problems).toEqual([expect.objectContaining({ problem: "receipt_mismatch", detail: "differs from its receipt: outcome, stet-mandate.call_outcome" })]);
  // A record dropped and the chain re-sealed: the receipts show the act receipt that has no record.
  const fewer = recs.slice(0, 4).map((r) => ({ ...r }));
  prev = null;
  for (const r of fewer) {
    r.previous_hash = prev;
    r.event_hash = computeEventHash(r);
    prev = r.event_hash;
  }
  const v4 = verifyRecords(fewer.map(recordLine), { receipts: { lines, publicPem: pub } });
  expect(v4.problems.map((p) => p.problem)).toContain("receipt_not_exported");
});

test("export refuses a log that does not verify, and a value the canonical form would change", () => {
  const lines = makeLog();
  const pub = publicKeyPem(tmp);
  const edited = [...lines];
  edited[0] = edited[0]!.replace('"tool":"reply"', '"tool":"replx"');
  expect(() => exportRecords(edited, { publicPem: pub })).toThrow("does not verify");
  expect(() => exportRecords(lines, { publicPem: generateEd25519().publicPem })).toThrow("does not verify");
  expect(() => exportRecords(lines, { publicPem: pub, principal: " pseud-1" })).toThrow("normalized form");
  const x = exportRecords(lines, { publicPem: pub, principal: "pseud-1" });
  expect(x.records.every((r) => r.principal_id === "pseud-1")).toBe(true);
  // Against the receipts, principal_id is compared too: pass the same --principal, else it is a mismatch.
  expect(verifyRecords(x.lines, { receipts: { lines, publicPem: pub, principal: "pseud-1" } }).ok).toBe(true);
  const v = verifyRecords(x.lines, { receipts: { lines, publicPem: pub } });
  expect(v.ok).toBe(false);
  expect(v.problems[0]).toMatchObject({ problem: "receipt_mismatch" });
  expect(v.problems[0]!.detail).toContain("principal_id");
});

test("a gateway receipt names the gateway key and checked_by gateway", () => {
  const gw = generateKeyPairSync("ed25519");
  const gwPem = gw.publicKey.export({ type: "spki", format: "pem" }).toString();
  recordAction(tmp, { agent: AGENT, action: "answer", outcome: "ok", decision: "allow", signer: gw.privateKey, checkedBy: "gateway" });
  const lines = readReceipts(tmp).map((r) => r.line);
  expect(() => exportRecords(lines, { publicPem: publicKeyPem(tmp) })).toThrow("does not verify");
  const x = exportRecords(lines, { publicPem: publicKeyPem(tmp), gatewayPem: gwPem });
  expect(x.records[0]!.extensions["stet-mandate"]).toMatchObject({ checked_by: "gateway", receipt_key_sha256: keyFingerprint(gwPem) });
});

test("CLI: stet receipts export --format audit-record, then verify, then one changed byte fails", () => {
  makeLog();
  const run = (args: string[]) => Bun.spawnSync(["bun", CLI, ...args, "--root", tmp, "--json"], { env: { ...process.env, STET_STATE_DIR: join(tmp, "state") } });
  const out = join(tmp, "records.jsonl");
  const e = run(["receipts", "export", "--format", "audit-record", "--out", out]);
  expect(e.exitCode).toBe(0);
  const ex = JSON.parse(e.stdout.toString());
  expect(ex).toMatchObject({ ok: true, count: 5, canonical_form: "audit-record-contract/1", skipped: [{ kind: "read", count: 1 }] });
  expect(existsSync(join(tmp, "records.manifest.json"))).toBe(true);
  const receipts = join(tmp, "receipts.jsonl");
  writeFileSync(receipts, readReceipts(tmp).map((r) => r.line + "\n").join(""));
  const v = run(["receipts", "verify", "--format", "audit-record", out, "--file", receipts]);
  expect(v.exitCode).toBe(0);
  expect(JSON.parse(v.stdout.toString())).toMatchObject({ ok: true, chain_ok: true, count: 5, head: ex.head });
  expect(run(["receipts", "verify", "--format", "audit-record", out, "--strict"]).exitCode).toBe(1);
  const text = readFileSync(out, "utf8");
  const i = text.indexOf('"decision":"deny"');
  writeFileSync(out, text.slice(0, i) + '"decision":"dena"' + text.slice(i + 17));
  const t = run(["receipts", "verify", "--format", "audit-record", out]);
  expect(t.exitCode).toBe(1);
  expect(JSON.parse(t.stdout.toString()).problems.map((p: { problem: string }) => p.problem).sort()).toEqual(["bad_extension", "bad_hash"]);
});

test("verify: hostile lines are problems, never a crash (non-objects, prototype keys, deep nesting)", () => {
  let deep = '"x"';
  for (let i = 0; i < 200; i++) deep = `{"a":${deep}}`;
  for (const l of ["[1]", '"s"', "null", "{", '{"__proto__":{"x":"y"}}', '{"event_id":"a","extensions":{"__proto__":{"a":"b"}}}', '{"event_id":"a","extensions":{"constructor":{}}}', '{"event_id":"b","outcome":"allowed","extensions":{"stet-mandate":{"call_outcome":"constructor"}}}', `{"event_id":"c","extensions":{"caller-governance":${deep}}}`]) {
    const v = verifyRecords([l]);
    expect(v.ok).toBe(false);
    expect(v.problems.length).toBeGreaterThan(0);
  }
  expect(verifyRecords(["[1]"]).problems.map((p) => p.problem)).toEqual(["bad_json"]);
});

test("cross-check: a re-sealed set with an added foreign record, an extra extension, or another order fails against the receipts", () => {
  const lines = makeLog();
  const pub = publicKeyPem(tmp);
  const base = exportRecords(lines, { publicPem: pub }).lines.map((l) => JSON.parse(l) as AuditRecord);
  const reseal = (recs: AuditRecord[]) => {
    let prev: string | null = null;
    return recs.map((r) => {
      const c = { ...r, previous_hash: prev } as AuditRecord;
      c.event_hash = computeEventHash(c);
      prev = c.event_hash;
      return recordLine(c);
    });
  };
  const check = (recs: AuditRecord[]) => {
    const set = reseal(recs);
    expect(verifyRecords(set).chain_ok).toBe(true); // §2.6 alone cannot see it
    return verifyRecords(set, { receipts: { lines, publicPem: pub } }).problems.map((p) => p.problem);
  };
  const foreign = { ...base[0]!, event_id: "x-1", tool_name: "wire_money", extensions: { "admission-control": {} } } as AuditRecord;
  expect(check([...base, foreign])).toEqual(["receipt_mismatch"]);
  const extra = { ...base[0]!, extensions: { ...base[0]!.extensions, "caller-governance": { purpose_declared: "lies" } } } as AuditRecord;
  expect(check([extra, ...base.slice(1)])).toContain("receipt_mismatch");
  expect(check([...base].reverse())).toContain("receipt_mismatch");
  // A receipt log line that is JSON but not an object is a problem, not a crash.
  expect(verifyRecords(reseal(base), { receipts: { lines: [...lines, "null"], publicPem: pub } }).ok).toBe(false);
});
