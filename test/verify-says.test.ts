// Group 4, part K: verify says only what it checked (F72, F73, F91, F98, F141, F159).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { appendFileSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { actProblemsAll, recordAction } from "../src/act";
import { buildRequest, issueIntoState, verifyCert, type AgentCert, type MandateSummary } from "./helpers/agentcert";
import { makeApproval } from "../src/approval";
import { delegate } from "../src/issuer";
import { generateEd25519, keyFingerprint, privateKeyFromPem, sha, signWith } from "../src/keys";
import { signMandate } from "../src/mandatesig";
import { addPerson } from "../src/people";
import { readReceiptLines, readReceipts, writeReceipt, type Receipt } from "../src/receipts";

const AGENT = "agent:acme.com/bot";
const JANE = "person:jane@acme.com";
const T = (s: string) => `2026-12-14T${s}.000Z`;
const jane = generateEd25519();
const root = generateEd25519();
const issuing = generateEd25519();
let tmp: string;
let key: ReturnType<typeof privateKeyFromPem>;
beforeEach(() => {
  process.env.STET_TEST = "1";
  process.env.STET_TODAY = "2026-12-01";
  tmp = mkdtempSync(join(tmpdir(), "stet-says-"));
  writeReceipt(tmp, { kind: "read", agent: AGENT, tool: "get", facts: [] }); // makes the folder key
  key = privateKeyFromPem(readFileSync(join(tmp, ".stet", "keys", "private.pem"), "utf8"));
});
afterEach(() => {
  delete process.env.STET_TODAY;
  rmSync(tmp, { recursive: true, force: true });
});

/** A certificate by a test issuer. The mandate lists Jane as approver, unless `over` says else. */
function certify(over: Record<string, unknown> = {}, o: { sign?: boolean; hashOnly?: boolean; keepLog?: boolean } = {}): AgentCert {
  const file = join(tmp, "m.json");
  writeFileSync(file, JSON.stringify(o.hashOnly ? { some: "other format" } : { v: 1, type: "stet-mandate", agent: AGENT, actions: ["pay"], approvers: [{ id: JANE, key: jane.publicPem }], signed_by: JANE, ...over }));
  if (o.sign) {
    addPerson(tmp, JANE, jane.publicPem);
    signMandate(tmp, file, JANE, privateKeyFromPem(jane.privatePem), new Date("2026-11-30T08:00:00Z"));
  }
  const state = mkdtempSync(join(tmp, "state-"));
  const priv = privateKeyFromPem(issuing.privatePem);
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t", validFrom: "2026-01-01", validUntil: "2027-12-31", name: "T", ts: "2026-11-01T00:00:00.000Z" });
  if (!o.keepLog) rmSync(join(tmp, ".stet", "receipts"), { recursive: true, force: true }); // the certificate then names no last receipt: log() makes its own lines
  const req = buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: file, ...(o.hashOnly ? { mandateFormat: "other" as const } : {}) });
  const checks = ["entity", "responsible_person", "domain", "key_possession", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const, at: "2026-12-01T00:00:00.000Z", ...(id === "mandate_signed" && o.sign ? { key_sha256: keyFingerprint(jane.publicPem) } : {}) }));
  return issueIntoState(state, req, { level: "verified", checks, priv, registry: "https://registry.test" } as never);
}
/** Lines signed by the folder key, as an operator with its own tool can write them. */
function log(...rs: Record<string, unknown>[]): string[] {
  let prev: string | null = null;
  return rs.map((r) => {
    const body = { v: 1, id: crypto.randomUUID(), kind: "act", agent: AGENT, tool: "pay", facts: [], prev, ...(r.kind === "read" ? {} : { action: "pay", outcome: "ok", decision: "allow" }), ...r };
    const line = JSON.stringify({ ...body, sig: signWith(key, body) });
    prev = sha(line);
    return line;
  });
}
const approval = (at = new Date(T("10:00:00"))) => makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "pay", by: JANE, ttl: "1h" }, at);
const acts = (cert: AgentCert, receipts: string[]) => {
  const c = verifyCert(cert, { on: "2026-12-14", receipts, act: "all" } as never);
  return { c, a: c.acts!.map((x) => ({ ...Object.fromEntries([...x.authorization.checks, ...x.applicability.checks].map((k) => [k.id, k.result])), auth: x.authorization, app: x.applicability }) as Record<string, any>) };
};
const probs = (c: { receipts?: { problems: { problem: string }[] } }) => c.receipts!.problems.map((p) => p.problem);

test("F72: a mandate stored by hash only: the scope is unknown, not pass", () => {
  const lines = log({ ts: T("10:00:00") });
  expect(acts(certify(), lines).a[0]).toMatchObject({ action_in_scope: "pass", approval_valid_at_act: "pass" });
  expect(acts(certify({}, { hashOnly: true }), lines).a[0]).toMatchObject({ action_in_scope: "unknown", approval_valid_at_act: "unknown" });
});

test("F73: an approval that no listed key could check is unknown, not pass", () => {
  const ap = approval();
  const lines = log({ ts: T("10:10:00"), started_at: T("10:09:00"), decision: "ask", approved_by: JANE, approval: ap });
  expect(acts(certify(), lines).a[0]).toMatchObject({ approval_valid_at_act: "pass" });
  const junk = log({ ts: T("10:10:00"), started_at: T("10:09:00"), decision: "ask", approved_by: JANE, approval: { ...ap, sig: Buffer.alloc(64).toString("base64") } });
  for (const l of [lines, junk]) expect(acts(certify({ approvers: undefined }), l).a[0]!.app.checks.find((x: { id: string }) => x.id === "approval_valid_at_act")).toMatchObject({ result: "unknown", detail: expect.stringContaining("no approvers") });
});

test("F91: a start that the receipts check refused as out of order makes every applicability check unknown", () => {
  const ap = approval();
  const lines = log({ kind: "read", ts: T("12:00:00") }, { ts: T("12:05:00"), started_at: T("10:59:00"), decision: "ask", approved_by: JANE, approval: ap });
  const { c, a } = acts(certify(), lines);
  expect(probs(c)).toEqual(["bad_act"]);
  expect(new Set(a[0]!.app.checks.map((x: { result: string }) => x.result))).toEqual(new Set(["unknown"]));
  // The refused start counts also when another bad_act of the same id came first.
  const same = "11111111-1111-4111-8111-111111111111";
  const two = log({ id: same, ts: T("12:00:00"), checked_by: "me" }, { id: same, ts: T("12:05:00"), started_at: T("10:59:00"), decision: "ask", approved_by: JANE, approval: ap });
  expect(acts(certify(), two).a[1]).toMatchObject({ approval_valid_at_act: "unknown", within_validity: "unknown" });
});

test("F98: an id that is not text is a problem, and its problems are not lost", () => {
  for (const id of [["a1"], { x: 1 }, 7, null]) {
    const { c, a } = acts(certify(), log({ id, ts: T("10:00:00"), action: "wire" }));
    expect(probs(c)).toContain("bad_act");
    expect(probs(c)).toContain("action_outside_mandate");
    expect(a[0]).toMatchObject({ action_in_scope: "fail" });
  }
  // Also on a line that is no act.
  expect(probs(acts(certify(), log({ kind: "read", id: ["r"], ts: T("10:00:00") })).c)).toEqual(["bad_act"]);
});

test("F98: many acts with many problems: --act all is not quadratic", () => {
  const cert = certify();
  const n = 4000;
  const lines = log(...Array.from({ length: n }, (_, i) => ({ ts: new Date(Date.parse(T("00:00:00")) + i * 1000).toISOString(), action: "wire" })));
  const time = (f: () => unknown) => {
    const t = performance.now();
    f();
    return performance.now() - t;
  };
  const opts = { on: "2026-12-14", receipts: lines } as never;
  verifyCert(cert, opts);
  let plain = Infinity;
  let all = Infinity;
  // In turn, so that other work on the machine slows both.
  for (let i = 0; i < 5; i++) {
    plain = Math.min(plain, time(() => verifyCert(cert, opts)));
    all = Math.min(all, time(() => verifyCert(cert, { ...(opts as object), act: "all" } as never)));
  }
  expect(all).toBeLessThan(plain * 2 + 20);
}, 60_000);

test("F141: a mandate signature by a key that the issuer did not confirm is unknown", () => {
  const cert = certify({}, { sign: true });
  const lines = log({ ts: T("10:00:00") });
  expect(acts(cert, lines).a[0]).toMatchObject({ mandate_signed: "pass" });
  // An issuer before 0.20: no key_sha256 in its check.
  const { sig: _s, ...old } = { ...cert, checks: cert.checks.map(({ key_sha256: _k, ...c }) => c) } as AgentCert & { sig?: string };
  const unconfirmed = { ...old, sig: signWith(privateKeyFromPem(issuing.privatePem), old) } as unknown as AgentCert;
  expect(acts(unconfirmed, lines).a[0]!.auth.checks.find((x: { id: string }) => x.id === "mandate_signed")).toMatchObject({ result: "unknown", detail: expect.stringContaining("not confirmed") });
});

test("F159: a ts that is not a UTC time is bad_ts, and an approved call after it is out of order", () => {
  const ap = approval();
  for (const ts of ["x", "", "2026-12-14", "Dec 14 2026 12:00", "2026-13-45T00:00:00Z", 5, null, undefined]) {
    const lines = log({ kind: "read", ts: T("12:00:00") }, { kind: "read", ts }, { ts: T("12:05:00"), started_at: T("10:59:00"), decision: "ask", approved_by: JANE, approval: ap });
    const { c, a } = acts(certify(), lines);
    expect([String(ts), ...probs(c)]).toEqual([String(ts), "bad_ts", "bad_act"]);
    expect(c.valid).toBe(false);
    expect(a[0]).toMatchObject({ approval_valid_at_act: "unknown" });
  }
  // An act with a bad ts: its own block says so. The day sum cannot be split over made-up days.
  const m = { actions: ["pay"], limits: [{ action: "pay", max_per_day: "5", currency: "USD" }] } as MandateSummary;
  const r = (ts: string) => ({ id: crypto.randomUUID(), ts, kind: "act", agent: AGENT, tool: "pay", action: "pay", amount: "4", currency: "USD", facts: [], outcome: "ok", decision: "allow" }) as unknown as Receipt;
  expect(actProblemsAll(m, [r("a"), r("b")]).map((p) => p.problem)).toEqual(["bad_ts", "bad_ts"]);
  expect(acts(certify(), log({ ts: "x" })).a[0]).toMatchObject({ receipt_signed: "fail", within_validity: "unknown" });
});

test("F159: act record does not count an approval after a receipt with a bad ts", () => {
  certify({}, { keepLog: true }); // writes m.json with Jane as approver
  const last = readReceiptLines(tmp).at(-1)!;
  const body = { v: 1, id: crypto.randomUUID(), ts: "x", kind: "read", agent: AGENT, tool: "get", facts: [], prev: sha(last), seq: 1 };
  const dir = join(tmp, ".stet", "receipts");
  appendFileSync(join(dir, readdirSync(dir).filter((f) => f.endsWith(".jsonl")).sort().at(-1)!), JSON.stringify({ ...body, sig: signWith(key, body) }) + "\n");
  const now = new Date();
  const ap = approval(new Date(now.getTime() - 60_000));
  expect(() => recordAction(tmp, { agent: AGENT, action: "pay", outcome: "ok", decision: "ask", approval: ap, startedAt: new Date(now.getTime() - 1000).toISOString(), mandateFile: join(tmp, "m.json") })).toThrow("no readable time");
  expect(readReceipts(tmp).at(-1)!.receipt.approved_by).toBeUndefined();
});
