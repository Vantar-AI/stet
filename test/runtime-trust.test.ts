// 0.13 part A: signed approvals (RECEIPTS.md, Signed approvals) and the kill switch (RECEIPTS.md, Kill switch).
import { afterEach, beforeEach, expect, test } from "bun:test";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { actProblemsAll, recordAction } from "../src/act";
import { buildRequest, checkReceipts, issueIntoState, selfDeclare, type AgentCert } from "../src/agentcert";
import { approvalProblems, makeApproval, parseApprovers, parseTtl, type Approval } from "../src/approval";
import { delegate, revokeCert } from "../src/issuer";
import { generateEd25519, privateKeyFromPem, sha, signWith } from "../src/keys";
import { certStatus, resumeAgent, statusCachePath, stopAgent, stopped } from "../src/killswitch";
import { readReceipts, verifyLines, writeReceipt, type Receipt } from "../src/receipts";
import { buildRegistry } from "../src/registry";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const VEC = join(import.meta.dir, "vectors", "receipts", "approval");
const AGENT = "agent:acme.com/bot";
const JANE = "person:jane@acme.com";

let tmp: string;
let jane: ReturnType<typeof generateEd25519>;
let other: ReturnType<typeof generateEd25519>;
const janeKey = () => privateKeyFromPem(jane.privatePem);
const approvers = () => [{ id: JANE, key: jane.publicPem }];
const mandateDoc = (withApprovers = true) => ({
  v: 1,
  type: "stet-mandate",
  agent: AGENT,
  actions: ["answer", "issue_refund"],
  limits: [{ action: "issue_refund", max_per_action: "250.00", currency: "USD" }],
  human_approval_over: "100.00 USD",
  ...(withApprovers ? { approvers: approvers() } : {}),
  signed_by: JANE,
});

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-rt-"));
  process.env.STET_TEST = "1";
  delete process.env.STET_TODAY;
  delete process.env.STET_MANDATE;
  delete process.env.STET_STOP;
  delete process.env.STET_REGISTRY;
  jane = generateEd25519();
  other = generateEd25519();
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify(mandateDoc()));
  writeFileSync(join(tmp, "mandate-old.json"), JSON.stringify(mandateDoc(false)));
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

const ARGS = '{"order":"A-1"}';
const call = (over: Partial<{ agent: string; action: string; amount: string; currency: string; args_sha256: string; at: string }> = {}) => ({
  agent: AGENT,
  action: "issue_refund",
  amount: "150.00",
  currency: "USD",
  args_sha256: sha(ARGS),
  at: new Date().toISOString(),
  ...over,
});
const approve = (over: Partial<Parameters<typeof makeApproval>[1]> = {}, key = janeKey(), now = new Date()) =>
  makeApproval(key, { agent: AGENT, action: "issue_refund", amount: "150.00", currency: "USD", argsSha256: sha(ARGS), by: JANE, ...over }, now);
/** Re-sign an approval after changing fields (so only the change is wrong, not the signature). */
const resign = (a: Approval, change: Partial<Approval>, key = janeKey()): Approval => {
  const { sig: _s, ...body } = { ...a, ...change };
  return { ...body, sig: signWith(key, body) } as Approval;
};

// ---------- approvals ----------

test("approval: the happy path binds every field and verifies", () => {
  const a = approve();
  expect(a).toMatchObject({ type: "stet-approval", v: 1, agent: AGENT, action: "issue_refund", amount: "150.00", currency: "USD", approver: JANE });
  expect(a.nonce).toMatch(/^[0-9a-f]{32}$/);
  expect(Date.parse(a.expires_at) - Date.parse(a.approved_at)).toBe(15 * 60_000);
  expect(approvalProblems(a, call(), approvers())).toEqual([]);
  expect(approvalProblems(a, call(), [{ id: "PERSON:Jane@acme.com", key: jane.publicPem }])).toEqual([]); // ids compare case-insensitively
});

test("approval: every field mismatch is rejected", () => {
  const a = approve();
  const p = (over: Parameters<typeof call>[0]) => approvalProblems(a, call(over), approvers()).join(" ");
  expect(p({ agent: "agent:acme.com/other" })).toContain("agent:");
  expect(p({ action: "answer" })).toContain("action:");
  expect(p({ amount: "150.01" })).toContain("amount:");
  expect(p({ amount: "150" })).toContain("amount:"); // exact string
  expect(p({ currency: "EUR" })).toContain("amount:");
  expect(p({ amount: undefined, currency: undefined })).toContain("amount:");
  expect(p({ args_sha256: sha("other args") })).toContain("args_sha256");
  expect(p({ args_sha256: undefined })).toContain("args_sha256");
  // An approval without args_sha256 covers any arguments of that action and amount.
  expect(approvalProblems(approve({ argsSha256: undefined }), call({ args_sha256: sha("x") }), approvers())).toEqual([]);
});

test("approval: expired, approved after the call, and too long are rejected", () => {
  const a = approve({ ttl: "1m" });
  expect(approvalProblems(a, call({ at: new Date(Date.parse(a.expires_at) + 1).toISOString() }), approvers()).join()).toContain("expired");
  expect(approvalProblems(a, call({ at: a.expires_at }), approvers())).toEqual([]); // the last valid moment
  expect(approvalProblems(a, call({ at: new Date(Date.parse(a.approved_at) - 61_000).toISOString() }), approvers()).join()).toContain("later than the call");
  expect(approvalProblems(a, call({ at: new Date(Date.parse(a.approved_at) - 30_000).toISOString() }), approvers())).toEqual([]); // clock skew
  const long = resign(a, { expires_at: new Date(Date.parse(a.approved_at) + 25 * 3600_000).toISOString() });
  expect(approvalProblems(long, call(), approvers()).join()).toContain("at most 24 h");
  expect(() => parseTtl("25h")).toThrow("24h");
  expect(() => parseTtl("0s")).toThrow();
  expect(() => parseTtl("15 minutes")).toThrow();
  expect(parseTtl("2h")).toBe(7_200_000);
});

test("approval: wrong key, unlisted approver, bad or non-canonical signature, tampered field", () => {
  // Signed by a key that is not listed for jane.
  expect(approvalProblems(approve({}, privateKeyFromPem(other.privatePem)), call(), approvers()).join()).toContain("not listed for");
  // Claims jane's key fingerprint, signed by another key.
  const forged = resign(approve(), {}, privateKeyFromPem(other.privatePem));
  expect(approvalProblems(forged, call(), approvers())).toEqual(["bad signature"]);
  // Approver not in the list.
  expect(approvalProblems(approve({ by: "person:bob@acme.com" }), call(), approvers()).join()).toContain("not in the mandate's approvers");
  expect(approvalProblems(approve(), call(), [])).toEqual([`${JANE} is not in the mandate's approvers`]);
  // A field changed after signing.
  const a = approve();
  expect(approvalProblems({ ...a, expires_at: new Date(Date.parse(a.expires_at) + 60_000).toISOString() }, call(), approvers())).toEqual(["bad signature"]);
  expect(approvalProblems({ ...a, amount: "15.00" }, call({ amount: "15.00" }), approvers())).toEqual(["bad signature"]);
  // Same 64 bytes, another base64 text (spare bits set): the strict encoding rule rejects it.
  const last = a.sig[85]!;
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const twin = alphabet[alphabet.indexOf(last) ^ 1]!;
  expect(Buffer.from(a.sig.slice(0, 85) + twin + "==", "base64").equals(Buffer.from(a.sig, "base64"))).toBe(true);
  expect(approvalProblems({ ...a, sig: a.sig.slice(0, 85) + twin + "==" }, call(), approvers())).toEqual(["bad signature"]);
  // Unknown fields and a wrong type.
  expect(approvalProblems({ ...a, note: "x" }, call(), approvers())).toContain("unknown field note");
  expect(approvalProblems({ ...a, type: "stet-approve" }, call(), approvers())).toContain("not a stet-approval v1");
  expect(approvalProblems({ ...a, nonce: "abc" }, call(), approvers())).toContain("nonce must be 32 hex characters");
});

test("approvers: a malformed list is an error, in the mandate and in the certificate", () => {
  expect(parseApprovers(undefined)).toBeUndefined();
  expect(() => parseApprovers("person:x")).toThrow("list");
  expect(() => parseApprovers([{ id: "jane@acme.com", key: jane.publicPem }])).toThrow("person:");
  expect(() => parseApprovers([{ id: JANE, key: "not a key" }])).toThrow("not a valid public key");
  expect(() => parseApprovers([{ id: JANE, key: jane.publicPem, role: "cfo" }])).toThrow("unknown field role");
  const { publicKey } = require("node:crypto").generateKeyPairSync("ec", { namedCurve: "P-256" });
  expect(() => parseApprovers([{ id: JANE, key: publicKey.export({ type: "spki", format: "pem" }) }])).toThrow("Ed25519");
  writeFileSync(join(tmp, "bad.json"), JSON.stringify({ ...mandateDoc(), approvers: [{ id: JANE }] }));
  expect(() => buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "bad.json") })).toThrow("approvers");
});

// ---------- record ----------

const rec = (over: Partial<Parameters<typeof recordAction>[1]> = {}) =>
  recordAction(tmp, { agent: AGENT, action: "issue_refund", amount: "150.00", currency: "USD", args: ARGS, outcome: "ok", decision: "ask", mandateFile: join(tmp, "mandate.json"), ...over });

test("record: a matching approval is embedded, approved_by is the approver", () => {
  const a = approve();
  const r = rec({ approval: a });
  expect(r.approval).toEqual(a);
  expect(r.approved_by).toBe(JANE);
  expect(verifyLines(readReceipts(tmp).map((x) => x.line), readFileSync(join(tmp, ".stet", "keys", "public.pem"), "utf8")).ok).toBe(true);
});

test("record: a mismatch, a reused nonce, a wrong decision or no key list writes nothing", () => {
  const a = approve();
  expect(() => rec({ approval: a, amount: "200.00" })).toThrow("does not cover this call");
  expect(() => rec({ approval: a, args: '{"order":"A-2"}' })).toThrow("args_sha256");
  expect(() => rec({ approval: a, decision: "allow" })).toThrow("--decision ask");
  expect(() => rec({ approval: a, approvedBy: "person:bob@acme.com" })).toThrow("is not the approver");
  expect(() => rec({ approval: approve({ ttl: "1s" }, janeKey(), new Date(Date.now() - 10_000)) })).toThrow("expired");
  expect(() => rec({ approval: a, mandateFile: join(tmp, "mandate-old.json") })).toThrow("no .stet/people.yml");
  expect(readReceipts(tmp)).toHaveLength(0);
  rec({ approval: a });
  expect(() => rec({ approval: a })).toThrow("used already");
  expect(readReceipts(tmp)).toHaveLength(1);
});

test("record: without approvers in the mandate, .stet/people.yml lists the keys", () => {
  const { addPerson } = require("../src/people");
  process.env.STET_STATE_DIR = join(tmp, "state");
  mkdirSync(join(tmp, ".stet"), { recursive: true });
  addPerson(tmp, JANE, jane.publicPem);
  expect(rec({ approval: approve(), mandateFile: join(tmp, "mandate-old.json") }).approved_by).toBe(JANE);
  expect(() => rec({ approval: approve({}, privateKeyFromPem(other.privatePem)), mandateFile: join(tmp, "mandate-old.json") })).toThrow("not listed");
});

// ---------- verify ----------

function cert(mandateFile = "mandate.json"): AgentCert {
  const req = buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, mandateFile) });
  return selfDeclare(tmp, req, { issued: "2026-12-01T00:00:00Z" });
}
const problems = (c: AgentCert) => {
  const r = checkReceipts(c, readReceipts(tmp).map((x) => x.line));
  return { byId: (id: string) => r.problems.filter((p) => p.id === id).map((p) => p.problem).sort(), all: r.problems, warnings: r.warnings ?? [] };
};
/** Write a receipt as a buggy or hostile hook would: no checks at record time. */
const raw = (x: Partial<Receipt>) => writeReceipt(tmp, { kind: "act", agent: AGENT, tool: "issue_refund", facts: [], action: "issue_refund", amount: "150.00", currency: "USD", args_sha256: sha(ARGS), outcome: "ok", decision: "ask", ...x }).id;

test("verify: the certificate carries approvers; a valid approval passes, a typed name does not", () => {
  const c = cert();
  expect(c.mandate.summary?.approvers).toEqual(approvers());
  const ok = rec({ approval: approve() }).id;
  const name = raw({ approved_by: JANE });
  const none = raw({});
  const p = problems(c);
  expect(p.byId(ok)).toEqual([]);
  expect(p.byId(name)).toEqual(["unapproved"]);
  expect(p.byId(none)).toEqual(["unapproved"]);
});

test("verify: approval_bad for each kind of bad approval, approval_reused for a nonce used twice", () => {
  const c = cert();
  const a = approve();
  const ids = {
    first: raw({ approval: a, approved_by: JANE }),
    reused: raw({ approval: a, approved_by: JANE }),
    other_key: raw({ approval: approve({}, privateKeyFromPem(other.privatePem)), approved_by: JANE }),
    unlisted: raw({ approval: approve({ by: "person:bob@acme.com" }), approved_by: "person:bob@acme.com" }),
    mismatch: raw({ approval: approve(), approved_by: JANE, amount: "200.00" }),
    tampered: raw({ approval: { ...approve(), amount: "200.00" }, approved_by: JANE, amount: "200.00" }),
    expired: raw({ approval: approve({ ttl: "1s" }, janeKey(), new Date(Date.now() - 60_000)), approved_by: JANE }),
    name_differs: raw({ approval: approve(), approved_by: "person:bob@acme.com" }),
    on_allow: raw({ approval: approve(), approved_by: JANE, decision: "allow", amount: "50.00", args_sha256: sha(ARGS) }),
  };
  const p = problems(c);
  expect(p.byId(ids.first)).toEqual([]);
  expect(p.byId(ids.reused)).toEqual(["approval_reused", "unapproved"]);
  for (const k of ["other_key", "unlisted", "mismatch", "tampered", "expired", "name_differs"] as const) expect(p.byId(ids[k])).toEqual(["approval_bad", "unapproved"]);
  expect(p.byId(ids.on_allow)).toContain("approval_bad");
  expect(p.all.find((x) => x.id === ids.tampered)?.detail).toContain("bad signature");
  // Blocked calls did not run, but a bad approval on them is still reported.
  const blocked = raw({ approval: { ...a, nonce: "0".repeat(32) }, approved_by: JANE, outcome: "blocked" });
  expect(problems(c).byId(blocked)).toEqual(["approval_bad"]);
});

test("verify: without approvers in the mandate the old rule holds, with an approval_unsigned warning", () => {
  const c = cert("mandate-old.json");
  expect(c.mandate.summary?.approvers).toBeUndefined();
  const name = raw({ approved_by: JANE });
  const signed = raw({ approval: approve(), approved_by: JANE });
  const none = raw({});
  const p = problems(c);
  expect(p.byId(name)).toEqual([]);
  expect(p.byId(signed)).toEqual([]);
  expect(p.byId(none)).toEqual(["unapproved"]);
  expect(p.warnings.join("\n")).toContain("approval_unsigned: 1 receipt with decision ask names an approver without a signed approval");
  expect(p.warnings.join("\n")).toContain("approval_unsigned: 1 signed approval was not checked");
  // The fields are still checked, and so is a reused nonce.
  const a = approve();
  raw({ approval: a, approved_by: JANE });
  const again = raw({ approval: a, approved_by: JANE });
  const bad = raw({ approval: approve(), approved_by: JANE, amount: "99.00" });
  const q = problems(c);
  expect(q.byId(again)).toEqual(["approval_reused"]);
  expect(q.byId(bad)).toEqual(["approval_bad"]);
});

test("verify: a certificate with malformed approvers is bad_format", () => {
  const { verifyCert } = require("../src/agentcert");
  const c = cert();
  const bad = { ...c, mandate: { ...c.mandate, summary: { ...c.mandate.summary!, approvers: [{ id: JANE, key: "x" }] } } };
  expect(verifyCert(bad, { roots: [] }).reasons).toContain("bad_format");
});

test("vector: an act receipt with a signed approval (test/vectors/receipts/approval)", () => {
  const lines = readFileSync(join(VEC, "act-approval.jsonl"), "utf8").split("\n").filter(Boolean);
  expect(verifyLines(lines, readFileSync(join(VEC, "public.pem"), "utf8"))).toMatchObject({ ok: true, count: 1 });
  const r = JSON.parse(lines[0]!) as Receipt;
  const approval = JSON.parse(readFileSync(join(VEC, "approval.json"), "utf8"));
  expect(r.approval).toEqual(approval);
  const mandate = JSON.parse(readFileSync(join(VEC, "mandate.json"), "utf8"));
  expect(mandate.approvers[0].key).toBe(readFileSync(join(VEC, "approver.pub.pem"), "utf8"));
  expect(actProblemsAll({ actions: mandate.actions, limits: mandate.limits, human_approval_over: mandate.human_approval_over, approvers: mandate.approvers }, [r])).toEqual([]);
  // One changed field in the embedded approval breaks both signatures.
  const tampered = lines[0]!.replace('"approver":"person:anna@acme.example"', '"approver":"person:eve@acme.example"');
  expect(verifyLines([tampered], readFileSync(join(VEC, "public.pem"), "utf8")).ok).toBe(false);
  expect(approvalProblems(JSON.parse(tampered).approval, { agent: r.agent, action: r.action!, amount: r.amount, currency: r.currency, args_sha256: r.args_sha256, at: r.ts }, mandate.approvers).length).toBeGreaterThan(0);
});

// ---------- kill switch ----------

test("stop: the STOP file and STET_STOP stop; resume removes the file", () => {
  expect(stopped(tmp, undefined)).toBeUndefined();
  stopAgent(tmp, "incident 42");
  expect(stopped(tmp, undefined)).toContain("incident 42");
  writeFileSync(join(tmp, ".stet", "agent", "STOP"), "not json");
  expect(stopped(tmp, undefined)).toContain("stopped by the operator"); // unreadable still stops
  expect(resumeAgent(tmp).was_stopped).toBe(true);
  expect(stopped(tmp, undefined)).toBeUndefined();
  expect(stopped(tmp, "1")).toContain("STET_STOP");
  expect(stopped(tmp, "0")).toBeUndefined();
  expect(resumeAgent(tmp).was_stopped).toBe(false);
});

/** An issuer state, a registry folder, and an operator folder whose key the certificate names. */
function registrySetup() {
  const state = join(tmp, "state");
  const reg = join(tmp, "registry");
  const op = join(tmp, "op");
  mkdirSync(op);
  const root = generateEd25519();
  const issuing = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validUntil: "2027-12-31" });
  const req = buildRequest(op, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
  const c = issueIntoState(state, req, { level: "verified", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), registry: "https://registry.test" });
  buildRegistry(state, reg, { url: "https://registry.test" });
  const certFile = join(op, "cert.json");
  writeFileSync(certFile, JSON.stringify(c));
  const roots = { roots: [root.publicPem], source: "override" as const };
  const revoke = () => {
    revokeCert(state, privateKeyFromPem(issuing.privatePem), c.serial, "key_compromise");
    buildRegistry(state, reg, { url: "https://registry.test" });
  };
  return { state, reg, op, cert: c, certFile, roots, revoke, root };
}

test("cert status: valid, cached, revoked after the cache ends, and fail closed when the registry is gone", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots, };
  const first = await certStatus(s.op, s.certFile, o);
  expect(first).toMatchObject({ ok: true, source: "registry", serial: s.cert.serial, level: "verified" });
  expect(existsSync(statusCachePath(s.op))).toBe(true);
  expect(readFileSync(join(s.op, ".stet", ".gitignore"), "utf8")).toContain("cache/");
  expect(await certStatus(s.op, s.certFile, o)).toMatchObject({ ok: true, source: "cache" });
  s.revoke();
  // Inside --status-max-age the cache still answers: the window is the max age.
  expect((await certStatus(s.op, s.certFile, o)).ok).toBe(true);
  const now = await certStatus(s.op, s.certFile, { ...o, maxAge: 0 });
  expect(now).toMatchObject({ ok: false, reasons: ["revoked"] });
  // The registry cannot be read and the cache is too old: deny.
  rmSync(s.reg, { recursive: true });
  const gone = await certStatus(s.op, s.certFile, { ...o, maxAge: 0 });
  expect(gone.ok).toBe(false);
  expect(gone.why).toContain("status unknown");
  // Offline: the cache only, and only while it is fresh.
  expect((await certStatus(s.op, s.certFile, { ...o, offline: true, maxAge: 3600 })).reasons).toContain("revoked");
  expect((await certStatus(s.op, s.certFile, { ...o, offline: true, maxAge: 300, now: new Date(Date.now() + 301_000) })).why).toContain("more than --status-max-age");
  rmSync(statusCachePath(s.op));
  expect((await certStatus(s.op, s.certFile, { ...o, offline: true })).why).toContain("no cached status");
});

test("cert status: the cache cannot unrevoke (edited list, old registry served again)", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots, maxAge: 0 };
  const old = join(tmp, "registry-before");
  cpSync(s.reg, old, { recursive: true });
  s.revoke();
  expect((await certStatus(s.op, s.certFile, o)).reasons).toContain("revoked");
  // 1. Edit the cached list: drop the entry. Its signature breaks, so the status is not valid.
  const cachePath = statusCachePath(s.op);
  const cache = JSON.parse(readFileSync(cachePath, "utf8"));
  cache.revoked.entries = [];
  cache.log = cache.log.slice(0, -1);
  cache.fetched_at = new Date().toISOString();
  writeFileSync(cachePath, JSON.stringify(cache));
  const edited = await certStatus(s.op, s.certFile, { ...o, maxAge: 300 });
  expect(edited.ok).toBe(false);
  expect(edited.reasons).toContain("bad_revocation_list");
  // 2. The registry serves the files from before the revocation. The newer signed list and log seen before stay.
  rmSync(cachePath);
  expect((await certStatus(s.op, s.certFile, o)).reasons).toContain("revoked");
  rmSync(s.reg, { recursive: true });
  cpSync(old, s.reg, { recursive: true });
  const rolled = await certStatus(s.op, s.certFile, o);
  expect(rolled.ok).toBe(false);
  expect(rolled.reasons).toContain("revoked");
});

test("cert status: expired, untrusted root, someone else's certificate, by serial and agent id", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots, };
  expect((await certStatus(s.op, s.certFile, { ...o, on: "2030-01-01" })).reasons).toContain("expired");
  expect((await certStatus(s.op, s.certFile, { ...o, on: "2026-01-01" })).reasons).toContain("not_yet_valid");
  rmSync(statusCachePath(s.op), { force: true });
  expect((await certStatus(s.op, s.certFile, { ...o, roots: { roots: [generateEd25519().publicPem], source: "override" } })).reasons).toContain("untrusted_issuer");
  const stranger = join(tmp, "stranger");
  mkdirSync(stranger);
  Bun.spawnSync(["bun", CLI, "init", "--root", stranger]);
  expect((await certStatus(stranger, s.certFile, o)).why).toContain("another receipt key");
  expect(await certStatus(s.op, s.cert.serial, o)).toMatchObject({ ok: true, serial: s.cert.serial });
  expect(await certStatus(s.op, AGENT, { ...o, maxAge: 0 })).toMatchObject({ ok: true, serial: s.cert.serial });
  expect((await certStatus(s.op, "sac_2026_999999", { ...o, maxAge: 0 })).why).toContain("not in the registry");
  expect((await certStatus(s.op, "nope", o)).why).toContain("no such file");
  // A tampered certificate file: bad signature.
  writeFileSync(join(s.op, "bad.json"), JSON.stringify({ ...s.cert, expires: "2030-01-01" }));
  expect((await certStatus(s.op, join(s.op, "bad.json"), o)).reasons).toContain("bad_signature");
});

test("cert status: a self-declared certificate is checked for signature, dates and key, with no registry", async () => {
  const c = cert();
  writeFileSync(join(tmp, "self.json"), JSON.stringify(c));
  expect(await certStatus(tmp, join(tmp, "self.json"), { offline: true, on: "2026-12-10" })).toMatchObject({ ok: true, level: "self_declared", source: "self_declared" });
  expect((await certStatus(tmp, join(tmp, "self.json"), { offline: true, on: "2027-12-10" })).reasons).toContain("expired");
  writeFileSync(join(tmp, "self-bad.json"), JSON.stringify({ ...c, expires: "2030-01-01" }));
  expect((await certStatus(tmp, join(tmp, "self-bad.json"), { offline: true, on: "2026-12-10" })).reasons).toContain("bad_signature");
});

// ---------- CLI ----------

const cli = (args: string[], env: Record<string, string> = {}, cwd = tmp) => {
  const p = Bun.spawnSync(["bun", CLI, ...args, "--json"], { cwd, env: { ...process.env, ...env } });
  const text = p.stdout.toString();
  let json: any;
  try {
    json = JSON.parse(text);
  } catch {}
  return { code: p.exitCode, json, text, err: p.stderr.toString() };
};

test("CLI: act approve, record --approval, reuse and mismatch fail with exit 2", () => {
  cli(["init"]);
  const key = join(tmp, "jane.pem");
  writeFileSync(key, jane.privatePem);
  writeFileSync(join(tmp, "args.json"), ARGS);
  const ask = cli(["act", "check", "--action", "issue_refund", "--amount", "150.00", "--currency", "USD", "--mandate", "mandate.json"]);
  expect(ask.code).toBe(4);
  const base = ["--agent", AGENT, "--action", "issue_refund", "--amount", "150.00", "--currency", "USD", "--args-file", "args.json"];
  const ap = cli(["act", "approve", ...base, "--by", JANE, "--key", key, "--ttl", "5m", "--mandate", "mandate.json", "--out", "ap.json"]);
  expect(ap.code).toBe(0);
  expect(ap.json).toMatchObject({ ok: true, approver: JANE });
  const stdoutOnly = cli(["act", "approve", ...base, "--by", JANE, "--key", key]);
  expect(stdoutOnly.json).toMatchObject({ type: "stet-approval", approver: JANE });
  // A key that is not listed, or a person who is not listed, is refused before signing.
  writeFileSync(join(tmp, "other.pem"), other.privatePem);
  expect(cli(["act", "approve", ...base, "--by", JANE, "--key", join(tmp, "other.pem"), "--mandate", "mandate.json"]).code).toBe(2);
  expect(cli(["act", "approve", ...base, "--by", "person:bob@acme.com", "--key", key, "--mandate", "mandate.json"]).code).toBe(2);
  expect(cli(["act", "approve", ...base, "--by", JANE, "--key", key, "--ttl", "2d"]).code).toBe(2);
  const record = ["act", "record", ...base, "--decision", "ask", "--mandate", "mandate.json", "--approval", "ap.json"];
  const ok = cli(record);
  expect(ok.code).toBe(0);
  expect(ok.json).toMatchObject({ ok: true, approved_by: JANE });
  const again = cli(record);
  expect(again.code).toBe(2);
  expect(again.json.error.message).toContain("used already");
  const other2 = cli(["act", "approve", ...base, "--by", JANE, "--key", key, "--out", "ap2.json"]);
  expect(other2.code).toBe(0);
  // act check --approval: a valid approval turns the ask into exit 0 before the call runs; the decision stays ask.
  const pre = ["act", "check", "--action", "issue_refund", "--amount", "150.00", "--currency", "USD", "--mandate", "mandate.json", "--agent", AGENT, "--args-file", "args.json"];
  const good = cli([...pre, "--approval", "ap2.json"]);
  expect(good.code).toBe(0);
  expect(good.json).toMatchObject({ decision: "ask", approval: { approved_by: JANE } });
  const used = cli([...pre, "--approval", "ap.json"]);
  expect(used.code).toBe(4);
  expect(used.json.approval.problems.join()).toContain("used already");
  const otherArgs = cli([...pre.slice(0, -1), "mandate.json", "--approval", "ap2.json"]); // args file = the mandate: other arguments
  expect(otherArgs.code).toBe(4);
  expect(otherArgs.json.approval.problems.join()).toContain("args_sha256");
  const wrong = cli(["act", "record", ...base.map((x) => (x === "150.00" ? "151.00" : x)), "--decision", "ask", "--mandate", "mandate.json", "--approval", "ap2.json"]);
  expect(wrong.code).toBe(2);
  expect(wrong.json.error.message).toContain("amount");
  expect(readReceipts(tmp)).toHaveLength(1);
  expect(cli(["act", "record", ...base, "--decision", "ask", "--approval"]).code).toBe(2); // --approval needs a value
});

test("CLI: act stop and STET_STOP deny with exit 3, also in observe mode; act resume undoes it", () => {
  cli(["init"]);
  const check = ["act", "check", "--action", "answer", "--mandate", "mandate.json"];
  expect(cli(check).code).toBe(0);
  expect(cli(["act", "stop", "--reason", "incident"]).json).toMatchObject({ ok: true, stopped: true });
  const s = cli([...check, "--observe"]);
  expect(s.code).toBe(3);
  expect(s.json).toMatchObject({ decision: "deny", kill_switch: true });
  expect(s.json.why).toContain("incident");
  expect(cli(["act", "resume"]).json).toMatchObject({ was_stopped: true });
  expect(cli(check).code).toBe(0);
  expect(cli(check, { STET_STOP: "1" }).code).toBe(3);
  // Recording still works while stopped: the blocked call needs its receipt.
  cli(["act", "stop"]);
  expect(cli(["act", "record", "--action", "answer", "--agent", AGENT, "--decision", "deny", "--outcome", "blocked"]).code).toBe(0);
});

test("CLI: act check --cert denies a revoked certificate (also with --observe), STET_CERT works too", () => {
  const s = registrySetup();
  writeFileSync(join(s.op, "mandate.json"), JSON.stringify(mandateDoc()));
  const env = { STET_TEST: "1", STET_TRUST_ROOTS: join(tmp, "root.pem") };
  writeFileSync(join(tmp, "root.pem"), s.root.publicPem);
  const check = ["act", "check", "--action", "answer", "--mandate", "mandate.json", "--registry", s.reg];
  const ok = cli([...check, "--cert", s.certFile], env, s.op);
  expect(ok.code).toBe(0);
  expect(ok.json.cert).toMatchObject({ ok: true, serial: s.cert.serial });
  expect(cli(check, { ...env, STET_CERT: s.certFile }, s.op).json.cert).toMatchObject({ ok: true, source: "cache" });
  s.revoke();
  const denied = cli([...check, "--cert", s.certFile, "--status-max-age", "0", "--observe"], env, s.op);
  expect(denied.code).toBe(3);
  expect(denied.json).toMatchObject({ decision: "deny", kill_switch: true });
  expect(denied.json.cert.reasons).toContain("revoked");
  expect(cli([...check, "--cert", s.certFile, "--status-max-age", "soon"], env, s.op).code).toBe(2);
  expect(cli([...check, "--cert", s.certFile, "--offline", "--status-max-age", "0"], env, s.op).code).toBe(3);
});

test("cert status: with --receipts, a changed build denies; past mandate problems only warn", async () => {
  const { sealWith } = require("../src/keys");
  const { folderPrivateKey } = require("../src/receipts");
  const { sig: _s, ...body } = cert();
  const withBuild = sealWith(folderPrivateKey(tmp), { ...body, agent: { ...body.agent, build: { sha256: "a".repeat(64), material_sha256: "b".repeat(64), prompts_sha256: "c".repeat(64), proof: "declared" } } });
  writeFileSync(join(tmp, "self.json"), JSON.stringify(withBuild));
  const o = { offline: true, on: "2026-12-10", receiptsFile: join(tmp, "r.jsonl") };
  const dump = () => writeFileSync(join(tmp, "r.jsonl"), readReceipts(tmp).map((x) => x.line).join("\n") + "\n");
  raw({ approved_by: JANE, build_sha256: "a".repeat(64), build_material_sha256: "b".repeat(64), build_prompts_sha256: "c".repeat(64) }); // unapproved: a past problem
  dump();
  const past = await certStatus(tmp, join(tmp, "self.json"), o);
  expect(past.ok).toBe(true);
  expect(past.warnings.join()).toContain("bad_receipts");
  writeReceipt(tmp, { kind: "read", agent: AGENT, tool: "get", facts: [], build_error: "BAD_MANIFEST" });
  dump();
  const changed = await certStatus(tmp, join(tmp, "self.json"), o);
  expect(changed.ok).toBe(false);
  expect(changed.reasons).toContain("build_changed");
  expect((await certStatus(tmp, join(tmp, "self.json"), { ...o, receiptsFile: undefined })).ok).toBe(true);
});

test("record: a malformed approvers list in the mandate is an error, never a fallback to people.yml", () => {
  writeFileSync(join(tmp, "bad.json"), JSON.stringify({ ...mandateDoc(), approvers: [{ id: JANE, key: "x" }] }));
  expect(() => rec({ approval: approve(), mandateFile: join(tmp, "bad.json") })).toThrow("approvers[0]");
});
