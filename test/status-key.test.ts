// Status key (since 0.20, plan-status-key.md): it may re-sign the revocation list, nothing else. The list carries the
// log head, so a fresh list cannot be served with an older log.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { issueIntoState, rememberMandate, verifyCert, type AgentCert, type AgentRequest } from "./helpers/agentcert";
import { appendLog, delegate, logHeadOf, logHeadProblem, readLogLines, refreshRevocations, revokeCert, revokeKey, signRevocations, statePaths, verifyLog, verifyRevocations, type IssuerDoc, type RevocationList } from "../src/issuer";
import { generateEd25519, privateKeyFromPem, sealWith } from "../src/keys";

const VEC = join(import.meta.dir, "vectors", "agent-cert");
rememberMandate(join(VEC, "mandate.json"));
const req = () => JSON.parse(readFileSync(join(VEC, "request.json"), "utf8")) as AgentRequest;
const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));

let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-status-"));
  process.env.STET_TODAY = "2026-12-01";
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

function setup() {
  const state = join(tmp, "state");
  const root = generateEd25519();
  const issuing = generateEd25519();
  const status = generateEd25519();
  const rootKey = privateKeyFromPem(root.privatePem);
  delegate(state, rootKey, { publicPem: issuing.publicPem, role: "issuing", keyId: "issuing-1", validFrom: "2026-01-01", validUntil: "2027-12-31", ts: "2026-11-01T00:00:00.000Z" });
  delegate(state, rootKey, { publicPem: status.publicPem, role: "status", keyId: "status-1", validFrom: "2026-01-01", validUntil: "2027-12-31", ts: "2026-11-01T00:00:01.000Z" });
  const ip = privateKeyFromPem(issuing.privatePem);
  const sp = privateKeyFromPem(status.privatePem);
  const cert = issueIntoState(state, req(), { level: "verified", checks: CHECKS, priv: ip, issued: "2026-12-01T12:00:00.000Z" });
  const issuer = () => JSON.parse(readFileSync(statePaths(state).issuer, "utf8")) as IssuerDoc;
  const log = () => readLogLines(state);
  return { state, root, rootKey, ip, sp, status, cert, issuer, log };
}

test("a status key re-signs the revocation list; it verifies, with the log head", () => {
  const s = setup();
  revokeCert(s.state, s.ip, s.cert.serial, "operator_request", "2026-12-02T08:00:00.000Z");
  const list = refreshRevocations(s.state, s.sp, "2026-12-03T00:00:00.000Z", 48);
  expect(list.key_id).toBe("status-1");
  expect(list.entries.map((e) => e.serial)).toEqual([s.cert.serial]);
  expect(list.log_head?.count).toBe(s.log().length);
  expect(verifyRevocations(list, s.issuer(), [s.issuer().root]).ok).toBe(true);
  expect(logHeadProblem(list, s.log())).toBeUndefined();
  const r = verifyCert(s.cert, { roots: [s.issuer().root], issuer: s.issuer(), revoked: list, log: s.log(), on: "2026-12-03" });
  expect(r.reasons).toContain("revoked");
  expect(r.reasons).not.toContain("bad_revocation_list");
});

test("a status key cannot issue, renew, revoke or write a log line", () => {
  const s = setup();
  expect(() => issueIntoState(s.state, req(), { level: "verified", checks: CHECKS, priv: s.sp })).toThrow("has role status");
  expect(() => revokeCert(s.state, s.sp, s.cert.serial, "operator_request")).toThrow("has role status");
  // A log line signed by the status key does not verify.
  appendLog(s.state, s.sp, "status-1", { event: "revoke", serial: s.cert.serial, reason: "operator_request" });
  const l = verifyLog(s.log(), s.issuer(), [s.issuer().root]);
  expect(l.ok).toBe(false);
  expect(l.problems.at(-1)?.problem).toContain("has role status");
});

test("a certificate signed by a status key is not trusted", () => {
  const s = setup();
  const { sig: _s, ...body } = JSON.parse(JSON.stringify(s.cert)) as AgentCert & { sig: string };
  body.issuer.key_id = "status-1";
  const forged = sealWith(s.sp, body) as AgentCert;
  const r = verifyCert(forged, { roots: [s.issuer().root], issuer: s.issuer(), on: "2026-12-03" });
  expect(r.valid).toBe(false);
  expect(r.reasons).toContain("untrusted_issuer");
});

test("a fresh list with an older log is bad_revocation_list; a list without log_head still verifies", () => {
  const s = setup();
  const before = s.log();
  revokeCert(s.state, s.ip, s.cert.serial, "operator_request", "2026-12-02T08:00:00.000Z");
  const list = refreshRevocations(s.state, s.sp, "2026-12-03T00:00:00.000Z", 48);
  // The registry serves the new list but the log from before the revoke line.
  expect(logHeadProblem(list, before)).toContain("older than the list");
  const changed = [...s.log()];
  changed[changed.length - 1] = changed.at(-1)!.replace("operator_request", "x");
  expect(logHeadProblem(list, changed)).toContain("is not the one");
  const r = verifyCert(s.cert, { roots: [s.issuer().root], issuer: s.issuer(), revoked: { ...list, entries: [] } as RevocationList, log: before, on: "2026-12-03" });
  expect(r.reasons).toContain("bad_revocation_list");
  // A list from before 0.20 (no log_head) is checked as before.
  const { log_head: _h, sig: _sig, ...noHead } = list;
  const old = sealWith(s.sp, noHead) as RevocationList;
  expect(logHeadProblem(old, before)).toBeUndefined();
});

test("refresh refuses when the log revokes a serial the list lacks, and the same key cannot get two roles", () => {
  const s = setup();
  revokeCert(s.state, s.ip, s.cert.serial, "operator_request", "2026-12-02T08:00:00.000Z");
  // Someone replaced the state's list with an older one that lacks the revocation.
  const p = statePaths(s.state).revoked;
  const list = JSON.parse(readFileSync(p, "utf8")) as RevocationList;
  const { sig: _x, ...b } = { ...list, entries: [] };
  require("node:fs").writeFileSync(p, JSON.stringify(sealWith(s.ip, b)));
  expect(() => refreshRevocations(s.state, s.sp)).toThrow("does not");
  expect(() => delegate(s.state, s.rootKey, { publicPem: s.status.publicPem, role: "issuing", keyId: "issuing-2", validUntil: "2027-12-31" })).toThrow("delegated already");
});

test("S-001: retiring the issuing key does not stop the refresh; a compromised list signer does", () => {
  const s = setup();
  revokeCert(s.state, s.ip, s.cert.serial, "operator_request", "2026-12-02T08:00:00.000Z");
  revokeKey(s.state, s.rootKey, "issuing-1", "retired");
  expect(refreshRevocations(s.state, s.sp, "2026-12-03T00:00:00.000Z", 48).entries.length).toBe(1);
  // The list is now signed by status-1. Revoke status-1 as compromised: a new status key must not vouch for its list.
  const status2 = generateEd25519();
  delegate(s.state, s.rootKey, { publicPem: status2.publicPem, role: "status", keyId: "status-2", validFrom: "2026-01-01", validUntil: "2027-12-31" });
  revokeKey(s.state, s.rootKey, "status-1", "key_compromise");
  expect(() => refreshRevocations(s.state, privateKeyFromPem(status2.privatePem))).toThrow("not signed by a delegated key");
});

test("S-002: a log_head mismatch does not hide a revocation the list shows", () => {
  const s = setup();
  const before = s.log();
  revokeCert(s.state, s.ip, s.cert.serial, "operator_request", "2026-12-02T08:00:00.000Z");
  const list = refreshRevocations(s.state, s.sp, "2026-12-03T00:00:00.000Z", 48);
  const r = verifyCert(s.cert, { roots: [s.issuer().root], issuer: s.issuer(), revoked: list, log: before, on: "2026-12-03" });
  expect(r.reasons).toContain("revoked");
  expect(r.reasons).toContain("bad_revocation_list");
});

test("S-005: a crash after the log line: revoke again only re-signs the list, no second log line", () => {
  const s = setup();
  appendLog(s.state, s.ip, "issuing-1", { event: "revoke", serial: s.cert.serial, reason: "mandate_breach" }, "2026-12-02T08:00:00.000Z");
  const n = s.log().length;
  expect(() => refreshRevocations(s.state, s.sp)).toThrow("run stet issuer revoke");
  const list = revokeCert(s.state, s.ip, s.cert.serial, "operator_request");
  expect(s.log().length).toBe(n);
  expect(list.entries[0]).toMatchObject({ serial: s.cert.serial, reason: "mandate_breach", revoked_at: "2026-12-02T08:00:00.000Z" });
});

test("S-006: refresh refuses a list in the state that no delegated key signed", () => {
  const s = setup();
  revokeCert(s.state, s.ip, s.cert.serial, "operator_request", "2026-12-02T08:00:00.000Z");
  const p = statePaths(s.state).revoked;
  const list = JSON.parse(readFileSync(p, "utf8")) as RevocationList;
  list.entries.push({ serial: "sac_2026_000999", reason: "operator_request", revoked_at: "2026-12-02T09:00:00.000Z" });
  writeFileSync(p, JSON.stringify(list));
  expect(() => refreshRevocations(s.state, s.sp)).toThrow("not signed by a delegated key");
});

// Review R-002 (0.20 pre-release): the issuer's revoke must not sign whatever list or log the status server synced.
test("an edited list is refused, rebuilt only with --rebuild-from-log; a log cut back behind the last list is refused", () => {
  const s = setup();
  const second = issueIntoState(s.state, req(), { level: "verified", checks: CHECKS, priv: s.ip, issued: "2026-12-01T13:00:00.000Z" });
  const third = issueIntoState(s.state, req(), { level: "verified", checks: CHECKS, priv: s.ip, issued: "2026-12-01T14:00:00.000Z" });
  revokeCert(s.state, s.ip, s.cert.serial, "operator_request", "2026-12-02T08:00:00.000Z");
  const p = statePaths(s.state);
  const good = readFileSync(p.revoked, "utf8");
  const goodLog = readFileSync(p.log, "utf8");
  // An edited list (entry dropped by hand): its signature breaks. The status server refuses to re-sign it; the
  // issuer's revoke rebuilds the entries from the log (review P-001), so the dropped entry comes back.
  writeFileSync(p.revoked, JSON.stringify({ ...JSON.parse(good), entries: [] }));
  expect(() => refreshRevocations(s.state, s.sp)).toThrow(/not signed by a delegated key/);
  // Review N-001: without --rebuild-from-log the issuer refuses too; with it, the entries come back from the log.
  expect(() => revokeCert(s.state, s.ip, third.serial, "operator_request")).toThrow(/rebuild-from-log/);
  expect(revokeCert(s.state, s.ip, third.serial, "operator_request", undefined, undefined, { rebuildFromLog: true }).entries.map((e) => e.serial).sort()).toEqual([s.cert.serial, third.serial].sort());
  // A log with the last line cut off: the chain still holds, but the list's log_head does not match.
  const good2 = readFileSync(p.revoked, "utf8");
  const goodLog2 = readFileSync(p.log, "utf8");
  writeFileSync(p.log, goodLog2.split("\n").filter(Boolean).slice(0, -1).join("\n") + "\n");
  expect(() => revokeCert(s.state, s.ip, second.serial, "operator_request")).toThrow(/does not match the last revocation list/);
  expect(() => refreshRevocations(s.state, s.sp)).toThrow(/does not match the last revocation list/);
  // With the real log back, revoke works.
  writeFileSync(p.log, goodLog2);
  writeFileSync(p.revoked, good2);
  expect(revokeCert(s.state, s.ip, second.serial, "operator_request").entries.map((e) => e.serial).sort()).toEqual([s.cert.serial, second.serial, third.serial].sort());
  void goodLog;
});

test("revoke puts back a log-revoked entry that a status-signed list left out", () => {
  const s = setup();
  const second = issueIntoState(s.state, req(), { level: "verified", checks: CHECKS, priv: s.ip, issued: "2026-12-01T13:00:00.000Z" });
  revokeCert(s.state, s.ip, s.cert.serial, "operator_request", "2026-12-02T08:00:00.000Z");
  // A stolen status key signs a list without the entry, for the real log.
  const dropped = signRevocations(s.sp, "status-1", [], "2026-12-02T09:00:00.000Z", 48, logHeadOf(s.log()));
  writeFileSync(statePaths(s.state).revoked, JSON.stringify(dropped));
  const list = revokeCert(s.state, s.ip, second.serial, "operator_request", "2026-12-02T10:00:00.000Z");
  expect(list.entries.map((e) => e.serial).sort()).toEqual([s.cert.serial, second.serial].sort());
  expect(list.entries.find((e) => e.serial === s.cert.serial)?.revoked_at).toBe("2026-12-02T08:00:00.000Z");
});

// Review R-004: a status key always writes log_head; a status-signed list without it is refused.
test("a list signed by a status key without log_head does not verify; an issuing-key list without it still does", () => {
  const s = setup();
  const noHead = signRevocations(s.sp, "status-1", [], "2026-12-02T09:00:00.000Z", 48);
  expect(verifyRevocations(noHead, s.issuer(), [s.issuer().root])).toEqual({ ok: false, why: "the revocation list is signed by status key status-1 but has no log_head" });
  const issuingNoHead = signRevocations(s.ip, "issuing-1", [], "2026-12-02T09:00:00.000Z", 48);
  expect(verifyRevocations(issuingNoHead, s.issuer(), [s.issuer().root]).ok).toBe(true);
});

// Review P-001: after the status key is revoked as compromised, the issuer can still revoke (no dead end).
test("after a status key compromise the issuer still revokes; the list signed by that key is rebuilt from the log", () => {
  const s = setup();
  const second = issueIntoState(s.state, req(), { level: "verified", checks: CHECKS, priv: s.ip, issued: "2026-12-01T13:00:00.000Z" });
  revokeCert(s.state, s.ip, s.cert.serial, "operator_request", "2026-12-02T08:00:00.000Z");
  // The thief signs a list without the entry; then the root revokes the status key as compromised.
  writeFileSync(statePaths(s.state).revoked, JSON.stringify(signRevocations(s.sp, "status-1", [], "2026-12-02T09:00:00.000Z", 48, logHeadOf(s.log()))));
  revokeKey(s.state, s.rootKey, "status-1", "key_compromise");
  // Review M-001: refused without the flag; with it, the entries come from the log (and the thief's list).
  expect(() => revokeCert(s.state, s.ip, second.serial, "mandate_breach")).toThrow(/revoked as compromised/);
  const list = revokeCert(s.state, s.ip, second.serial, "mandate_breach", "2026-12-02T10:00:00.000Z", undefined, { rebuildFromLog: true });
  expect(list.key_id).toBe("issuing-1");
  expect(list.entries.map((e) => e.serial).sort()).toEqual([s.cert.serial, second.serial].sort());
  expect(verifyRevocations(list, s.issuer(), [s.issuer().root]).ok).toBe(true);
});

// Review P-002: only trusted revoke lines go into the list.
test("revoke leaves out log lines that are not a valid revoke by an issuing key", () => {
  const s = setup();
  const second = issueIntoState(s.state, req(), { level: "verified", checks: CHECKS, priv: s.ip, issued: "2026-12-01T13:00:00.000Z" });
  const third = issueIntoState(s.state, req(), { level: "verified", checks: CHECKS, priv: s.ip, issued: "2026-12-01T14:00:00.000Z" });
  // Chained lines: signed by the status key (left out); a serial with no certificate (kept); an unknown reason and no signature (left out).
  appendLog(s.state, s.sp, "status-1", { event: "revoke", serial: s.cert.serial, reason: "operator_request" });
  appendLog(s.state, s.ip, "issuing-1", { event: "revoke", serial: "sac_2026_999999", reason: "operator_request" });
  appendLog(s.state, s.ip, "issuing-1", { event: "revoke", serial: second.serial, reason: "because" as never });
  const p = statePaths(s.state);
  const lines = readFileSync(p.log, "utf8").split("\n").filter(Boolean);
  const last = JSON.parse(lines.at(-1)!);
  const unsigned = { ...last, seq: lines.length, prev: require("node:crypto").createHash("sha256").update(lines.at(-1)!).digest("hex"), serial: second.serial, reason: "operator_request", sig: "A".repeat(86) + "==" };
  writeFileSync(p.log, [...lines, JSON.stringify(unsigned)].join("\n") + "\n");
  const list = revokeCert(s.state, s.ip, third.serial, "operator_request");
  // The issuing-key line for a serial without a certificate file counts (review N-001: the signature is enough).
  expect(list.entries.map((e) => e.serial).sort()).toEqual(["sac_2026_999999", third.serial].sort());
});

// Review P-004: a status key does not sign a list for an empty log.
test("refresh-status with a status key refuses an empty log", () => {
  const s = setup();
  writeFileSync(statePaths(s.state).log, "");
  rmSync(statePaths(s.state).revoked, { force: true });
  expect(() => refreshRevocations(s.state, s.sp)).toThrow(/log .* is empty/);
});

// Review N-001: a cut log plus a broken list must not make the issuer sign a list without the cut revocations.
test("cut log + corrupted list: revoke refuses (no silent rebuild)", () => {
  const s = setup();
  const second = issueIntoState(s.state, req(), { level: "verified", checks: CHECKS, priv: s.ip, issued: "2026-12-01T13:00:00.000Z" });
  revokeCert(s.state, s.ip, s.cert.serial, "operator_request", "2026-12-02T08:00:00.000Z");
  const p = statePaths(s.state);
  const lines = readFileSync(p.log, "utf8").split("\n").filter(Boolean);
  writeFileSync(p.log, lines.slice(0, -1).join("\n") + "\n"); // the revoke line is gone, the chain still holds
  const list = JSON.parse(readFileSync(p.revoked, "utf8"));
  writeFileSync(p.revoked, JSON.stringify({ ...list, updated: "2026-12-02T08:00:01.000Z" })); // one changed byte
  expect(() => revokeCert(s.state, s.ip, second.serial, "operator_request")).toThrow(/no valid signature/);
});

test("a list signed by a key now revoked as compromised is refused without --rebuild-from-log (review M-001)", () => {
  const s = setup();
  revokeCert(s.state, s.ip, s.cert.serial, "operator_request", "2026-12-02T08:00:00.000Z");
  const second = issueIntoState(s.state, req(), { level: "verified", checks: CHECKS, priv: s.ip, issued: "2026-12-01T13:00:00.000Z" });
  // The thief cuts the revoke line off the log and signs an empty list whose log_head matches the cut log.
  const p = statePaths(s.state);
  const lines = readFileSync(p.log, "utf8").split("\n").filter(Boolean);
  const cut = lines.slice(0, -1);
  writeFileSync(p.log, cut.join("\n") + "\n");
  writeFileSync(p.revoked, JSON.stringify(signRevocations(s.sp, "status-1", [], "2026-12-02T09:00:00.000Z", 48, logHeadOf(cut))));
  revokeKey(s.state, s.rootKey, "status-1", "key_compromise");
  expect(() => revokeCert(s.state, s.ip, second.serial, "operator_request")).toThrow(/revoked as compromised/);
  // With the flag (the operator checked the log against their own copy first) the revoke runs.
  expect(() => revokeCert(s.state, s.ip, second.serial, "operator_request", undefined, undefined, { rebuildFromLog: true })).not.toThrow();
});

// Review K-001: the rebuild must not dead-end when the compromised list already holds the serial.
test("rebuild works when the compromised list already lists the serial being revoked", () => {
  const s = setup();
  writeFileSync(statePaths(s.state).revoked, JSON.stringify(signRevocations(s.sp, "status-1", [{ serial: s.cert.serial, reason: "operator_request", revoked_at: "2026-12-02T09:00:00.000Z" }], "2026-12-02T09:00:00.000Z", 48, logHeadOf(s.log()))));
  revokeKey(s.state, s.rootKey, "status-1", "key_compromise");
  const list = revokeCert(s.state, s.ip, s.cert.serial, "operator_request", "2026-12-02T10:00:00.000Z", undefined, { rebuildFromLog: true });
  expect(list.key_id).toBe("issuing-1");
  expect(list.entries.map((e) => e.serial)).toEqual([s.cert.serial]);
  expect(verifyLog(s.log(), s.issuer(), [s.issuer().root]).entries.some((e) => e.event === "revoke" && e.serial === s.cert.serial)).toBe(true);
});
