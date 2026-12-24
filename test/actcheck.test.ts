// Since 0.23: authorization and applicability per past action (AGENT-CERT.md, One action).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkAct, pickActs, problemsById, type ActContext } from "../src/actcheck";
import { buildRequest, issueIntoState, selfDeclare, verifyCert, type AgentCert } from "./helpers/agentcert";
import { delegate, revokeCert, type LogEntry, type RevocationList } from "../src/issuer";
import { canonical, generateEd25519, privateKeyFromPem, sha } from "../src/keys";
import { writeReceipt, type Receipt } from "../src/receipts";
import { buildRegistry } from "../src/registry";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const AGENT = "agent:acme.com/bot";
const SHA = "a".repeat(64);

// ---------- unit: one row of the spec tables per case ----------

const cert = (over: Record<string, unknown> = {}) =>
  ({
    serial: "sac_2026_000001",
    not_before: "2026-12-01",
    expires: "2027-03-01",
    mandate: { sha256: SHA, signed_by: "person:jane@acme.com", signature: { signed_at: "2026-12-01T08:00:00.000Z", key: "k", sig: "s" } },
    ...over,
  }) as unknown as AgentCert;

const receipt = (over: Partial<Receipt> = {}) =>
  ({ v: 1, id: "r1", ts: "2026-12-14T09:12:05.000Z", started_at: "2026-12-14T09:12:03.000Z", kind: "act", agent: AGENT, tool: "pay", facts: [], action: "pay", amount: "42.00", currency: "EUR", outcome: "ok", decision: "allow", mandate_sha256: SHA, prev: null, ...over }) as Receipt;

const issueLine = (ts = "2026-12-01T09:00:00.000Z") => ({ event: "issue", serial: "sac_2026_000001", cert_sha256: "c".repeat(64), ts }) as unknown as LogEntry;

type Problems = Parameters<typeof problemsById>[0];
const ctx = ({ problems = [], ...over }: Partial<Omit<ActContext, "problems">> & { problems?: Problems } = {}): ActContext => ({
  reasons: [],
  logEntries: [issueLine()],
  logGiven: true,
  revokedGiven: true,
  revoked: { entries: [] } as unknown as RevocationList,
  problems: problemsById(problems),
  refusedTimes: new Set(),
  mandateChecked: true,
  approversListed: true,
  mandateKeyConfirmed: true,
  signerOf: () => "gateway",
  certSha256: "c".repeat(64),
  trustedRevoke: (e) => e.event === "revoke" && e.serial === cert().serial,
  trustedRenew: () => true,
  nowMs: Date.parse("2026-12-14T10:00:00.000Z"),
  ...over,
});

const item = (b: { checks: { id: string; result: string; detail?: string }[] }, id: string) => b.checks.find((c) => c.id === id)!;

test("clean action: both blocks pass; time is started_at", () => {
  const a = checkAct(cert(), receipt(), ctx());
  expect(a.at).toBe("2026-12-14T09:12:03.000Z");
  expect(a.authorization.result).toBe("pass");
  expect(a.applicability.result).toBe("unknown"); // no status in this receipt
  expect(item(a.applicability, "status_known_at_act").result).toBe("unknown");
  expect(a.applicability.checks.filter((c) => c.id !== "status_known_at_act").every((c) => c.result === "pass")).toBe(true);
});

test("revoked after the action: today invalid, at the time applicable; key_compromise later stays unknown", () => {
  const later = (reason: string) => ctx({ revoked: { entries: [{ serial: "sac_2026_000001", reason, revoked_at: "2026-12-20T00:00:00.000Z" }] } as unknown as RevocationList });
  expect(item(checkAct(cert(), receipt(), later("operator_request")).applicability, "not_revoked_at_act").result).toBe("pass");
  const kc = checkAct(cert(), receipt(), later("key_compromise"));
  expect(item(kc.applicability, "not_revoked_at_act").result).toBe("unknown");
  expect(kc.applicability.result).toBe("unknown");
  // The authorization block does not change with a later revocation.
  expect(kc.authorization.result).toBe("pass");
});

test("revoked before the action: applicability fails; the log revoke counts when the list lacks it; earliest time wins", () => {
  const before = ctx({ revoked: { entries: [{ serial: "sac_2026_000001", reason: "mandate_breach", revoked_at: "2026-12-10T00:00:00.000Z" }] } as unknown as RevocationList });
  const a = checkAct(cert(), receipt(), before);
  expect(item(a.applicability, "not_revoked_at_act").result).toBe("fail");
  expect(a.applicability.result).toBe("fail");
  const logOnly = ctx({ logEntries: [issueLine(), { event: "revoke", serial: "sac_2026_000001", reason: "operator_request", ts: "2026-12-12T00:00:00.000Z" } as unknown as LogEntry] });
  expect(item(checkAct(cert(), receipt(), logOnly).applicability, "not_revoked_at_act").result).toBe("fail");
  const both = ctx({
    revoked: { entries: [{ serial: "sac_2026_000001", reason: "operator_request", revoked_at: "2026-12-30T00:00:00.000Z" }] } as unknown as RevocationList,
    logEntries: [issueLine(), { event: "revoke", serial: "sac_2026_000001", reason: "operator_request", ts: "2026-12-13T00:00:00.000Z" } as unknown as LogEntry],
  });
  expect(item(checkAct(cert(), receipt(), both).applicability, "not_revoked_at_act").result).toBe("fail");
});

test("no revocation list and no log: revocation, log and renewal are unknown, never pass", () => {
  const a = checkAct(cert(), receipt(), ctx({ revoked: undefined, logEntries: undefined, logGiven: false, revokedGiven: false }));
  expect(item(a.applicability, "not_revoked_at_act").result).toBe("unknown");
  expect(item(a.applicability, "not_superseded_at_act").result).toBe("unknown");
  expect(item(a.authorization, "in_log_before_act").result).toBe("unknown");
});

test("outside the validity dates fails; a renewal 24 h or more before the action fails, inside the rollout passes", () => {
  expect(item(checkAct(cert({ expires: "2026-12-13" }), receipt(), ctx()).applicability, "within_validity").result).toBe("fail");
  expect(item(checkAct(cert({ not_before: "2026-12-15" }), receipt(), ctx()).applicability, "within_validity").result).toBe("fail");
  const renew = (ts: string) => ctx({ logEntries: [issueLine(), { event: "renew", serial: "sac_2026_000002", renews: "sac_2026_000001", ts } as unknown as LogEntry] });
  expect(item(checkAct(cert(), receipt(), renew("2026-12-12T00:00:00.000Z")).applicability, "not_superseded_at_act").result).toBe("fail");
  expect(item(checkAct(cert(), receipt(), renew("2026-12-14T00:00:00.000Z")).applicability, "not_superseded_at_act").result).toBe("pass");
  // A renew line by an untrusted key does not count.
  expect(item(checkAct(cert(), receipt(), { ...renew("2026-12-12T00:00:00.000Z"), trustedRenew: () => false }).applicability, "not_superseded_at_act").result).toBe("pass");
});

test("old mandate in the receipt fails; no mandate hash is unknown", () => {
  expect(item(checkAct(cert(), receipt({ mandate_sha256: "b".repeat(64) }), ctx()).applicability, "mandate_matches_receipt").result).toBe("fail");
  expect(item(checkAct(cert(), receipt({ mandate_sha256: undefined }), ctx()).applicability, "mandate_matches_receipt").result).toBe("unknown");
});

test("approval: expired or not yet given at the action fails, inside the window passes", () => {
  const ap = (approved_at: string, expires_at: string) => receipt({ decision: "ask", approval: { approver: "person:jane@acme.com", approved_at, expires_at } as never });
  expect(item(checkAct(cert(), ap("2026-12-14T09:00:00.000Z", "2026-12-14T09:10:00.000Z"), ctx()).applicability, "approval_valid_at_act").result).toBe("fail");
  expect(item(checkAct(cert(), ap("2026-12-14T09:13:00.000Z", "2026-12-14T09:20:00.000Z"), ctx()).applicability, "approval_valid_at_act").result).toBe("fail");
  expect(item(checkAct(cert(), ap("2026-12-14T09:10:00.000Z", "2026-12-14T09:20:00.000Z"), ctx()).applicability, "approval_valid_at_act").result).toBe("pass");
});

test("status at the action: stale list in hand fails, fresh passes, another list passes without next_update check", () => {
  const list = { entries: [], next_update: "2026-12-14T00:00:00.000Z" } as unknown as RevocationList;
  const st = { source: "registry", fetched_at: "2026-12-14T09:12:00.000Z", list_key: "k", list_updated: "2026-12-13T00:00:00.000Z", list_sha256: "d".repeat(64) } as const;
  const inHand = ctx({ revoked: list, revokedListSha: "d".repeat(64) });
  expect(item(checkAct(cert(), receipt({ status: st }), inHand).applicability, "status_known_at_act").result).toBe("fail");
  const fresh = ctx({ revoked: { ...list, next_update: "2026-12-20T00:00:00.000Z" } as RevocationList, revokedListSha: "d".repeat(64) });
  expect(item(checkAct(cert(), receipt({ status: st }), fresh).applicability, "status_known_at_act").result).toBe("pass");
  const other = checkAct(cert(), receipt({ status: st }), ctx({ revoked: list, revokedListSha: "e".repeat(64) }));
  expect(item(other.applicability, "status_known_at_act")).toMatchObject({ result: "pass" });
});

test("authorization: bad issuer, unsigned or late mandate, unsigned receipt, out of scope, logged after the action", () => {
  expect(item(checkAct(cert(), receipt(), ctx({ reasons: ["untrusted_issuer"] })).authorization, "issuer").result).toBe("fail");
  expect(item(checkAct(cert(), receipt(), ctx({ reasons: ["mandate_bad_signature"] })).authorization, "mandate_signed").result).toBe("fail");
  const unsigned = cert({ mandate: { sha256: SHA, signed_by: "person:jane@acme.com" } });
  expect(item(checkAct(unsigned, receipt(), ctx()).authorization, "mandate_signed").result).toBe("unknown");
  const late = cert({ mandate: { sha256: SHA, signature: { signed_at: "2026-12-15T00:00:00.000Z", key: "k", sig: "s" } } });
  expect(item(checkAct(late, receipt(), ctx()).authorization, "mandate_signed").result).toBe("fail");
  expect(item(checkAct(cert(), receipt(), ctx({ signerOf: () => undefined })).authorization, "receipt_signed").result).toBe("fail");
  const scope = checkAct(cert(), receipt(), ctx({ problems: [{ id: "r1", problem: "over_limit" }, { id: "r2", problem: "unapproved" }, { id: "r1", problem: "ts_backwards" }] }));
  expect(item(scope.authorization, "action_in_scope")).toMatchObject({ result: "fail", detail: "over_limit" });
  expect(item(checkAct(cert(), receipt(), ctx({ logEntries: [issueLine("2026-12-15T00:00:00.000Z")] })).authorization, "in_log_before_act").result).toBe("fail");
  expect(item(checkAct(cert(), receipt(), ctx({ logEntries: [] })).authorization, "in_log_before_act").result).toBe("fail");
});

test("pickActs: all act receipts, or one by id; an unknown id is an error", () => {
  const lines = [JSON.stringify(receipt()), JSON.stringify(receipt({ id: "r2", kind: "read" })), "not json", JSON.stringify(receipt({ id: "r3" }))];
  expect(pickActs(lines, "all").map((r) => r.id)).toEqual(["r1", "r3"]);
  expect(pickActs(lines, "r3").map((r) => r.id)).toEqual(["r3"]);
  expect(() => pickActs(lines, "r2")).toThrow("no act receipt with id r2");
});

// ---------- review fixes (A-001..A-014) ----------

test("A-004: an unsigned receipt, or one with a chain or order problem, gives no applicability result but unknown", () => {
  const unsigned = checkAct(cert(), receipt(), ctx({ signerOf: () => undefined }));
  expect(unsigned.applicability.checks.every((c) => c.result === "unknown")).toBe(true);
  expect(item(unsigned.authorization, "receipt_signed").result).toBe("fail");
  for (const problem of ["ts_backwards", "broken_chain", "bad_seq", "bad_signature"]) {
    const a = checkAct(cert(), receipt(), ctx({ problems: [{ id: "r1", problem }] }));
    expect(a.applicability.result).toBe("unknown");
    expect(item(a.authorization, "receipt_signed").result).toBe("fail");
  }
  const noTime = checkAct(cert(), receipt({ ts: "yesterday", started_at: undefined }), ctx());
  expect(noTime.applicability.checks.every((c) => c.result === "unknown")).toBe(true);
  expect(item(noTime.authorization, "in_log_before_act").result).toBe("unknown");
  expect(item(noTime.authorization, "mandate_signed").result).toBe("unknown");
  // Signed by the agent's own key only: still checked, but the detail says the time is its claim.
  expect(item(checkAct(cert(), receipt(), ctx({ signerOf: () => "agent" })).authorization, "receipt_signed").detail).toContain("own claim");
});

test("A-002, A-003: hidden mandate fields and every other receipt problem fail action_in_scope", () => {
  const hidden = checkAct(cert(), receipt(), ctx({ problems: [{ id: "certificate", problem: "mandate_hidden", detail: "1 hidden field" }] }));
  expect(item(hidden.authorization, "action_in_scope").result).toBe("fail");
  for (const problem of ["approval_reused", "args_unchecked", "args_rules_mismatch", "not_via_gateway"]) {
    expect(item(checkAct(cert(), receipt(), ctx({ problems: [{ id: "r1", problem }] })).authorization, "action_in_scope").result).toBe("fail");
  }
  // mandate_mismatch belongs to applicability (mandate_matches_receipt), not to scope.
  expect(item(checkAct(cert(), receipt(), ctx({ problems: [{ id: "r1", problem: "mandate_mismatch" }] })).authorization, "action_in_scope").result).toBe("pass");
});

test("A-005: no revocation hit is pass only with a list and log that verified, fit, and are fresh", () => {
  const nr = (o: Parameters<typeof ctx>[0]) => item(checkAct(cert(), receipt(), ctx(o)).applicability, "not_revoked_at_act");
  expect(nr({}).result).toBe("pass");
  expect(nr({ logEntries: undefined }).result).toBe("unknown"); // log given, did not verify
  expect(nr({ revoked: undefined }).result).toBe("unknown"); // list given, did not verify
  expect(nr({ revokedHeadProblem: true }).result).toBe("unknown");
  expect(nr({ revoked: { entries: [], next_update: "2026-12-14T00:00:00.000Z" } as unknown as RevocationList }).detail).toContain("stale");
  // A later revocation with a stale list: the time is known, the picture may not be complete.
  const later = { entries: [{ serial: "sac_2026_000001", reason: "operator_request", revoked_at: "2026-12-20T00:00:00.000Z" }], next_update: "2026-12-14T00:00:00.000Z" } as unknown as RevocationList;
  expect(nr({ revoked: later }).result).toBe("unknown");
  // Unknown reasons are not treated as safe.
  const odd = { entries: [{ serial: "sac_2026_000001", reason: "something_new", revoked_at: "2026-12-20T00:00:00.000Z" }] } as unknown as RevocationList;
  expect(nr({ revoked: odd }).result).toBe("unknown");
});

test("A-006: malformed fields in a signed receipt never throw", () => {
  const weird = [
    receipt({ status: { list_updated: "2026-12-13T00:00:00.000Z" } as never }),
    receipt({ mandate_sha256: 42 as never }),
    receipt({ args_checked: "amount" as never }),
    receipt({ approval: "yes" as never }),
    receipt({ id: undefined as never }),
  ];
  for (const r of weird) expect(() => checkAct(cert(), r, ctx())).not.toThrow();
  expect(item(checkAct(cert(), weird[1]!, ctx()).applicability, "mandate_matches_receipt").result).toBe("fail");
  // A missing fetched_at is not a valid status: unknown.
  expect(item(checkAct(cert(), weird[0]!, ctx()).applicability, "status_known_at_act").result).toBe("unknown");
});

test("A-007, A-009: unreadable times fail closed; status times after the action are unknown; 5 min skew", () => {
  expect(item(checkAct(cert(), receipt(), ctx({ logEntries: [issueLine("not a time")] })).authorization, "in_log_before_act").result).toBe("fail");
  const nanRenew = ctx({ logEntries: [issueLine(), { event: "renew", serial: "sac_2026_000002", renews: "sac_2026_000001", ts: "x" } as unknown as LogEntry] });
  expect(item(checkAct(cert(), receipt(), nanRenew).applicability, "not_superseded_at_act").result).toBe("unknown");
  const st = { source: "registry", fetched_at: "2026-12-14T09:12:00.000Z", list_key: "k", list_updated: "2026-12-15T00:00:00.000Z", list_sha256: "d".repeat(64) } as const;
  expect(item(checkAct(cert(), receipt({ status: st }), ctx()).applicability, "status_known_at_act").result).toBe("unknown");
  // next_update 4 minutes before the action: inside the kill switch skew, not stale.
  const list = { entries: [], next_update: "2026-12-14T09:08:03.000Z" } as unknown as RevocationList;
  const ok = { ...st, list_updated: "2026-12-13T00:00:00.000Z" };
  expect(item(checkAct(cert(), receipt({ status: ok }), ctx({ revoked: list, revokedListSha: "d".repeat(64) })).applicability, "status_known_at_act").result).toBe("pass");
});

test("A-008: an ask with only a name, or with an approval problem, is not pass", () => {
  expect(item(checkAct(cert(), receipt({ decision: "ask", approved_by: "person:jane@acme.com" }), ctx()).applicability, "approval_valid_at_act").result).toBe("unknown");
  expect(item(checkAct(cert(), receipt({ decision: "ask" }), ctx()).applicability, "approval_valid_at_act").result).toBe("unknown");
  const ap = receipt({ decision: "ask", approval: { approver: "person:jane@acme.com", approved_at: "2026-12-14T09:10:00.000Z", expires_at: "2026-12-14T09:20:00.000Z" } as never });
  expect(item(checkAct(cert(), ap, ctx({ problems: [{ id: "r1", problem: "approval_bad" }] })).applicability, "approval_valid_at_act").result).toBe("fail");
});

test("A-010, A-012: the day is the UTC day; blocked or denied calls are marked ran: false", () => {
  // 23:30 at -05:00 is the next day in UTC: 2026-12-02, inside a certificate valid from 2026-12-02.
  const late = checkAct(cert({ not_before: "2026-12-02" }), receipt({ started_at: undefined, ts: "2026-12-01T23:30:00-05:00" }), ctx());
  expect(item(late.applicability, "within_validity").result).toBe("pass");
  expect(checkAct(cert(), receipt(), ctx()).ran).toBe(true);
  expect(checkAct(cert(), receipt({ outcome: "blocked", decision: "deny" }), ctx())).toMatchObject({ ran: false, outcome: "blocked" });
});

test("round 2: status without list hash, a refused started_at, a revocation time that is not valid; list-only and log-only runs", () => {
  const st = { source: "registry", fetched_at: "2026-12-14T09:12:00.000Z", list_key: "k", list_updated: "2026-12-13T00:00:00.000Z" };
  expect(item(checkAct(cert(), receipt({ status: st as never }), ctx()).applicability, "status_known_at_act").result).toBe("unknown");
  const old = checkAct(cert(), receipt({ started_at: "2026-11-14T09:12:03.000Z" }), ctx({ refusedTimes: new Set(["r1"]), problems: [{ id: "r1", problem: "bad_act", detail: "started_at is more than 24 h before ts" }] }));
  expect(old.applicability.checks.every((c) => c.result === "unknown")).toBe(true);
  expect(item(old.authorization, "action_in_scope").result).toBe("fail");
  const nan = ctx({ revoked: { entries: [{ serial: "sac_2026_000001", reason: "operator_request", revoked_at: "soon" }] } as unknown as RevocationList, logEntries: [issueLine(), { event: "revoke", serial: "sac_2026_000001", reason: "operator_request", ts: "2026-12-20T00:00:00.000Z" } as unknown as LogEntry] });
  expect(item(checkAct(cert(), receipt(), nan).applicability, "not_revoked_at_act").result).toBe("fail");
  // Only one of list and log given (the other not given at all): a no-hit pass is allowed.
  expect(item(checkAct(cert(), receipt(), ctx({ logEntries: undefined, logGiven: false })).applicability, "not_revoked_at_act").result).toBe("pass");
  expect(item(checkAct(cert(), receipt(), ctx({ revoked: undefined, revokedGiven: false })).applicability, "not_revoked_at_act").result).toBe("pass");
});

// ---------- end to end: issued certificate, signed receipts, revocation after the action ----------

let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-actcheck-"));
  process.env.STET_TEST = "1";
  for (const k of ["STET_MANDATE", "STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_BUILD"]) delete process.env[k];
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

test("verifyCert --act: revoked after the action is invalid today and applicable then; valid and reasons do not change", async () => {
  const agentDir = join(tmp, "agent");
  const other = join(tmp, "gwfolder");
  mkdirSync(agentDir);
  mkdirSync(other);
  const gkey = generateEd25519();
  const mandate = { v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer"], signed_by: "person:jane@acme.com" };
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify(mandate));
  const state = join(tmp, "state");
  const reg = join(tmp, "registry");
  const root = generateEd25519();
  const issuing = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validUntil: "2027-12-31" });
  const req = buildRequest(agentDir, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json"), gatewayKey: gkey.publicPem });
  const checks = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
  const c = issueIntoState(state, req, { level: "verified", checks, priv: privateKeyFromPem(issuing.privatePem), registry: "https://registry.test" });
  buildRegistry(state, reg, { url: "https://registry.test" });
  const r1 = writeReceipt(other, { kind: "act", agent: AGENT, tool: "answer", facts: [], action: "answer", outcome: "ok", decision: "allow", checked_by: "gateway", mandate_sha256: c.mandate.sha256 }, privateKeyFromPem(gkey.privatePem));
  await Bun.sleep(5);
  revokeCert(state, privateKeyFromPem(issuing.privatePem), c.serial, "operator_request");
  buildRegistry(state, reg, { url: "https://registry.test" });
  const issuer = JSON.parse(readFileSync(join(reg, ".well-known", "stet-issuer.json"), "utf8"));
  const revoked = JSON.parse(readFileSync(join(reg, "v1", "revoked.json"), "utf8")) as RevocationList;
  const log = readFileSync(join(reg, "v1", "log.jsonl"), "utf8").split("\n").filter(Boolean);
  const lines = [JSON.stringify(r1)];
  const base = { roots: [root.publicPem], issuer, revoked, log, receipts: lines };
  const plain = verifyCert(c, base);
  const withActs = verifyCert(c, { ...base, act: "all" });
  expect(plain.acts).toBeUndefined();
  expect(withActs.valid).toBe(false);
  expect(withActs.reasons).toEqual(plain.reasons);
  expect(withActs.reasons).toContain("revoked");
  const a = withActs.acts![0]!;
  expect(a.act).toBe(r1.id);
  expect(a.authorization.checks.find((x) => x.id === "issuer")!.result).toBe("pass");
  expect(a.authorization.checks.find((x) => x.id === "in_log_before_act")!.result).toBe("pass");
  expect(a.authorization.checks.find((x) => x.id === "receipt_signed")).toMatchObject({ result: "pass", detail: "gateway_key" });
  expect(a.applicability.checks.find((x) => x.id === "not_revoked_at_act")!.result).toBe("pass");
  expect(a.applicability.checks.find((x) => x.id === "mandate_matches_receipt")!.result).toBe("pass");
  // A receipt whose signature is broken fails receipt_signed.
  const forged = [JSON.stringify({ ...r1, action: "refund" })];
  const f = verifyCert(c, { ...base, receipts: forged, act: r1.id }).acts![0]!;
  expect(f.authorization.checks.find((x) => x.id === "receipt_signed")!.result).toBe("fail");
  expect(() => verifyCert(c, { ...base, receipts: undefined, act: "all" })).toThrow("--act needs --receipts");
  // A-001: a self-declared certificate with --act does not crash; revocation is not checked for it.
  const sd = selfDeclare(agentDir, req);
  const sdFolder = join(tmp, "sdfolder");
  mkdirSync(sdFolder);
  const sdr = writeReceipt(sdFolder, { kind: "act", agent: AGENT, tool: "answer", facts: [], action: "answer", outcome: "ok", decision: "allow", checked_by: "gateway", mandate_sha256: sd.mandate.sha256 }, privateKeyFromPem(gkey.privatePem));
  const sdc = verifyCert(sd, { roots: [root.publicPem], receipts: [JSON.stringify(sdr)], act: "all" });
  expect(sdc.status).toBe("self_declared");
  expect(sdc.acts![0]!.authorization.checks.find((x) => x.id === "issuer")).toMatchObject({ result: "fail", detail: "self_declared" });
  expect(sdc.acts![0]!.applicability.checks.find((x) => x.id === "not_revoked_at_act")!.result).toBe("unknown");
  // A-013: a certificate with a bad format gives acts: [] and a warning.
  const broken = verifyCert({ ...c, serial: 5 } as unknown as AgentCert, { ...base, act: "all" });
  expect(broken.acts).toEqual([]);
  expect(broken.warnings).toContain("acts not checked: the certificate format is invalid");
  expect(sha(canonical(revoked))).toHaveLength(64);

  // CLI: text and JSON, offline with files; --act without --receipts is BAD_ARGS.
  writeFileSync(join(tmp, "cert.json"), JSON.stringify(c));
  writeFileSync(join(tmp, "issuer.json"), JSON.stringify(issuer));
  writeFileSync(join(tmp, "revoked.json"), JSON.stringify(revoked));
  writeFileSync(join(tmp, "log.jsonl"), log.join("\n") + "\n");
  writeFileSync(join(tmp, "receipts.jsonl"), lines.join("\n") + "\n");
  writeFileSync(join(tmp, "root.pem"), root.publicPem);
  const env = { ...process.env, STET_TEST: "1", STET_TRUST_ROOTS: join(tmp, "root.pem") };
  const args = ["agent", "verify", join(tmp, "cert.json"), "--offline", "--issuer", join(tmp, "issuer.json"), "--revoked", join(tmp, "revoked.json"), "--log", join(tmp, "log.jsonl"), "--receipts", join(tmp, "receipts.jsonl"), "--act", "all"];
  // Piped output is JSON (no terminal); the exit code still follows valid only.
  const js = Bun.spawnSync(["bun", CLI, ...args, "--json"], { env, cwd: tmp });
  expect(js.exitCode).toBe(1);
  const parsed = JSON.parse(js.stdout.toString());
  expect(parsed.results[0].acts[0].applicability.checks.find((x: { id: string }) => x.id === "not_revoked_at_act").result).toBe("pass");
  const bad = Bun.spawnSync(["bun", CLI, "agent", "verify", join(tmp, "cert.json"), "--offline", "--act", "all"], { env, cwd: tmp });
  expect(bad.exitCode).not.toBe(0);
  expect(bad.stderr.toString() + bad.stdout.toString()).toContain("--act <receipt-id|all> needs a value and --receipts");
}, 60_000);
