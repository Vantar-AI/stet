import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { recordAction } from "../src/act";
import { makeApproval } from "../src/approval";
import { generateEd25519, keyFingerprint, privateKeyFromPem, sha } from "../src/keys";
import { CLASS_API_ACTIVITY, CLASS_BASE_EVENT, exportOcsf, mapAct, OCSF_VERSION, OcsfExportError, parseSince, REDACTED_PERSON, typeUid, type OcsfEvent } from "../src/ocsf";
import { pseudonym } from "../src/privacy";
import { publicKeyPem, readReceipts, writeReceipt } from "../src/receipts";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const VEC = join(import.meta.dir, "vectors", "receipts");
const read = (f: string) => readFileSync(join(VEC, f), "utf8");
const vecLines = (f: string) => read(f).split("\n").filter(Boolean);

// ---------------------------------------------------------------------------
// Shape: the attribute names of OCSF 1.10.0 that the export may write (https://schema.ocsf.io/1.10.0/classes/api_activity,
// .../classes/base_event, and the objects metadata, product, actor, user, application, api, network_endpoint, policy,
// ai_agent, ai_capability, ai_status). A name that is not listed here fails the test: Stet fields belong in `unmapped`.
// ---------------------------------------------------------------------------

const BASE_ATTRS = ["activity_id", "activity_name", "category_uid", "category_name", "class_uid", "class_name", "type_uid", "type_name", "time", "severity_id", "severity", "status_id", "status", "status_code", "status_detail", "message", "metadata", "unmapped"];
const API_ATTRS = [...BASE_ATTRS, "actor", "api", "src_endpoint"];
const AI_ATTRS = ["ai_agent", "ai_capability", "ai_status"]; // profile ai_operation
const CONTROL_ATTRS = ["action_id", "action", "disposition_id", "disposition", "policy"]; // profile security_control
const OBJECT_ATTRS: Record<string, string[]> = {
  metadata: ["version", "product", "uid", "event_code", "original_time", "sequence", "profiles"],
  "metadata.product": ["name", "vendor_name", "version"],
  actor: ["application", "user"],
  "actor.application": ["uid"],
  "actor.user": ["uid", "type_id", "type"],
  api: ["operation"],
  src_endpoint: ["uid"],
  policy: ["uid", "type"],
  ai_agent: ["uid"],
  ai_capability: ["name", "type_id", "type", "source_id", "source"],
  ai_status: ["permission_result_id", "permission_result"],
};

function get(o: Record<string, unknown>, path: string): unknown {
  return path.split(".").reduce<unknown>((v, k) => (v && typeof v === "object" ? (v as Record<string, unknown>)[k] : undefined), o);
}

/** The checks every event must pass. Returns the event for more checks. */
function shape(e: OcsfEvent): OcsfEvent {
  const profiles = (get(e, "metadata.profiles") as string[] | undefined) ?? [];
  const allowed = new Set([...(e.class_uid === CLASS_API_ACTIVITY ? API_ATTRS : BASE_ATTRS), ...(profiles.includes("ai_operation") ? AI_ATTRS : []), ...(profiles.includes("security_control") ? CONTROL_ATTRS : [])]);
  expect(Object.keys(e).filter((k) => !allowed.has(k))).toEqual([]);
  for (const [path, names] of Object.entries(OBJECT_ATTRS)) {
    const o = get(e, path);
    if (o !== undefined) expect(Object.keys(o as object).filter((k) => !names.includes(k))).toEqual([]);
  }
  // Required by the base event: activity_id, category_uid, class_uid, metadata (version, product), severity_id, time, type_uid.
  expect(e.type_uid).toBe(e.class_uid * 100 + e.activity_id);
  expect(get(e, "metadata.version")).toBe(OCSF_VERSION);
  expect(get(e, "metadata.product.name")).toBe("Stet");
  expect(Number.isSafeInteger(e.time) && e.time > 1_500_000_000_000).toBe(true); // epoch milliseconds, not seconds
  expect(e.time).toBe(Date.parse(get(e, "metadata.original_time") as string));
  expect([1, 2, 3, 4]).toContain(e.severity_id);
  expect([0, 1, 2]).toContain(e.status_id as number);
  if (e.class_uid === CLASS_API_ACTIVITY) {
    expect(e.category_uid).toBe(6);
    expect([2, 3, 99]).toContain(e.activity_id);
    // Required by API Activity: actor (at least one of its members), api.operation, src_endpoint (at least one member).
    expect(typeof get(e, "api.operation") === "string" && get(e, "api.operation") !== "").toBe(true);
    expect(get(e, "actor.application.uid") ?? get(e, "actor.user.uid")).toBe(e.unmapped.stet.agent as string);
    expect(get(e, "src_endpoint.uid")).toBe(e.unmapped.stet.agent as string);
  } else {
    expect(e.class_uid).toBe(CLASS_BASE_EVENT);
    expect(e.category_uid).toBe(0);
    expect(e.activity_id).toBe(99);
  }
  if (e.activity_id === 99) expect(typeof e.activity_name === "string" && e.activity_name !== "").toBe(true);
  // What a SIEM needs to check the event against the signed log.
  const s = e.unmapped.stet;
  expect(get(e, "metadata.uid")).toBe(s.receipt_id as string);
  for (const k of ["receipt_sha256", "signer_key_sha256"]) expect(s[k]).toMatch(/^[0-9a-f]{64}$/);
  expect("prev" in s && "mandate" in s && "mandate_sha256" in s).toBe(true);
  expect(s.verification).toMatchObject({ signature_ok: true, chain_ok: true });
  if (s.kind === "act") {
    expect(["allowed", "denied", "asked", "approved"]).toContain(s.decision as string);
    expect(s.reason_code).toBeNull();
    expect(profiles).toContain("security_control");
    expect([1, 2]).toContain(e.action_id as number);
  } else {
    expect("decision" in s).toBe(false);
    expect("disposition_id" in e).toBe(false);
  }
  return e;
}

test("type_uid is class_uid * 100 + activity_id", () => {
  expect(typeUid(6003, 2)).toBe(600302);
  expect(typeUid(6003, 3)).toBe(600303);
  expect(typeUid(6003, 99)).toBe(600399);
  expect(typeUid(0, 99)).toBe(99);
});

test("vector valid.jsonl: read receipts are API Activity: Read, and the search text is not in the output", () => {
  const lines = vecLines("valid.jsonl");
  const pub = read("public.pem");
  const x = exportOcsf(lines, { publicPem: pub, productVersion: "0.0.0" });
  expect(x.events).toHaveLength(3);
  expect(x.lines).toHaveLength(3);
  expect(x.by_class).toEqual([{ class_uid: 6003, count: 3 }]);
  for (const [i, e] of x.events.entries()) {
    shape(e);
    expect(e).toMatchObject({ class_uid: 6003, activity_id: 2, type_uid: 600302, type_name: "API Activity: Read", severity_id: 1, status_id: 1 });
    expect(e.unmapped.stet).toMatchObject({ kind: "read", receipt_sha256: sha(lines[i]!), signer: "receipt_key", signer_key_sha256: keyFingerprint(pub), prev: i ? sha(lines[i - 1]!) : null });
    expect(e.unmapped.stet.verification).toMatchObject({ log_count: 3, log_head_sha256: sha(lines[2]!) });
    expect(JSON.parse(x.lines[i]!)).toEqual(e);
  }
  // The vector holds a search text in clear ("pro plan price", config receipts.query: plain): it must not leave.
  expect(JSON.parse(lines[0]!).query).toBe("pro plan price");
  const text = x.lines.join("\n");
  expect(text).not.toContain("pro plan price");
  expect(x.events[0]!.unmapped.stet).toMatchObject({ query_withheld: true, mandate: "https://acme.example/mandates/support-bot-2026", mandate_sha256: null });
  // A person who checked a fact: no e-mail without an explicit `show`.
  expect(text).not.toContain("anna@acme.example");
  expect((x.events[0]!.unmapped.stet.facts as { checked_by: string }[])[0]).toMatchObject({ file: "pricing/pro-plan.md", valid: true, checked_by: REDACTED_PERSON });
  expect((x.events[1]!.unmapped.stet.facts as { reason: string }[])[0]).toMatchObject({ valid: false, reason: "expired" });
  // The build hash, when the receipt has one.
  expect(x.events[2]!.unmapped.stet.build_sha256).toBe(JSON.parse(lines[2]!).build_sha256);
  expect("build_sha256" in x.events[0]!.unmapped.stet).toBe(false);
  // Deterministic: the same log gives the same bytes.
  expect(exportOcsf(lines, { publicPem: pub, productVersion: "0.0.0" }).lines).toEqual(x.lines);
});

test("vector seq: the signed sequence number is metadata.sequence and unmapped.stet.seq", () => {
  const x = exportOcsf(vecLines("seq/valid.jsonl"), { publicPem: read("seq/public.pem") });
  x.events.forEach(shape);
  expect(x.events.map((e) => e.unmapped.stet.seq)).toEqual([undefined, 1, 2, 3]);
  expect(x.events.map((e) => (e.metadata as { sequence?: number }).sequence)).toEqual([undefined, 1, 2, 3]);
  expect(x.lines.join("\n")).not.toContain("refund policy");
});

test("vector gateway: an act receipt is API Activity: Other (Tool Call), signed by the gateway key", () => {
  const lines = vecLines("gateway/chain.jsonl");
  const pub = read("gateway/receipt.pub.pem");
  const gw = read("gateway/gateway.pub.pem");
  // Without the gateway key the log does not verify: nothing is exported.
  expect(() => exportOcsf(lines, { publicPem: pub })).toThrow("does not verify");
  const x = exportOcsf(lines, { publicPem: pub, gatewayPem: gw });
  const [r, a] = x.events.map(shape) as [OcsfEvent, OcsfEvent];
  expect(r).toMatchObject({ type_uid: 600302, ai_agent: { uid: "agent:acme.example/support-bot" }, ai_capability: { name: "search", type_id: 1 } });
  expect(r.unmapped.stet.signer).toBe("receipt_key");
  expect(a).toMatchObject({
    class_uid: 6003,
    activity_id: 99,
    activity_name: "Tool Call",
    type_uid: 600399,
    type_name: "API Activity: Other",
    severity_id: 1,
    status_id: 1,
    status: "Success",
    status_code: "ok",
    action_id: 1,
    disposition_id: 1,
    api: { operation: "answer" },
    actor: { application: { uid: "agent:acme.example/support-bot" } },
    ai_capability: { name: "answer", type_id: 1, source_id: 1, source: "MCP" },
    ai_status: { permission_result_id: 1 },
    metadata: { profiles: ["ai_operation", "security_control"] },
  });
  expect(a.unmapped.stet).toMatchObject({ decision: "allowed", mandate_decision: "allow", outcome: "ok", checked_by: "gateway", signer: "gateway_key", signer_key_sha256: keyFingerprint(gw), args_sha256: JSON.parse(lines[1]!).args_sha256, result_sha256: JSON.parse(lines[1]!).result_sha256 });
  expect("policy" in a).toBe(false); // this receipt names no mandate
});

test("vector args: a denied call gets a higher severity than an allowed one, and is Blocked", () => {
  const lines = vecLines("args/chain.jsonl");
  const x = exportOcsf(lines, { publicPem: generateEd25519().publicPem, gatewayPem: read("args/gateway.pub.pem") });
  const [ok, denied] = x.events.map(shape) as [OcsfEvent, OcsfEvent];
  expect(ok).toMatchObject({ severity_id: 1, status_id: 1, action_id: 1, disposition_id: 1 });
  expect(ok.unmapped.stet).toMatchObject({ decision: "allowed", args_checked: ["cc", "report", "to"], args_rules_sha256: JSON.parse(lines[0]!).args_rules_sha256 });
  expect(denied).toMatchObject({ severity_id: 3, severity: "Medium", status_id: 2, status: "Failure", status_code: "blocked", action_id: 2, action: "Denied", disposition_id: 2, disposition: "Blocked", ai_status: { permission_result_id: 2 } });
  expect(denied.unmapped.stet).toMatchObject({ decision: "denied", mandate_decision: "deny", outcome: "blocked", reason_code: null });
  expect(denied.severity_id).toBeGreaterThan(ok.severity_id);
});

test("vector approval: ask with an approver is Approved, and the approver's e-mail is not in the output", () => {
  const lines = vecLines("approval/act-approval.jsonl");
  const x = exportOcsf(lines, { publicPem: read("approval/public.pem") });
  const e = shape(x.events[0]!);
  expect(e).toMatchObject({ type_uid: 600399, severity_id: 1, status_id: 1, action_id: 1, disposition_id: 8, disposition: "Approved", api: { operation: "issue_refund" }, ai_status: { permission_result_id: 99, permission_result: "ask" } });
  const approval = JSON.parse(lines[0]!).approval;
  expect(e.unmapped.stet).toMatchObject({ decision: "approved", mandate_decision: "ask", amount: "150.00", currency: "USD", approved_by: REDACTED_PERSON, approval_signer: REDACTED_PERSON, approval_key_sha256: approval.key_sha256 });
  expect(e.unmapped.stet.approval_sha256).toMatch(/^[0-9a-f]{64}$/);
  expect(x.lines[0]).not.toContain("anna@acme.example");
  expect(x.lines[0]).not.toContain(approval.sig);
  // `show` (config publish.people: show) keeps the id as written.
  const shown = exportOcsf(lines, { publicPem: read("approval/public.pem"), person: (id) => id });
  expect(shown.events[0]!.unmapped.stet).toMatchObject({ approved_by: "person:anna@acme.example" });
});

test("vector on-behalf: the requester is in unmapped, the signed request is not copied", () => {
  const lines = vecLines("on-behalf/chain.jsonl");
  const x = exportOcsf(lines, { publicPem: read("on-behalf/receipt.pub.pem") });
  const e = shape(x.events[0]!);
  expect(e.unmapped.stet).toMatchObject({ on_behalf_of: "agent:peer.example/asker", on_behalf_signed: true, checked_by: "agent", signer: "receipt_key" });
  expect(x.lines[0]).not.toContain(JSON.parse(lines[0]!).on_behalf_request.sig);
});

test("a tampered receipt and a broken chain export nothing", () => {
  const pub = read("public.pem");
  expect(() => exportOcsf(vecLines("tampered.jsonl"), { publicPem: pub })).toThrow(OcsfExportError);
  expect(() => exportOcsf(vecLines("tampered.jsonl"), { publicPem: pub })).toThrow("bad_signature");
  expect(() => exportOcsf(vecLines("broken-chain.jsonl"), { publicPem: pub })).toThrow("broken_chain");
  expect(() => exportOcsf(vecLines("seq/bad-seq.jsonl"), { publicPem: read("seq/public.pem") })).toThrow("does not verify");
  expect(() => exportOcsf(vecLines("valid.jsonl"), { publicPem: generateEd25519().publicPem })).toThrow("does not verify");
  // --since does not shorten the check: a bad line before the time still stops the export.
  expect(() => exportOcsf(vecLines("tampered.jsonl"), { publicPem: pub, sinceMs: Date.parse("2030-01-01T00:00:00Z") })).toThrow("does not verify");
  const lines = vecLines("valid.jsonl");
  expect(() => exportOcsf([lines[0]!, lines[2]!], { publicPem: pub })).toThrow("broken_chain");
  expect(() => exportOcsf([...lines, "{"], { publicPem: pub })).toThrow("bad_json");
});

test("--since filters by receipt time; the whole log is still verified and counted", () => {
  const lines = vecLines("seq/valid.jsonl"); // ts ...00.900Z, .905Z, .906Z, .907Z
  const pub = read("seq/public.pem");
  const x = exportOcsf(lines, { publicPem: pub, sinceMs: Date.parse("2026-12-14T21:15:00.906Z") });
  expect(x.events.map((e) => e.unmapped.stet.seq)).toEqual([2, 3]);
  expect(x).toMatchObject({ total: 4, before_since: 2 });
  // The chain data of an event does not depend on the filter.
  expect(x.events[0]!.unmapped.stet).toMatchObject({ prev: sha(lines[1]!), verification: { log_count: 4, log_head_sha256: sha(lines[3]!) } });
  expect(exportOcsf(lines, { publicPem: pub, sinceMs: Date.parse("2027-01-01T00:00:00Z") })).toMatchObject({ events: [], lines: [], before_since: 4 });
  expect(parseSince("2026-12-14")).toBe(Date.parse("2026-12-14T00:00:00Z"));
  expect(parseSince("2026-12-14T21:15:00+01:00")).toBe(Date.parse("2026-12-14T20:15:00Z"));
  for (const bad of ["yesterday", "1", "2026-12-14T21:15:00", "14.12.2026", "2026-13-40", ""]) expect(parseSince(bad)).toBeUndefined();
});

test("mapping table: decision and outcome to status, action, disposition and severity", () => {
  const row = (d: string, o: string, approved = false) => {
    const m = mapAct(d, o, approved)!;
    return [m.decision, m.status_id, m.action_id, m.disposition_id, m.severity_id];
  };
  expect(row("allow", "ok")).toEqual(["allowed", 1, 1, 1, 1]);
  expect(row("allow", "error")).toEqual(["allowed", 2, 1, 1, 2]);
  expect(row("allow", "unknown")).toEqual(["allowed", 0, 1, 1, 3]);
  expect(row("allow", "blocked")).toEqual(["allowed", 2, 1, 1, 2]);
  expect(row("ask", "ok", true)).toEqual(["approved", 1, 1, 8, 1]);
  expect(row("ask", "error", true)).toEqual(["approved", 2, 1, 8, 2]);
  expect(row("ask", "unknown", true)).toEqual(["approved", 0, 1, 8, 3]);
  expect(row("ask", "blocked")).toEqual(["asked", 2, 2, 2, 2]);
  expect(row("ask", "ok")).toEqual(["asked", 1, 2, 99, 4]); // ran without an approver
  expect(row("deny", "blocked")).toEqual(["denied", 2, 2, 2, 3]);
  expect(row("deny", "ok")).toEqual(["denied", 1, 2, 99, 4]); // denied, but it ran
  expect(row("deny", "unknown")).toEqual(["denied", 0, 2, 99, 4]);
  // Every denied row is above every allowed-and-ran-fine row.
  expect(mapAct("deny", "blocked", false)!.severity_id).toBeGreaterThan(mapAct("allow", "ok", false)!.severity_id);
  expect(mapAct("allow", "nope", false)).toBeUndefined();
  expect(mapAct("maybe", "ok", false)).toBeUndefined();
  expect(mapAct("constructor", "toString", false)).toBeUndefined();
});

// ---------------------------------------------------------------------------
// A folder of our own: the kinds without a vector (attest, sign, deal), privacy settings, and the CLI.
// ---------------------------------------------------------------------------

const AGENT = "agent:acme.example/bot";
const JANE = "person:jane@acme.example";
let tmp: string;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-ocsf-"));
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, "state");
  delete process.env.STET_MANDATE;
  delete process.env.STET_TODAY;
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_STATE_DIR;
});

const HMAC = `hmac-sha256:${"ab".repeat(32)}`;

/** read (keyed query), read (clear query), attest, sign by a person, deal, then five act receipts. */
function makeLog() {
  const jane = generateEd25519();
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer", "issue_refund"], limits: [{ action: "issue_refund", max_per_action: "250.00", currency: "USD" }], human_approval_over: "100.00 USD", approvers: [{ id: JANE, key: jane.publicPem }], signed_by: JANE }));
  const fact = { file: "pricing/pro.md", sha256: "9f".repeat(32), valid: true, checked_by: JANE };
  writeReceipt(tmp, { kind: "read", agent: AGENT, tool: "search", query: HMAC, facts: [fact] });
  writeReceipt(tmp, { kind: "read", agent: AGENT, tool: "search", query: "refund for order 123 of bob@customer.example", facts: [] });
  writeReceipt(tmp, { kind: "attest", agent: AGENT, tool: "attest", facts: [fact] });
  writeReceipt(tmp, { kind: "sign", agent: JANE, tool: "sign", facts: [fact] });
  writeReceipt(tmp, { kind: "deal", agent: AGENT, tool: "deal_offer", facts: [], deal_sha256: "cd".repeat(32) });
  const args = '{"order":"A-1","email":"bob@customer.example"}';
  process.env.STET_MANDATE = join(tmp, "mandate.json"); // the act receipts below name the mandate and its hash
  recordAction(tmp, { agent: AGENT, action: "answer", tool: "reply", args: "hi", result: "hello", outcome: "ok", decision: "allow" });
  const approval = makeApproval(privateKeyFromPem(jane.privatePem), { agent: AGENT, action: "issue_refund", amount: "150.00", currency: "USD", argsSha256: sha(args), by: JANE });
  recordAction(tmp, { agent: AGENT, action: "issue_refund", tool: "refund", amount: "150.00", currency: "USD", args, outcome: "ok", decision: "ask", approval, mandateFile: join(tmp, "mandate.json") });
  recordAction(tmp, { agent: AGENT, action: "issue_refund", tool: "refund", amount: "30.00", currency: "USD", outcome: "unknown", decision: "allow" });
  recordAction(tmp, { agent: AGENT, action: "delete_account", outcome: "blocked", decision: "deny" });
  recordAction(tmp, { agent: AGENT, action: "delete_account", outcome: "ok", decision: "deny" });
  delete process.env.STET_MANDATE;
  return readReceipts(tmp).map((r) => r.line);
}

test("each receipt kind: read, attest, sign, deal (Base Event) and act", () => {
  const lines = makeLog();
  const x = exportOcsf(lines, { publicPem: publicKeyPem(tmp), productVersion: "9.9.9" });
  expect(x.events).toHaveLength(lines.length);
  const ev = x.events.map(shape);
  expect(ev.map((e) => [e.unmapped.stet.kind, e.class_uid, e.activity_id, e.type_uid, e.severity_id])).toEqual([
    ["read", 6003, 2, 600302, 1],
    ["read", 6003, 2, 600302, 1],
    ["attest", 6003, 3, 600303, 1],
    ["sign", 6003, 3, 600303, 1],
    ["deal", 0, 99, 99, 1],
    ["act", 6003, 99, 600399, 1],
    ["act", 6003, 99, 600399, 1],
    ["act", 6003, 99, 600399, 3],
    ["act", 6003, 99, 600399, 3],
    ["act", 6003, 99, 600399, 4],
  ]);
  expect(x.by_class).toEqual([
    { class_uid: 6003, count: 9 },
    { class_uid: 0, count: 1 },
  ]);
  expect(ev[0]!.metadata).toMatchObject({ version: OCSF_VERSION, product: { name: "Stet", vendor_name: "Vantar Group LLC", version: "9.9.9" }, event_code: "read", profiles: ["ai_operation"] });
  // A keyed hash of the search text may leave; a text in clear may not.
  expect(ev[0]!.unmapped.stet.query_hmac).toBe(HMAC);
  expect(ev[1]!.unmapped.stet).toMatchObject({ query_withheld: true });
  expect("query_hmac" in ev[1]!.unmapped.stet).toBe(false);
  // A person as the actor: actor.user, no AI profile, and no e-mail.
  expect(ev[3]).toMatchObject({ type_name: "API Activity: Update", actor: { user: { uid: REDACTED_PERSON, type_id: 1 } }, src_endpoint: { uid: REDACTED_PERSON }, api: { operation: "sign" } });
  expect("ai_agent" in ev[3]! || "profiles" in (ev[3]!.metadata as object)).toBe(false);
  // deal: no class fits, so a Base Event with everything in unmapped.
  expect(ev[4]).toMatchObject({ class_name: "Base Event", category_uid: 0, activity_name: "deal", type_name: "Base Event: deal", message: "stet deal deal_offer" });
  expect(ev[4]!.unmapped.stet).toMatchObject({ kind: "deal", agent: AGENT, tool: "deal_offer", deal_sha256: "cd".repeat(32) });
  for (const k of ["actor", "api", "src_endpoint", "ai_agent"]) expect(k in ev[4]!).toBe(false);
  // act: the mandate is the policy; denied but ran is High.
  expect(ev[6]).toMatchObject({ disposition_id: 8, policy: { uid: join(tmp, "mandate.json"), type: "stet-mandate" } });
  expect("policy" in ev[0]!).toBe(false); // policy belongs to the security_control profile: act events only
  expect(ev[6]!.unmapped.stet).toMatchObject({ decision: "approved", mandate_sha256: sha(readFileSync(join(tmp, "mandate.json"))) });
  expect(ev[9]).toMatchObject({ severity: "High", status_id: 1, action_id: 2, disposition_id: 99, disposition: "Denied, call ran" });
  // Privacy: no raw search text, no argument or result data, no e-mail of a person.
  const text = x.lines.join("\n");
  for (const raw of ["refund for order 123", "bob@customer.example", "jane@acme.example", "A-1", "hello"]) expect(text).not.toContain(raw);
  // With the folder's pseudonym function the person is stable and still not an e-mail.
  const p = exportOcsf(lines, { publicPem: publicKeyPem(tmp), person: (id) => pseudonym(tmp, id) });
  expect(p.events[3]!.unmapped.stet.agent).toMatch(/^person:anon-[0-9a-f]{16}$/);
  expect(p.events[6]!.unmapped.stet.approved_by).toBe(p.events[3]!.unmapped.stet.agent);
  expect(p.lines.join("\n")).not.toContain("jane@acme.example");
});

test("an act receipt without a decision the table knows, a time that does not parse, no agent, or a repeated id is refused", () => {
  writeReceipt(tmp, { kind: "act", agent: AGENT, tool: "x", facts: [], action: "x", outcome: "ok" });
  expect(() => exportOcsf(readReceipts(tmp).map((r) => r.line), { publicPem: publicKeyPem(tmp) })).toThrow("has no mapping");
  rmSync(join(tmp, ".stet"), { recursive: true, force: true });
  rmSync(join(tmp, "state"), { recursive: true, force: true });
  writeReceipt(tmp, { kind: "read", agent: AGENT, tool: "get", facts: [], ts: "not a time" } as never);
  expect(() => exportOcsf(readReceipts(tmp).map((r) => r.line), { publicPem: publicKeyPem(tmp) })).toThrow("ts is not a time");
  rmSync(join(tmp, ".stet"), { recursive: true, force: true });
  rmSync(join(tmp, "state"), { recursive: true, force: true });
  writeReceipt(tmp, { kind: "read", agent: "", tool: "get", facts: [] });
  expect(() => exportOcsf(readReceipts(tmp).map((r) => r.line), { publicPem: publicKeyPem(tmp) })).toThrow("no agent");
  rmSync(join(tmp, ".stet"), { recursive: true, force: true });
  rmSync(join(tmp, "state"), { recursive: true, force: true });
  writeReceipt(tmp, { kind: "read", agent: AGENT, tool: "get", facts: [], id: "same" } as never);
  writeReceipt(tmp, { kind: "read", agent: AGENT, tool: "get", facts: [], id: "same" } as never);
  expect(() => exportOcsf(readReceipts(tmp).map((r) => r.line), { publicPem: publicKeyPem(tmp) })).toThrow("appears twice");
});

const run = (args: string[], root = tmp) => Bun.spawnSync(["bun", CLI, ...args, "--root", root, "--json"], { env: { ...process.env, STET_STATE_DIR: join(tmp, "state") } });
const json = (r: ReturnType<typeof run>) => JSON.parse(r.stdout.toString());

test("CLI: stet receipts export --format ocsf in the folder, with --since, --out and the folder's pseudonyms", () => {
  const lines = makeLog();
  const e = run(["receipts", "export", "--format", "ocsf"]);
  expect(e.exitCode).toBe(0);
  const target = join(tmp, ".stet", "ocsf-events.jsonl");
  expect(json(e)).toMatchObject({ ok: true, count: 10, receipts: 10, before_since: 0, ocsf_version: "1.10.0", people: "pseudonym" });
  expect(json(e).file.endsWith(join(".stet", "ocsf-events.jsonl"))).toBe(true);
  const text = readFileSync(target, "utf8");
  expect(text.endsWith("\n")).toBe(true);
  const events = text.split("\n").filter(Boolean).map((l) => JSON.parse(l) as OcsfEvent);
  expect(events.map(shape).map((x) => x.unmapped.stet.receipt_sha256)).toEqual(lines.map((l) => sha(l)));
  expect(events[0]!.metadata).toMatchObject({ product: { version: JSON.parse(readFileSync(join(import.meta.dir, "..", "package.json"), "utf8")).version } });
  expect(events[3]!.unmapped.stet.agent).toBe(pseudonym(tmp, JANE));
  for (const raw of ["refund for order 123", "bob@customer.example", "jane@acme.example"]) expect(text).not.toContain(raw);
  // --since and --out
  const out = join(tmp, "siem", "new.jsonl");
  const since = JSON.parse(lines[5]!).ts as string;
  const s = run(["receipts", "export", "--format", "ocsf", "--since", since, "--out", out]);
  expect(s.exitCode).toBe(0);
  const n = lines.filter((l) => Date.parse(JSON.parse(l).ts) >= Date.parse(since)).length;
  expect(json(s)).toMatchObject({ ok: true, count: n, receipts: 10, before_since: 10 - n, since: new Date(since).toISOString() });
  expect(readFileSync(out, "utf8").split("\n").filter(Boolean)).toHaveLength(n);
  // Nothing after --since: an empty file and exit 0 (a scheduled run with no new receipts is not an error).
  const none = run(["receipts", "export", "--format", "ocsf", "--since", "2099-01-01", "--out", out]);
  expect(none.exitCode).toBe(0);
  expect(json(none)).toMatchObject({ count: 0, before_since: 10 });
  expect(readFileSync(out, "utf8")).toBe("");
  for (const bad of [["--since", "yesterday"], ["--since"]]) {
    const b = run(["receipts", "export", "--format", "ocsf", ...bad]);
    expect(b.exitCode).toBe(2);
    expect(json(b).error.code).toBe("BAD_ARGS");
  }
  // publish.people: show keeps person ids as written.
  writeFileSync(join(tmp, ".stet", "config.yml"), "publish:\n  people: show\n");
  expect(json(run(["receipts", "export", "--format", "ocsf", "--out", out]))).toMatchObject({ people: "show" });
  expect(readFileSync(out, "utf8")).toContain("person:jane@acme.example");
});

test("CLI: a changed line or a cut log in the folder exports nothing (exit 2), as --format audit-record", () => {
  makeLog();
  const out = join(tmp, "events.jsonl");
  const dir = join(tmp, ".stet", "receipts");
  const f = join(dir, readReceipts(tmp).length ? (require("node:fs").readdirSync(dir) as string[]).filter((x) => x.endsWith(".jsonl"))[0]! : "");
  const orig = readFileSync(f, "utf8");
  writeFileSync(f, orig.replace('"amount":"150.00"', '"amount":"15.00"'));
  for (const format of ["ocsf", "audit-record"]) {
    const t = run(["receipts", "export", "--format", format, "--out", out]);
    expect(t.exitCode).toBe(2);
    expect(json(t).error).toMatchObject({ code: "BAD_ARGS" });
    expect(json(t).error.message).toContain("nothing exported");
    expect(existsSync(out)).toBe(false);
  }
  // The last line removed: every signature and link is fine, only the head kept outside the folder shows it.
  writeFileSync(f, orig.split("\n").filter(Boolean).slice(0, -1).join("\n") + "\n");
  const cut = run(["receipts", "export", "--format", "ocsf", "--out", out]);
  expect(cut.exitCode).toBe(2);
  expect(json(cut).error.message).toContain("truncated");
  expect(existsSync(out)).toBe(false);
});

test("CLI: --file with --key outside the folder; no key, a wrong key, a tampered file and an unknown format exit 2", () => {
  const empty = join(tmp, "elsewhere");
  mkdirSync(empty);
  const out = join(tmp, "events.jsonl");
  const ok = run(["receipts", "export", "--format", "ocsf", "--file", join(VEC, "gateway", "chain.jsonl"), "--key", join(VEC, "gateway", "receipt.pub.pem"), "--gateway-key", join(VEC, "gateway", "gateway.pub.pem"), "--out", out], empty);
  expect(ok.exitCode).toBe(0);
  // No folder key here to make a pseudonym, and no config that says show: person ids are redacted.
  expect(json(ok)).toMatchObject({ ok: true, count: 2, receipts: 2, people: "redacted", by_class: [{ class_uid: 6003, count: 2 }] });
  readFileSync(out, "utf8").split("\n").filter(Boolean).forEach((l) => shape(JSON.parse(l)));
  expect(existsSync(join(empty, ".stet"))).toBe(false); // the export makes no key and no folder
  rmSync(out);
  const fails: [string[], string, string][] = [
    [["--format", "ocsf", "--file", join(VEC, "valid.jsonl")], "BAD_ARGS", "--key <public.pem> is required"],
    [["--format", "ocsf", "--file", join(VEC, "valid.jsonl"), "--key", join(VEC, "seq", "public.pem")], "BAD_ARGS", "does not verify"],
    [["--format", "ocsf", "--file", join(VEC, "gateway", "chain.jsonl"), "--key", join(VEC, "gateway", "receipt.pub.pem")], "BAD_ARGS", "bad_signature"],
    [["--format", "ocsf", "--file", join(VEC, "tampered.jsonl"), "--key", join(VEC, "public.pem")], "BAD_ARGS", "bad_signature"],
    [["--format", "ocsf", "--file", join(VEC, "broken-chain.jsonl"), "--key", join(VEC, "public.pem")], "BAD_ARGS", "broken_chain"],
    [["--format", "ocsf", "--file", join(tmp, "missing.jsonl"), "--key", join(VEC, "public.pem")], "NOT_FOUND", "receipt file not found"],
    [["--format", "ocsf", "--file", join(VEC, "valid.jsonl"), "--key", join(tmp, "missing.pem")], "NOT_FOUND", "key not found"],
    [["--format", "cef"], "BAD_ARGS", "--format scitt"],
    [[], "BAD_ARGS", "--format scitt"],
  ];
  for (const [args, code, part] of fails) {
    const r = run(["receipts", "export", ...args, "--out", out], empty);
    expect(r.exitCode).toBe(2);
    expect(json(r).error.code).toBe(code);
    expect(json(r).error.message).toContain(part);
    expect(existsSync(out)).toBe(false);
  }
  expect(json(run(["receipts", "export", "--format", "cef"], empty)).error.message).toContain("--format ocsf");
  // An empty log: nothing to export (exit 2, NOT_FOUND), as --format audit-record with no act receipts.
  const nothing = join(tmp, "empty.jsonl");
  writeFileSync(nothing, "");
  const n = run(["receipts", "export", "--format", "ocsf", "--file", nothing, "--key", join(VEC, "public.pem"), "--out", out], empty);
  expect(n.exitCode).toBe(2);
  expect(json(n).error).toMatchObject({ code: "NOT_FOUND", message: "no receipts to export" });
  expect(existsSync(out)).toBe(false);
});
