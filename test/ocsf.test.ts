import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { recordAction } from "../src/act";
import { makeApproval } from "../src/approval";
import { generateEd25519, generateP256, keyFingerprint, privateKeyFromPem, sha, signWith } from "../src/keys";
import { approvalState, CLASS_API_ACTIVITY, CLASS_BASE_EVENT, eventLine, exportOcsf, mandateName, mapAct, OCSF_VERSION, OcsfExportError, parseAfter, parseSince, REDACTED_PERSON, streamOcsf, strictIsoMs, typeUid, type OcsfEvent } from "../src/ocsf";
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
  policy: ["uid", "name", "type"],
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
  const s = e.unmapped.stet;
  // Required by the base event: activity_id, category_uid, class_uid, metadata (version, product), severity_id, time, type_uid.
  expect(e.type_uid).toBe(e.class_uid * 100 + e.activity_id);
  expect(get(e, "metadata.version")).toBe(OCSF_VERSION);
  expect(get(e, "metadata.product.name")).toBe("Stet");
  expect(Number.isSafeInteger(e.time)).toBe(true);
  expect([1, 2, 3, 4]).toContain(e.severity_id);
  expect([0, 1, 2]).toContain(e.status_id as number);
  expect(typeof get(e, "metadata.uid") === "string" && get(e, "metadata.uid") !== "" && get(e, "metadata.uid") !== "undefined").toBe(true);
  if (s.unmappable === undefined) {
    expect(e.time > 1_500_000_000_000).toBe(true); // epoch milliseconds, not seconds
    expect(e.time).toBe(Date.parse(get(e, "metadata.original_time") as string));
    expect(get(e, "metadata.uid")).toBe(s.receipt_id as string);
  } else {
    // In any class: High. Only an act receipt with a usable decision and outcome keeps its class (N-002).
    expect(e.severity_id).toBe(4);
    if (e.class_uid === CLASS_BASE_EVENT) expect(e.status_id).toBe(0);
    else expect(s.kind).toBe("act");
  }
  // Signer-written text never leaves as metadata.original_time unless it is a strict ISO time (N-002).
  if (get(e, "metadata.original_time") !== undefined) expect(strictIsoMs(get(e, "metadata.original_time"))).toBe(e.time);
  // The export verifies no approval, so no event says Approved (N-001).
  expect(e.disposition_id).not.toBe(8);
  expect(e.disposition).not.toBe("Approved");
  if (e.class_uid === CLASS_API_ACTIVITY) {
    expect(e.category_uid).toBe(6);
    expect([2, 3, 99]).toContain(e.activity_id);
    // Required by API Activity: actor (at least one of its members), api.operation, src_endpoint (at least one member).
    expect(typeof get(e, "api.operation") === "string" && get(e, "api.operation") !== "").toBe(true);
    expect(get(e, "actor.application.uid") ?? get(e, "actor.user.uid")).toBe((s.agent as string | undefined) ?? "unknown");
    expect(get(e, "src_endpoint.uid")).toBe((s.agent as string | undefined) ?? "unknown");
    expect(e.type_name).toBe(`API Activity: ${{ 2: "Read", 3: "Update", 99: "Other" }[e.activity_id as 2 | 3 | 99]}`);
  } else {
    expect(e.class_uid).toBe(CLASS_BASE_EVENT);
    expect(e.category_uid).toBe(0);
    expect(e.activity_id).toBe(99);
    expect(e.type_name).toBe("Base Event: Other");
  }
  if (e.activity_id === 99) expect(typeof e.activity_name === "string" && e.activity_name !== "").toBe(true);
  // What a SIEM needs to check the event against the signed log.
  for (const k of ["receipt_sha256", "signer_key_sha256"]) expect(s[k]).toMatch(/^[0-9a-f]{64}$/);
  expect("prev" in s && "mandate" in s && "mandate_sha256" in s).toBe(true);
  expect(s.verification).toMatchObject({ signature_ok: true, chain_ok: true });
  for (const k of ["head_checked", "key_source", "key_sha256", "log_count", "log_head_sha256"]) expect(k in (s.verification as object)).toBe(true);
  if (s.kind === "act" && e.class_uid === CLASS_API_ACTIVITY) {
    expect(["allowed", "denied", "asked", "approved", "approval_malformed", "approved_name_only"]).toContain(s.decision as string);
    expect(s.reason_code).toBeNull();
    expect(profiles).toContain("security_control");
    expect([1, 2, 3]).toContain(e.action_id as number);
    // Denied (2) only for a call that did not run.
    if (e.action_id === 2) expect(s.outcome).toBe("blocked");
    if (s.outcome === "blocked") expect(e).toMatchObject({ action_id: 2, disposition_id: 2 });
  } else {
    expect("decision" in s).toBe(false);
    expect("disposition_id" in e).toBe(false);
  }
  // One event is one line for every reader.
  expect(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(eventLine(e))).toBe(false);
  return e;
}

/** Append one signed, chained line to an in-memory log. `fields` override the defaults; a value `undefined` removes a field. */
function forge(lines: string[], privPem: string, fields: Record<string, unknown>): string[] {
  const body: Record<string, unknown> = { v: 1, id: crypto.randomUUID(), ts: new Date(Date.parse("2026-12-20T10:00:00.000Z") + lines.length * 1000).toISOString(), prev: lines.length ? sha(lines[lines.length - 1]!) : null, kind: "act", agent: "agent:acme.example/bot", tool: "t", facts: [], ...fields };
  for (const k of Object.keys(body)) if (body[k] === undefined) delete body[k];
  lines.push(JSON.stringify({ ...body, sig: signWith(privateKeyFromPem(privPem, { allowP256: true }), body) }));
  return lines;
}
const ACT = { action: "pay", decision: "allow", outcome: "ok" };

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
  expect(x).toMatchObject({ count: 3, total: 3, skipped: 0, unmappable: 0, ts_backwards: 0, log_count: 3, log_head_sha256: sha(lines[2]!) });
  expect(x.by_class).toEqual([{ class_uid: 6003, count: 3 }]);
  for (const [i, e] of x.events.entries()) {
    shape(e);
    expect(e).toMatchObject({ class_uid: 6003, activity_id: 2, type_uid: 600302, type_name: "API Activity: Read", severity_id: 1, status_id: 1 });
    expect(e.unmapped.stet).toMatchObject({ kind: "read", receipt_sha256: sha(lines[i]!), signer: "receipt_key", signer_key_sha256: keyFingerprint(pub), prev: i ? sha(lines[i - 1]!) : null });
    expect(e.unmapped.stet.verification).toEqual({ signature_ok: true, chain_ok: true, head_checked: false, key_sha256: keyFingerprint(pub), key_source: "flag", log_count: 3, log_head_sha256: sha(lines[2]!) });
    expect(JSON.parse(x.lines[i]!)).toEqual(e);
  }
  // The vector holds a search text in clear ("pro plan price", config receipts.query: plain): it must not leave.
  expect(JSON.parse(lines[0]!).query).toBe("pro plan price");
  const text = x.lines.join("\n");
  expect(text).not.toContain("pro plan price");
  // F-007 b: the mandate reference (here a URL) does not leave: its last part and its hash do.
  expect(x.events[0]!.unmapped.stet).toMatchObject({ query_withheld: true, mandate: "support-bot-2026", mandate_ref_sha256: sha("https://acme.example/mandates/support-bot-2026"), mandate_sha256: null });
  expect(text).not.toContain("https://acme.example");
  expect(x.events[1]!.unmapped.stet).toMatchObject({ mandate: null });
  expect("mandate_ref_sha256" in x.events[1]!.unmapped.stet).toBe(false);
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

test("vector p256: receipts signed with a P-256 key export; a high-S or changed signature exports nothing", () => {
  const pub = read("p256/public.pem");
  const x = exportOcsf(vecLines("p256/valid.jsonl"), { publicPem: pub });
  expect(x.events.map(shape).map((e) => [e.type_uid, e.unmapped.stet.signer_key_sha256])).toEqual([
    [600302, keyFingerprint(pub)],
    [600302, keyFingerprint(pub)],
  ]);
  expect(() => exportOcsf(vecLines("p256/high-s.jsonl"), { publicPem: pub })).toThrow("bad_signature");
  expect(() => exportOcsf(vecLines("p256/tampered.jsonl"), { publicPem: pub })).toThrow("bad_signature");
  // A fresh P-256 key with an act receipt.
  const k = generateP256();
  const y = exportOcsf(forge([], k.privatePem, ACT), { publicPem: k.publicPem });
  expect(shape(y.events[0]!)).toMatchObject({ type_uid: 600399, severity_id: 1 });
});

test("vector deal: a deal receipt is a Base Event with the deal hash in unmapped (F-013)", () => {
  const lines = vecLines("deal/chain.jsonl");
  const x = exportOcsf(lines, { publicPem: read("deal/public.pem"), nowMs: Date.parse("2027-01-01T00:00:00Z") }); // the vector's times, seen from a later run
  expect(x.by_class).toEqual([{ class_uid: 0, count: 3 }]);
  const ev = x.events.map(shape);
  expect(ev[0]).toMatchObject({ class_uid: 0, class_name: "Base Event", category_uid: 0, activity_id: 99, activity_name: "Deal", type_uid: 99, type_name: "Base Event: Other", severity_id: 1, status_id: 1, message: "stet deal deal_offer" });
  expect(ev.map((e) => e.unmapped.stet.tool)).toEqual(["deal_offer", "deal_accept", "deal_cancel"]);
  expect(ev[0]!.unmapped.stet).toMatchObject({ kind: "deal", agent: "agent:acme.example/buyer-bot", deal_sha256: JSON.parse(lines[0]!).deal_sha256 });
  for (const k of ["actor", "api", "src_endpoint", "ai_agent"]) expect(k in ev[0]!).toBe(false);
  expect("unmappable" in ev[0]!.unmapped.stet).toBe(false);
});

test("a kind this export does not know is a Base Event with status Unknown, not Success (F-013)", () => {
  const k = generateEd25519();
  const x = exportOcsf(forge([], k.privatePem, { kind: "future" }), { publicPem: k.publicPem });
  expect(shape(x.events[0]!)).toMatchObject({ class_uid: 0, type_uid: 99, type_name: "Base Event: Other", activity_name: "future", status_id: 0, status: "Unknown", severity_id: 1 });
});

test("vector gateway: an act receipt is API Activity: Other (Tool Call), signed by the gateway key", () => {
  const lines = vecLines("gateway/chain.jsonl");
  const pub = read("gateway/receipt.pub.pem");
  const gw = read("gateway/gateway.pub.pem");
  // Without the gateway key the log does not verify: nothing is exported.
  expect(() => exportOcsf(lines, { publicPem: pub })).toThrow("does not verify");
  const x = exportOcsf(lines, { publicPem: pub, gatewayPem: gw, keySource: "folder" });
  const [r, a] = x.events.map(shape) as [OcsfEvent, OcsfEvent];
  expect(r).toMatchObject({ type_uid: 600302, ai_agent: { uid: "agent:acme.example/support-bot" }, ai_capability: { name: "search", type_id: 1 } });
  expect(r.unmapped.stet).toMatchObject({ signer: "receipt_key", verification: { key_source: "folder", key_sha256: keyFingerprint(pub) } });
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
    action: "Allowed",
    disposition_id: 1,
    api: { operation: "answer" },
    actor: { application: { uid: "agent:acme.example/support-bot" } },
    ai_capability: { name: "answer", type_id: 1, source_id: 1, source: "MCP" },
    ai_status: { permission_result_id: 1 },
    metadata: { profiles: ["ai_operation", "security_control"] },
  });
  // The gateway key is never a folder key for this export: its source is always the flag.
  expect(a.unmapped.stet).toMatchObject({ decision: "allowed", mandate_decision: "allow", outcome: "ok", checked_by: "gateway", signer: "gateway_key", signer_key_sha256: keyFingerprint(gw), verification: { key_source: "flag", key_sha256: keyFingerprint(gw) }, args_sha256: JSON.parse(lines[1]!).args_sha256, result_sha256: JSON.parse(lines[1]!).result_sha256 });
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

test("a kill-switch drill: the record is in unmapped.stet.drill, a passed drill is Informational, a failed one keeps its severity (D-004)", () => {
  const k = generateEd25519();
  const key = privateKeyFromPem(k.privatePem);
  const lines: string[] = [];
  const add = (x: object) => {
    const body = { v: 1, id: `r${lines.length}`, ts: `2026-12-01T10:00:0${lines.length}Z`, kind: "act", agent: "agent:acme.com/bot", tool: "stet agent drill", action: "stet.drill", outcome: "blocked", decision: "deny", facts: [], prev: lines.length ? sha(lines.at(-1)!) : null, ...x };
    lines.push(JSON.stringify({ ...body, sig: signWith(key, body) }));
  };
  const drill = { mode: "local_stop", started_at: "2026-12-01T09:59:59.000Z", ended_at: "2026-12-01T10:00:00.000Z", result: "pass", reasons: [], probes: { before: "allowed", stopped: "stopped", after: "allowed" }, time_to_deny_ms: 2, restored: true };
  const revocation = { expect: "good", max_age_s: 300, list_updated: "2026-12-01T09:00:00.000Z", serial: "sac_2026_000001" };
  add({ drill });
  add({ drill: { ...drill, result: "fail", reasons: ["probe_not_stopped"] } });
  add({ drill: { ...drill, mode: "revocation", probes: { status: "good" }, by: "person:jane@acme.com", revocation } });
  add({ drill, tool: "refund", outcome: "ok" }); // a call that ran against a deny: the member does not lower it
  add({ drill, tool: "refund" }); // a blocked call of another tool: not a drill of stet agent drill
  add({ drill: { ...drill, note: "jane@acme.com", reasons: ["ok_code", "free text of the signer"], probes: { before: "a b", other: "x" }, by: 7, revocation: { serial: "x y", extra: 1 } } });
  add({ drill: "pass" });
  add({});
  const ev = exportOcsf(lines, { publicPem: k.publicPem }).events.map(shape);
  const got = (i: number) => ev[i]!.unmapped.stet.drill;
  expect(got(0)).toEqual(drill);
  expect(ev[0]).toMatchObject({ severity_id: 1, severity: "Informational", action_id: 2, disposition_id: 2 });
  expect(got(1)).toEqual({ ...drill, result: "fail", reasons: ["probe_not_stopped"] });
  expect(ev[1]).toMatchObject({ severity_id: 3, severity: "Medium" });
  // A person's id leaves only through the same rule as every other person id.
  expect(got(2)).toEqual({ ...drill, mode: "revocation", probes: { status: "good" }, by: REDACTED_PERSON, revocation });
  expect(ev[2]!.severity_id).toBe(1);
  expect(ev[3]!.severity_id).toBe(4);
  expect(ev[4]!.severity_id).toBe(3);
  // Only the members of a drill record, and only codes, times, numbers and serials: no free text of the signer.
  expect(got(5)).toEqual({ ...drill, reasons: ["ok_code"], probes: {}, revocation: {} });
  expect(JSON.stringify(ev)).not.toContain("jane");
  expect(JSON.stringify(ev)).not.toContain("free text");
  // Not an object, or no member: no field, and the severity of the table.
  for (const i of [6, 7]) {
    expect("drill" in ev[i]!.unmapped.stet).toBe(false);
    expect(ev[i]!.severity_id).toBe(3);
  }
});

test("V-008: a drill is Informational only when nothing in its receipt speaks against a pass", () => {
  const k = generateEd25519();
  const key = privateKeyFromPem(k.privatePem);
  const local = { mode: "local_stop", started_at: "2026-12-01T09:59:59.000Z", ended_at: "2026-12-01T10:00:00.000Z", result: "pass", reasons: [], probes: { before: "allowed", stopped: "stopped", after: "allowed" }, time_to_deny_ms: 2, restored: true };
  const rev = (expect: string, status: string, reasons: string[]) => ({ ...local, mode: "revocation", restored: undefined, time_to_deny_ms: undefined, reasons, probes: { status }, revocation: { expect, max_age_s: 300 } });
  const severity = (x: object) => {
    const body = JSON.parse(JSON.stringify({ v: 1, id: "r0", ts: "2026-12-01T10:00:00Z", kind: "act", agent: "agent:acme.com/bot", tool: "stet agent drill", action: "stet.drill", outcome: "blocked", decision: "deny", facts: [], prev: null, ...x }));
    return exportOcsf([JSON.stringify({ ...body, sig: signWith(key, body) })], { publicPem: k.publicPem }).events.map(shape)[0]!.severity_id;
  };
  const already = { ...local, restored: undefined, time_to_deny_ms: undefined, probes: { stopped: "stopped" } };
  // What stet agent drill writes for a pass.
  for (const drill of [local, { ...already, reasons: ["stop_already_active"] }, { ...already, reasons: ["stop_already_active", "stop_left_by_drill"] }, rev("good", "good", []), rev("revoked", "revoked", ["revoked"])]) expect([drill, severity({ drill })]).toEqual([drill, 1]);
  // Money, or a record that says "pass" and something else too: the severity of the table.
  const no: object[] = [
    { drill: local, amount: "100.00", currency: "EUR" },
    { drill: local, currency: "EUR" },
    { drill: { ...local, reasons: ["probe_not_stopped"] } },
    { drill: { ...local, reasons: ["free text"] } },
    { drill: { ...local, reasons: undefined } },
    { drill: { ...local, reasons: [null] } },
    { drill: { ...local, reasons: ["stop_already_active", "drill_in_progress"] } },
    { drill: { ...local, probes: { before: "allowed", stopped: "allowed", after: "allowed" } } },
    { drill: { ...local, probes: { before: "allowed", stopped: "stopped", after: "stopped" } } },
    { drill: { ...local, probes: { stopped: "stopped" } } }, // no decision before, and no stop that was there already
    { drill: { ...local, probes: undefined } },
    { drill: { ...local, restored: false } },
    { drill: { ...local, mode: "other" } },
    { drill: rev("good", "revoked", []) },
    { drill: rev("good", "good", ["revoked"]) },
    { drill: rev("revoked", "good", []) },
    { drill: rev("revoked", "revoked", ["revoked", "expired"]) },
    { drill: { ...rev("good", "good", []), revocation: undefined } },
  ];
  for (const x of no) expect([x, severity(x)]).toEqual([x, 3]);
});

test("vector approval: ask with a well-formed approval is 'attached, not verified', never Approved, without the approver's e-mail (F-001, N-001)", () => {
  const lines = vecLines("approval/act-approval.jsonl");
  const x = exportOcsf(lines, { publicPem: read("approval/public.pem") });
  const e = shape(x.events[0]!);
  expect(e).toMatchObject({ type_uid: 600399, severity_id: 2, severity: "Low", status_id: 1, action_id: 1, action: "Allowed", disposition_id: 99, disposition: "Approval attached, not verified by this export", api: { operation: "issue_refund" }, ai_status: { permission_result_id: 99, permission_result: "ask" } });
  const approval = JSON.parse(lines[0]!).approval;
  expect(e.unmapped.stet).toMatchObject({ decision: "approved", approval_verified: false, mandate_decision: "ask", amount: "150.00", currency: "USD", approved_by: REDACTED_PERSON, approval_signer: REDACTED_PERSON, approval_key_sha256: approval.key_sha256 });
  expect(e.unmapped.stet.approval_sha256).toMatch(/^[0-9a-f]{64}$/);
  expect(e.status_detail).toContain("not verified by this export");
  expect(approvalState(JSON.parse(lines[0]!))).toBe("well_formed");
  expect(x.lines[0]).not.toContain("anna@acme.example");
  expect(x.lines[0]).not.toContain(approval.sig);
  // `show` (config publish.people: show) keeps the id as written.
  const shown = exportOcsf(lines, { publicPem: read("approval/public.pem"), person: (id) => id });
  expect(shown.events[0]!.unmapped.stet).toMatchObject({ approved_by: "person:anna@acme.example" });
});

test("a typed approver name without a signed approval is not Approved (F-001)", () => {
  const k = generateEd25519();
  const ask = { action: "issue_refund", amount: "9000.00", currency: "USD", decision: "ask", outcome: "ok" };
  const lines = forge([], k.privatePem, { ...ask, approved_by: "person:x" }); // name only
  forge(lines, k.privatePem, { ...ask, approval: { type: "stet-approval", approver: "person:x" } }); // an approval that did not count: no approved_by
  forge(lines, k.privatePem, ask); // nothing
  const ev = exportOcsf(lines, { publicPem: k.publicPem }).events.map(shape);
  expect(ev[0]).toMatchObject({ action_id: 3, action: "Observed", disposition_id: 99, disposition: "Approver named, no signed approval", severity_id: 3, status_id: 1 });
  expect(ev[0]!.unmapped.stet).toMatchObject({ decision: "approved_name_only", approval_verified: false });
  for (const e of [ev[1]!, ev[2]!]) {
    expect(e).toMatchObject({ action_id: 3, disposition_id: 15, disposition: "Detected", severity_id: 4 });
    expect(e.unmapped.stet.decision).toBe("asked");
    expect("approval_verified" in e.unmapped.stet).toBe(false);
  }
});

test("an approval object that is not a valid stet-approval for the named approver is never Approved or Informational (N-001)", () => {
  const k = generateEd25519();
  const jane = generateEd25519();
  const ask = { action: "wire.send", amount: "990000.00", currency: "USD", decision: "ask", outcome: "ok" };
  const good = makeApproval(privateKeyFromPem(jane.privatePem), { agent: "agent:acme.example/bot", action: "wire.send", amount: "990000.00", currency: "USD", by: "person:jane@acme.example" }, new Date("2026-12-20T10:00:00.000Z"));
  expect(approvalState({ ...ask, agent: "agent:acme.example/bot", ts: "2026-12-20T10:00:05.000Z", approved_by: "person:jane@acme.example", approval: good })).toBe("well_formed");
  const bad: [string, unknown, unknown][] = [
    ["an empty object", "CISO", {}],
    ["a few fields", "person:x", { type: "stet-approval", approver: "person:x", key_sha256: "ab".repeat(32), sig: "zz" }],
    ["not an object", "person:x", "yes"],
    ["null", "person:x", null],
    ["a list", "person:x", [good]],
    ["a real approval by another person than approved_by", "person:cfo@acme.example", good],
    ["an extra field", "person:jane@acme.example", { ...good, note: "x" }],
    ["no signature", "person:jane@acme.example", { ...good, sig: undefined }],
  ];
  const lines: string[] = [];
  for (const [, by, approval] of bad) forge(lines, k.privatePem, { ...ask, approved_by: by, approval });
  forge(lines, k.privatePem, { ...ask, approved_by: "person:Jane@Acme.example", approval: good }); // the same approver in another case
  forge(lines, k.privatePem, { ...ask, outcome: "unknown", approved_by: "person:jane@acme.example", approval: good });
  forge(lines, k.privatePem, { ...ask, outcome: "blocked", approved_by: "CISO", approval: {} });
  const x = exportOcsf(lines, { publicPem: k.publicPem });
  const ev = x.events.map(shape);
  for (const [i, [name]] of bad.entries()) {
    expect([name, ev[i]!.action_id, ev[i]!.disposition_id, ev[i]!.disposition, ev[i]!.severity_id, ev[i]!.unmapped.stet.decision, ev[i]!.unmapped.stet.approval_verified]).toEqual([name, 3, 99, "Approval object not valid", 4, "approval_malformed", false]);
    expect("unmappable" in ev[i]!.unmapped.stet).toBe(false);
  }
  // A well-formed approval: allowed to pass, but Low, not Informational, and it says what was not checked.
  expect(ev[8]).toMatchObject({ action_id: 1, disposition_id: 99, disposition: "Approval attached, not verified by this export", severity_id: 2 });
  expect(ev[8]!.unmapped.stet).toMatchObject({ decision: "approved", approval_verified: false });
  expect(ev[9]).toMatchObject({ action_id: 1, disposition_id: 99, severity_id: 3, status_id: 0 });
  // Blocked: the call did not run, whatever the approval says.
  expect(ev[10]).toMatchObject({ action_id: 2, disposition_id: 2, severity_id: 2 });
  expect(x.lines.join("\n")).not.toContain('"disposition_id":8');
  expect(x.lines.join("\n")).not.toContain("jane@");
});

test("an approval in the right form for ANOTHER call, amount or time is approval_malformed, High, with the reasons (P-001)", () => {
  const k = generateEd25519();
  const cfo = generateEd25519();
  const CFO = "person:CFO@acme.example";
  const BOT = "agent:acme.example/billing-bot";
  const wire = { agent: BOT, action: "wire.send", amount: "990000.00", currency: "USD", decision: "ask", outcome: "ok", approved_by: CFO, ts: "2026-12-20T10:00:05.000Z" };
  const priv = privateKeyFromPem(cfo.privatePem);
  const at = new Date("2026-12-20T10:00:00.000Z");
  const forWire = { agent: BOT, action: "wire.send", amount: "990000.00", currency: "USD", by: CFO };
  // The review's case: a real-looking approval for a coffee, another agent, expired 11 months before, made-up signature.
  const coffee = { ...makeApproval(priv, { agent: "agent:acme.example/some-other-agent", action: "coffee.order", amount: "3.50", currency: "USD", by: CFO }, new Date("2026-01-20T10:00:00.000Z")), sig: "made-up" };
  const cases: [string, Record<string, unknown>, string[]][] = [
    ["another agent, action, amount, and expired", { approval: coffee }, ["agent: the approval is for another agent", "action: the approval is for another action", "amount: the approval is for 3.50 USD", "expired"]],
    ["another amount", { approval: makeApproval(priv, { ...forWire, amount: "9.00" }, at) }, ["amount: the approval is for 9.00 USD, the call is 990000.00 USD"]],
    ["no amount in the approval", { approval: makeApproval(priv, { agent: BOT, action: "wire.send", by: CFO }, at) }, ["amount:"]],
    ["expired the day before", { approval: makeApproval(priv, forWire, new Date("2026-12-19T10:00:00.000Z")) }, ["expired"]],
    ["made after the call", { approval: makeApproval(priv, forWire, new Date("2026-12-20T11:00:00.000Z")) }, ["later than the call"]],
    ["other arguments", { args_sha256: "aa".repeat(32), approval: makeApproval(priv, { ...forWire, argsSha256: "bb".repeat(32) }, at) }, ["args_sha256"]],
    ["a call for a requester, approval for none", { on_behalf_of: "mary@example.com", approval: makeApproval(priv, forWire, at) }, ["on_behalf_of: the approval is for another requester"]],
    ["an extra field whose name is an e-mail", { approval: { ...makeApproval(priv, forWire, at), "jane.doe@customer.example": 1 } }, ["unknown field in the approval"]],
    ["an action text that is an e-mail", { approval: makeApproval(priv, { ...forWire, action: "pay bob@customer.example" }, at) }, ["action: the approval is for another action"]],
    ["valid at ts, but the call started before the approval", { started_at: "2026-12-20T09:00:00.000Z", approval: makeApproval(priv, forWire, at) }, ["later than the call"]],
  ];
  const lines: string[] = [];
  for (const [, f] of cases) forge(lines, k.privatePem, { ...wire, ...f });
  forge(lines, k.privatePem, { ...wire, approval: makeApproval(priv, forWire, at) }); // the right one
  forge(lines, k.privatePem, { ...wire, started_at: "2026-12-20T10:00:01.000Z", args_sha256: "aa".repeat(32), approval: makeApproval(priv, { ...forWire, argsSha256: "aa".repeat(32) }, at) }); // right, with arguments
  const x = exportOcsf(lines, { publicPem: k.publicPem });
  const ev = x.events.map(shape);
  for (const [i, [name, , parts]] of cases.entries()) {
    const e = ev[i]!;
    expect([name, e.unmapped.stet.decision, e.action_id, e.disposition, e.severity_id, e.unmapped.stet.approval_verified]).toEqual([name, "approval_malformed", 3, "Approval object not valid", 4, false]);
    for (const part of parts) {
      expect([name, String(e.status_detail).includes(part)]).toEqual([name, true]);
      expect((e.unmapped.stet.approval_problems as string[]).some((p) => p.includes(part))).toBe(true);
    }
  }
  for (const e of [ev[10]!, ev[11]!]) {
    expect(e).toMatchObject({ action_id: 1, disposition: "Approval attached, not verified by this export", severity_id: 2 });
    expect(e.unmapped.stet).toMatchObject({ decision: "approved", approval_verified: false });
    expect("approval_problems" in e.unmapped.stet).toBe(false);
  }
  // The reasons never carry an id that is not agent:…
  const text = x.lines.join("\n");
  for (const raw of ["mary@", "CFO@", "cfo@", "customer.example", "coffee"]) expect(text).not.toContain(raw); // R-001: nothing the approval's writer chose
  // Every reason is one of a fixed set of texts, or holds only values that passed a form check (amount, currency, times).
  for (const e of ev) for (const p of (e.unmapped.stet.approval_problems as string[] | undefined) ?? []) expect(p).toMatch(/^(unknown field in the approval|agent: the approval is for another agent|action: the approval is for another action|on_behalf_of: the approval is for another requester|amount: the approval is for (no amount|[0-9.]+ [A-Z]{3}), the call is (no amount|[0-9.]+ [A-Z]{3})|args_sha256: the approval is for other arguments|expired: the approval was valid until [0-9TZ:.-]+, the call is at [0-9TZ:.-]+|the approval \([0-9TZ:.-]+\) is later than the call \([0-9TZ:.-]+\))$/);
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
  expect(() => exportOcsf(vecLines("seq/seq-missing.jsonl"), { publicPem: read("seq/public.pem") })).toThrow("seq_missing");
  expect(() => exportOcsf(vecLines("valid.jsonl"), { publicPem: generateEd25519().publicPem })).toThrow("does not verify");
  // --since and --after do not shorten the check: a bad line before the place still stops the export.
  expect(() => exportOcsf(vecLines("tampered.jsonl"), { publicPem: pub, sinceMs: Date.parse("2030-01-01T00:00:00Z") })).toThrow("does not verify");
  expect(() => exportOcsf(vecLines("tampered.jsonl"), { publicPem: pub, after: sha(vecLines("tampered.jsonl")[1]!) })).toThrow("bad_signature");
  const lines = vecLines("valid.jsonl");
  expect(() => exportOcsf([lines[0]!, lines[2]!], { publicPem: pub })).toThrow("broken_chain");
  expect(() => exportOcsf([...lines, "{"], { publicPem: pub })).toThrow("bad_json");
  expect(() => exportOcsf([...lines, "[1]"], { publicPem: pub })).toThrow("bad_json");
  // The message lists every bad line, as the log verifier does, and no event leaves after the first problem.
  const got: string[] = [];
  const bad = [lines[0]!, lines[1]!.replace('"tool":"get"', '"tool":"got"'), lines[2]!.replace('"tool":"get"', '"tool":"got"')];
  expect(() => streamOcsf(bad, { publicPem: pub }, (l) => got.push(l))).toThrow(new RegExp(`${JSON.parse(lines[1]!).id} bad_signature.*${JSON.parse(lines[2]!).id} bad_signature`));
  expect(got.length).toBeLessThanOrEqual(1);
  // Same verdict as the log verifier for every vector file.
  const { verifyLines } = require("../src/receipts");
  for (const [f, key] of [["valid.jsonl", "public.pem"], ["tampered.jsonl", "public.pem"], ["broken-chain.jsonl", "public.pem"], ["seq/valid.jsonl", "seq/public.pem"], ["seq/bad-seq.jsonl", "seq/public.pem"], ["p256/high-s.jsonl", "p256/public.pem"]] as const) {
    let ok = true;
    try {
      exportOcsf(vecLines(f), { publicPem: read(key) });
    } catch {
      ok = false;
    }
    expect(ok).toBe(verifyLines(vecLines(f), read(key)).ok);
  }
});

test("streamOcsf hands over each event as it is made (F-008)", () => {
  const lines = vecLines("seq/valid.jsonl");
  const seenAt: number[] = [];
  let n = 0;
  const s = streamOcsf(lines, { publicPem: read("seq/public.pem") }, (line, ev) => {
    expect(JSON.parse(line)).toEqual(ev);
    seenAt.push(n++);
  });
  expect(seenAt).toEqual([0, 1, 2, 3]);
  expect(s).toMatchObject({ count: 4, total: 4, log_count: 4, log_head_sha256: sha(lines[3]!) });
});

test("--since filters by receipt time; the whole log is still verified and counted", () => {
  const lines = vecLines("seq/valid.jsonl"); // ts ...00.900Z, .905Z, .906Z, .907Z
  const pub = read("seq/public.pem");
  const x = exportOcsf(lines, { publicPem: pub, sinceMs: Date.parse("2026-12-14T21:15:00.906Z") });
  expect(x.events.map((e) => e.unmapped.stet.seq)).toEqual([2, 3]);
  expect(x).toMatchObject({ total: 4, skipped: 2, count: 2 });
  // The chain data of an event does not depend on the filter.
  expect(x.events[0]!.unmapped.stet).toMatchObject({ prev: sha(lines[1]!), verification: { log_count: 4, log_head_sha256: sha(lines[3]!) } });
  expect(exportOcsf(lines, { publicPem: pub, sinceMs: Date.parse("2027-01-01T00:00:00Z") })).toMatchObject({ events: [], lines: [], skipped: 4 });
});

test("--since: a back-dated receipt is still exported, flagged and at least Medium (F-003)", () => {
  const k = generateEd25519();
  const lines = forge([], k.privatePem, { ...ACT, ts: "2026-12-20T10:00:00.000Z" });
  forge(lines, k.privatePem, { ...ACT, ts: "2026-12-20T11:00:00.000Z" });
  // Written last, dated before the run's --since: a denied wire that ran.
  forge(lines, k.privatePem, { action: "wire.send", amount: "990000.00", currency: "USD", decision: "deny", outcome: "ok", ts: "2026-12-19T09:00:00.000Z" });
  forge(lines, k.privatePem, { ...ACT, ts: "2026-12-19T09:30:00.000Z" }); // allowed, but also before an earlier line
  const x = exportOcsf(lines, { publicPem: k.publicPem, sinceMs: Date.parse("2026-12-20T10:30:00Z") });
  expect(x).toMatchObject({ count: 3, skipped: 1, ts_backwards: 2 });
  const ev = x.events.map(shape);
  expect(ev.map((e) => [e.unmapped.stet.action, e.unmapped.stet.ts_backwards, e.severity_id])).toEqual([
    ["pay", undefined, 1],
    ["wire.send", true, 4],
    ["pay", true, 3],
  ]);
  // Without a filter the flag and the severity are the same.
  const all = exportOcsf(lines, { publicPem: k.publicPem });
  expect(all.events.map((e) => e.unmapped.stet.ts_backwards)).toEqual([undefined, undefined, true, true]);
  expect(all.lines[2]).toBe(x.lines[1]!);
});

test("--since is not for a feed: a back-dated receipt after a quiet time is left out; --after exports it (N-003)", () => {
  const k = generateEd25519();
  const lines = forge([], k.privatePem, { ...ACT, ts: "2026-12-01T10:00:00.000Z" });
  const before = exportOcsf(lines, { publicPem: k.publicPem });
  // Written on the 20th, dated the 10th: later than every line before it, so not "backwards", and before --since.
  forge(lines, k.privatePem, { action: "wire.send", decision: "deny", outcome: "ok", ts: "2026-12-10T09:00:00.000Z" });
  const since = exportOcsf(lines, { publicPem: k.publicPem, sinceMs: Date.parse("2026-12-19T00:00:00Z") });
  expect(since).toMatchObject({ count: 0, skipped: 2, ts_backwards: 0 });
  const after = exportOcsf(lines, { publicPem: k.publicPem, after: before.log_head_sha256! });
  expect(after.events.map((e) => [e.unmapped.stet.action, e.severity_id])).toEqual([["wire.send", 4]]);
});

test("a ts in the future is flagged and does not mark the later, honest receipts as out of order (N-004)", () => {
  const k = generateEd25519();
  const now = Date.parse("2026-12-20T12:00:00.000Z");
  const lines = forge([], k.privatePem, { ...ACT, ts: "2026-12-20T10:00:00.000Z" });
  forge(lines, k.privatePem, { ...ACT, ts: "2099-01-01T00:00:00.000Z" }); // far in the future
  forge(lines, k.privatePem, { ...ACT, ts: "2026-12-20T11:00:00.000Z" });
  forge(lines, k.privatePem, { ...ACT, ts: "2026-12-20T12:04:59.000Z" }); // inside the 5 minutes
  forge(lines, k.privatePem, { ...ACT, ts: "2026-12-20T12:05:00.001Z" }); // just outside
  forge(lines, k.privatePem, { ...ACT, ts: "2026-12-20T12:04:00.000Z" }); // before the line two above: really backwards
  const x = exportOcsf(lines, { publicPem: k.publicPem, nowMs: now });
  expect(x).toMatchObject({ ts_future: 2, ts_backwards: 1 });
  expect(x.events.map(shape).map((e) => [e.unmapped.stet.ts_future, e.unmapped.stet.ts_backwards, e.severity_id])).toEqual([
    [undefined, undefined, 1],
    [true, undefined, 3],
    [undefined, undefined, 1],
    [undefined, undefined, 1],
    [true, undefined, 3],
    [undefined, true, 3],
  ]);
  expect(x.events[1]).toMatchObject({ severity: "Medium", time: Date.parse("2099-01-01T00:00:00Z") });
});

test("--after: a place in the log, by line hash only; a log that lost that place or was rewritten exports nothing (F-003, N-005)", () => {
  const lines = vecLines("seq/valid.jsonl");
  const pub = read("seq/public.pem");
  const seqs = (after: string) => exportOcsf(lines, { publicPem: pub, after }).events.map((e) => e.unmapped.stet.seq);
  expect(seqs(sha(lines[1]!))).toEqual([2, 3]);
  expect(seqs(sha(lines[0]!))).toEqual([1, 2, 3]);
  expect(seqs(sha(lines[3]!))).toEqual([]);
  expect(exportOcsf(lines, { publicPem: pub, after: sha(lines[2]!) })).toMatchObject({ count: 1, skipped: 3, log_count: 4, log_head_sha256: sha(lines[3]!) });
  expect(() => exportOcsf(lines, { publicPem: pub, after: "0".repeat(64) })).toThrow("no line of the log has this sha256");
  // The loop: each run starts at the head the run before printed; a back-dated line cannot hide from it.
  const k = generateEd25519();
  const log = forge([], k.privatePem, ACT);
  const first = exportOcsf(log, { publicPem: k.publicPem });
  forge(log, k.privatePem, { ...ACT, action: "wire.send", decision: "deny", ts: "2001-01-01T00:00:00.000Z" });
  const second = exportOcsf(log, { publicPem: k.publicPem, after: first.log_head_sha256! });
  expect(second.events.map((e) => [e.unmapped.stet.action, e.severity_id, e.unmapped.stet.ts_backwards])).toEqual([["wire.send", 4, true]]);
  // A rewritten log with the same number of lines: a count would not see it, the hash does (N-005).
  const again = forge([], k.privatePem, { ...ACT, action: "other" });
  forge(again, k.privatePem, ACT);
  expect(again.length).toBe(log.length);
  expect(() => exportOcsf(again, { publicPem: k.publicPem, after: first.log_head_sha256! })).toThrow("no line of the log has this sha256");
  expect(parseAfter(sha("x"))).toBe(sha("x"));
  for (const bad of ["", "0", "12", "-1", "1.5", "abc", "0x10", "ABCDEF".repeat(11).slice(0, 64), "01"]) expect(parseAfter(bad)).toBeUndefined();
});

test("times: strict ISO with Z or an offset only, and dates that exist (F-003, F-012)", () => {
  expect(parseSince("2026-12-14")).toBe(Date.parse("2026-12-14T00:00:00Z"));
  expect(parseSince("2026-12-14T21:15:00+01:00")).toBe(Date.parse("2026-12-14T20:15:00Z"));
  expect(parseSince("2026-12-14T21:15:00.5Z")).toBe(Date.parse("2026-12-14T21:15:00.500Z"));
  expect(parseSince("2026-12-31T23:30:00-02:00")).toBe(Date.parse("2027-01-01T01:30:00Z"));
  for (const bad of ["yesterday", "1", "2026-12-14T21:15:00", "2026-12-14T21:15Z", "14.12.2026", "2026-13-40", "2026-02-30", "2026-02-30T00:00:00Z", "2026-12-14T24:00:00Z", "2026-12-14T10:00:00+25:00", "2026-12-14 10:00:00Z", ""]) expect(parseSince(bad)).toBeUndefined();
  for (const bad of [1, null, undefined, "1", "2026-12-14", "Mon, 14 Dec 2026 10:00:00 GMT"]) expect(strictIsoMs(bad)).toBeUndefined();
  expect(strictIsoMs("2024-02-29T12:00:00Z")).toBe(Date.parse("2024-02-29T12:00:00Z"));
});

test("mapping table: decision, outcome and approval to status, action, disposition and severity (F-001, F-002, N-001)", () => {
  type A = "none" | "name_only" | "well_formed" | "malformed";
  const row = (d: string, o: string, a: A = "none") => {
    const m = mapAct(d, o, a)!;
    return [m.decision, m.status_id, m.action_id, m.disposition_id, m.permission_result_id, m.severity_id];
  };
  // The rows of RECEIPTS.md, Decision, status and severity of an act receipt, in the same order.
  expect(row("allow", "ok")).toEqual(["allowed", 1, 1, 1, 1, 1]); // 1
  expect(row("allow", "error")).toEqual(["allowed", 2, 1, 1, 1, 2]); // 2
  expect(row("allow", "unknown")).toEqual(["allowed", 0, 1, 1, 1, 3]); // 3
  expect(row("allow", "blocked")).toEqual(["allowed", 2, 2, 2, 1, 2]); // 4: did not run: Blocked, not Allowed
  expect(row("ask", "ok", "well_formed")).toEqual(["approved", 1, 1, 99, 99, 2]); // 5
  expect(row("ask", "error", "well_formed")).toEqual(["approved", 2, 1, 99, 99, 2]); // 6
  expect(row("ask", "unknown", "well_formed")).toEqual(["approved", 0, 1, 99, 99, 3]); // 7
  expect(row("ask", "ok", "malformed")).toEqual(["approval_malformed", 1, 3, 99, 99, 4]); // 8
  expect(row("ask", "error", "malformed")).toEqual(["approval_malformed", 2, 3, 99, 99, 4]); // 9
  expect(row("ask", "unknown", "malformed")).toEqual(["approval_malformed", 0, 3, 99, 99, 4]); // 10
  expect(row("ask", "ok", "name_only")).toEqual(["approved_name_only", 1, 3, 99, 99, 3]); // 11
  expect(row("ask", "error", "name_only")).toEqual(["approved_name_only", 2, 3, 99, 99, 3]); // 12
  expect(row("ask", "unknown", "name_only")).toEqual(["approved_name_only", 0, 3, 99, 99, 3]); // 13
  expect(row("ask", "ok")).toEqual(["asked", 1, 3, 15, 99, 4]); // 14: ran without an approver
  expect(row("ask", "error")).toEqual(["asked", 2, 3, 15, 99, 4]); // 15
  expect(row("ask", "unknown")).toEqual(["asked", 0, 3, 15, 99, 4]); // 16
  for (const a of ["none", "name_only", "well_formed", "malformed"] as const) expect(row("ask", "blocked", a)).toEqual(["asked", 2, 2, 2, 99, 2]); // 17
  expect(row("deny", "blocked")).toEqual(["denied", 2, 2, 2, 2, 3]); // 18
  expect(row("deny", "ok")).toEqual(["denied", 1, 3, 15, 2, 4]); // 19: denied, but it ran: Observed, not Denied
  expect(row("deny", "error")).toEqual(["denied", 2, 3, 15, 2, 4]); // 20
  expect(row("deny", "unknown")).toEqual(["denied", 0, 3, 15, 2, 4]); // 21
  expect(mapAct("ask", "ok", "well_formed")!.disposition).toBe("Approval attached, not verified by this export");
  expect(mapAct("ask", "ok", "malformed")!.disposition).toBe("Approval object not valid");
  expect(mapAct("ask", "ok", "name_only")!.disposition).toBe("Approver named, no signed approval");
  // An unknown outcome is worded as "may have run", never as "ran".
  expect(mapAct("deny", "unknown", "none")!.status_detail).toContain("may have run");
  expect(mapAct("deny", "unknown", "none")!.status_detail).not.toContain("call ran");
  expect(mapAct("ask", "unknown", "none")!.status_detail).toContain("may have run");
  expect(mapAct("deny", "ok", "none")!.status_detail).toContain("the call ran");
  for (const d of ["allow", "ask", "deny"]) for (const o of ["ok", "error", "unknown", "blocked"]) for (const a of ["none", "name_only", "well_formed", "malformed"] as const) {
    const m = mapAct(d, o, a)!;
    // action_id 2 (Denied) only where the call did not run, in every combination.
    expect(m.action_id === 2).toBe(o === "blocked");
    // Disposition 8 (Approved) never: the export verifies no approval (N-001).
    expect([1, 2, 15, 99]).toContain(m.disposition_id);
    expect(m.disposition).not.toBe("Approved");
    // An ask that ran is never Informational.
    if (d === "ask" && o !== "blocked") expect(m.severity_id).toBeGreaterThanOrEqual(2);
  }
  expect(mapAct("deny", "blocked", "none")!.severity_id).toBeGreaterThan(mapAct("allow", "ok", "none")!.severity_id);
  expect(mapAct("allow", "nope", "none")).toBeUndefined();
  expect(mapAct("maybe", "ok", "none")).toBeUndefined();
  expect(mapAct("constructor", "toString", "none")).toBeUndefined();
});

test("a receipt that verifies but cannot be mapped in full is High, and the export goes on; an act receipt keeps its class and decision (F-010, F-014, N-002)", () => {
  const k = generateEd25519();
  const lines = forge([], k.privatePem, { ...ACT, id: "first" });
  forge(lines, k.privatePem, { ...ACT, id: undefined }); // 1: no id
  forge(lines, k.privatePem, { ...ACT, id: "" }); // 2
  forge(lines, k.privatePem, { ...ACT, id: 7 }); // 3
  forge(lines, k.privatePem, { ...ACT, id: "first" }); // 4: a repeated id
  forge(lines, k.privatePem, { ...ACT, ts: "not a time <script>" }); // 5
  forge(lines, k.privatePem, { ...ACT, ts: "1" }); // 6: would read as the year 2001
  forge(lines, k.privatePem, { ...ACT, ts: "2026-12-20T10:00:00" }); // 7: no zone: local time is a guess
  forge(lines, k.privatePem, { ...ACT, outcome: "exploded" }); // 8
  forge(lines, k.privatePem, { ...ACT, decision: undefined, action: { a: 1 } }); // 9
  forge(lines, k.privatePem, { ...ACT, action: undefined }); // 10
  forge(lines, k.privatePem, { action: "wire.send", decision: "deny", outcome: "ok", amount: 990000, currency: "USD" }); // 11: a number, not text (the N-002 case)
  forge(lines, k.privatePem, { kind: "read", agent: undefined }); // 12
  forge(lines, k.privatePem, { kind: "read", agent: "" }); // 13
  forge(lines, k.privatePem, { ...ACT, decision: "deny", outcome: "blocked", agent: undefined }); // 14: an act receipt without an agent
  forge(lines, k.privatePem, { ...ACT, id: "last" }); // 15
  const x = exportOcsf(lines, { publicPem: k.publicPem });
  // P-002: an amount or currency that is not text leaves as text, so the SIEM still sees the value.
  const odd = exportOcsf(forge([], k.privatePem, { ...ACT, amount: "5.00", currency: { code: "USD" } }), { publicPem: k.publicPem }).events.map(shape)[0]!;
  expect(odd.unmapped.stet).toMatchObject({ unmappable: "amount or currency is not text", amount: "5.00", currency: '{"code":"USD"}' });
  expect(x).toMatchObject({ count: 16, total: 16, unmappable: 14 });
  const ev = x.events.map(shape);
  expect(ev.map((e) => [e.class_uid, e.unmapped.stet.unmappable])).toEqual([
    [6003, undefined],
    [6003, "the receipt has no id (a non-empty text)"],
    [6003, "the receipt has no id (a non-empty text)"],
    [6003, "the receipt has no id (a non-empty text)"],
    [6003, "the receipt id was used by an earlier line"],
    [6003, "ts is not an ISO time with seconds and Z or an offset"],
    [6003, "ts is not an ISO time with seconds and Z or an offset"],
    [6003, "ts is not an ISO time with seconds and Z or an offset"],
    [0, "decision or outcome is not one this export knows"],
    [0, "decision or outcome is not one this export knows"],
    [6003, "the act receipt has no action"],
    [6003, "amount or currency is not text"],
    [0, "the receipt has no agent"],
    [0, "the receipt has no agent"],
    [6003, "the receipt has no agent"],
    [6003, undefined],
  ]);
  // Every one is High, in its class.
  for (const e of ev) if (e.unmapped.stet.unmappable !== undefined) expect(e).toMatchObject({ severity_id: 4, severity: "High" });
  // metadata.uid is never "undefined" and never repeated.
  const uids = ev.map((e) => (e.metadata as { uid: string }).uid);
  expect(new Set(uids).size).toBe(16);
  expect(uids[1]).toBe(`sha256:${sha(lines[1]!)}`);
  expect(uids[4]).toBe(`sha256:${sha(lines[4]!)}`);
  expect(x.lines.join("\n")).not.toContain('"undefined"');
  // N-002: an act receipt with a usable decision and outcome stays API Activity with its action and disposition.
  expect(ev[1]).toMatchObject({ class_uid: 6003, type_uid: 600399, status_id: 1, action_id: 1, disposition_id: 1, api: { operation: "pay" } });
  expect(ev[1]!.unmapped.stet).toMatchObject({ kind: "act", decision: "allowed", mandate_decision: "allow", outcome: "ok", action: "pay", receipt_sha256: sha(lines[1]!), prev: sha(lines[0]!), verification: { signature_ok: true, chain_ok: true } });
  expect("receipt_id" in ev[1]!.unmapped.stet).toBe(false);
  expect(ev[11]).toMatchObject({ class_uid: 6003, action_id: 3, action: "Observed", disposition_id: 15, disposition: "Detected", status_id: 1, severity_id: 4, api: { operation: "wire.send" }, ai_status: { permission_result_id: 2 } });
  expect(ev[11]!.unmapped.stet).toMatchObject({ decision: "denied", mandate_decision: "deny", outcome: "ok", action: "wire.send", currency: "USD" });
  expect(String(ev[11]!.status_detail)).toContain("amount or currency is not text");
  // The amount that was a number is exported as text, on an event that says it is not mapped in full (P-002).
  expect(ev[11]!.unmapped.stet.amount).toBe("990000");
  // No action: the tool name stands in as the operation. No agent: "unknown", and no AI profile.
  expect(ev[10]).toMatchObject({ api: { operation: "t" }, action_id: 1 });
  expect("action" in ev[10]!.unmapped.stet).toBe(false);
  expect(ev[14]).toMatchObject({ class_uid: 6003, action_id: 2, disposition_id: 2, actor: { application: { uid: "unknown" } }, src_endpoint: { uid: "unknown" }, metadata: { profiles: ["security_control"] } });
  expect("ai_agent" in ev[14]! || "agent" in ev[14]!.unmapped.stet).toBe(false);
  // Decision or outcome not usable: a Base Event, with the receipt's own words as text.
  expect(ev[8]).toMatchObject({ class_uid: 0, type_uid: 99, status_id: 0, activity_name: "Unmappable receipt" });
  expect(ev[8]!.unmapped.stet).toMatchObject({ mandate_decision: "allow", outcome: "exploded", action: "pay" });
  expect(ev[9]!.unmapped.stet).toMatchObject({ outcome: "ok", action: '{"a":1}' });
  expect("mandate_decision" in ev[9]!.unmapped.stet || "decision" in ev[9]!.unmapped.stet || "action_id" in ev[9]!).toBe(false);
  expect("outcome" in ev[12]!.unmapped.stet).toBe(false); // a read receipt has none
  // No usable ts: the time of the latest line before, and the signer's text does not leave (N-002).
  expect(ev[5]!.time).toBe(Date.parse(JSON.parse(lines[4]!).ts));
  for (const i of [5, 6, 7]) expect("original_time" in (ev[i]!.metadata as object)).toBe(false);
  expect(x.lines.join("\n")).not.toContain("<script>");
  expect((ev[1]!.metadata as { original_time: string }).original_time).toBe(JSON.parse(lines[1]!).ts);
  // Such a line is never hidden by --since.
  const since = exportOcsf(lines, { publicPem: k.publicPem, sinceMs: Date.parse("2030-01-01T00:00:00Z") });
  expect(since.events.map((e) => e.unmapped.stet.unmappable)).toEqual(Array(3).fill("ts is not an ISO time with seconds and Z or an offset"));
  // The last, good line is still there.
  expect(ev[15]).toMatchObject({ type_uid: 600399, severity_id: 1 });
});

test("privacy: an actor id that is not agent:… never leaves as written, and a mandate path or URL does not either (F-007)", () => {
  const k = generateEd25519();
  const lines = forge([], k.privatePem, { ...ACT, agent: "mary@example.com", mandate: "/Users/mary/secret-client/mandates/refund-bot.json", mandate_sha256: "ab".repeat(32) });
  forge(lines, k.privatePem, { ...ACT, agent: "Person:Mary@Example.com", mandate: "https://intranet.example/clients/acme/mandate.json?token=s3cret#frag" });
  forge(lines, k.privatePem, { ...ACT, agent: "PERSON:mary@example.com", approved_by: "mary@example.com", decision: "ask", on_behalf_of: "bob@example.com", mandate: "C:\\Users\\mary\\mandate.json" });
  forge(lines, k.privatePem, { kind: "read", agent: "agent:acme.example/bot", tool: "get", facts: [{ file: "a.md", sha256: "9f".repeat(32), valid: true, checked_by: "mary@example.com" }], mandate: "plain-id" });
  const x = exportOcsf(lines, { publicPem: k.publicPem });
  const ev = x.events.map(shape);
  const text = x.lines.join("\n");
  for (const raw of ["mary", "Mary", "bob@", "/Users", "secret-client", "intranet.example", "s3cret", "frag", "C:\\\\"]) expect(text).not.toContain(raw);
  for (const e of ev.slice(0, 3)) {
    expect(e).toMatchObject({ actor: { user: { uid: REDACTED_PERSON } }, src_endpoint: { uid: REDACTED_PERSON } });
    expect("ai_agent" in e).toBe(false);
  }
  expect(ev[2]!.unmapped.stet).toMatchObject({ approved_by: REDACTED_PERSON, on_behalf_of: REDACTED_PERSON });
  expect(ev[0]).toMatchObject({ policy: { uid: "ab".repeat(32), name: "refund-bot.json", type: "stet-mandate" } });
  expect(ev[0]!.unmapped.stet).toMatchObject({ mandate: "refund-bot.json", mandate_sha256: "ab".repeat(32), mandate_ref_sha256: sha("/Users/mary/secret-client/mandates/refund-bot.json") });
  // Without a mandate file hash, policy.uid is the hash of the reference.
  expect(ev[1]).toMatchObject({ policy: { uid: sha("https://intranet.example/clients/acme/mandate.json?token=s3cret#frag"), name: "mandate.json" } });
  expect(ev[2]!.unmapped.stet.mandate).toBe("mandate.json");
  expect(ev[3]!.unmapped.stet.mandate).toBe("plain-id");
  expect((ev[3]!.unmapped.stet.facts as { checked_by: string }[])[0]!.checked_by).toBe(REDACTED_PERSON);
  expect(mandateName("https://acme.example/mandates/bot-2026/")).toBe("bot-2026");
  expect(mandateName("mandate.json")).toBe("mandate.json");
  // `show` is the only way to get ids as written.
  const shown = exportOcsf(lines, { publicPem: k.publicPem, person: (id) => id });
  expect(shown.events[0]!.unmapped.stet.agent).toBe("mary@example.com");
  expect(shown.lines.join("\n")).not.toContain("/Users");
});

test("one event is one line: control characters, U+2028 and U+2029 are escaped (F-009)", () => {
  const k = generateEd25519();
  const odd = "a\u2028b\u2029c\u0085d\u009fe\u007ff\ng\u0000h";
  const lines = forge([], k.privatePem, { ...ACT, action: odd, tool: odd });
  const x = exportOcsf(lines, { publicPem: k.publicPem });
  const line = x.lines[0]!;
  expect(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(line)).toBe(false);
  expect(line).toContain("a\\u2028b\\u2029c\\u0085d\\u009fe\\u007ff\\ng\\u0000h");
  expect(line.split(/\r\n|[\n\r\u2028\u2029\u0085]/)).toHaveLength(1);
  // Still the same data for a JSON reader.
  expect(JSON.parse(line)).toEqual(x.events[0]!);
  expect((JSON.parse(line) as OcsfEvent).unmapped.stet.action).toBe(odd);
  expect(eventLine({ a: "é ü 你好 😀" })).toBe('{"a":"é ü 你好 😀"}');
});

// ---------------------------------------------------------------------------
// A folder of our own: the kinds without a vector (attest, sign), privacy settings, and the CLI.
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
  delete process.env.STET_MANDATE;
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
    ["act", 6003, 99, 600399, 2],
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
  expect(ev[4]).toMatchObject({ class_name: "Base Event", category_uid: 0, activity_name: "Deal", type_name: "Base Event: Other", message: "stet deal deal_offer" });
  expect(ev[4]!.unmapped.stet).toMatchObject({ kind: "deal", agent: AGENT, tool: "deal_offer", deal_sha256: "cd".repeat(32) });
  // act: the mandate is the policy, by hash and file name, never by path; denied but ran is High and Observed.
  const mandateSha = sha(readFileSync(join(tmp, "mandate.json")));
  expect(ev[6]).toMatchObject({ disposition_id: 99, disposition: "Approval attached, not verified by this export", policy: { uid: mandateSha, name: "mandate.json", type: "stet-mandate" } });
  expect("policy" in ev[0]!).toBe(false); // policy belongs to the security_control profile: act events only
  expect(ev[6]!.unmapped.stet).toMatchObject({ decision: "approved", approval_verified: false, mandate: "mandate.json", mandate_sha256: mandateSha });
  expect(ev[9]).toMatchObject({ severity: "High", status_id: 1, action_id: 3, action: "Observed", disposition_id: 15, disposition: "Detected" });
  // Privacy: no raw search text, no argument or result data, no e-mail of a person, no local path.
  const text = x.lines.join("\n");
  for (const raw of ["refund for order 123", "bob@customer.example", "jane@acme.example", "A-1", "hello", tmp]) expect(text).not.toContain(raw);
  // With the folder's pseudonym function the person is stable and still not an e-mail.
  const p = exportOcsf(lines, { publicPem: publicKeyPem(tmp), person: (id) => pseudonym(tmp, id) });
  expect(p.events[3]!.unmapped.stet.agent).toMatch(/^person:anon-[0-9a-f]{16}$/);
  expect(p.events[6]!.unmapped.stet.approved_by).toBe(p.events[3]!.unmapped.stet.agent);
  expect(p.lines.join("\n")).not.toContain("jane@acme.example");
});

const run = (args: string[], root = tmp) => Bun.spawnSync(["bun", CLI, ...args, "--root", root, "--json"], { env: { ...process.env, STET_STATE_DIR: join(tmp, "state") } });
const json = (r: ReturnType<typeof run>) => JSON.parse(r.stdout.toString());
const eventsOf = (f: string) => readFileSync(f, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as OcsfEvent);
const logFile = () => join(tmp, ".stet", "receipts", readdirSync(join(tmp, ".stet", "receipts")).filter((x) => x.endsWith(".jsonl"))[0]!);
/** Every file below .stet, with size and time: an export must not change this. */
const stetTree = (root = tmp) => {
  const walk = (d: string): string[] => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : [`${join(d, e.name)} ${statSync(join(d, e.name)).size} ${statSync(join(d, e.name)).mtimeMs}`]));
  return existsSync(join(root, ".stet")) ? walk(join(root, ".stet")).sort() : [];
};

test("CLI: export in the folder, the --after loop, --since, --out, and the folder's pseudonyms", () => {
  const lines = makeLog();
  const e = run(["receipts", "export", "--format", "ocsf"]);
  expect(e.exitCode).toBe(0);
  const target = join(tmp, ".stet", "ocsf-events.jsonl");
  expect(json(e)).toMatchObject({ ok: true, count: 10, receipts: 10, skipped: 0, unmappable: 0, ts_backwards: 0, ts_future: 0, ocsf_version: "1.10.0", people: "pseudonym (this folder's key)", key_source: "folder", head_checked: true, log_count: 10, log_head_sha256: sha(lines[9]!) });
  expect(json(e).file.endsWith(join(".stet", "ocsf-events.jsonl"))).toBe(true);
  const text = readFileSync(target, "utf8");
  expect(text.endsWith("\n")).toBe(true);
  const events = eventsOf(target);
  expect(events.map(shape).map((x) => x.unmapped.stet.receipt_sha256)).toEqual(lines.map((l) => sha(l)));
  expect(events[0]!.metadata).toMatchObject({ product: { version: JSON.parse(readFileSync(join(import.meta.dir, "..", "package.json"), "utf8")).version } });
  expect(events[0]!.unmapped.stet.verification).toMatchObject({ key_source: "folder", head_checked: true });
  expect(events[3]!.unmapped.stet.agent).toBe(pseudonym(tmp, JANE));
  for (const raw of ["refund for order 123", "bob@customer.example", "jane@acme.example"]) expect(text).not.toContain(raw);
  // The file is private to the user and complete (written beside the target, then renamed): no temporary file stays.
  expect(statSync(target).mode & 0o777).toBe(0o600);
  expect(readdirSync(join(tmp, ".stet")).filter((f) => f.endsWith(".tmp"))).toEqual([]);
  // The scheduled loop: --after with the head of the run before. Nothing new: an empty file, exit 0.
  const out = join(tmp, "siem", "new.jsonl");
  const none = run(["receipts", "export", "--format", "ocsf", "--after", json(e).log_head_sha256, "--out", out]);
  expect(none.exitCode).toBe(0);
  expect(json(none)).toMatchObject({ count: 0, skipped: 10, after: sha(lines[9]!) });
  expect(readFileSync(out, "utf8")).toBe("");
  recordAction(tmp, { agent: AGENT, action: "answer", outcome: "ok", decision: "allow" });
  const next = run(["receipts", "export", "--format", "ocsf", "--after", json(e).log_head_sha256, "--out", out]);
  expect(json(next)).toMatchObject({ count: 1, skipped: 10, log_count: 11 });
  expect(eventsOf(out).map((x) => x.unmapped.stet.prev)).toEqual([sha(lines[9]!)]);
  // A place the log does not have: exit 2.
  for (const bad of ["0".repeat(64)]) {
    const b = run(["receipts", "export", "--format", "ocsf", "--after", bad, "--out", join(tmp, "siem", "x.jsonl")]);
    expect(b.exitCode).toBe(2);
    expect(json(b).error.message).toContain("nothing exported");
  }
  // --since
  const since = JSON.parse(lines[5]!).ts as string;
  const s = run(["receipts", "export", "--format", "ocsf", "--since", since, "--out", out]);
  expect(s.exitCode).toBe(0);
  const n = [...lines, readReceipts(tmp).at(-1)!.line].filter((l) => Date.parse(JSON.parse(l).ts) >= Date.parse(since)).length;
  expect(json(s)).toMatchObject({ ok: true, count: n, receipts: 11, skipped: 11 - n, since: new Date(since).toISOString() });
  expect(eventsOf(out)).toHaveLength(n);
  for (const bad of [["--since", "yesterday"], ["--since"], ["--since", "2026-02-30"], ["--since", "2026-12-01T24:00:00Z"], ["--after", "abc"], ["--after", "10"], ["--after"], ["--since", "2026-12-01", "--after", "1"]]) {
    const b = run(["receipts", "export", "--format", "ocsf", ...bad]);
    expect(b.exitCode).toBe(2);
    expect(json(b).error.code).toBe("BAD_ARGS");
  }
  // publish.people: show keeps person ids as written.
  writeFileSync(join(tmp, ".stet", "config.yml"), "publish:\n  people: show\n");
  expect(json(run(["receipts", "export", "--format", "ocsf", "--out", out]))).toMatchObject({ people: "show" });
  expect(readFileSync(out, "utf8")).toContain("person:jane@acme.example");
}, 30_000);

test("CLI: a receipt signed by a key dropped into the folder as gateway.pub.pem is not accepted (F-004)", () => {
  makeLog();
  const evil = generateEd25519();
  const f = logFile();
  const lines = readFileSync(f, "utf8").split("\n").filter(Boolean);
  forge(lines, evil.privatePem, { agent: AGENT, action: "wire.send", amount: "990000.00", currency: "USD", decision: "allow", outcome: "ok", checked_by: "gateway" });
  writeFileSync(f, lines.join("\n") + "\n");
  writeFileSync(join(tmp, ".stet", "keys", "gateway.pub.pem"), evil.publicPem);
  // The folder's own verify takes the planted key (existing behaviour, GATEWAY.md) ...
  expect(run(["receipts", "verify"]).exitCode).toBe(0);
  // ... the SIEM export does not: nothing is written, and the message says how to name a real gateway key.
  const out = join(tmp, "events.jsonl");
  const r = run(["receipts", "export", "--format", "ocsf", "--out", out]);
  expect(r.exitCode).toBe(2);
  expect(json(r).error.message).toContain("bad_signature");
  expect(json(r).error.message).toContain("--gateway-key");
  expect(existsSync(out)).toBe(false);
  // With the gateway key pinned by the operator, the event says which key signed and where the keys came from.
  const ok = run(["receipts", "export", "--format", "ocsf", "--out", out, "--gateway-key", join(tmp, ".stet", "keys", "gateway.pub.pem")]);
  expect(ok.exitCode).toBe(0);
  const last = eventsOf(out).at(-1)!;
  expect(shape(last).unmapped.stet).toMatchObject({ signer: "gateway_key", signer_key_sha256: keyFingerprint(evil.publicPem), verification: { key_source: "flag", key_sha256: keyFingerprint(evil.publicPem), head_checked: true } });
  expect(eventsOf(out)[0]!.unmapped.stet.verification).toMatchObject({ key_source: "folder" });
  expect(json(run(["receipts", "export", "--format", "ocsf", "--out", out, "--key", join(tmp, ".stet", "keys", "public.pem"), "--gateway-key", join(tmp, ".stet", "keys", "gateway.pub.pem")]))).toMatchObject({ key_source: "flag" });
  expect(eventsOf(out)[0]!.unmapped.stet.verification).toMatchObject({ key_source: "flag" });
});

test("CLI: --out never replaces the log, a key or the input, never follows a link, for ocsf and audit-record (F-005)", () => {
  makeLog();
  const log = logFile();
  const priv = join(tmp, ".stet", "keys", "private.pem");
  const copy = join(tmp, "copy.jsonl");
  writeFileSync(copy, readFileSync(log));
  const victim = join(tmp, "victim.txt");
  writeFileSync(victim, "keep me");
  const link = join(tmp, "link.jsonl");
  symlinkSync(victim, link);
  const dangling = join(tmp, "dangling.jsonl");
  symlinkSync(join(tmp, ".stet", "receipts", "2099-01-01.jsonl"), dangling);
  const dirLink = join(tmp, "dirlink");
  symlinkSync(join(tmp, ".stet", "receipts"), dirLink);
  mkdirSync(join(tmp, "adir.jsonl"));
  const before = { log: readFileSync(log, "utf8"), priv: readFileSync(priv, "utf8"), copy: readFileSync(copy, "utf8"), tree: stetTree() };
  const cases: [string, string[], string][] = [
    ["the day file of the log", ["--out", log], "inside .stet/receipts"],
    ["a new file in the log folder", ["--out", join(tmp, ".stet", "receipts", "2099-12-31.jsonl")], "inside .stet/receipts"],
    ["the private key", ["--out", priv], "inside .stet/keys"],
    ["a new file in the key folder", ["--out", join(tmp, ".stet", "keys", "events.jsonl")], "inside .stet/keys"],
    ["the log folder through a linked directory", ["--out", join(dirLink, "2099-12-30.jsonl")], "inside .stet/receipts"],
    ["the input file", ["--file", copy, "--key", join(tmp, ".stet", "keys", "public.pem"), "--out", copy], "is the receipt file given with --file"],
    ["the input file by another name", ["--file", copy, "--key", join(tmp, ".stet", "keys", "public.pem"), "--out", join(tmp, "siem", "..", "copy.jsonl")], "is the receipt file given with --file"],
    ["a symbolic link to a file", ["--out", link], "is a symbolic link"],
    ["a dangling symbolic link into the log folder", ["--out", dangling], "is a symbolic link"],
    ["a directory", ["--out", join(tmp, "adir.jsonl")], "is not a regular file"],
    ["no value", ["--out"], "--out needs a value"],
  ];
  for (const format of ["ocsf", "audit-record"]) {
    for (const [name, args, part] of cases) {
      const r = run(["receipts", "export", "--format", format, ...args]);
      expect([name, format, r.exitCode]).toEqual([name, format, 2]);
      expect(json(r).error).toMatchObject({ code: "BAD_ARGS" });
      expect(json(r).error.message).toContain(part);
    }
  }
  expect(readFileSync(log, "utf8")).toBe(before.log);
  expect(readFileSync(priv, "utf8")).toBe(before.priv);
  expect(readFileSync(copy, "utf8")).toBe(before.copy);
  expect(readFileSync(victim, "utf8")).toBe("keep me");
  expect(lstatSync(link).isSymbolicLink()).toBe(true);
  expect(existsSync(join(tmp, ".stet", "receipts", "2099-01-01.jsonl"))).toBe(false);
  expect(stetTree()).toEqual(before.tree);
  expect(run(["receipts", "verify"]).exitCode).toBe(0);
  // A normal target: replaced as a whole, mode 0600, for both formats; an existing file with other content is no problem.
  for (const format of ["ocsf", "audit-record"]) {
    const out = join(tmp, "out", `${format}.jsonl`);
    mkdirSync(join(tmp, "out"), { recursive: true });
    writeFileSync(out, "old content\n", { mode: 0o644 });
    const r = run(["receipts", "export", "--format", format, "--out", out]);
    expect(r.exitCode).toBe(0);
    expect(readFileSync(out, "utf8")).not.toContain("old content");
    expect(readFileSync(out, "utf8").split("\n").filter(Boolean).length).toBe(format === "ocsf" ? 10 : 5);
    expect(statSync(out).mode & 0o777).toBe(0o600);
  }
  expect(statSync(join(tmp, "out", "audit-record.manifest.json")).mode & 0o777).toBe(0o600);
  expect(readdirSync(join(tmp, "out")).sort()).toEqual(["audit-record.jsonl", "audit-record.manifest.json", "ocsf.jsonl"]);
  expect(run(["receipts", "verify", "--format", "audit-record", join(tmp, "out", "audit-record.jsonl"), "--file", copy]).exitCode).toBe(0);
}, 30_000);

test("CLI: a failed run leaves no earlier export in place, and --file needs --out (F-011)", () => {
  makeLog();
  const out = join(tmp, "events.jsonl");
  expect(run(["receipts", "export", "--format", "ocsf", "--out", out]).exitCode).toBe(0);
  const good = readFileSync(out, "utf8");
  const f = logFile();
  const orig = readFileSync(f, "utf8");
  writeFileSync(f, orig.replace('"amount":"150.00"', '"amount":"15.00"'));
  const bad = run(["receipts", "export", "--format", "ocsf", "--out", out]);
  expect(bad.exitCode).toBe(2);
  expect(json(bad).error.message).toContain("nothing exported");
  expect(json(bad).error.message).toContain(`${out}.stale`);
  expect(existsSync(out)).toBe(false);
  expect(readFileSync(`${out}.stale`, "utf8")).toBe(good);
  expect(readdirSync(tmp).filter((x) => x.endsWith(".tmp"))).toEqual([]);
  // A wrong argument is not a failed run: the earlier file stays.
  writeFileSync(f, orig);
  expect(run(["receipts", "export", "--format", "ocsf", "--out", out]).exitCode).toBe(0);
  expect(run(["receipts", "export", "--format", "ocsf", "--out", out, "--since", "soon"]).exitCode).toBe(2);
  expect(readFileSync(out, "utf8")).toBe(good);
  // --file without --out would make .stet/ in the auditor's working directory.
  const empty = join(tmp, "elsewhere");
  mkdirSync(empty);
  const r = run(["receipts", "export", "--format", "ocsf", "--file", join(VEC, "valid.jsonl"), "--key", join(VEC, "public.pem")], empty);
  expect(r.exitCode).toBe(2);
  expect(json(r).error.message).toContain("--file needs --out");
  expect(readdirSync(empty)).toEqual([]);
});

test("CLI: a changed line or a cut log in the folder exports nothing (exit 2), as --format audit-record", () => {
  makeLog();
  const out = join(tmp, "events.jsonl");
  const f = logFile();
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

test("CLI: a cut copy of a log given with --file exports, and every event says the head was not checked (F-006)", () => {
  const lines = makeLog();
  const cut = join(tmp, "cut.jsonl");
  writeFileSync(cut, lines.slice(0, 5).join("\n") + "\n");
  const out = join(tmp, "events.jsonl");
  const r = run(["receipts", "export", "--format", "ocsf", "--file", cut, "--key", join(tmp, ".stet", "keys", "public.pem"), "--out", out]);
  expect(r.exitCode).toBe(0);
  expect(json(r)).toMatchObject({ count: 5, head_checked: false, key_source: "flag", log_count: 5 });
  for (const e of eventsOf(out)) expect(shape(e).unmapped.stet.verification).toMatchObject({ chain_ok: true, head_checked: false, log_count: 5, log_head_sha256: sha(lines[4]!) });
});

test("CLI: an export never writes into .stet, and pseudonyms come only from a key that is already there (F-007)", () => {
  makeLog();
  const keys = join(tmp, ".stet", "keys");
  const pubCopy = join(tmp, "public.pem");
  writeFileSync(pubCopy, readFileSync(join(keys, "public.pem")));
  const out = join(tmp, "events.jsonl");
  const before = stetTree();
  expect(json(run(["receipts", "export", "--format", "ocsf", "--out", out]))).toMatchObject({ people: "pseudonym (this folder's key)" });
  expect(stetTree()).toEqual(before);
  // private.pem without public.pem: the key code would write public.pem. The export must not, and needs --key.
  rmSync(join(keys, "public.pem"));
  const tree = stetTree();
  const noKey = run(["receipts", "export", "--format", "ocsf", "--out", out]);
  expect(noKey.exitCode).toBe(2);
  expect(json(noKey).error.message).toContain("--key <public.pem> is required");
  const folderMode = run(["receipts", "export", "--format", "ocsf", "--out", out, "--key", pubCopy]);
  expect(folderMode.exitCode).toBe(2);
  expect(json(folderMode).error.message).toContain("public.pem is missing");
  expect(readFileSync(out, "utf8")).toContain("person:anon-"); // a wrong call is not a failed run: the earlier file stays
  const withKey = run(["receipts", "export", "--format", "ocsf", "--out", out, "--file", logFile(), "--key", pubCopy]);
  expect(withKey.exitCode).toBe(0);
  expect(json(withKey)).toMatchObject({ people: "redacted", count: 10 });
  expect(readFileSync(out, "utf8")).not.toContain("jane@acme.example");
  expect(readFileSync(out, "utf8")).not.toContain("person:anon-");
  expect(stetTree()).toEqual(tree);
  expect(existsSync(join(keys, "public.pem"))).toBe(false);
  // A hardware-key folder without hmac.key: the pseudonym code would create it. Redacted instead, nothing written.
  rmSync(join(keys, "private.pem"));
  writeFileSync(join(keys, "public.pem"), readFileSync(pubCopy));
  writeFileSync(join(keys, "hardware.json"), JSON.stringify({ kind: "test", public_key: readFileSync(pubCopy, "utf8") }));
  const hwTree = stetTree();
  const hw = run(["receipts", "export", "--format", "ocsf", "--out", out, "--file", logFile(), "--key", pubCopy]);
  expect(hw.exitCode).toBe(0);
  expect(json(hw)).toMatchObject({ people: "redacted" });
  expect(stetTree()).toEqual(hwTree);
  expect(existsSync(join(keys, "hmac.key"))).toBe(false);
});

test("CLI: inside .stet, --out may only be the format's own default file; no other file is replaced or created (N-006, P-003)", () => {
  makeLog();
  const st = join(tmp, ".stet");
  const files: Record<string, string> = { "config.yml": "publish:\n  people: pseudonym\n", "people.yml": "people: []\n", "AGENT_RULES.md": "# rules\n", "notes.jsonl": "mine\n" };
  for (const [f, text] of Object.entries(files)) writeFileSync(join(st, f), text);
  mkdirSync(join(st, "agent"), { recursive: true });
  mkdirSync(join(st, "cache"), { recursive: true });
  mkdirSync(join(st, "sub"), { recursive: true });
  writeFileSync(join(st, "agent", "certificate.json"), "{}");
  writeFileSync(join(st, "sub", "ocsf-events.jsonl"), "not ours\n");
  const before = stetTree();
  const entriesBefore = readdirSync(st).sort();
  const cases: [string, string][] = [
    [join(st, "config.yml"), "inside .stet only"],
    [join(st, "people.yml"), "inside .stet only"],
    [join(st, "AGENT_RULES.md"), "inside .stet only"],
    [join(st, "notes.jsonl"), "inside .stet only"],
    [join(st, "sub", "ocsf-events.jsonl"), "inside .stet only"], // the name alone is not enough: not directly in .stet
    [join(st, "agent", "certificate.json"), "inside .stet/agent"],
    [join(st, "agent", "new.jsonl"), "inside .stet/agent"],
    [join(st, "cache", "new.jsonl"), "inside .stet/cache"],
    // P-003: new files too. Stet reads these names.
    [join(st, "STOP"), "inside .stet only"],
    [join(st, "new-people.yml"), "inside .stet only"],
    [join(st, "approvals", "0123456789abcdef0123456789abcdef"), "inside .stet only"],
    [join(st, "on-behalf", "x.jsonl"), "inside .stet only"],
    [join(st, "deals", "x.jsonl"), "inside .stet only"],
    [join(st, "checkpoints", "x.jsonl"), "inside .stet only"],
    [join(st, "siem", "run-1.jsonl"), "inside .stet only"],
    [join(tmp, "other", ".stet", "STOP"), "inside .stet only"], // any .stet folder, not only the one of --root
  ];
  for (const format of ["ocsf", "audit-record"]) {
    for (const [target, part] of cases) {
      const r = run(["receipts", "export", "--format", format, "--out", target]);
      expect([target, format, r.exitCode]).toEqual([target, format, 2]);
      expect(json(r).error.message).toContain(part);
      expect(json(r).error.message).toContain("Nothing written");
    }
  }
  // audit-record: the manifest beside --out is checked too (x.jsonl -> x.manifest.json).
  writeFileSync(join(st, "x.manifest.json"), "keep\n");
  const m = run(["receipts", "export", "--format", "audit-record", "--out", join(st, "x.jsonl")]);
  expect(m.exitCode).toBe(2);
  expect(existsSync(join(st, "x.jsonl"))).toBe(false);
  rmSync(join(st, "x.manifest.json"));
  expect(stetTree()).toEqual(before);
  expect(readdirSync(st).sort()).toEqual(entriesBefore); // no new folder either
  expect(existsSync(join(tmp, "other"))).toBe(false);
  for (const [f, text] of Object.entries(files)) expect(readFileSync(join(st, f), "utf8")).toBe(text);
  // The default places work, and a second run replaces the first: an earlier export of the same format.
  for (const format of ["ocsf", "audit-record"]) for (const _ of [1, 2]) expect([format, run(["receipts", "export", "--format", format]).exitCode]).toEqual([format, 0]);
  expect(readdirSync(st).filter((f) => /^(ocsf-events|audit-records)/.test(f)).sort()).toEqual(["audit-records.jsonl", "audit-records.manifest.json", "ocsf-events.jsonl"]);
  // ... but not an export of the other format.
  const cross = run(["receipts", "export", "--format", "ocsf", "--out", join(st, "audit-records.jsonl")]);
  expect(cross.exitCode).toBe(2);
  expect(json(cross).error.message).toContain("inside .stet only");
  const cross2 = run(["receipts", "export", "--format", "audit-record", "--out", join(st, "ocsf-events.jsonl")]);
  expect(cross2.exitCode).toBe(2);
  // The default names, given by hand, are the same as the default.
  expect(run(["receipts", "export", "--format", "ocsf", "--out", join(st, "ocsf-events.jsonl")]).exitCode).toBe(0);
  expect(run(["receipts", "export", "--format", "audit-record", "--out", join(st, "audit-records.jsonl")]).exitCode).toBe(0);
  expect(run(["receipts", "verify"]).exitCode).toBe(0);
}, 30_000);

test("CLI: when the earlier export cannot be renamed to .stale it is removed, and the message says what happened (N-007)", () => {
  makeLog();
  const out = join(tmp, "events.jsonl");
  const f = logFile();
  const orig = readFileSync(f, "utf8");
  const broken = orig.replace('"amount":"150.00"', '"amount":"15.00"');
  const good = () => {
    writeFileSync(f, orig);
    expect(run(["receipts", "export", "--format", "ocsf", "--out", out]).exitCode).toBe(0);
    writeFileSync(f, broken);
  };
  // 1. No .stale yet: renamed, said.
  good();
  let r = run(["receipts", "export", "--format", "ocsf", "--out", out]);
  expect(r.exitCode).toBe(2);
  expect(json(r).error.message).toContain(`is now ${out}.stale.`);
  expect(json(r).error.message).not.toContain("replaced an older");
  // 2. A .stale from before: replaced, and the message says so.
  writeFileSync(`${out}.stale`, "older\n");
  good();
  r = run(["receipts", "export", "--format", "ocsf", "--out", out]);
  expect(r.exitCode).toBe(2);
  expect(json(r).error.message).toContain("it replaced an older .stale file");
  expect(readFileSync(`${out}.stale`, "utf8")).not.toBe("older\n");
  expect(existsSync(out)).toBe(false);
  // 3. <out>.stale is a directory with a file in it: the rename fails. The earlier export must not stay.
  rmSync(`${out}.stale`);
  mkdirSync(`${out}.stale`);
  writeFileSync(join(`${out}.stale`, "x"), "x");
  good();
  r = run(["receipts", "export", "--format", "ocsf", "--out", out]);
  expect(r.exitCode).toBe(2);
  expect(json(r).error.message).toContain("nothing exported");
  expect(json(r).error.message).toContain(`could not be renamed to ${out}.stale`);
  expect(json(r).error.message).toContain("so it was removed");
  expect(existsSync(out)).toBe(false);
  expect(readdirSync(`${out}.stale`)).toEqual(["x"]);
}, 30_000);

test("CLI: a failed run never renames or removes a file at --out that is not a Stet OCSF export (P-004)", () => {
  makeLog();
  const f = logFile();
  writeFileSync(f, readFileSync(f, "utf8").replace('"amount":"150.00"', '"amount":"15.00"')); // the log does not verify
  const notes = join(tmp, "notes.txt");
  const cases: [string, string][] = [
    ["plain text", "my notes, keep me\nline 2\n"],
    ["JSON lines of another tool", '{"metadata":{"product":{"name":"Other"}},"class_uid":6003}\n'],
    ["a JSON value that is not an object", '"Stet"\n'],
    ["an empty file", ""],
  ];
  for (const withStaleDir of [false, true]) {
    if (withStaleDir) {
      mkdirSync(`${notes}.stale`);
      writeFileSync(join(`${notes}.stale`, "x"), "x");
    }
    for (const [name, text] of cases) {
      writeFileSync(notes, text);
      const r = run(["receipts", "export", "--format", "ocsf", "--out", notes]);
      expect([name, r.exitCode]).toEqual([name, 2]);
      expect(json(r).error.message).toContain("nothing exported");
      expect(json(r).error.message).toContain(`${notes} is not a Stet OCSF export: it was left as it is`);
      expect([name, readFileSync(notes, "utf8")]).toEqual([name, text]);
      expect(existsSync(`${notes}.stale`)).toBe(withStaleDir);
    }
  }
  expect(readdirSync(`${notes}.stale`)).toEqual(["x"]);
}, 30_000);

test("CLI: --since and --after are refused everywhere else, and a flag without its value fails (F-012)", () => {
  makeLog();
  const out = join(tmp, "records.jsonl");
  const elsewhere: string[][] = [
    ["receipts", "export", "--format", "audit-record", "--out", out, "--since", "2026-12-01"],
    ["receipts", "export", "--format", "audit-record", "--out", out, "--after", "1"],
    ["receipts", "export", "--format", "scitt", "--issuer", "agent:t", "--since", "2026-12-01"],
    ["receipts", "verify", "--since", "2026-12-01"],
    ["receipts", "verify", "--after", "3"],
    ["receipts", "--since", "2026-12-01"],
    ["check", "--since", "2026-12-01"],
    ["report", "--after", "1"],
  ];
  for (const args of elsewhere) {
    const r = run(args);
    expect([args.join(" "), r.exitCode]).toEqual([args.join(" "), 2]);
    expect(json(r).error).toMatchObject({ code: "BAD_ARGS" });
    expect(json(r).error.message).toContain("is only for stet receipts export --format ocsf");
  }
  expect(existsSync(out)).toBe(false);
  for (const k of ["--out", "--key", "--file", "--gateway-key", "--since", "--after"]) {
    const r = run(["receipts", "export", "--format", "ocsf", k]);
    expect([k, r.exitCode]).toEqual([k, 2]);
    expect(json(r).error.message).toContain(`${k} needs a value`);
  }
  expect(existsSync(join(tmp, ".stet", "ocsf-events.jsonl"))).toBe(false);
}, 30_000);

test("CLI: --file with --key outside the folder; no key, a wrong key, a tampered file and an unknown format exit 2", () => {
  const empty = join(tmp, "elsewhere");
  mkdirSync(empty);
  const out = join(tmp, "events.jsonl");
  const ok = run(["receipts", "export", "--format", "ocsf", "--file", join(VEC, "gateway", "chain.jsonl"), "--key", join(VEC, "gateway", "receipt.pub.pem"), "--gateway-key", join(VEC, "gateway", "gateway.pub.pem"), "--out", out], empty);
  expect(ok.exitCode).toBe(0);
  // No folder key here to make a pseudonym, and no config that says show: person ids are redacted.
  expect(json(ok)).toMatchObject({ ok: true, count: 2, receipts: 2, people: "redacted", key_source: "flag", head_checked: false, by_class: [{ class_uid: 6003, count: 2 }] });
  eventsOf(out).forEach(shape);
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
  expect(readdirSync(empty)).toEqual([]);
}, 30_000);
