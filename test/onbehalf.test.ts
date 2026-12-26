// 0.15: on behalf of another agent (the "help peer" gap). An authorised agent runs a tool for a peer: the mandate's
// on_behalf decides, the receipt names the requester, and the requester may sign the request with its receipt key.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { actProblemsAll, decide, loadMandate, recordAction, RequestNotKept, reserveNonce } from "../src/act";
import { buildRequest, issueIntoState, selfDeclare, type AgentCert } from "./helpers/agentcert";
import { verifyTarget } from "../src/agentverify";
import { argsHash, Gateway } from "../src/gateway";
import { delegate, revokeCert } from "../src/issuer";
import { canonical, generateEd25519, keyFingerprint, privateKeyFromPem, sha } from "../src/keys";
import { makeOnBehalfRequest, modeFor, parseOnBehalf, requestProblems, type OnBehalfRequest } from "../src/onbehalf";
import { checkOnBehalf, reserveRequest } from "../src/onbehalfcheck";
import { makeApproval } from "../src/approval";
import { resumeAgent, stopAgent } from "../src/killswitch";
import { ensureKeys, folderPrivateKey, publicKeyPem, readReceipts } from "../src/receipts";
import { buildRegistry, PATHS } from "../src/registry";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const FAKE = join(import.meta.dir, "..", "examples", "gateway", "fake-upstream.ts");
const CALLER = "agent:acme.com/helper";
const PEER = "agent:peer.com/asker";
const GONE = "agent:gone.com/old"; // revoked
const OLD = "agent:old.com/late"; // expired
const SELF = "agent:self.com/claims"; // self-declared
const NOBODY = "agent:nobody.com/x"; // not in the registry
const PAYER = "agent:payer.com/p"; // may pay at most 100 USD a day

const STRICT = "agent:strict.com/s"; // needs a person over 100 USD

let tmp: string;
let state: string;
let reg: string;
let callerDir: string;
let peerDir: string;
let issuing: ReturnType<typeof generateEd25519>;
let gkey: ReturnType<typeof generateEd25519>;
const certs: Record<string, string> = {}; // agent id -> certificate file
const clients: Client[] = [];

const ARGS = { id: "c-1" };
const JANE = generateEd25519(); // an approver, for mandates with signed_only
const APPROVERS = [{ id: "person:jane@acme.com", key: JANE.publicPem }];
const ARGS_SHA = sha(JSON.stringify(ARGS));

const callerMandate = (extra: Record<string, unknown> = {}) => ({ v: 1, type: "stet-mandate", agent: CALLER, actions: ["answer", "delete_customer"], signed_by: "person:jane@acme.com", ...extra });

/** A folder with a key and a mandate, and a certificate request for it. */
function agentFolder(name: string, id: string, actions: string[]) {
  const dir = join(tmp, name);
  mkdirSync(dir, { recursive: true });
  const mf = join(tmp, `${name}-mandate.json`);
  writeFileSync(mf, JSON.stringify({ v: 1, type: "stet-mandate", agent: id, actions, signed_by: "person:ops@x.com" }));
  const domain = id.slice(6).split("/")[0]!;
  return { dir, req: buildRequest(dir, { id, operator: "X", domain, mandateFile: mf }) };
}

const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-obo-"));
  process.env.STET_TEST = "1";
  for (const k of ["STET_MANDATE", "STET_STOP", "STET_CERT", "STET_TODAY", "STET_REGISTRY", "STET_BUILD"]) delete process.env[k];
  state = join(tmp, "state");
  reg = join(tmp, "registry");
  const root = generateEd25519();
  issuing = generateEd25519();
  gkey = generateEd25519();
  writeFileSync(join(tmp, "root.pem"), root.publicPem);
  process.env.STET_TRUST_ROOTS = join(tmp, "root.pem");
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validFrom: "2026-01-01", validUntil: "2027-12-31" });
  const priv = privateKeyFromPem(issuing.privatePem);
  const save = (id: string, c: AgentCert) => {
    certs[id] = join(tmp, `${id.replace(/[^a-z0-9]/g, "_")}.json`);
    writeFileSync(certs[id]!, JSON.stringify(c));
  };
  // The requester: may answer, may not delete customers.
  const peer = agentFolder("peer", PEER, ["answer"]);
  peerDir = peer.dir;
  save(PEER, issueIntoState(state, peer.req, { level: "verified", checks: CHECKS, priv, registry: "https://registry.test" }));
  const gone = agentFolder("gone", GONE, ["answer", "delete_customer"]);
  const goneCert = issueIntoState(state, gone.req, { level: "verified", checks: CHECKS, priv, registry: "https://registry.test" });
  save(GONE, goneCert);
  revokeCert(state, priv, goneCert.serial, "key_compromise");
  const old = agentFolder("old", OLD, ["answer", "delete_customer"]);
  save(OLD, issueIntoState(state, old.req, { level: "verified", checks: CHECKS, priv, registry: "https://registry.test", issued: "2026-02-01T00:00:00Z", days: 1 }));
  const self = agentFolder("self", SELF, ["answer", "delete_customer"]);
  save(SELF, selfDeclare(self.dir, self.req));
  {
    const dir = join(tmp, "payer");
    mkdirSync(dir, { recursive: true });
    const mf = join(tmp, "payer-mandate.json");
    writeFileSync(mf, JSON.stringify({ v: 1, type: "stet-mandate", agent: PAYER, actions: ["pay"], limits: [{ action: "pay", max_per_day: "100.00", currency: "USD" }], signed_by: "person:ops@x.com" }));
    save(PAYER, issueIntoState(state, buildRequest(dir, { id: PAYER, operator: "X", domain: "payer.com", mandateFile: mf }), { level: "verified", checks: CHECKS, priv, registry: "https://registry.test" }));
  }
  {
    const dir = join(tmp, "strict");
    mkdirSync(dir, { recursive: true });
    const mf = join(tmp, "strict-mandate.json");
    writeFileSync(mf, JSON.stringify({ v: 1, type: "stet-mandate", agent: STRICT, actions: ["answer", "invoice"], human_approval_over: "100 USD", signed_by: "person:ops@x.com" }));
    save(STRICT, issueIntoState(state, buildRequest(dir, { id: STRICT, operator: "X", domain: "strict.com", mandateFile: mf }), { level: "verified", checks: CHECKS, priv, registry: "https://registry.test" }));
  }
  buildRegistry(state, reg, { url: "https://registry.test" });
  callerDir = join(tmp, "caller");
  mkdirSync(callerDir);
  ensureKeys(callerDir);
});
afterEach(async () => {
  for (const c of clients.splice(0)) await c.close().catch(() => {});
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_TRUST_ROOTS;
});

const writeMandate = (extra: Record<string, unknown> = {}) => {
  const f = join(tmp, "caller-mandate.json");
  writeFileSync(f, JSON.stringify(callerMandate(extra)));
  return f;
};
const status = () => ({ registry: reg, maxAge: 0 });
/** The caller folder's key fingerprint: the executor that a request names. */
const callerExec = () => keyFingerprint(publicKeyPem(callerDir));
const sign = (over: Partial<{ requester: string; agent: string; action: string; argsSha256: string; executorKeySha256: string; amount: string; currency: string }> = {}, now?: Date, dir = peerDir) =>
  makeOnBehalfRequest(folderPrivateKey(dir), { requester: PEER, agent: CALLER, action: "answer", argsSha256: ARGS_SHA, executorKeySha256: callerExec(), ...over }, now);
const check = (mandateExtra: Record<string, unknown>, i: Partial<Parameters<typeof checkOnBehalf>[2]> = {}, root = callerDir) =>
  checkOnBehalf(root, loadMandate(writeMandate(mandateExtra)).doc, { agent: CALLER, requester: PEER, action: "answer", args_sha256: ARGS_SHA, executor_key_sha256: keyFingerprint(publicKeyPem(root)), ...i }, status());

// ---------- unit ----------

test("mandate fields: parsed, per action, malformed ones refused; no fields = no requester concept", () => {
  expect(parseOnBehalf({})).toBeUndefined();
  const p = parseOnBehalf({ on_behalf: "own_mandate", on_behalf_actions: { delete_customer: "both", refund: "deny" }, on_behalf_requires_signature: true })!;
  expect(modeFor(p, "answer")).toBe("own_mandate");
  expect(modeFor(p, "delete_customer")).toBe("both");
  expect(modeFor(p, "refund")).toBe("deny");
  expect(modeFor(p, "constructor")).toBe("own_mandate"); // never an inherited property
  for (const bad of [{ on_behalf: "yes" }, { on_behalf_actions: { a: "deny" } }, { on_behalf_requires_signature: true }, { on_behalf: "both", on_behalf_requires_signature: "yes" }, { on_behalf: "both", on_behalf_actions: [] }, { on_behalf: "both", on_behalf_actions: { a: "allow" } }, { on_behalf: "deny", on_behalf_requires_signature: true }]) {
    expect(() => parseOnBehalf(bad)).toThrow();
  }
  // A mandate file with a malformed field does not load (never a silent fallback).
  expect(() => loadMandate(writeMandate({ on_behalf: "sometimes" }))).toThrow("on_behalf");
  // Old mandates load as before, with no on_behalf fields.
  const old = loadMandate(writeMandate()).doc;
  expect(old.on_behalf).toBeUndefined();
  expect(decide(old, { action: "answer" })).toEqual({ decision: "allow", why: "inside the mandate" });
  // The certificate summary carries the fields (the issuer signs them).
  const r = buildRequest(callerDir, { id: CALLER, operator: "Acme", domain: "acme.com", mandateFile: writeMandate({ on_behalf: "both", on_behalf_requires_signature: true }) });
  expect(r.mandate.summary).toMatchObject({ on_behalf: "both", on_behalf_requires_signature: true });
  expect(buildRequest(callerDir, { id: CALLER, operator: "Acme", domain: "acme.com", mandateFile: writeMandate() }).mandate.summary).not.toHaveProperty("on_behalf");
});

test("signed request: binds requester, caller, action, arguments, time and key", () => {
  const key = readFileSync(join(peerDir, ".stet", "keys", "public.pem"), "utf8");
  const exp = { requester: PEER, agent: CALLER, action: "answer", args_sha256: ARGS_SHA, executor_key_sha256: callerExec(), at: new Date().toISOString() };
  const q = sign();
  expect(requestProblems(q, exp, key)).toEqual([]);
  expect(requestProblems(q, { ...exp, agent: "agent:other.com/x" }, key).join()).toContain("agent:");
  expect(requestProblems(q, { ...exp, action: "delete_customer" }, key).join()).toContain("action:");
  expect(requestProblems(q, { ...exp, args_sha256: sha("other") }, key).join()).toContain("other arguments");
  expect(requestProblems(q, { ...exp, args_sha256: undefined }, key).join()).toContain("no argument hash");
  expect(requestProblems(q, exp, generateEd25519().publicPem).join()).toContain("another key");
  expect(requestProblems({ ...q, action: "delete_customer" }, { ...exp, action: "delete_customer" }, key)).toContain("bad signature");
  expect(requestProblems({ ...q, extra: 1 }, exp, key)).toContain("unknown field extra");
  expect(requestProblems(sign({}, new Date(Date.now() - 6 * 60_000)), exp, key).join()).toContain("stale");
  expect(requestProblems(sign({}, new Date(Date.now() + 5 * 60_000)), exp, key).join()).toContain("later than the call");
  expect(() => sign({ requester: CALLER })).toThrow("same");
  expect(() => sign({ argsSha256: "" })).toThrow("arguments");
});

// ---------- the check ----------

test("deny mode blocks; a mandate without on_behalf denies a claimed requester", async () => {
  const d = await check({ on_behalf: "deny" });
  expect(d).toMatchObject({ ok: false, code: "on_behalf_denied", mode: "deny" });
  const none = await check({});
  expect(none).toMatchObject({ ok: false, code: "on_behalf_denied" });
  expect(none.why).toContain("set on_behalf");
  // Per action: deny one action, allow the others.
  expect(await check({ on_behalf: "own_mandate", on_behalf_actions: { answer: "deny" } })).toMatchObject({ ok: false, mode: "deny" });
  expect(await check({ on_behalf: "own_mandate", on_behalf_actions: { answer: "deny" } }, { action: "delete_customer" })).toMatchObject({ ok: true, mode: "own_mandate" });
  // The requester must be another agent, with a valid id.
  expect(await check({ on_behalf: "own_mandate" }, { requester: CALLER })).toMatchObject({ ok: false });
  expect(await check({ on_behalf: "own_mandate" }, { requester: "bob" })).toMatchObject({ ok: false });
});

test("own_mandate: allowed by the caller's own mandate, the requester is only a claim", async () => {
  const r = await check({ on_behalf: "own_mandate" }, { action: "delete_customer" });
  expect(r).toMatchObject({ ok: true, mode: "own_mandate", signed: false });
  expect(r.why).toContain("only claimed");
  // No certificate lookup for an unsigned own_mandate call: an unknown requester is fine here.
  expect(await check({ on_behalf: "own_mandate" }, { requester: NOBODY })).toMatchObject({ ok: true });
});

test("both: allowed only when both mandates allow the action", async () => {
  expect(await check({ on_behalf: "both" }, { forCert: certs[PEER] })).toMatchObject({ ok: true, mode: "both" });
  const no = await check({ on_behalf: "both" }, { action: "delete_customer", forCert: certs[PEER] });
  expect(no).toMatchObject({ ok: false, code: "requester_not_allowed" });
  expect(no.why).toContain("not in the mandate's actions");
  // Looked up by agent id in the registry when no file is given.
  expect(await check({ on_behalf: "both" })).toMatchObject({ ok: true });
});

test("both: a revoked, expired, unknown or self-declared requester certificate denies", async () => {
  const cases: [string, string | undefined, string][] = [
    [GONE, certs[GONE], "revoked"],
    [OLD, certs[OLD], "expired"],
    [NOBODY, undefined, "not in the registry"],
    [SELF, certs[SELF], "self-declared"],
    [PEER, certs[GONE], "not agent:peer.com/asker"], // another agent's certificate
  ];
  for (const [requester, forCert, why] of cases) {
    const r = await check({ on_behalf: "both" }, { requester, forCert });
    expect(r).toMatchObject({ ok: false, code: "requester_cert_invalid" });
    expect(r.why).toContain(why);
  }
});

test("requires_signature: unsigned denies; valid passes once; forged, stale and replayed requests deny", async () => {
  const m = { on_behalf: "both", on_behalf_requires_signature: true };
  expect(await check(m, { forCert: certs[PEER] })).toMatchObject({ ok: false, code: "requester_unsigned" });
  const q = sign();
  const ok = await check(m, { request: q, forCert: certs[PEER] });
  expect(ok).toMatchObject({ ok: true, signed: true, nonce: q.nonce });
  // Forged: signed by a key that is not the requester's receipt key.
  const other = join(tmp, "forger");
  mkdirSync(other);
  const forged = sign({}, undefined, other);
  expect((await check(m, { request: forged, forCert: certs[PEER] })).why).toContain("another key than the receipt key");
  // Edited after signing.
  expect((await check(m, { request: { ...q, args_sha256: sha("x") }, args_sha256: sha("x"), forCert: certs[PEER] })).why).toContain("bad signature");
  // Stale.
  expect((await check(m, { request: sign({}, new Date(Date.now() - 10 * 60_000)), forCert: certs[PEER] })).why).toContain("stale");
  // A blocked call keeps the request as evidence only: the request still works once (for example after an approval).
  recordAction(callerDir, { agent: CALLER, action: "answer", argsSha256: ARGS_SHA, outcome: "blocked", decision: "ask", onBehalfOf: PEER, onBehalfRequest: q });
  expect(await check(m, { request: q, forCert: certs[PEER] })).toMatchObject({ ok: true });
  // Replayed: a reserved nonce cannot be reserved again, and a nonce in a receipt is used.
  expect(reserveRequest(callerDir, q.nonce, {})).toBe(true);
  expect(reserveRequest(callerDir, q.nonce, {})).toBe(false);
  recordAction(callerDir, { agent: CALLER, action: "answer", argsSha256: ARGS_SHA, outcome: "ok", decision: "allow", onBehalfOf: PEER, onBehalfRequest: q });
  const again = await check(m, { request: q, forCert: certs[PEER] });
  expect(again).toMatchObject({ ok: false, code: "requester_unsigned" });
  expect(again.why).toContain("used already");
  // A signature with own_mandate still needs a valid requester certificate.
  expect(await check({ on_behalf: "own_mandate", on_behalf_requires_signature: true }, { requester: SELF, request: sign({ requester: SELF }, undefined, join(tmp, "self")), forCert: certs[SELF] })).toMatchObject({ ok: false, code: "requester_cert_invalid" });
});

// ---------- receipts ----------

test("record: on_behalf_of and the signed request go into the receipt; a bad request is left out (exit 1 in the CLI)", () => {
  const q = sign();
  const r = recordAction(callerDir, { agent: CALLER, action: "answer", argsSha256: ARGS_SHA, outcome: "ok", decision: "allow", onBehalfOf: PEER, onBehalfRequest: q });
  expect(r.on_behalf_of).toBe(PEER);
  expect(r.on_behalf_request).toEqual(q);
  let e: unknown;
  try {
    recordAction(callerDir, { agent: CALLER, action: "answer", argsSha256: ARGS_SHA, outcome: "ok", decision: "allow", onBehalfOf: PEER, onBehalfRequest: { nope: 1 } });
  } catch (x) {
    e = x;
  }
  expect(e).toBeInstanceOf(RequestNotKept);
  expect((e as RequestNotKept).receipt.on_behalf_of).toBe(PEER);
  expect((e as RequestNotKept).receipt.on_behalf_request).toBeUndefined();
  expect(() => recordAction(callerDir, { agent: CALLER, action: "answer", outcome: "ok", decision: "allow", onBehalfOf: "bob" })).toThrow("--for");
  // Receipts without a requester have no new fields.
  const plain = recordAction(callerDir, { agent: CALLER, action: "answer", outcome: "ok", decision: "allow" });
  expect(Object.keys(plain).filter((k) => k.startsWith("on_behalf"))).toEqual([]);
});

/** Receipts in the caller's folder, then stet agent verify --receipts with the caller's self-declared certificate. */
async function verifyWith(mandateExtra: Record<string, unknown>, calls: Partial<Parameters<typeof recordAction>[1]>[], forCerts?: string[]) {
  const req = buildRequest(callerDir, { id: CALLER, operator: "Acme", domain: "acme.com", mandateFile: writeMandate(mandateExtra) });
  const certFile = join(tmp, "caller-cert.json");
  writeFileSync(certFile, JSON.stringify(selfDeclare(callerDir, req)));
  for (const c of calls) {
    try {
      recordAction(callerDir, { agent: CALLER, action: "answer", argsSha256: ARGS_SHA, outcome: "ok", decision: "allow", ...c });
    } catch (e) {
      if (!(e instanceof RequestNotKept)) throw e;
    }
  }
  const lines = readReceipts(callerDir).map((x) => x.line);
  writeFileSync(join(tmp, "receipts.jsonl"), lines.join("\n") + "\n");
  const rep = await verifyTarget(certFile, { offline: true, receiptsFile: join(tmp, "receipts.jsonl"), forCerts, issuerFile: join(reg, PATHS.issuer), revokedFile: join(reg, PATHS.revoked), logFile: join(reg, PATHS.log) });
  return rep.results[0]!.receipts!;
}
const problems = (r: Awaited<ReturnType<typeof verifyWith>>) => r.problems.map((p) => p.problem);

test("verify: on_behalf_denied for a call that ran for another agent under deny (or with no on_behalf)", async () => {
  const r = await verifyWith({ on_behalf: "deny" }, [{ onBehalfOf: PEER }, { onBehalfOf: PEER, outcome: "blocked", decision: "deny" }, {}]);
  expect(problems(r)).toEqual(["on_behalf_denied"]); // the blocked one and the plain one are fine
  rmSync(join(callerDir, ".stet", "receipts"), { recursive: true });
  expect(problems(await verifyWith({}, [{ onBehalfOf: PEER }]))).toEqual(["on_behalf_denied"]);
  rmSync(join(callerDir, ".stet", "receipts"), { recursive: true });
  const ok = await verifyWith({ on_behalf: "own_mandate" }, [{ onBehalfOf: PEER }]);
  expect(ok.problems).toEqual([]);
  expect(ok.warnings?.join()).toContain("on_behalf_claimed");
});

test("verify: requester_not_allowed when the requester's mandate lacks the action (both)", async () => {
  const r = await verifyWith({ on_behalf: "both" }, [{ onBehalfOf: PEER }, { onBehalfOf: PEER, action: "delete_customer" }], [certs[PEER]!]);
  expect(r.problems).toHaveLength(1);
  expect(r.problems[0]).toMatchObject({ problem: "requester_not_allowed" });
  expect(r.problems[0]!.detail).toContain("delete_customer");
  // Without the requester's certificate the requester's mandate cannot be checked: fail closed.
  rmSync(join(callerDir, ".stet", "receipts"), { recursive: true });
  const without = await verifyWith({ on_behalf: "both" }, [{ onBehalfOf: PEER }]);
  expect(problems(without)).toEqual(["requester_cert_missing"]);
  expect(without.problems[0]!.detail).toContain("--for-cert");
  // A self-declared requester certificate is not used.
  rmSync(join(callerDir, ".stet", "receipts"), { recursive: true });
  expect(problems(await verifyWith({ on_behalf: "both" }, [{ onBehalfOf: SELF }], [certs[SELF]!]))).toEqual(["requester_not_allowed"]);
});

test("verify: requester_unsigned for a missing, forged or reused signed request", async () => {
  const m = { on_behalf: "own_mandate", on_behalf_requires_signature: true };
  const q = sign();
  const forgerDir = join(tmp, "forger2");
  mkdirSync(forgerDir);
  const forged = sign({}, undefined, forgerDir);
  const r = await verifyWith(m, [{ onBehalfOf: PEER, onBehalfRequest: q }, { onBehalfOf: PEER }, { onBehalfOf: PEER, onBehalfRequest: forged }, { onBehalfOf: PEER, onBehalfRequest: q }, { onBehalfOf: PEER, onBehalfRequest: { ...q, args_sha256: sha("x") }, argsSha256: sha("x") }], [certs[PEER]!]);
  const ids = readReceipts(callerDir).map((x) => x.receipt.id);
  const by = (i: number) => r.problems.filter((p) => p.id === ids[i]).map((p) => `${p.problem}: ${p.detail}`).join(" | ");
  expect(by(0)).toBe(""); // valid
  expect(by(1)).toContain("requester_unsigned: the mandate needs a signed request");
  expect(by(2)).toContain("another key");
  expect(by(3)).toContain("used by an earlier receipt");
  expect(by(4)).toContain("bad signature");
});

// ---------- CLI end to end ----------

const cli = (args: string[], cwd = callerDir) => {
  const p = Bun.spawnSync(["bun", CLI, ...args, "--json"], { cwd, env: { ...process.env } });
  const text = p.stdout.toString();
  let json: Record<string, any> = {};
  try {
    json = JSON.parse(text);
  } catch {}
  return { code: p.exitCode, json, err: p.stderr.toString() };
};

test("CLI: act check --for with deny, own_mandate, both and a signed request; act record keeps the requester", () => {
  writeFileSync(join(tmp, "args.json"), JSON.stringify(ARGS));
  const base = ["act", "check", "--root", callerDir, "--agent", CALLER, "--args-file", join(tmp, "args.json"), "--registry", reg, "--status-max-age", "0"];
  // Unchanged without --for.
  writeMandate({ on_behalf: "deny" });
  expect(cli([...base, "--action", "delete_customer", "--mandate", join(tmp, "caller-mandate.json")]).code).toBe(0);
  // deny.
  const d = cli([...base, "--action", "answer", "--mandate", join(tmp, "caller-mandate.json"), "--for", PEER]);
  expect(d.code).toBe(3);
  expect(d.json).toMatchObject({ decision: "deny", on_behalf: { for: PEER, ok: false, code: "on_behalf_denied" } });
  // own_mandate.
  writeMandate({ on_behalf: "own_mandate" });
  const o = cli([...base, "--action", "delete_customer", "--mandate", join(tmp, "caller-mandate.json"), "--for", PEER]);
  expect(o.code).toBe(0);
  expect(o.json.on_behalf).toMatchObject({ ok: true, mode: "own_mandate", signed: false });
  const rec = cli(["act", "record", "--root", callerDir, "--action", "delete_customer", "--agent", CALLER, "--decision", "allow", "--args-file", join(tmp, "args.json"), "--for", PEER]);
  expect(rec.code).toBe(0);
  expect(readReceipts(callerDir).at(-1)!.receipt).toMatchObject({ on_behalf_of: PEER, action: "delete_customer" });
  // both.
  writeMandate({ on_behalf: "both" });
  expect(cli([...base, "--action", "answer", "--mandate", join(tmp, "caller-mandate.json"), "--for", PEER, "--for-cert", certs[PEER]!]).code).toBe(0);
  const b = cli([...base, "--action", "delete_customer", "--mandate", join(tmp, "caller-mandate.json"), "--for", PEER, "--for-cert", certs[PEER]!]);
  expect(b.code).toBe(3);
  expect(b.json.on_behalf).toMatchObject({ code: "requester_not_allowed" });
  expect(cli([...base, "--action", "answer", "--mandate", join(tmp, "caller-mandate.json"), "--for", GONE, "--for-cert", certs[GONE]!]).code).toBe(3);
  // requires_signature: the requester signs with stet act request in its own folder.
  writeMandate({ on_behalf: "both", on_behalf_requires_signature: true });
  expect(cli([...base, "--action", "answer", "--mandate", join(tmp, "caller-mandate.json"), "--for", PEER]).json.on_behalf).toMatchObject({ code: "requester_unsigned" });
  const qf = join(tmp, "request.json");
  const q = cli(["act", "request", "--root", peerDir, "--requester", PEER, "--agent", CALLER, "--action", "answer", "--args-file", join(tmp, "args.json"), "--executor-key", join(callerDir, ".stet", "keys", "public.pem"), "--out", qf], peerDir);
  expect(q.code).toBe(0);
  const signedCheck = cli([...base, "--action", "answer", "--mandate", join(tmp, "caller-mandate.json"), "--for", PEER, "--for-request", qf]);
  expect(signedCheck.code).toBe(0);
  expect(signedCheck.json.on_behalf).toMatchObject({ ok: true, signed: true });
  expect(existsSync(join(callerDir, ".stet", "on-behalf", (JSON.parse(readFileSync(qf, "utf8")) as OnBehalfRequest).nonce))).toBe(true);
  // The same request again: reserved (replay).
  const replay = cli([...base, "--action", "answer", "--mandate", join(tmp, "caller-mandate.json"), "--for", PEER, "--for-request", qf]);
  expect(replay.code).toBe(3);
  expect(replay.json.why).toContain("reserved by another call");
  // Other arguments than the signed ones.
  writeFileSync(join(tmp, "args2.json"), JSON.stringify({ id: "c-2" }));
  const q2 = join(tmp, "request2.json");
  cli(["act", "request", "--root", peerDir, "--requester", PEER, "--agent", CALLER, "--action", "answer", "--args-file", join(tmp, "args.json"), "--executor-key", join(callerDir, ".stet", "keys", "public.pem"), "--out", q2], peerDir);
  const swapped = cli([...base.map((x) => (x === join(tmp, "args.json") ? join(tmp, "args2.json") : x)), "--action", "answer", "--mandate", join(tmp, "caller-mandate.json"), "--for", PEER, "--for-request", q2]);
  expect(swapped.code).toBe(3);
  expect(swapped.json.why).toContain("other arguments");
  // Record with the request, then verify with the requester's certificate: clean.
  const recq = cli(["act", "record", "--root", callerDir, "--action", "answer", "--agent", CALLER, "--decision", "allow", "--args-file", join(tmp, "args.json"), "--for", PEER, "--for-request", qf]);
  expect(recq.code).toBe(0);
  expect(readReceipts(callerDir).at(-1)!.receipt.on_behalf_request?.nonce).toBe(JSON.parse(readFileSync(qf, "utf8")).nonce);
  expect(cli(["act", "record", "--root", callerDir, "--action", "answer", "--agent", CALLER, "--decision", "allow", "--for", PEER, "--for-request", join(tmp, "missing.json")]).code).toBe(1);
}, 30_000);

// ---------- gateway ----------

async function gateway(mandateExtra: Record<string, unknown>, extra: string[] = []) {
  const gw = join(tmp, "gw");
  mkdirSync(gw, { recursive: true });
  const agentDir = join(tmp, "gw-agent");
  mkdirSync(agentDir, { recursive: true });
  const mf = writeMandate(mandateExtra);
  writeFileSync(join(tmp, "gateway.pem"), gkey.privatePem);
  const req = buildRequest(agentDir, { id: CALLER, operator: "Acme", domain: "acme.com", mandateFile: mf, gatewayKey: gkey.publicPem });
  writeFileSync(join(tmp, "gw-cert.json"), JSON.stringify(selfDeclare(agentDir, req)));
  const t = new StdioClientTransport({
    command: "bun",
    args: [CLI, "gateway", "--allow-self-declared", "--root", gw, "--upstream-cmd", `bun ${FAKE}`, "--mandate", mf, "--cert", join(tmp, "gw-cert.json"), "--key", join(tmp, "gateway.pem"), "--registry", reg, "--status-max-age", "0", ...extra],
    env: { ...(process.env as Record<string, string>), FAKE_UPSTREAM_LOG: join(tmp, "upstream.log") },
    stderr: "pipe",
  });
  const c = new Client({ name: "test", version: "1" });
  await c.connect(t);
  clients.push(c);
  return { c, gw };
}
const reached = () => (existsSync(join(tmp, "upstream.log")) ? readFileSync(join(tmp, "upstream.log"), "utf8").split("\n").filter(Boolean).length : 0);
const detail = (r: unknown) => JSON.parse(((r as { content: { text: string }[] }).content[0]!.text).split("\n").slice(1).join("\n")).stet_gateway;
const meta = (requester: string, request?: unknown) => ({ "stet/on_behalf_of": requester, ...(request ? { "stet/on_behalf_request": request } : {}) });

test("gateway: deny mode blocks a call for another agent; the receipt names the requester", async () => {
  const { c, gw } = await gateway({ on_behalf: "deny" });
  const r = await c.callTool({ name: "answer", arguments: { question: "x" }, _meta: meta(PEER) });
  expect(r.isError).toBe(true);
  expect(detail(r)).toMatchObject({ decision: "deny", reason: "on_behalf_denied" });
  expect(reached()).toBe(0);
  expect(readReceipts(gw).at(-1)!.receipt).toMatchObject({ outcome: "blocked", decision: "deny", on_behalf_of: PEER, checked_by: "gateway" });
  // A bad requester id is refused, and a call without _meta runs as before.
  expect(detail(await c.callTool({ name: "answer", arguments: { question: "x" }, _meta: { "stet/on_behalf_of": CALLER } }))).toMatchObject({ reason: "on_behalf_denied" });
  const plain = await c.callTool({ name: "answer", arguments: { question: "x" } });
  expect(plain.isError).toBeFalsy();
  expect(readReceipts(gw).at(-1)!.receipt.on_behalf_of).toBeUndefined();
  expect(reached()).toBe(1);
}, 60_000);

test("gateway: both runs only what both mandates allow; with requires_signature a signed request runs once", async () => {
  const { c, gw } = await gateway({ on_behalf: "both" }, ["--peer-certs", certs[PEER]!]);
  const ok = await c.callTool({ name: "answer", arguments: { question: "x" }, _meta: meta(PEER) });
  expect(ok.isError).toBeFalsy();
  expect(readReceipts(gw).at(-1)!.receipt).toMatchObject({ outcome: "ok", on_behalf_of: PEER });
  const no = await c.callTool({ name: "delete_customer", arguments: ARGS, _meta: meta(PEER) });
  expect(detail(no)).toMatchObject({ decision: "deny", reason: "requester_not_allowed" });
  const revoked = await c.callTool({ name: "answer", arguments: { question: "x" }, _meta: meta(GONE) });
  expect(detail(revoked)).toMatchObject({ reason: "requester_cert_invalid" });
  expect(reached()).toBe(1);
  await clients.pop()!.close();

  const s = await gateway({ on_behalf: "both", on_behalf_requires_signature: true }, ["--peer-certs", certs[PEER]!]);
  const args = { question: "y" };
  expect(detail(await s.c.callTool({ name: "answer", arguments: args, _meta: meta(PEER) }))).toMatchObject({ reason: "requester_unsigned" });
  const gwExec = keyFingerprint(gkey.publicPem);
  const q = sign({ argsSha256: argsHash(args), executorKeySha256: gwExec });
  const signed = await s.c.callTool({ name: "answer", arguments: args, _meta: meta(PEER, q) });
  expect(signed.isError).toBeFalsy();
  expect(readReceipts(s.gw).at(-1)!.receipt.on_behalf_request?.nonce).toBe(q.nonce);
  const replay = await s.c.callTool({ name: "answer", arguments: args, _meta: meta(PEER, q) });
  expect(detail(replay)).toMatchObject({ reason: "requester_unsigned" });
  expect(detail(replay).why).toContain("used already");
  const forger = join(tmp, "forger3");
  mkdirSync(forger);
  expect(detail(await s.c.callTool({ name: "answer", arguments: args, _meta: meta(PEER, sign({ argsSha256: argsHash(args), executorKeySha256: gwExec }, undefined, forger)) }))).toMatchObject({ reason: "requester_unsigned" });
  expect(reached()).toBe(2);
}, 90_000);

test("vector: an act receipt on behalf of another agent with its signed request (test/vectors/receipts/on-behalf)", async () => {
  const dir = join(import.meta.dir, "vectors", "receipts", "on-behalf");
  const { verifyLines } = await import("../src/receipts");
  const lines = readFileSync(join(dir, "chain.jsonl"), "utf8").split("\n").filter(Boolean);
  expect(verifyLines(lines, readFileSync(join(dir, "receipt.pub.pem"), "utf8")).ok).toBe(true);
  const r = JSON.parse(lines[0]!);
  const q = JSON.parse(readFileSync(join(dir, "request.json"), "utf8"));
  expect(r.on_behalf_request).toEqual(q);
  expect(requestProblems(q, { requester: r.on_behalf_of, agent: r.agent, action: r.action, args_sha256: r.args_sha256, executor_key_sha256: keyFingerprint(readFileSync(join(dir, "receipt.pub.pem"), "utf8")), at: r.started_at }, readFileSync(join(dir, "requester.pub.pem"), "utf8"))).toEqual([]);
  // Any edit to the request breaks the requester's signature; any edit to the receipt breaks the chain signature.
  expect(requestProblems({ ...q, action: "refund" }, { requester: r.on_behalf_of, agent: r.agent, action: "refund", args_sha256: r.args_sha256, executor_key_sha256: keyFingerprint(readFileSync(join(dir, "receipt.pub.pem"), "utf8")), at: r.started_at }, readFileSync(join(dir, "requester.pub.pem"), "utf8"))).toContain("bad signature");
  expect(verifyLines([JSON.stringify({ ...r, on_behalf_of: "agent:other.example/x" })], readFileSync(join(dir, "receipt.pub.pem"), "utf8")).ok).toBe(false);
});

// ================= review of PR #48 (R48): each proof now expects the fixed behaviour =================

test("R48-A (F-2) both: the requester's max_per_day counts the calls made for it, in check and verify", async () => {
  const m = loadMandate(writeMandate({ actions: ["pay"], on_behalf: "both" })).doc;
  const results: boolean[] = [];
  for (let i = 0; i < 3; i++) {
    const r = await checkOnBehalf(callerDir, m, { agent: CALLER, requester: PAYER, action: "pay", amount: "40.00", currency: "USD", args_sha256: ARGS_SHA, forCert: certs[PAYER] }, status());
    results.push(r.ok);
    if (r.ok) recordAction(callerDir, { agent: CALLER, action: "pay", amount: "40.00", currency: "USD", argsSha256: ARGS_SHA, outcome: "ok", decision: "allow", onBehalfOf: PAYER });
    else expect(r).toMatchObject({ code: "requester_not_allowed" });
  }
  expect(results).toEqual([true, true, false]); // 80 ok, 120 over the requester's 100 a day
  // Verify finds an overrun that a lying hook wrote anyway.
  rmSync(join(callerDir, ".stet", "receipts"), { recursive: true });
  const pay = { action: "pay", amount: "60.00", currency: "USD", onBehalfOf: PAYER };
  const v = await verifyWith({ actions: ["pay"], on_behalf: "both" }, [pay, pay], [certs[PAYER]!]);
  expect(problems(v)).toEqual(["requester_not_allowed"]);
  expect(v.problems[0]!.detail).toContain("daily limit");
});

test("G2-013 gateway: the requester's daily sum counts calls whose receipts are gone", async () => {
  const had = process.env.STET_STATE_DIR;
  process.env.STET_STATE_DIR = join(tmp, "anchor");
  const { c, gw } = await gateway({ actions: ["pay"], on_behalf: "both", limits: [{ action: "pay", max_per_day: "1000.00", currency: "USD" }], tool_map: { issue_refund: { action: "pay", amount_arg: "amount", currency_arg: "currency" } } }, ["--peer-certs", certs[PAYER]!]);
  if (had === undefined) delete process.env.STET_STATE_DIR;
  else process.env.STET_STATE_DIR = had;
  const pay = (requester?: string) => c.callTool({ name: "issue_refund", arguments: { order: "A", amount: "60.00", currency: "USD" }, ...(requester ? { _meta: meta(requester) } : {}) });
  expect((await pay()).isError).toBeFalsy();
  expect((await pay(PAYER)).isError).toBeFalsy();
  rmSync(join(gw, ".stet", "receipts"), { recursive: true });
  rmSync(join(tmp, "anchor", "heads"), { recursive: true }); // as if nobody kept a head: only the sum is left
  expect(detail(await pay(PAYER))).toMatchObject({ reason: "requester_not_allowed", why: expect.stringContaining("120.00 USD today would be over the daily limit") });
  expect((await pay()).isError).toBeFalsy();
  expect(reached()).toBe(3);
}, 60_000);

test("R48-B (F-4) a signed request names its executor: another folder with another key cannot run it", async () => {
  const m = { on_behalf: "own_mandate", on_behalf_requires_signature: true };
  const q = sign();
  const other = join(tmp, "caller-2");
  mkdirSync(other);
  ensureKeys(other);
  expect(await check(m, { request: q, forCert: certs[PEER] })).toMatchObject({ ok: true });
  const r2 = await check(m, { request: q, forCert: certs[PEER] }, other);
  expect(r2).toMatchObject({ ok: false, code: "requester_unsigned" });
  expect(r2.why).toContain("another executor key");
  // Verify: the receipt's signer must be the executor the request names.
  rmSync(join(callerDir, ".stet", "receipts"), { recursive: true, force: true });
  const elsewhere = sign({ executorKeySha256: keyFingerprint(publicKeyPem(other)) });
  const v = await verifyWith(m, [{ onBehalfOf: PEER, onBehalfRequest: elsewhere }], [certs[PEER]!]);
  expect(problems(v)).toEqual(["requester_unsigned"]);
  expect(v.problems[0]!.detail).toContain("executor");
});

test("R48-C (F-3) an approval binds on_behalf_of: one for the caller's own call does not approve a call for a peer", () => {
  const jane = generateEd25519();
  writeFileSync(join(tmp, "args.json"), JSON.stringify(ARGS));
  writeFileSync(join(tmp, "jane.pem"), jane.privatePem);
  const mf = writeMandate({ actions: ["pay"], human_approval_over: "100.00 USD", approvers: [{ id: "person:jane@acme.com", key: jane.publicPem }], on_behalf: "own_mandate" });
  const a = makeApproval(privateKeyFromPem(jane.privatePem), { agent: CALLER, action: "pay", amount: "150.00", currency: "USD", argsSha256: ARGS_SHA, by: "person:jane@acme.com" });
  writeFileSync(join(tmp, "a.json"), JSON.stringify(a));
  const base = ["act", "check", "--root", callerDir, "--agent", CALLER, "--action", "pay", "--amount", "150.00", "--currency", "USD", "--args-file", join(tmp, "args.json"), "--mandate", mf];
  const r = cli([...base, "--approval", join(tmp, "a.json"), "--for", NOBODY]);
  expect(r.code).toBe(4);
  expect(r.json.approval.problems.join()).toContain("on_behalf_of");
  // stet act approve --for: Jane sees for whom the call runs. Then it counts, for that requester only.
  const p = cli(["act", "approve", "--agent", CALLER, "--action", "pay", "--amount", "150.00", "--currency", "USD", "--args-file", join(tmp, "args.json"), "--by", "person:jane@acme.com", "--key", join(tmp, "jane.pem"), "--mandate", mf, "--for", NOBODY, "--out", join(tmp, "b.json")]);
  expect(p.code).toBe(0);
  expect(JSON.parse(readFileSync(join(tmp, "b.json"), "utf8")).on_behalf_of).toBe(NOBODY);
  expect(cli([...base, "--approval", join(tmp, "b.json"), "--for", PEER]).code).toBe(4);
  expect(cli([...base, "--approval", join(tmp, "b.json")]).code).toBe(4); // no requester: not this approval
  expect(cli([...base, "--approval", join(tmp, "b.json"), "--for", NOBODY]).code).toBe(0);
  // Verify: a receipt whose approval names another requester is approval_bad.
  const recorded = () => readReceipts(callerDir).at(-1)!.receipt;
  try {
    recordAction(callerDir, { agent: CALLER, action: "pay", amount: "150.00", currency: "USD", argsSha256: ARGS_SHA, outcome: "ok", decision: "ask", approval: makeApproval(privateKeyFromPem(jane.privatePem), { agent: CALLER, action: "pay", amount: "150.00", currency: "USD", argsSha256: ARGS_SHA, by: "person:jane@acme.com" }), mandateFile: mf, onBehalfOf: NOBODY });
  } catch {}
  expect(recorded().approved_by).toBeUndefined(); // the approval did not count
});

test("R48-D (F-5) verify: a requester certificate revoked for key_compromise makes its later signatures not count", async () => {
  const gq = makeOnBehalfRequest(folderPrivateKey(join(tmp, "gone")), { requester: GONE, agent: CALLER, action: "answer", argsSha256: ARGS_SHA, executorKeySha256: callerExec() });
  const r = await verifyWith({ on_behalf: "own_mandate", on_behalf_requires_signature: true }, [{ onBehalfOf: GONE, onBehalfRequest: gq }], [certs[GONE]!]);
  expect(problems(r)).toEqual(["requester_unsigned"]);
  expect(r.problems[0]!.detail).toContain("revoked (key_compromise");
});

test("R48-E (F-6) a signed request binds the amount and currency when it has them", async () => {
  const m = { actions: ["pay"], on_behalf: "own_mandate", on_behalf_requires_signature: true, limits: [{ action: "pay", max_per_action: "10000.00", currency: "USD" }] };
  const noAmount = sign({ action: "pay" });
  const r = await check(m, { request: noAmount, action: "pay", amount: "9999.00", currency: "USD", forCert: certs[PEER] });
  expect(r).toMatchObject({ ok: false, code: "requester_unsigned" });
  expect(r.why).toContain("amount:");
  const ten = sign({ action: "pay", amount: "10.00", currency: "USD" });
  expect((await check(m, { request: ten, action: "pay", amount: "9999.00", currency: "USD", forCert: certs[PEER] })).why).toContain("amount:");
  expect(await check(m, { request: ten, action: "pay", amount: "10.00", currency: "USD", forCert: certs[PEER] })).toMatchObject({ ok: true });
});

test("R48-F (F-8a) act request --canonical hashes the arguments as stet gateway does", () => {
  const pretty = JSON.stringify({ question: "y", a: 1 }, null, 2);
  writeFileSync(join(tmp, "pretty.json"), pretty);
  const out = join(tmp, "q.json");
  const r = cli(["act", "request", "--root", peerDir, "--requester", PEER, "--agent", CALLER, "--action", "answer", "--args-file", join(tmp, "pretty.json"), "--canonical", "--executor-key", join(callerDir, ".stet", "keys", "public.pem"), "--out", out], peerDir);
  expect(r.code).toBe(0);
  expect(JSON.parse(readFileSync(out, "utf8")).args_sha256).toBe(argsHash({ question: "y", a: 1 }));
  expect(argsHash({ question: "y", a: 1 })).toBe(sha(canonical({ a: 1, question: "y" })));
  // Without --canonical: the bytes, as stet act check --args-file.
  cli(["act", "request", "--root", peerDir, "--requester", PEER, "--agent", CALLER, "--action", "answer", "--args-file", join(tmp, "pretty.json"), "--executor-key", join(callerDir, ".stet", "keys", "public.pem"), "--out", out], peerDir);
  expect(JSON.parse(readFileSync(out, "utf8")).args_sha256).toBe(sha(pretty));
});

test("F-8b: requesters' status goes to its own cache per registry, never into the agent's status cache", async () => {
  expect(await check({ on_behalf: "both" }, { forCert: certs[PEER] })).toMatchObject({ ok: true });
  const { peerCachePath, statusCachePath } = await import("../src/killswitch");
  expect(existsSync(statusCachePath(callerDir))).toBe(false);
  expect(existsSync(peerCachePath(callerDir, reg))).toBe(true);
});

test("F-7: a request that cannot be reserved never uses up the person's approval", () => {
  const jane = generateEd25519();
  writeFileSync(join(tmp, "args.json"), JSON.stringify(ARGS));
  const mf = writeMandate({ actions: ["pay"], human_approval_over: "100.00 USD", approvers: [{ id: "person:jane@acme.com", key: jane.publicPem }], on_behalf: "own_mandate" });
  const q = sign({ action: "pay", amount: "150.00", currency: "USD" });
  writeFileSync(join(tmp, "q.json"), JSON.stringify(q));
  const a = makeApproval(privateKeyFromPem(jane.privatePem), { agent: CALLER, action: "pay", amount: "150.00", currency: "USD", argsSha256: ARGS_SHA, onBehalfOf: PEER, by: "person:jane@acme.com" });
  writeFileSync(join(tmp, "a.json"), JSON.stringify(a));
  expect(reserveRequest(callerDir, q.nonce, {})).toBe(true); // another call took the request
  const r = cli(["act", "check", "--root", callerDir, "--agent", CALLER, "--action", "pay", "--amount", "150.00", "--currency", "USD", "--args-file", join(tmp, "args.json"), "--mandate", mf, "--approval", join(tmp, "a.json"), "--for", PEER, "--for-request", join(tmp, "q.json"), "--for-cert", certs[PEER]!, "--registry", reg, "--status-max-age", "0"]);
  expect(r.code).toBe(3);
  expect(existsSync(join(callerDir, ".stet", "approvals", a.nonce))).toBe(false); // Jane's approval is still good
});

test("G1-006: a linked .stet/approvals is refused before the requester's request is used", async () => {
  const jane = generateEd25519();
  writeFileSync(join(tmp, "args.json"), JSON.stringify(ARGS));
  const mf = writeMandate({ actions: ["pay"], human_approval_over: "100.00 USD", approvers: [{ id: "person:jane@acme.com", key: jane.publicPem }], on_behalf: "own_mandate" });
  const q = sign({ action: "pay", amount: "150.00", currency: "USD" });
  writeFileSync(join(tmp, "q.json"), JSON.stringify(q));
  const a = makeApproval(privateKeyFromPem(jane.privatePem), { agent: CALLER, action: "pay", amount: "150.00", currency: "USD", argsSha256: ARGS_SHA, onBehalfOf: PEER, by: "person:jane@acme.com" });
  writeFileSync(join(tmp, "a.json"), JSON.stringify(a));
  const link = join(callerDir, ".stet", "approvals");
  mkdirSync(join(tmp, "elsewhere"));
  symlinkSync(join(tmp, "elsewhere"), link);
  const run = () => cli(["act", "check", "--root", callerDir, "--agent", CALLER, "--action", "pay", "--amount", "150.00", "--currency", "USD", "--args-file", join(tmp, "args.json"), "--mandate", mf, "--approval", join(tmp, "a.json"), "--for", PEER, "--for-request", join(tmp, "q.json"), "--for-cert", certs[PEER]!, "--registry", reg, "--status-max-age", "0"]);
  expect(run().code).toBe(2);
  expect(readdirSync(join(tmp, "elsewhere"))).toEqual([]);
  expect(existsSync(join(callerDir, ".stet", "on-behalf", q.nonce))).toBe(false);
  // stet gateway: the same order.
  const inbox = join(tmp, "inbox");
  mkdirSync(inbox);
  writeFileSync(join(inbox, "a.json"), JSON.stringify(a));
  let asked = 0;
  const g = { root: callerDir, approvalsDir: inbox, mandate: loadMandate(mf).doc, o: { mandateFile: mf }, log: () => {} };
  const find = (Gateway.prototype as unknown as { findApproval: (...x: unknown[]) => { approval?: unknown } }).findApproval;
  const exp = { agent: CALLER, action: "pay", amount: "150.00", currency: "USD", args_sha256: ARGS_SHA, on_behalf_of: PEER, at: new Date().toISOString() };
  expect(() => find.call(g, exp, () => void asked++)).toThrow(/symbolic link/);
  expect(asked).toBe(0);
  // Without the link both are good.
  rmSync(link);
  expect(run().code).toBe(0);
});

test("F-1 signed_only: a plain call becomes ask; for a peer only a signed request from a certified requester whose mandate allows it", async () => {
  const m = { on_behalf: "own_mandate", on_behalf_actions: { delete_customer: "signed_only" }, approvers: APPROVERS };
  const doc = loadMandate(writeMandate(m)).doc;
  // A helper that hides the requester: the plain call needs a person.
  expect(decide(doc, { action: "delete_customer" }).decision).toBe("ask");
  expect(decide(doc, { action: "answer" }).decision).toBe("allow");
  expect(() => parseOnBehalf({ on_behalf: "signed_only" })).toThrow();
  expect(() => parseOnBehalf({ on_behalf: "deny", on_behalf_actions: { delete_customer: "signed_only" } })).toThrow("needs approvers");
  writeFileSync(join(tmp, "args.json"), JSON.stringify(ARGS));
  const plain = cli(["act", "check", "--root", callerDir, "--action", "delete_customer", "--mandate", join(tmp, "caller-mandate.json")]);
  expect(plain.code).toBe(4);
  expect(plain.json.why).toContain("signed_only");
  // For a peer: unsigned denies; signed by PEER, whose mandate lacks delete_customer, denies; GONE is revoked.
  expect(await check(m, { action: "delete_customer" })).toMatchObject({ ok: false, code: "requester_unsigned" });
  expect(await check(m, { action: "delete_customer", request: sign({ action: "delete_customer" }), forCert: certs[PEER] })).toMatchObject({ ok: false, code: "requester_not_allowed" });
  // OLD's certificate is expired; a requester that may delete and signs: use a fresh one.
  const fresh = agentFolder("fresh", "agent:fresh.com/ok", ["delete_customer"]);
  const freshCert = issueIntoState(state, fresh.req, { level: "verified", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), registry: "https://registry.test" });
  buildRegistry(state, reg, { url: "https://registry.test" });
  writeFileSync(join(tmp, "fresh.json"), JSON.stringify(freshCert));
  const fq = makeOnBehalfRequest(folderPrivateKey(fresh.dir), { requester: "agent:fresh.com/ok", agent: CALLER, action: "delete_customer", argsSha256: ARGS_SHA, executorKeySha256: callerExec() });
  expect(await check(m, { requester: "agent:fresh.com/ok", action: "delete_customer", request: fq, forCert: join(tmp, "fresh.json") })).toMatchObject({ ok: true, signed: true });
  // Verify: a plain allow for a signed_only action is unapproved; a peer call without a request is requester_unsigned.
  const v = await verifyWith(m, [{ action: "delete_customer" }, { action: "delete_customer", onBehalfOf: PEER }]);
  expect(problems(v).sort()).toEqual(["requester_cert_missing", "requester_unsigned", "unapproved"]);
});

test("F-1 gateway: a plain call to a signed_only action needs a person's approval", async () => {
  const { c } = await gateway({ on_behalf: "own_mandate", on_behalf_actions: { delete_customer: "signed_only" }, approvers: APPROVERS });
  const r = await c.callTool({ name: "delete_customer", arguments: ARGS });
  expect(detail(r)).toMatchObject({ decision: "ask", reason: "approval_required" });
  const peer = await c.callTool({ name: "delete_customer", arguments: ARGS, _meta: meta(PEER) });
  expect(detail(peer)).toMatchObject({ decision: "deny", reason: "requester_unsigned" });
  expect(detail(await c.callTool({ name: "delete_customer", arguments: ARGS, _meta: meta(PEER) })).why).toContain("signed_only");
  expect(reached()).toBe(0);
}, 60_000);

// ================= round-2 review of PR #48 (R48b): each proof now expects the fixed behaviour =================

test("R48b-A both: the requester's max_per_day is enforced from this folder", async () => {
  const m = loadMandate(writeMandate({ actions: ["pay"], on_behalf: "both" })).doc;
  let passed = 0;
  for (let i = 0; i < 3; i++) {
    const r = await checkOnBehalf(callerDir, m, { agent: CALLER, requester: PAYER, action: "pay", amount: "40.00", currency: "USD", args_sha256: ARGS_SHA, forCert: certs[PAYER] }, status());
    if (r.ok) {
      passed++;
      recordAction(callerDir, { agent: CALLER, action: "pay", amount: "40.00", currency: "USD", argsSha256: ARGS_SHA, outcome: "ok", decision: "allow", onBehalfOf: PAYER });
    }
  }
  expect(passed).toBe(2);
});

test("R48b-B (N-1) replicas share the receipt key: a shared nonce store (STET_NONCE_DIR) runs a request once in all", async () => {
  const m = loadMandate(writeMandate({ on_behalf: "own_mandate", on_behalf_requires_signature: true })).doc;
  const replica = join(tmp, "replica");
  mkdirSync(join(replica, ".stet"), { recursive: true });
  cpSync(join(callerDir, ".stet", "keys"), join(replica, ".stet", "keys"), { recursive: true }); // same key = the cert's receipt_key
  const run = async (root: string, q: OnBehalfRequest) => {
    const r = await checkOnBehalf(root, m, { agent: CALLER, requester: PEER, request: q, action: "answer", args_sha256: ARGS_SHA, executor_key_sha256: keyFingerprint(publicKeyPem(root)), forCert: certs[PEER] }, status());
    return r.ok && reserveRequest(root, r.nonce!, {});
  };
  // Without a shared store: once per folder (documented limit).
  const q1 = sign();
  expect([await run(callerDir, q1), await run(replica, q1)]).toEqual([true, true]);
  // With one: once in all replicas.
  process.env.STET_NONCE_DIR = join(tmp, "shared-nonces");
  try {
    const q2 = sign();
    expect([await run(callerDir, q2), await run(replica, q2)]).toEqual([true, false]);
    expect(existsSync(join(tmp, "shared-nonces", "on-behalf", q2.nonce))).toBe(true);
  } finally {
    delete process.env.STET_NONCE_DIR;
  }
});

test("R48b-C an approval is bound to on_behalf_of; null or empty on_behalf_of is refused, not read as absent", () => {
  writeFileSync(join(tmp, "args.json"), JSON.stringify(ARGS));
  const mf = writeMandate({ actions: ["pay"], human_approval_over: "100.00 USD", approvers: APPROVERS, on_behalf: "own_mandate" });
  const a = makeApproval(privateKeyFromPem(JANE.privatePem), { agent: CALLER, action: "pay", amount: "150.00", currency: "USD", argsSha256: ARGS_SHA, by: "person:jane@acme.com" });
  writeFileSync(join(tmp, "a.json"), JSON.stringify(a));
  const base = ["act", "check", "--root", callerDir, "--agent", CALLER, "--action", "pay", "--amount", "150.00", "--currency", "USD", "--args-file", join(tmp, "args.json"), "--mandate", mf];
  expect(cli([...base, "--approval", join(tmp, "a.json"), "--for", NOBODY]).code).not.toBe(0);
  for (const v of [null, ""]) {
    writeFileSync(join(tmp, "b.json"), JSON.stringify({ ...a, on_behalf_of: v }));
    expect(cli([...base, "--approval", join(tmp, "b.json")]).code).not.toBe(0);
  }
});

test("R48b-D (N-2) signed_only needs approvers; verify: a typed approved_by on a plain call is unapproved", async () => {
  await expect(verifyWith({ on_behalf: "deny", on_behalf_actions: { answer: "signed_only" } }, [{ decision: "ask", approvedBy: "person:anyone@x.com" }])).rejects.toThrow("needs approvers");
  // A summary that slipped through (older issuer): verify still refuses the typed name.
  recordAction(callerDir, { agent: CALLER, action: "answer", argsSha256: ARGS_SHA, outcome: "ok", decision: "ask", approvedBy: "person:anyone@x.com" });
  const summary = { actions: ["answer"], on_behalf: "deny" as const, on_behalf_actions: { answer: "signed_only" as const } };
  const p = actProblemsAll(summary, readReceipts(callerDir).map((x) => x.receipt));
  expect(p.map((x) => x.problem)).toEqual(["unapproved"]);
  expect(p[0]!.detail).toContain("signed approval");
});

test("R48b-E verify with the revocation list: a key_compromise-revoked requester's request does not count", async () => {
  const gq = makeOnBehalfRequest(folderPrivateKey(join(tmp, "gone")), { requester: GONE, agent: CALLER, action: "answer", argsSha256: ARGS_SHA, executorKeySha256: callerExec() });
  const r = await verifyWith({ on_behalf: "own_mandate", on_behalf_requires_signature: true }, [{ onBehalfOf: GONE, onBehalfRequest: gq }], [certs[GONE]!]);
  expect(problems(r)).toEqual(["requester_unsigned"]);
});

test("R48b-F a request's amount is an exact string: 1.0 is not 1, usd is refused", async () => {
  const m = loadMandate(writeMandate({ actions: ["pay"], on_behalf: "own_mandate", on_behalf_requires_signature: true })).doc;
  const q = sign({ action: "pay", amount: "1.0", currency: "USD" });
  const r = await checkOnBehalf(callerDir, m, { agent: CALLER, requester: PEER, request: q, action: "pay", amount: "1", currency: "USD", args_sha256: ARGS_SHA, executor_key_sha256: callerExec(), forCert: certs[PEER] }, status());
  expect(r.ok).toBe(false);
  expect(() => sign({ action: "pay", amount: "1", currency: "usd" })).toThrow();
});

test("R48b-G (N-2) signed_only plain call via CLI: refused without approvers, ask (exit 4) with them", () => {
  writeFileSync(join(tmp, "args.json"), JSON.stringify(ARGS));
  const base = ["act", "check", "--root", callerDir, "--agent", CALLER, "--action", "delete_customer", "--args-file", join(tmp, "args.json"), "--mandate"];
  const bad = cli([...base, writeMandate({ on_behalf: "deny", on_behalf_actions: { delete_customer: "signed_only" } })]);
  expect([0, 4]).not.toContain(bad.code);
  expect(JSON.stringify(bad.json)).toContain("needs approvers");
  expect(cli([...base, writeMandate({ on_behalf: "deny", on_behalf_actions: { delete_customer: "signed_only" }, approvers: APPROVERS })]).code).toBe(4);
});

test("R48b-E2 (N-3) verify with no valid revocation list: a signed request is requester_status_unknown", async () => {
  const gq = makeOnBehalfRequest(folderPrivateKey(join(tmp, "gone")), { requester: GONE, agent: CALLER, action: "answer", argsSha256: ARGS_SHA, executorKeySha256: callerExec() });
  const req = buildRequest(callerDir, { id: CALLER, operator: "Acme", domain: "acme.com", mandateFile: writeMandate({ on_behalf: "own_mandate", on_behalf_requires_signature: true }) });
  const certFile = join(tmp, "caller-cert.json");
  writeFileSync(certFile, JSON.stringify(selfDeclare(callerDir, req)));
  recordAction(callerDir, { agent: CALLER, action: "answer", argsSha256: ARGS_SHA, outcome: "ok", decision: "allow", onBehalfOf: GONE, onBehalfRequest: gq });
  writeFileSync(join(tmp, "receipts.jsonl"), readReceipts(callerDir).map((x) => x.line).join("\n") + "\n");
  const opts = { offline: true, receiptsFile: join(tmp, "receipts.jsonl"), forCerts: [certs[GONE]!], issuerFile: join(reg, PATHS.issuer) };
  const none = (await verifyTarget(certFile, opts)).results[0]!.receipts!;
  expect(none.problems.map((p) => p.problem)).toEqual(["requester_status_unknown"]);
  // A list that does not verify (bad_revocation_list) is not available either.
  const list = JSON.parse(readFileSync(join(reg, PATHS.revoked), "utf8"));
  writeFileSync(join(tmp, "bad-revoked.json"), JSON.stringify({ ...list, entries: [] }));
  const bad = (await verifyTarget(certFile, { ...opts, revokedFile: join(tmp, "bad-revoked.json") })).results[0]!.receipts!;
  expect(bad.problems.map((p) => p.problem)).toEqual(["requester_status_unknown"]);
});

test("N-4: a request reserved before an approval that cannot be reserved is given back", () => {
  writeFileSync(join(tmp, "args.json"), JSON.stringify(ARGS));
  const mf = writeMandate({ actions: ["pay"], human_approval_over: "100.00 USD", approvers: APPROVERS, on_behalf: "own_mandate" });
  const q = sign({ action: "pay", amount: "150.00", currency: "USD" });
  writeFileSync(join(tmp, "q.json"), JSON.stringify(q));
  const a = makeApproval(privateKeyFromPem(JANE.privatePem), { agent: CALLER, action: "pay", amount: "150.00", currency: "USD", argsSha256: ARGS_SHA, onBehalfOf: PEER, by: "person:jane@acme.com" });
  writeFileSync(join(tmp, "a.json"), JSON.stringify(a));
  expect(reserveNonce(callerDir, a.nonce, {})).toBe(true); // another call took the approval
  const r = cli(["act", "check", "--root", callerDir, "--agent", CALLER, "--action", "pay", "--amount", "150.00", "--currency", "USD", "--args-file", join(tmp, "args.json"), "--mandate", mf, "--approval", join(tmp, "a.json"), "--for", PEER, "--for-request", join(tmp, "q.json"), "--for-cert", certs[PEER]!, "--registry", reg, "--status-max-age", "0"]);
  expect(r.code).toBe(4);
  expect(existsSync(join(callerDir, ".stet", "on-behalf", q.nonce))).toBe(false); // the requester's request still works
});

test("arg_rules + on behalf (both): bad recipient denies, good one with a signed request allows, approval needs args_sha256", () => {
  const PAYER_DIR = join(tmp, "payer");
  const mf = writeMandate({ actions: ["pay"], on_behalf: "both", human_approval_over: "50.00 USD", approvers: APPROVERS, arg_rules: { pay: { to: { email_domain: ["acme.com"] } } } });
  const call = (to: string, amount: string, extra: string[] = []) => {
    const f = join(tmp, `args-${to}-${amount}.json`);
    writeFileSync(f, JSON.stringify({ to }));
    const q = makeOnBehalfRequest(folderPrivateKey(PAYER_DIR), { requester: PAYER, agent: CALLER, action: "pay", argsSha256: sha(readFileSync(f)), executorKeySha256: callerExec(), amount, currency: "USD" });
    const qf = join(tmp, `q-${to}-${amount}.json`);
    writeFileSync(qf, JSON.stringify(q));
    return { f, qf, run: (more: string[] = []) => cli(["act", "check", "--root", callerDir, "--agent", CALLER, "--action", "pay", "--amount", amount, "--currency", "USD", "--args-file", f, "--mandate", mf, "--for", PAYER, "--for-request", qf, "--for-cert", certs[PAYER]!, "--registry", reg, "--status-max-age", "0", ...extra, ...more]) };
  };
  // Bad recipient: the argument rule denies, before the on-behalf check.
  const bad = call("eve@evil.com", "10.00").run();
  expect(bad.code).toBe(3);
  expect(bad.json.why).toContain("arg_rules");
  // Good recipient, valid signed request from a requester whose mandate allows pay: allow.
  const good = call("bob@acme.com", "10.00").run();
  expect(good.code).toBe(0);
  expect(good.json).toMatchObject({ decision: "allow", on_behalf: { ok: true, signed: true } });
  expect(good.json.args_checked).toEqual(["to"]);
  // Over human_approval_over: ask. An approval without args_sha256 is refused (arg_rules), even with on_behalf_of.
  const big = call("bob@acme.com", "60.00");
  const noArgs = makeApproval(privateKeyFromPem(JANE.privatePem), { agent: CALLER, action: "pay", amount: "60.00", currency: "USD", onBehalfOf: PAYER, by: "person:jane@acme.com" });
  writeFileSync(join(tmp, "no-args.json"), JSON.stringify(noArgs));
  const refused = big.run(["--approval", join(tmp, "no-args.json")]);
  expect(refused.code).toBe(4);
  expect(refused.json.approval.problems.join()).toContain("args_sha256");
  const withArgs = makeApproval(privateKeyFromPem(JANE.privatePem), { agent: CALLER, action: "pay", amount: "60.00", currency: "USD", argsSha256: sha(readFileSync(big.f)), onBehalfOf: PAYER, by: "person:jane@acme.com" });
  writeFileSync(join(tmp, "with-args.json"), JSON.stringify(withArgs));
  expect(big.run(["--approval", join(tmp, "with-args.json")]).code).toBe(0);
});

test("both: the requester's own arg_rules apply to the call's arguments (check); verify warns it cannot re-check them", async () => {
  const id = "agent:strict.com/r";
  const dir = join(tmp, "strict");
  mkdirSync(dir, { recursive: true });
  const rmf = join(tmp, "strict-mandate.json");
  writeFileSync(rmf, JSON.stringify({ v: 1, type: "stet-mandate", agent: id, actions: ["answer"], arg_rules: { answer: { id: { one_of: ["c-1"] } } }, signed_by: "person:ops@x.com" }));
  const c = issueIntoState(state, buildRequest(dir, { id, operator: "X", domain: "strict.com", mandateFile: rmf }), { level: "verified", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), registry: "https://registry.test" });
  buildRegistry(state, reg, { url: "https://registry.test" });
  writeFileSync(join(tmp, "strict.json"), JSON.stringify(c));
  const m = { on_behalf: "both" };
  expect(await check(m, { requester: id, forCert: join(tmp, "strict.json"), args: { id: "c-1" } })).toMatchObject({ ok: true });
  const no = await check(m, { requester: id, forCert: join(tmp, "strict.json"), args: { id: "c-2" } });
  expect(no).toMatchObject({ ok: false, code: "requester_not_allowed" });
  expect(no.why).toContain("arg_rules");
  expect(await check(m, { requester: id, forCert: join(tmp, "strict.json") })).toMatchObject({ ok: false, code: "requester_not_allowed" }); // no arguments: fail closed
  const v = await verifyWith(m, [{ onBehalfOf: id }], [join(tmp, "strict.json")]);
  expect(problems(v)).toEqual([]);
  expect(v.warnings?.join() ?? "").toContain("requester_args_unchecked");
});

test("F21: a money-like argument with no amount for a requester that limits money: denied, a mapped tool too", async () => {
  const mand = { actions: ["answer", "invoice"], on_behalf: "both", tool_map: { answer: { action: "answer" } } };
  const { c, gw } = await gateway(mand, ["--peer-certs", certs[STRICT]!]);
  const no = await c.callTool({ name: "answer", arguments: { question: "x", total: "50000.00" }, _meta: meta(STRICT) });
  expect(detail(no)).toMatchObject({ decision: "deny", reason: "requester_not_allowed", why: expect.stringContaining('"total"') });
  expect(reached()).toBe(0);
  // The honest call runs, also a money-like name for a requester that limits no money, and the agent's own call.
  expect((await c.callTool({ name: "answer", arguments: { question: "x" }, _meta: meta(STRICT) })).isError).toBeFalsy();
  expect((await c.callTool({ name: "answer", arguments: { question: "x", total: "5" }, _meta: meta(PEER) })).isError).toBeFalsy();
  expect((await c.callTool({ name: "answer", arguments: { question: "x", total: "5" } })).isError).toBeFalsy();
  expect(readReceipts(gw).at(0)!.receipt).toMatchObject({ outcome: "blocked", on_behalf_of: STRICT });
  // stet act check --for sees the same arguments.
  writeFileSync(join(tmp, "total.json"), JSON.stringify({ total: "50000.00" }));
  writeFileSync(join(tmp, "q.json"), JSON.stringify({ question: "x" }));
  const ac = (f: string) => cli(["act", "check", "--root", callerDir, "--action", "answer", "--agent", CALLER, "--mandate", writeMandate(mand), "--for", STRICT, "--for-cert", certs[STRICT]!, "--registry", reg, "--status-max-age", "0", "--args-file", join(tmp, f)]);
  expect(ac("total.json").code).toBe(3);
  expect(ac("q.json").code).toBe(0);
  // I4-006: arguments that nobody could read were not compared either.
  const base = ["act", "check", "--root", callerDir, "--action", "answer", "--agent", CALLER, "--mandate", writeMandate(mand), "--registry", reg, "--status-max-age", "0"];
  const unread = (id: string, ...a: string[]) => cli([...base, "--for", id, "--for-cert", certs[id]!, ...a]);
  const cases: [string[], RegExp][] = [
    [["--args", '{"total":"50000.00"'], /not strict JSON/],
    [["--args", '{"total":"50000.00","total":"1.00"}'], /not strict JSON.*(twice|duplicate)/],
    [["--args", '[{"total":"50000.00"}]'], /not a JSON object/],
    [["--args", "50000.00"], /not a JSON object/],
    [["--args-sha256", sha('{"total":"50000.00"}')], /only the hash/],
    [[], /no arguments/],
  ];
  for (const [a, why] of cases) {
    const r = unread(STRICT, ...a);
    expect([a, r.code]).toEqual([a, 3]);
    expect(r.json.why).toMatch(why);
    expect(r.json.why).toContain("limits money");
    expect([a, unread(PEER, ...a).code]).toEqual([a, 0]); // a requester that limits no money
  }
  expect(unread(STRICT).json.why).toContain("--args '{}'");
  // A valid amount and currency on the command line are enough; one without the other is not.
  expect(unread(STRICT, "--amount", "50.00", "--currency", "USD").code).toBe(0);
  expect(unread(STRICT, "--amount", "50.00").code).not.toBe(0);
  expect(unread(STRICT, "--amount", "5000000.00", "--currency", "USD").code).toBe(3);
  // An action that the requester may not do is the first reason.
  const payer = writeMandate({ actions: ["pay"], on_behalf: "both" });
  const nope = cli(["act", "check", "--root", callerDir, "--action", "pay", "--agent", CALLER, "--mandate", payer, "--registry", reg, "--status-max-age", "0", "--for", STRICT, "--for-cert", certs[STRICT]!]);
  expect([nope.code, nope.json.why]).toEqual([3, expect.stringContaining("not in the mandate's actions")]);
  expect(nope.json.why).toContain("requester's mandate");
}, 60_000);

test("I4-004: a stop that is set while act check waits for its arguments still denies, and nothing stays reserved", async () => {
  const mf = writeMandate({ actions: ["pay"], on_behalf: "both", limits: [{ action: "pay", max_per_day: "500.00", currency: "USD" }], human_approval_over: "50.00 USD", approvers: APPROVERS });
  const args = JSON.stringify({ to: "bob@acme.com" });
  const q = join(tmp, "late-q.json");
  writeFileSync(q, JSON.stringify(makeOnBehalfRequest(folderPrivateKey(join(tmp, "payer")), { requester: PAYER, agent: CALLER, action: "pay", argsSha256: sha(args), executorKeySha256: callerExec(), amount: "60.00", currency: "USD" })));
  const ap = join(tmp, "late-ap.json");
  writeFileSync(ap, JSON.stringify(makeApproval(privateKeyFromPem(JANE.privatePem), { agent: CALLER, action: "pay", amount: "60.00", currency: "USD", argsSha256: sha(args), onBehalfOf: PAYER, by: "person:jane@acme.com" })));
  const run = async (stop: boolean, ...more: string[]) => {
    const p = Bun.spawn(["bun", CLI, "act", "check", "--root", callerDir, "--agent", CALLER, "--action", "pay", "--amount", "60.00", "--currency", "USD", "--args-file", "-", "--mandate", mf, "--reserve", "--approval", ap, "--for", PAYER, "--for-request", q, "--for-cert", certs[PAYER]!, "--registry", reg, "--status-max-age", "0", "--json", ...more], { stdin: "pipe", stdout: "pipe", stderr: "pipe", env: { ...process.env, STET_STOP: "" } });
    if (stop) {
      await Bun.sleep(1500); // the check has read the STOP file and waits for stdin
      stopAgent(callerDir, "late");
    }
    p.stdin.write(args);
    p.stdin.end();
    const out = await new Response(p.stdout).text();
    return { code: await p.exited, json: JSON.parse(out) };
  };
  for (const more of [[], ["--observe"]]) {
    const r = await run(true, ...more);
    expect([more, r.code]).toEqual([more, 3]);
    expect(r.json).toMatchObject({ decision: "deny", kill_switch: true, reason: "stopped" });
    expect(r.json.reservation).toBeUndefined();
    const kept = (d: string) => (existsSync(join(callerDir, ".stet", d)) ? readdirSync(join(callerDir, ".stet", d)).filter((f) => !f.startsWith(".")) : []);
    expect([kept("spend"), kept("on-behalf").includes(JSON.parse(readFileSync(q, "utf8")).nonce), kept("approvals").includes(JSON.parse(readFileSync(ap, "utf8")).nonce)]).toEqual([[], false, false]);
    resumeAgent(callerDir);
  }
  // After the resume the same request and the same approval still count, once.
  expect((await run(false)).code).toBe(0);
  expect((await run(false)).code).not.toBe(0);
}, 60_000);
