// 0.30: certified_agent in arg_rules. An agent that orders from another agent forgets to check the certificate of the
// seller. With the rule in the mandate the check is not left to the agent.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { actProblemsAll, decide, loadMandate } from "../src/act";
import { buildRequest, certShapeProblems, issueIntoState, selfDeclare } from "./helpers/agentcert";
import { at, cr, md } from "./helpers/delegation";
import { agentsToCheck, parseArgRules } from "../src/argrules";
import { decideChain, grantSubset } from "../src/delegation";
import { delegate, revokeCert } from "../src/issuer";
import { certStatus } from "../src/killswitch";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
import { checkOnBehalf } from "../src/onbehalfcheck";
import { checkPeers, MAX_AGENTS } from "../src/peercheck";
import { ensureKeys, readReceipts } from "../src/receipts";
import { buildRegistry } from "../src/registry";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const FAKE = join(import.meta.dir, "..", "examples", "gateway", "fake-upstream.ts");
const BUYER = "agent:acme.com/buyer";
const SHOP = "agent:paperline.example/shop";
const HIDES = "agent:hidden.example/shop"; // its certificate hides fields
const GONE = "agent:gone.example/shop"; // revoked
const OLD = "agent:old.example/shop"; // expired
const SELF = "agent:self.example/shop"; // self-declared: not in the registry
const LOOKALIKE = "agent:paper1ine.example/shop"; // not in the registry
const ASKER = "agent:asker.example/bot"; // a requester whose own mandate has the rule
const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
const RULE = { id: { certified_agent: "verified" }, note: { any: true, optional: true } };

let tmp: string;
let state: string;
let reg: string;
let buyerDir: string;
let priv: ReturnType<typeof privateKeyFromPem>;
let serial: string;
const clients: Client[] = [];

const mandateFile = (rules: unknown = { delete_customer: RULE }, over: object = {}) => {
  const f = join(tmp, "buyer-mandate.json");
  writeFileSync(f, JSON.stringify({ v: 1, type: "stet-mandate", agent: BUYER, actions: ["answer", "delete_customer"], arg_rules: rules, signed_by: "person:jane@acme.com", ...over }));
  return f;
};
const doc = (rules?: unknown, over?: object) => loadMandate(mandateFile(rules, over)).doc;
const status = () => ({ registry: reg, maxAge: 0 });
/** The lookup and the decision, as the gateway and act check do them. */
const order = async (id: unknown, rules?: unknown, o: object = {}) => {
  const m = doc(rules);
  const a = { action: "delete_customer", args: { id } as Record<string, unknown> };
  return decide(m, { ...a, peers: await checkPeers(buyerDir, m, a, { ...status(), ...o }) });
};
function request(id: string, extra: object = {}) {
  const domain = /^agent:([^/]+)/.exec(id)![1]!;
  const dir = join(tmp, domain);
  mkdirSync(dir, { recursive: true });
  const f = join(tmp, `${domain}.json`);
  writeFileSync(f, JSON.stringify({ v: 1, type: "stet-mandate", agent: id, actions: ["answer", "delete_customer"], signed_by: "person:ops@x.com", ...extra }));
  return { dir, req: buildRequest(dir, { id, operator: "X", domain, mandateFile: f }) };
}
const publish = () => buildRegistry(state, reg, { url: "https://registry.test" });

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-seller-"));
  process.env.STET_TEST = "1";
  for (const k of ["STET_MANDATE", "STET_STOP", "STET_CERT", "STET_TODAY", "STET_REGISTRY", "STET_BUILD"]) delete process.env[k];
  state = join(tmp, "state");
  reg = join(tmp, "registry");
  const root = generateEd25519();
  const issuing = generateEd25519();
  writeFileSync(join(tmp, "root.pem"), root.publicPem);
  process.env.STET_TRUST_ROOTS = join(tmp, "root.pem");
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validFrom: "2026-01-01", validUntil: "2027-12-31" });
  priv = privateKeyFromPem(issuing.privatePem);
  const base = { level: "verified" as const, checks: CHECKS, priv, registry: "https://registry.test" };
  serial = issueIntoState(state, request(SHOP).req, base).serial;
  issueIntoState(state, request(HIDES).req, { ...base, hide: ["mandate.summary.actions"], onDisclosures: () => {} } as never);
  revokeCert(state, priv, issueIntoState(state, request(GONE).req, base).serial, "key_compromise");
  issueIntoState(state, request(OLD).req, { ...base, issued: "2026-02-01T00:00:00Z", days: 1 });
  issueIntoState(state, request(ASKER, { arg_rules: { delete_customer: RULE } }).req, base);
  publish();
  buyerDir = join(tmp, "buyer");
  mkdirSync(buyerDir);
  ensureKeys(buyerDir);
});
afterEach(async () => {
  for (const c of clients.splice(0)) await c.close().catch(() => {});
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_TRUST_ROOTS;
});

test("parse: verified or audited, alone or with other rules; never with any", () => {
  expect(parseArgRules({ a: { x: { certified_agent: "audited", one_of: [SHOP] } } })!.get("a")!.get("x")).toMatchObject({ certified_agent: "audited", one_of: [SHOP] });
  for (const bad of ["self_declared", "domain_confirmed", "certified", "Verified", "", true, 1, null, ["verified"]]) expect(() => parseArgRules({ a: { x: { certified_agent: bad } } })).toThrow("must be verified or audited");
  expect(() => parseArgRules({ a: { x: { certified_agent: "verified", any: true } } })).toThrow("any cannot be combined");
});

test("a certified seller passes; a lookalike, a revoked, an expired and a self-declared one do not", async () => {
  expect(await order(SHOP)).toMatchObject({ decision: "allow", args_checked: ["id", "note"] });
  for (const [id, why] of [[LOOKALIKE, "not in the registry"], [GONE, "revoked"], [OLD, "expired"], [SELF, "not in the registry"], ["paperline.example", "not an agent id"], [`${SHOP} `, "not an agent id"], [SHOP.toUpperCase(), "not an agent id"], ["", "not an agent id"]] as const) {
    const d = await order(id);
    expect([id, d.decision]).toEqual([id, "deny"]);
    expect(d.why).toContain(why);
    expect(d.args_checked).toBeUndefined();
  }
});

test("a seller that hides fields of its certificate is still a certified seller", async () => {
  expect((await order(HIDES)).decision).toBe("allow");
});

test("the level: audited does not take a verified certificate", async () => {
  const d = await order(SHOP, { delete_customer: { id: { certified_agent: "audited" } } });
  expect(d.decision).toBe("deny");
  expect(d.why).toContain("the mandate needs audited");
  const m = doc({ delete_customer: { id: { certified_agent: "verified" } } });
  const as = (level: string | undefined) => decide(m, { action: "delete_customer", args: { id: SHOP }, peers: new Map([[SHOP, { ok: true, level, why: "" }]]) }).decision;
  expect([as("audited"), as("verified"), as("self_declared"), as(undefined), as("something_new")]).toEqual(["allow", "allow", "deny", "deny", "deny"]);
});

test("nobody looked, or the registry does not answer: deny", async () => {
  const m = doc();
  const d = decide(m, { action: "delete_customer", args: { id: SHOP } });
  expect(d).toMatchObject({ decision: "deny" });
  expect(d.why).toContain("nobody checked");
  expect((await order(SHOP, undefined, { registry: join(tmp, "nowhere") })).decision).toBe("deny");
  expect((await order(SHOP, undefined, { offline: true })).decision).toBe("deny");
  // The look at another agent does not count for this one.
  expect(decide(m, { action: "delete_customer", args: { id: SHOP }, peers: new Map([[HIDES, { ok: true, level: "verified", why: "" }]]) }).decision).toBe("deny");
  // No argument at all: the rule needs it.
  expect(decide(m, { action: "delete_customer", args: {}, peers: new Map() }).decision).toBe("deny");
});

test("a revocation counts at the next look", async () => {
  expect((await order(SHOP)).decision).toBe("allow");
  revokeCert(state, priv, serial, "key_compromise");
  publish();
  const d = await order(SHOP);
  expect(d.decision).toBe("deny");
  expect(d.why).toContain("revoked");
  // Offline with an old cache that knew the good certificate only: the revocation was seen, so it stays.
  expect((await order(SHOP, undefined, { offline: true, maxAge: 300 })).decision).toBe("deny");
});

test("on_fail ask: a person may approve a seller without a certificate", async () => {
  const rules = { delete_customer: { id: { certified_agent: "verified", on_fail: "ask" } } };
  expect((await order(LOOKALIKE, rules)).decision).toBe("ask");
  expect((await order(SHOP, rules)).decision).toBe("allow");
});

test("with one_of both must hold, and a value that the list refuses is not looked up", async () => {
  const rules = { delete_customer: { id: { certified_agent: "verified", one_of: [SHOP, GONE] } } };
  expect([(await order(SHOP, rules)).decision, (await order(GONE, rules)).decision, (await order(HIDES, rules)).decision]).toEqual(["allow", "deny", "deny"]);
  const r = doc(rules).arg_rules!.get("delete_customer");
  expect(agentsToCheck(r, { id: HIDES })).toEqual([]);
  expect(agentsToCheck(r, { id: SHOP })).toEqual([SHOP]);
});

test("a list: each agent must pass, and too many agents pass never", async () => {
  expect((await order([SHOP, HIDES])).decision).toBe("allow");
  expect((await order([SHOP, LOOKALIKE])).decision).toBe("deny");
  const many = Array.from({ length: MAX_AGENTS + 1 }, (_, i) => `agent:s${i}.example/shop`);
  const d = await order(many);
  expect(d.decision).toBe("deny");
  expect(d.why).toContain(`at most ${MAX_AGENTS}`);
  expect((await order([SHOP, ...many])).decision).toBe("deny");
});

test("no lookup without the rule, and an argument from the prototype is none", async () => {
  expect(await checkPeers(buyerDir, doc({ delete_customer: { id: { any: true } } }), { action: "delete_customer", args: { id: SHOP } }, { registry: join(tmp, "nowhere") })).toBeUndefined();
  expect(agentsToCheck(doc().arg_rules!.get("delete_customer"), Object.create({ id: SHOP }))).toEqual([]);
});

test("mode both: the rule of the requester's mandate counts for the call made for it", async () => {
  const m = doc({ delete_customer: { id: { any: true } } }, { on_behalf: "both" });
  const run = (id: string) => checkOnBehalf(buyerDir, m, { agent: BUYER, requester: ASKER, action: "delete_customer", args: { id } }, status());
  expect(await run(SHOP)).toMatchObject({ ok: true });
  const no = await run(LOOKALIKE);
  expect(no).toMatchObject({ ok: false, code: "requester_not_allowed" });
  expect(no.why).toContain("not in the registry");
});

test("a certificate shows the rule, and an unknown level in it is a bad format", () => {
  const { req } = request("agent:new.example/bot", { arg_rules: { delete_customer: RULE } });
  const c = issueIntoState(state, req, { level: "verified", checks: CHECKS, priv, registry: "https://registry.test" });
  expect(c.mandate.summary!.arg_rules).toEqual({ delete_customer: RULE } as never);
  expect(certShapeProblems(c)).toEqual([]);
  const bad = structuredClone(c) as { mandate: { summary: { arg_rules: unknown } } };
  bad.mandate.summary.arg_rules = { delete_customer: { id: { certified_agent: "gold" } } };
  expect(certShapeProblems(bad as never).length).toBeGreaterThan(0);
});

test("delegation: a child may not drop the rule or lower the level, also next to other rules", () => {
  const path = (child: unknown, parent: unknown) => {
    const g = (x: unknown) => ({ actions: ["a"], arg_rules: { a: { x } } });
    const r = grantSubset(g(child) as never, g(parent) as never);
    return r.result === "ok" ? "ok" : `${r.result} ${r.path}`;
  };
  const V = { certified_agent: "verified" };
  const A = { certified_agent: "audited" };
  expect([path(V, V), path(A, V), path(A, A), path({ ...V, one_of: [SHOP] }, V), path(V, { any: true })]).toEqual(["ok", "ok", "ok", "ok", "ok"]);
  const no = "widened arg_rules.a.x.certified_agent";
  expect([path(V, A), path({ any: true }, V), path({ one_of: [SHOP] }, V), path({ one_of: [SHOP] }, { ...V, one_of: [SHOP] }), path({ max_length: 9 }, V)]).toEqual([no, no, no, no, no]);
  // The other rules are still compared when both sides have the certificate rule.
  expect(path({ ...V, one_of: [SHOP, HIDES] }, { ...V, one_of: [SHOP] })).toBe("widened arg_rules.a.x.one_of");
  expect(path(V, { ...V, one_of: [SHOP] })).toBe("widened arg_rules.a.x.one_of");
  expect(path(V, { ...V, max_length: 9 })).toBe("widened arg_rules.a.x.max_length");
});

test("a check that throws does not pass", async () => {
  const m = doc();
  const now = new Date();
  now.getTime = () => { throw new Error("broken clock"); }; // prettier-ignore
  const peers = await checkPeers(buyerDir, m, { action: "delete_customer", args: { id: SHOP } }, { ...status(), now });
  expect(peers!.get(SHOP)).toMatchObject({ ok: false });
  expect(peers!.get(SHOP)!.why).toContain("status check failed: broken clock");
  expect(decide(m, { action: "delete_customer", args: { id: SHOP }, peers }).decision).toBe("deny");
});

test("a certificate that hides fields is good for a seller, and still not for a requester, also from the same cache", async () => {
  expect(await certStatus(buyerDir, HIDES, { registry: reg, maxAge: 300, peer: HIDES, counterpart: true })).toMatchObject({ ok: true });
  const r = await certStatus(buyerDir, HIDES, { registry: reg, maxAge: 300, peer: HIDES });
  expect(r.ok).toBe(false);
  expect(r.why).toContain("hides fields");
});

test("a seller with a new certificate is not denied by the cache of the old one", async () => {
  const cached = { maxAge: 300 };
  expect((await order(SHOP, undefined, cached)).decision).toBe("allow");
  revokeCert(state, priv, serial, "operator_request");
  publish();
  await order(SHOP); // reads the registry: the cache now has the revoked certificate and a fresh list
  expect((await order(SHOP, undefined, cached)).decision).toBe("deny");
  issueIntoState(state, request(SHOP).req, { level: "verified", checks: CHECKS, priv, registry: "https://registry.test" });
  publish();
  expect((await order(SHOP, undefined, cached)).decision).toBe("allow");
});

test("the operator hears of a long status age, once per call", async () => {
  const said: string[] = [];
  await checkPeers(buyerDir, doc(), { action: "delete_customer", args: { id: [SHOP, HIDES] } }, { registry: reg, maxAge: 9999999 }, (h) => said.push(h));
  expect(said.length).toBe(1);
  expect(said[0]).toContain("status-max-age");
});

test("ask: since when the certificate is as it is now", async () => {
  const rules = { delete_customer: { id: { certified_agent: "verified", on_fail: "ask" } } };
  expect((await order(SHOP, rules)).cert_since).toBeUndefined(); // it passes
  const first = (await order(LOOKALIKE, rules)).cert_since!;
  await Bun.sleep(5);
  expect((await order(LOOKALIKE, rules)).cert_since).toBe(first); // nothing changed
  revokeCert(state, priv, serial, "key_compromise");
  publish();
  const before = new Date().toISOString();
  const gone = (await order(SHOP, rules)).cert_since!;
  expect(gone >= before).toBe(true);
  // Of two agents the newest change counts. Nobody looked: now.
  expect((await order([LOOKALIKE, SHOP], rules)).cert_since).toBe(gone);
  await Bun.sleep(5);
  expect(decide(doc(rules), { action: "delete_customer", args: { id: SHOP } }).cert_since! > gone).toBe(true);
  // A damaged note is a change, never an old date.
  const cache = join(buyerDir, ".stet", "cache");
  for (const f of readdirSync(cache).filter((x) => x.startsWith("agent-"))) writeFileSync(join(cache, f), "{");
  expect((await order(SHOP, rules)).cert_since! > gone).toBe(true);
});

/** The test registry over http: it can fail, and it counts what is read. */
function served() {
  const x = { down: false, reads: [] as string[], url: "", stop: () => {} };
  const srv = Bun.serve({
    port: 0,
    fetch(q) {
      const p = new URL(q.url).pathname;
      x.reads.push(p);
      if (x.down) return new Response("no", { status: 500 });
      const f = join(reg, p);
      return existsSync(f) ? new Response(readFileSync(f)) : new Response("no", { status: 404 });
    },
  });
  x.url = `http://127.0.0.1:${srv.port}`;
  x.stop = () => void srv.stop(true);
  return x;
}
const ASK = { delete_customer: { id: { certified_agent: "verified", on_fail: "ask" } } };

test("ask: a value that another rule refuses does not change with time, so a person can approve it", async () => {
  for (const [id, more] of [[LOOKALIKE, { one_of: [SHOP] }], [SHOP, { max_length: 5 }], [[SHOP, LOOKALIKE], { one_of: [SHOP] }]] as const) {
    const d = await order(id, { delete_customer: { id: { ...ASK.delete_customer.id, ...more } } });
    expect([d.decision, d.cert_since]).toEqual(["ask", undefined]);
  }
  // Next to it a certificate that ended: that one counts, and the reason names both.
  const both = await order([LOOKALIKE, GONE], { delete_customer: { id: { ...ASK.delete_customer.id, one_of: [SHOP, GONE] } } });
  expect(both.cert_since).toBeDefined();
  expect(both.why).toContain(LOOKALIKE);
  expect(both.why).toContain("revoked");
});

test("ask: a revocation that this folder saw is in the question, also when the registry does not answer", async () => {
  const r = served();
  try {
    revokeCert(state, priv, serial, "key_compromise");
    publish();
    const first = await order(SHOP, ASK, { registry: r.url });
    expect(first.why).toContain("revoked");
    r.down = true;
    const later = await order(SHOP, ASK, { registry: r.url });
    expect(later.why).toContain("revoked");
    expect(later.cert_since).toBe(first.cert_since); // the same state: a yes for it still counts
    // A good certificate, and then no answer: that is new for the person.
    r.down = false;
    expect((await order(HIDES, ASK, { registry: r.url })).decision).toBe("allow");
    r.down = true;
    const unknown = await order(HIDES, ASK, { registry: r.url });
    expect(unknown.why).toContain("status unknown");
    expect(unknown.cert_since).toBeDefined();
  } finally {
    r.stop();
  }
});

test("ask: another certificate that was revoked too is another state", async () => {
  revokeCert(state, priv, serial, "operator_request");
  publish();
  const a = (await order(SHOP, ASK)).cert_since!;
  const next = issueIntoState(state, request(SHOP).req, { level: "verified", checks: CHECKS, priv, registry: "https://registry.test" });
  revokeCert(state, priv, next.serial, "key_compromise");
  publish();
  await Bun.sleep(5);
  expect((await order(SHOP, ASK)).cert_since! > a).toBe(true);
});

test("ask: a look that asks nobody (act record) changes nothing for the next approval", async () => {
  const m = doc(ASK);
  const a = { action: "delete_customer", args: { id: LOOKALIKE } };
  const since = (await order(LOOKALIKE, ASK)).cert_since;
  const other = await checkPeers(buyerDir, m, a, { registry: reg, offline: true }, undefined, false);
  expect(other!.get(LOOKALIKE)).toEqual({ ok: false, level: undefined, why: expect.stringContaining("offline") });
  await Bun.sleep(5);
  expect((await order(LOOKALIKE, ASK)).cert_since).toBe(since);
});

test("a cached certificate that ended costs one read, of the index", async () => {
  const r = served();
  try {
    const o = { registry: r.url, maxAge: 300 };
    expect((await order(GONE, undefined, o)).why).toContain("revoked");
    r.reads.length = 0;
    expect((await order(GONE, undefined, o)).why).toContain("revoked");
    expect(r.reads).toEqual(["/v1/index.json"]);
  } finally {
    r.stop();
  }
});

test("decideChain: the reason names the certificate, not only the amount", async () => {
  const m = doc({ delete_customer: { id: { any: true } } }, { human_approval_over: "100.00 USD", approvers: [{ id: "person:jane@acme.com", key: generateEd25519().publicPem }] });
  const peers = await checkPeers(buyerDir, doc(ASK), { action: "delete_customer", args: { id: GONE } }, status());
  const grant = { actions: ["delete_customer"], human_approval_over: "100.00 USD", arg_rules: ASK };
  const d = decideChain(md(m), cr([grant]), { action: "delete_customer", amount: "500.00", currency: "USD", args: { id: GONE }, peers }, at(60), { root: "0", links: ["0"] });
  expect(d.decision).toBe("ask");
  expect(d.why).toContain("over 100.00 USD");
  expect(d.why).toContain("revoked");
  expect(d.cert_since).toBeDefined();
});

test("decideChain: each layer has its own facts for its history rules", () => {
  const rule = (...by: string[]) => [{ action: "delete_customer", first_time_by: by }];
  const m = doc({}, { arg_rules: undefined, history: rule("id"), approvers: [{ id: "person:jane@acme.com", key: generateEd25519().publicPem }] });
  const chain = (history?: object) => decideChain(md(m), cr([{ actions: ["delete_customer"], history: rule("id", "name") }]), { action: "delete_customer", args: { id: "1", name: "x" }, known: true }, at(60), { root: "0", links: ["0"], ...(history ? { history } : {}) } as never).decision;
  expect([chain(), chain({ root: { known: true }, links: [{}] }), chain({ root: { known: true }, links: [{ known: false }] }), chain({ root: { known: true }, links: [{ known: true }] })]).toEqual(["deny", "deny", "ask", "allow"]);
});

function cli(args: string[]) {
  const r = Bun.spawnSync(["bun", CLI, ...args, "--json"], { env: { ...(process.env as Record<string, string>) }, stdout: "pipe", stderr: "pipe" });
  let json: Record<string, unknown> = {};
  try {
    json = JSON.parse(r.stdout.toString());
  } catch {}
  return { code: r.exitCode, json, err: r.stderr.toString() };
}

test("CLI: act check denies the lookalike; act record names the rule only when it passes", () => {
  const mf = mandateFile();
  const at = ["--root", buyerDir, "--agent", BUYER, "--action", "delete_customer", "--mandate", mf, "--registry", reg, "--status-max-age", "0"];
  const args = (id: string) => ["--args", JSON.stringify({ id })];
  expect(cli(["act", "check", ...at, ...args(SHOP)])).toMatchObject({ code: 0, json: { decision: "allow" } });
  const no = cli(["act", "check", ...at, ...args(LOOKALIKE)]);
  expect(no).toMatchObject({ code: 3, json: { decision: "deny" } });
  const rec = (id: string, extra: string[] = []) => {
    expect(cli(["act", "record", ...at, "--decision", "allow", ...args(id), ...extra]).code).toBe(0);
    return readReceipts(buyerDir).at(-1)!.receipt;
  };
  expect(rec(SHOP).args_checked).toEqual(["id", "note"]);
  // The call ran without the check: the receipt is written, and verify reports it.
  const skipped = rec(LOOKALIKE);
  expect(skipped.args_checked).toEqual(["note"]);
  // The registry is away when the receipt is written: the receipt still exists.
  const away = cli(["act", "record", "--root", buyerDir, "--agent", BUYER, "--action", "delete_customer", "--mandate", mf, "--registry", join(tmp, "nowhere"), "--status-max-age", "0", "--decision", "allow", ...args(HIDES)]);
  expect(away.code).toBe(0);
  // A flag with a bad value does not stop the receipt of a call that ran, and it stops a check.
  const bad = ["act", "record", "--root", buyerDir, "--agent", BUYER, "--action", "delete_customer", "--mandate", mf, "--registry", reg, "--status-max-age", "soon", ...args(SHOP)];
  cli([...bad, "--decision", "allow"]);
  expect(cli(["act", "check", ...bad.slice(2)]).code).toBe(2);
  const lines = readReceipts(buyerDir);
  expect(lines.length).toBe(4);
  expect(lines[2]!.receipt.args_checked).toEqual(["note"]);
  const sum = buildRequest(buyerDir, { id: BUYER, operator: "Acme", domain: "acme.com", mandateFile: mf }).mandate.summary;
  const found = actProblemsAll(sum, lines.map((x) => x.receipt));
  // Not the good one, but: the lookalike, the one without an answer, and the one with the bad flag.
  expect(found.map((x) => [x.id, x.problem])).toEqual(lines.slice(1).map((x) => [x.receipt.id, "args_unchecked"]));
}, 30_000);

test("CLI: an approval from before the seller was revoked does not count; a new one does", async () => {
  const jane = generateEd25519();
  writeFileSync(join(tmp, "jane.pem"), jane.privatePem);
  const JANE = "person:jane@acme.com";
  const mf = mandateFile({ delete_customer: { id: { certified_agent: "verified", on_fail: "ask" } } }, { human_approval_over: "100.00 USD", approvers: [{ id: JANE, key: jane.publicPem }] });
  const call = ["--agent", BUYER, "--action", "delete_customer", "--amount", "500.00", "--currency", "USD", "--mandate", mf, "--args", JSON.stringify({ id: SHOP })];
  const check = (...more: string[]) => cli(["act", "check", "--root", buyerDir, ...call, "--registry", reg, "--status-max-age", "0", ...more]);
  const approve = (name: string) => {
    expect(cli(["act", "approve", ...call, "--by", JANE, "--key", join(tmp, "jane.pem"), "--out", join(tmp, name)]).code).toBe(0);
    return ["--approval", join(tmp, name)];
  };
  const asked = check();
  expect(asked).toMatchObject({ code: 4, json: { decision: "ask" } });
  expect(String(asked.json.why)).not.toContain("certificate");
  const old = approve("old.json");
  const named = ["--approved-by", JANE, "--reserve", "--asked-at", String(asked.json.asked_at)];
  await Bun.sleep(1100); // approvals count in whole seconds
  revokeCert(state, priv, serial, "key_compromise");
  publish();
  const late = check(...old);
  expect(late.code).toBe(4);
  expect(String(late.json.why)).toContain("revoked");
  expect(JSON.stringify(late.json.approval)).toContain("from before the certificate");
  expect(check(...named)).toMatchObject({ code: 3, json: { decision: "deny" } });
  // The person sees the new reason and says yes again.
  expect(check(...approve("new.json"))).toMatchObject({ code: 0, json: { decision: "ask" } });
}, 30_000);

test("CLI: a registry that never answers does not hold the receipt of a call that ran", async () => {
  const slow = Bun.serve({ port: 0, fetch: () => new Promise<Response>(() => {}) });
  try {
    const t = performance.now();
    const p = Bun.spawn(["bun", CLI, "act", "record", "--root", buyerDir, "--agent", BUYER, "--action", "delete_customer", "--mandate", mandateFile(), "--registry", `http://127.0.0.1:${slow.port}`, "--decision", "allow", "--args", JSON.stringify({ id: SHOP }), "--json"], { env: { ...(process.env as Record<string, string>) }, stdout: "pipe", stderr: "pipe" });
    expect(await p.exited).toBe(0);
    expect(performance.now() - t).toBeLessThan(8000);
    expect(readReceipts(buyerDir).at(-1)!.receipt.args_checked).toEqual(["note"]);
  } finally {
    slow.stop(true);
  }
}, 30_000);

test("CLI: act record between the question and the approval changes no cert_since", () => {
  const call = ["--root", buyerDir, "--agent", BUYER, "--action", "delete_customer", "--mandate", mandateFile(ASK), "--registry", reg, "--status-max-age", "0", "--args", JSON.stringify({ id: LOOKALIKE })];
  const since = cli(["act", "check", ...call]).json.cert_since;
  expect(typeof since).toBe("string");
  expect(cli(["act", "record", ...call, "--offline", "--decision", "ask", "--outcome", "error"]).code).toBe(0);
  expect(cli(["act", "check", ...call]).json.cert_since).toBe(since as never);
});

test("CLI: a mandate without the rule reads no registry and takes no notice of its flags", () => {
  const mf = mandateFile({ delete_customer: { id: { any: true } } });
  expect(cli(["act", "check", "--root", buyerDir, "--agent", BUYER, "--action", "delete_customer", "--mandate", mf, "--registry", join(tmp, "nowhere"), "--status-max-age", "soon", "--args", JSON.stringify({ id: LOOKALIKE })])).toMatchObject({ code: 0, json: { decision: "allow" } });
});

async function gateway(mf: string, flags: string[] = ["--status-max-age", "0"]) {
  const gw = join(tmp, "gw");
  const agentDir = join(tmp, "gw-agent");
  for (const d of [gw, agentDir]) mkdirSync(d);
  const key = generateEd25519();
  writeFileSync(join(tmp, "gateway.pem"), key.privatePem);
  writeFileSync(join(tmp, "gw-cert.json"), JSON.stringify(selfDeclare(agentDir, buildRequest(agentDir, { id: BUYER, operator: "Acme", domain: "acme.com", mandateFile: mf, gatewayKey: key.publicPem }))));
  const t = new StdioClientTransport({
    command: "bun",
    args: [CLI, "gateway", "--allow-self-declared", "--root", gw, "--upstream-cmd", `bun ${FAKE}`, "--mandate", mf, "--cert", join(tmp, "gw-cert.json"), "--key", join(tmp, "gateway.pem"), "--registry", reg, ...flags],
    env: { ...(process.env as Record<string, string>), FAKE_UPSTREAM_LOG: join(tmp, "upstream.log") },
    stderr: "pipe",
  });
  const c = new Client({ name: "test", version: "1" });
  await c.connect(t);
  clients.push(c);
  const reached = () => (existsSync(join(tmp, "upstream.log")) ? readFileSync(join(tmp, "upstream.log"), "utf8").split("\n").filter(Boolean).length : 0);
  return { c, gw, reached, call: (id: string) => c.callTool({ name: "delete_customer", arguments: { id } }) };
}

test("gateway: the order at the lookalike never reaches the tool; the certified one does", async () => {
  const { c, gw, reached } = await gateway(mandateFile());
  const no = await c.callTool({ name: "delete_customer", arguments: { id: LOOKALIKE } });
  expect(no.isError).toBe(true);
  expect(JSON.stringify(no.content)).toContain("not in the registry");
  expect(reached()).toBe(0);
  const ok = await c.callTool({ name: "delete_customer", arguments: { id: SHOP } });
  expect(ok.isError).toBeFalsy();
  expect(reached()).toBe(1);
  expect(readReceipts(gw).map((x) => [x.receipt.outcome, x.receipt.args_checked])).toEqual([["blocked", undefined], ["ok", ["id", "note"]]]);
}, 30_000);

test("gateway: the rule reads the argument that the tool gets (arg_names), and uses the operator's status flags", async () => {
  const mf = mandateFile({ delete_customer: { seller: { certified_agent: "verified" } } }, { tool_map: { delete_customer: { action: "delete_customer", arg_names: { seller: "id" } } } });
  const { call, reached } = await gateway(mf, ["--status-max-age", "300"]);
  expect((await call(LOOKALIKE)).isError).toBe(true);
  expect(reached()).toBe(0);
  expect((await call(SHOP)).isError).toBeFalsy();
  // Inside --status-max-age the registry is not read again: the operator chose that.
  revokeCert(state, priv, serial, "key_compromise");
  publish();
  expect((await call(SHOP)).isError).toBeFalsy();
  expect(reached()).toBe(2);
}, 30_000);

test("gateway --offline without a cache: denied", async () => {
  const { call, reached } = await gateway(mandateFile(), ["--offline"]);
  const r = await call(SHOP);
  expect(r.isError).toBe(true);
  expect(JSON.stringify(r.content)).toContain("offline");
  expect(reached()).toBe(0);
}, 30_000);
