// DEALS.md, "Before Stet signs": what stet act check refuses is not signed in a deal, by the CLI and by MCP.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { checkAction, reserveNonce } from "../src/act";
import { certSha, checkReceipts, selfDeclare, type AgentCert } from "../src/agentcert";
import { makeApproval, type Approval } from "../src/approval";
import { cancelDeal, dealArgs, dealSha, verifyDeal, type Deal, type DealTerms } from "../src/deal";
import { acceptOffer, agreeToCancel, isNotSigned, makeOffer, type NotSigned, type OwnSide, type Signed } from "../src/dealgate";
import { canonical, generateEd25519, privateKeyFromPem, sealWith, sha } from "../src/keys";
import { resumeAgent, stopAgent } from "../src/killswitch";
import { folderPrivateKey, readReceiptLines, readReceipts } from "../src/receipts";
import * as raw from "./helpers/deals";
import { OFFICIAL, useHosts, world, type World } from "./helpers/registry-world";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const T = (amount = "100.00", x: Partial<DealTerms> = {}): DealTerms => ({ action: "place_order", amount, currency: "USD", ...x });
const keep = { ...process.env };
let tmp: string;
let w: World;
const boss = generateEd25519();
const BOSS = { id: "person:boss@a.example", key: boss.publicPem };
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-gate-")));
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_MANDATE", "STET_CERT", "STET_STOP"]) delete process.env[k];
  w = world(tmp);
});
afterEach(() => {
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});

const LIMIT = { action: "place_order", max_per_action: "500.00", max_per_day: "800.00", currency: "USD" };
const RULES = { limits: [LIMIT], human_approval_over: "250.00 USD", approvers: [BOSS] };
function agent(n: string, extra: object = RULES, actions = ["place_order"]) {
  const o = w.op(n, actions, extra);
  const cert = selfDeclare(o.root, o.req());
  mkdirSync(join(o.root, ".stet", "agent"), { recursive: true });
  writeFileSync(join(o.root, ".stet", "agent", "self-declared.json"), JSON.stringify(cert));
  return { ...o, cert, side: { root: o.root, cert } as OwnSide };
}
type Agent = ReturnType<typeof agent>;
const signed = (r: Signed | NotSigned): Deal => {
  if (isNotSigned(r)) throw new Error(`not signed: ${r.why}`);
  return r.deal;
};
const refused = (r: Signed | NotSigned): NotSigned => {
  if (!isNotSigned(r)) throw new Error("signed");
  return r;
};
const nothing = (a: Agent) => readReceipts(a.root).filter(({ receipt: r }) => r.kind === "deal" || r.outcome === "ok").length;
const held = (a: Agent) => (existsSync(join(a.root, ".stet", "spend")) ? readdirSync(join(a.root, ".stet", "spend")).length : 0);
const approve = (a: Agent, r: NotSigned, t: DealTerms, x: object = {}): Approval => makeApproval(privateKeyFromPem(boss.privatePem), { agent: a.id, action: t.action, amount: t.amount, currency: t.currency, argsSha256: r.draft_sha256, by: BOSS.id, ...x });
const cli = (a: Agent, args: string[], env: object = {}) => {
  const r = Bun.spawnSync(["bun", CLI, ...args, "--root", a.root], { cwd: a.root, env: { ...process.env, ...env } });
  const text = r.stdout.toString();
  return { code: r.exitCode, err: r.stderr.toString(), json: (() => { try { return JSON.parse(text); } catch { return text; } })() };
};
async function mcp<R>(a: Agent, f: (call: (name: string, x: object) => Promise<{ error: boolean; parts: any[] }>) => Promise<R>): Promise<R> {
  const c = new Client({ name: "t", version: "1" });
  await c.connect(new StdioClientTransport({ command: "bun", args: [CLI, "mcp", "--root", a.root], env: { ...process.env } as Record<string, string> }));
  try {
    return await f(async (name, x) => {
      const r = await c.callTool({ name, arguments: x as Record<string, unknown> });
      return { error: r.isError === true, parts: (r.content as { text: string }[]).map((t) => { try { return JSON.parse(t.text); } catch { return t.text; } }) };
    });
  } finally {
    await c.close();
  }
}

test("F55: a deal gets the decision of stet act check, with the certificate alone and with the mandate file", async () => {
  const cases: [string, DealTerms, object, string][] = [
    ["inside", T(), {}, "allow"],
    ["at the limit for a person", T("250.00"), {}, "allow"],
    ["over it", T("250.01"), {}, "ask"],
    ["over the limit per action", T("500.01"), {}, "deny"],
    ["another currency", T("1.00", { currency: "EUR" }), {}, "deny"],
    ["another action", T("1.00", { action: "refund" }), {}, "deny"],
    ["only a limit per day", T("900.00"), { limits: [{ action: "place_order", max_per_day: "800.00", currency: "USD" }] }, "deny"],
    ["a field without a rule", T("1.00", { note: "x" }), { arg_rules: { place_order: { items: { any: true, optional: true } } } }, "deny"],
    ["no threshold, and items", T("1.00", { items: [{ ref: "a" }] }), { human_approval_over: undefined, approvers: undefined }, "allow"],
    ["only for a signed request", T("1.00"), { on_behalf: "own_mandate", on_behalf_actions: { place_order: "signed_only" } }, "ask"],
    ["a threshold in another currency", T("1.00"), { human_approval_over: "250.00 EUR" }, "ask"],
  ];
  for (const [i, [name, terms, extra, want]] of cases.entries()) {
    const a = agent(`a${i}`, { ...RULES, ...extra });
    const check = checkAction(a.root, { action: terms.action, amount: terms.amount, currency: terms.currency, ...dealArgs(terms) }, a.mandate);
    expect([name, check.decision]).toEqual([name, want as never]);
    for (const side of [a.side, { ...a.side, mandateFile: a.mandate }]) {
      const before = nothing(a);
      const r = await makeOffer(side, { terms });
      expect([name, isNotSigned(r) ? [r.decision, r.why] : ["allow", check.why]]).toEqual([name, [check.decision, isNotSigned(r) && r.decision === "ask" ? r.why : check.why]]);
      expect([name, nothing(a) - before, held(a)]).toEqual([name, want === "allow" ? 2 : 0, 0]);
    }
  }
}, 30_000);

test("0.32: an action whose mandate has a payee list signs no deal, also when the argument is optional", async () => {
  for (const [i, optional] of [undefined, true].entries()) {
    const rules = { items: { any: true, optional: true }, iban: { payee_list: "suppliers", ...(optional ? { optional } : {}) } };
    const a = agent(`p${i}`, { ...RULES, arg_rules: { place_order: rules } });
    const r = refused(await makeOffer(a.side, { terms: T() }));
    expect([r.decision, r.why.includes("payee_list")]).toEqual(["deny", true]);
    expect([nothing(a), held(a)]).toEqual([0, 0]);
  }
});

test("0.30: an action whose mandate needs a certified agent signs no deal, also when the argument is optional", async () => {
  for (const [i, optional] of [undefined, true].entries()) {
    const rules = { items: { any: true, optional: true }, seller: { certified_agent: "verified", ...(optional ? { optional } : {}) } };
    const a = agent(`c${i}`, { ...RULES, arg_rules: { place_order: rules } });
    const r = refused(await makeOffer(a.side, { terms: T() }));
    expect([r.decision, r.why.includes("certified_agent")]).toEqual(["deny", true]);
    const b = agent(`d${i}`);
    const no = refused(await acceptOffer(a.side, { offer: signed(await makeOffer(b.side, { terms: T() })), certs: [b.cert] }));
    expect([no.decision, no.why.includes("certified_agent")]).toEqual(["deny", true]);
    expect([nothing(a), held(a)]).toEqual([0, 0]);
  }
});

test("STOP, the certificate and the mandate file: each stops a deal, and to ask for a cancel stays possible", async () => {
  const [a, b] = [agent("a"), agent("b")];
  const deal = signed(await acceptOffer(b.side, { offer: signed(await makeOffer(a.side, { terms: T() })), certs: [a.cert] }));
  const cancel = cancelDeal(b.root, b.cert, deal, "x");
  stopAgent(a.root, "test");
  expect(refused(await makeOffer(a.side, { terms: T() }))).toMatchObject({ decision: "deny", kill_switch: true, why: expect.stringContaining("test") });
  const other = signed(await makeOffer(b.side, { terms: T() }));
  expect(refused(await acceptOffer(a.side, { offer: other }))).toMatchObject({ decision: "deny", kill_switch: true });
  expect(agreeToCancel(a.root, a.cert, deal, cancel)).toMatchObject({ decision: "deny", kill_switch: true });
  expect(cancelDeal(a.root, a.cert, deal, "out").type).toBe("stet-deal-cancel");
  expect(cli(a, ["deal", "offer", "--terms", w.file(T(), "t.json")])).toMatchObject({ code: 3, json: { ok: false, decision: "deny", kill_switch: true } });
  await mcp(a, async (call) => expect(await call("stet_deal_offer", { terms: T() })).toMatchObject({ error: true, parts: [{ decision: "deny", kill_switch: true }] }));
  resumeAgent(a.root);

  const { sig: _s, ...body } = a.cert;
  const old = sealWith(folderPrivateKey(a.root), { ...body, not_before: "2026-01-01", expires: "2026-01-02" }) as unknown as AgentCert;
  expect(refused(await makeOffer({ ...a.side, cert: old }, { terms: T() })).why).toContain("not good today: expired");
  expect(refused(await makeOffer({ ...a.side, cert: { ...a.cert, expires: "2027-12-31" } }, { terms: T() })).why).toContain("bad_signature");
  expect(refused(await makeOffer({ ...a.side, cert: b.cert }, { terms: T() })).why).toContain("receipt_key");
  expect(refused(await makeOffer({ ...a.side, mandateFile: b.mandate }, { terms: T() })).why).toContain("sha256 differs");
  process.env.STET_MANDATE = b.mandate;
  expect(refused(await makeOffer(a.side, { terms: T() })).why).toContain("STET_MANDATE is not the certificate's mandate");
  delete process.env.STET_MANDATE;
  // STET_CERT is the switch of stet act check: a self-declared certificate does not pass it without the flag.
  process.env.STET_CERT = join(a.root, ".stet", "agent", "self-declared.json");
  expect(refused(await makeOffer(a.side, { terms: T() })).why).toContain("self-declared");
  expect(isNotSigned(await makeOffer({ ...a.side, status: { allowSelfDeclared: true } }, { terms: T() }))).toBe(false);
  delete process.env.STET_CERT;
  // Hidden fields, no summary, and a folder that needs a signed mandate: the file decides, not the certificate.
  const hidden = selfDeclare(a.root, a.req(), { hide: ["mandate.summary.limits.place_order"], onDisclosures: () => {} });
  expect(refused(await makeOffer({ ...a.side, cert: hidden }, { terms: T() })).why).toContain("hides fields");
  expect(isNotSigned(await makeOffer({ ...a.side, cert: hidden, mandateFile: a.mandate }, { terms: T() }))).toBe(false);
  process.env.STET_REQUIRE_MANDATE_SIGNATURE = "1";
  expect(refused(await makeOffer(a.side, { terms: T() })).why).toContain("mandate_unsigned");
  expect(refused(await makeOffer({ ...a.side, mandateFile: a.mandate }, { terms: T() })).why).toContain("mandate_unsigned");
  expect(held(a)).toBe(0);
}, 60_000);

test("a stop that comes while the registry answers still stops the signature", async () => {
  const o = w.op("s", ["place_order"], { limits: [LIMIT] });
  const cert = w.issue(o);
  w.refresh();
  w.build();
  process.env.STET_TEST = "1";
  process.env.STET_TRUST_ROOTS = w.file(w.root.pem, "root.pem");
  process.env.STET_REGISTRY = `https://${OFFICIAL}`;
  let stop = false;
  const hosts = useHosts({
    [OFFICIAL]: (url) => {
      if (stop) stopAgent(o.root, "now");
      const f = join(w.reg, decodeURIComponent(url.pathname));
      return existsSync(f) ? new Response(readFileSync(f)) : new Response("no", { status: 404 });
    },
  });
  try {
    const side = { root: o.root, cert, certFile: w.file(cert, "s.json") };
    const good = await makeOffer(side, { terms: T() });
    expect(isNotSigned(good) ? good : "signed").toBe("signed");
    expect(hosts.asked.length).toBeGreaterThan(0);
    rmSync(join(o.root, ".stet", "cache"), { recursive: true, force: true });
    const before = readReceipts(o.root).length;
    stop = true;
    expect(refused(await makeOffer(side, { terms: T() }))).toMatchObject({ decision: "deny", kill_switch: true, why: expect.stringContaining("now") });
    expect([readReceipts(o.root).length - before, readdirSync(join(o.root, ".stet", "spend")).length]).toEqual([0, 0]);
    // Revoked: the certificate that signs is not good any more.
    stop = false;
    resumeAgent(o.root);
    w.revoke(cert.serial);
    w.refresh();
    w.build();
    rmSync(join(o.root, ".stet", "cache"), { recursive: true, force: true });
    expect(refused(await makeOffer(side, { terms: T() })).why).toContain("revoked");
  } finally {
    hosts.restore();
  }
});

test("a deal over the threshold: draft, a person's approval, then both sign; the approval holds for this draft only", async () => {
  const [a, b] = [agent("a"), agent("b")];
  const terms = T("480.00");
  const first = refused(await makeOffer(a.side, { terms, to: b.cert }));
  expect(first).toMatchObject({ decision: "ask", why: "480.00 USD is over 250.00 USD: a person must approve" });
  expect(sha(readFileSync(first.draft!))).toBe(first.draft_sha256!);
  expect(nothing(a)).toBe(0);
  const draft = JSON.parse(readFileSync(first.draft!, "utf8"));
  const good = approve(a, first, terms);
  // Another draft, a changed one, the wrong role, a wrong person, too late.
  const second = refused(await makeOffer(a.side, { terms, to: b.cert }));
  const seller = { ...draft, party: { ...draft.party, role: "seller" } };
  const thief = generateEd25519();
  for (const [why, d, approval] of [
    ["other arguments", JSON.parse(readFileSync(second.draft!, "utf8")), good],
    ["other arguments", seller, good],
    ["not listed", draft, makeApproval(privateKeyFromPem(thief.privatePem), { agent: a.id, action: "place_order", amount: "480.00", currency: "USD", argsSha256: first.draft_sha256, by: BOSS.id })],
    ["the call is", draft, approve(a, first, T("480"))],
    ["must name the arguments", draft, approve(a, { ...first, draft_sha256: undefined }, terms)],
    ["expired", draft, makeApproval(privateKeyFromPem(boss.privatePem), { agent: a.id, action: "place_order", amount: "480.00", currency: "USD", argsSha256: first.draft_sha256, by: BOSS.id }, new Date(Date.now() - 3_600_000))],
  ] as [string, unknown, Approval][]) expect([why, refused(await makeOffer({ ...a.side, approval }, { draft: d })).approval_problems!.join()]).toEqual([why, expect.stringContaining(why)]);
  await expect(makeOffer({ ...a.side, approval: good }, { draft: { ...draft, note: "x" } })).rejects.toThrow("was changed");
  await expect(makeOffer(b.side, { draft })).rejects.toThrow("another certificate");
  expect([nothing(a), held(a)]).toEqual([0, 0]);

  // Another process took this approval a moment ago, and its receipt is not there yet.
  const nonce = join(a.root, ".stet", "approvals");
  reserveNonce(a.root, good.nonce, { agent: a.id, action: "place_order", args_sha256: first.draft_sha256! });
  expect(refused(await makeOffer({ ...a.side, approval: good }, { draft })).approval_problems!.join()).toContain("reserved by another call");
  expect([nothing(a), held(a)]).toEqual([0, 0]);
  rmSync(nonce, { recursive: true });

  const offer = signed(await makeOffer({ ...a.side, approval: good }, { draft }));
  expect(offer.parties[0]!.approval).toEqual(good);
  // The same draft again: the saved offer, no second signature.
  const n = readReceipts(a.root).length;
  expect(await makeOffer({ ...a.side, approval: good }, { draft })).toMatchObject({ already_signed: true, deal: offer });
  expect(readReceipts(a.root)).toHaveLength(n);
  const ask = refused(await acceptOffer(b.side, { offer, certs: [a.cert] }));
  expect(ask.approve_command).toContain("--tool stet_deal_accept");
  const deal = signed(await acceptOffer({ ...b.side, approval: approve(b, ask, terms) }, { offer, certs: [a.cert] }));
  expect(verifyDeal(deal, { certs: [a.cert, b.cert] })).toMatchObject({ status: "valid", reasons: [] });
  // The receipt log of each side holds against its certificate.
  for (const x of [a, b]) expect(checkReceipts(x.cert, readReceiptLines(x.root))).toMatchObject({ ok: true, problems: [] });
  expect(readReceipts(a.root).map(({ receipt: r }) => [r.kind, r.tool, r.decision, r.approved_by])).toEqual([["act", "stet_deal_offer", "ask", BOSS.id], ["deal", "deal_offer", undefined, undefined]]);

  // An approval that is changed, or left out, in the signed party: the deal does not hold.
  const none = raw.offerDeal(a.root, a.cert, terms, "buyer", false, b.cert);
  const open = raw.acceptDeal(b.root, b.cert, none, "seller", false, [a.cert]);
  expect(verifyDeal(open, { certs: [a.cert, b.cert] })).toMatchObject({ status: "invalid", reasons: ["approval_missing"] });
  await expect(acceptOffer(b.side, { offer: none, certs: [a.cert] })).rejects.toThrow("approval_missing");
}, 60_000);

test("the printed command approves the draft; the CLI and MCP then sign it", async () => {
  const [a, b] = [agent("a"), agent("b")];
  const key = w.file(boss.privatePem, "boss.pem");
  const run = (cmd: string) => Bun.spawnSync(["sh", "-c", cmd.replace(/^stet/, `bun ${CLI}`).replace("person:<you>", BOSS.id).replace("<your person.pem>", key)], { cwd: tmp, env: { ...process.env } });
  const ask = cli(a, ["deal", "offer", "--terms", w.file(T("480.00"), "t.json"), "--to", w.file(b.cert, "b.json"), "--mandate", a.mandate]);
  expect(ask).toMatchObject({ code: 4, json: { ok: false, decision: "ask" } });
  expect(run(ask.json.approve_command).exitCode).toBe(0);
  const approval = ask.json.draft.replace(".draft.json", ".approval.json");
  const yes = cli(a, ["deal", "offer", "--draft", ask.json.draft, "--approval", approval, "--out", join(tmp, "offer.json")]);
  expect(yes).toMatchObject({ code: 0, json: { ok: true, file: join(tmp, "offer.json") } });
  expect(cli(a, ["deal", "offer", "--draft", ask.json.draft, "--role", "seller"]).code).toBe(2);
  const offer = JSON.parse(readFileSync(join(tmp, "offer.json"), "utf8"));
  await mcp(b, async (call) => {
    const no = await call("stet_deal_accept", { offer, cert: a.cert });
    expect(no).toMatchObject({ error: true, parts: [{ decision: "ask" }] });
    const good = approve(b, no.parts[0], T("480.00"));
    const r = await call("stet_deal_accept", { offer, cert: a.cert, approval: good });
    expect([r.error, r.parts[1]]).toEqual([false, { offer_signature: "valid", file: join(b.root, ".stet", "deals", `${offer.id}.json`), not_checked: [expect.objectContaining({ code: "mandate_end" }), ...[b, a].map((x) => expect.objectContaining({ code: "certificate_status", detail: expect.stringContaining(x.cert.agent.id) }))] }]);
    expect(verifyDeal(r.parts[0], { certs: [a.cert, b.cert] }).status).toBe("valid");
    expect(await call("stet_deal_accept", { offer, cert: a.cert })).toMatchObject({ error: false, parts: [r.parts[0], { already_signed: true }] });
    // An offer over MCP: the draft comes back in the answer.
    const ask2 = await call("stet_deal_offer", { terms: T("300.00"), to_cert: a.cert });
    expect(ask2).toMatchObject({ error: true, parts: [{ decision: "ask" }] });
    const r2 = await call("stet_deal_offer", { draft: ask2.parts[0].draft_doc, approval: approve(b, ask2.parts[0], T("300.00")) });
    expect([r2.error, r2.parts[0].terms.amount]).toEqual([false, "300.00"]);
    expect(await call("stet_deal_offer", { terms: T("300.00") })).toMatchObject({ error: true, parts: [{ decision: "deny" }] }); // 780 of 800 today
  });
}, 60_000);

test("a mandate without approvers: a person by name on the CLI, never over MCP, and verify says that nobody can check it", async () => {
  const x = { limits: [LIMIT], human_approval_over: "250.00 USD" };
  const [a, b] = [agent("a", x), agent("b", {})];
  const args = ["deal", "offer", "--terms", w.file(T("480.00"), "t.json"), "--to", w.file(b.cert, "b.json")];
  const no = cli(a, args);
  expect([no.code, no.json.why, no.json.approve_command]).toEqual([4, expect.stringContaining("--approved-by person:<email>"), undefined]);
  expect(cli(a, [...args, "--approved-by", "me"]).code).toBe(3);
  await mcp(a, async (call) => expect(await call("stet_deal_offer", { terms: T("480.00"), approved_by: BOSS.id })).toMatchObject({ error: true }));
  const yes = cli(a, [...args, "--approved-by", BOSS.id]);
  expect(yes.code).toBe(0);
  expect(readReceipts(a.root).at(-2)!.receipt).toMatchObject({ kind: "act", decision: "ask", approved_by: BOSS.id });
  const deal = signed(await acceptOffer(b.side, { offer: JSON.parse(readFileSync(yes.json.file, "utf8")), certs: [a.cert] }));
  const v = verifyDeal(deal, { certs: [a.cert, b.cert] });
  expect([v.status, v.not_checked.filter((p) => p.code === "approval").length]).toEqual(["valid", 1]);
}, 30_000);

test("deals and calls share the daily limit, also when they come at once; a log that cannot be written gives no signature", async () => {
  const a = agent("a", { limits: [LIMIT] });
  const t = w.file(T("300.00"), "t.json");
  const runs = await Promise.all([1, 2, 3, 4].map(async () => {
    const p = Bun.spawn(["bun", CLI, "deal", "offer", "--terms", t, "--root", a.root], { cwd: a.root, env: { ...process.env }, stdout: "pipe", stderr: "ignore" });
    return [await p.exited, JSON.parse(await new Response(p.stdout).text())] as const;
  }));
  expect(runs.map(([code]) => code).sort()).toEqual([0, 0, 3, 3]);
  for (const [code, r] of runs) if (code) expect(r.why).toContain("over the daily limit of 800.00");
  expect(held(a)).toBe(0);
  expect(checkAction(a.root, { action: "place_order", amount: "300.00", currency: "USD" }, a.mandate).decision).toBe("deny");

  const b = agent("b", { limits: [LIMIT] });
  signed(await makeOffer(b.side, { terms: T("1.00") }));
  const log = join(b.root, ".stet", "receipts");
  const files = readdirSync(log);
  chmodSync(log, 0o500);
  for (const f of files) chmodSync(join(log, f), 0o400);
  try {
    const before = readdirSync(join(b.root, ".stet", "deals")).length;
    await expect(makeOffer(b.side, { terms: T("1.00") })).rejects.toThrow();
    expect(readdirSync(join(b.root, ".stet", "deals"))).toHaveLength(before);
  } finally {
    chmodSync(log, 0o700);
    for (const f of files) chmodSync(join(log, f), 0o600);
  }
  expect(held(b)).toBe(0);
}, 60_000);

test("F84: accept checks the first party as stet deal verify does, before it signs", async () => {
  const [a, b] = [agent("a", { limits: [LIMIT] }), agent("b", {})];
  const good = signed(await makeOffer(a.side, { terms: T(), to: b.cert }));
  // A certificate with a higher limit and no new seal, and an offer over the first party's own mandate.
  const cert = structuredClone(a.cert);
  cert.mandate.summary!.limits![0]!.max_per_action = "9999.00";
  const forged = raw.offerDeal(a.root, cert, T("900.00"), "buyer", false, b.cert);
  const over = raw.offerDeal(a.root, a.cert, T("501.00"), "buyer", false, b.cert);
  for (const [offer, c, why] of [[forged, cert, "bad_signature"], [over, a.cert, "over_mandate"], [{ ...good, terms: T("1.00") }, a.cert, "does not match"]] as const) await expect(acceptOffer(b.side, { offer, certs: [c] })).rejects.toThrow(why);
  await expect(acceptOffer(b.side, { offer: good })).rejects.toThrow("--certs");
  // A certificate from an issuer: with its document, else nothing says who signed it.
  const i = w.op("i", ["place_order"], { limits: [LIMIT] });
  const ic = w.issue(i);
  w.refresh();
  w.build();
  const fromIssuer = raw.offerDeal(i.root, ic, T(), "buyer", false, b.cert);
  await expect(acceptOffer(b.side, { offer: fromIssuer, certs: [ic] })).rejects.toThrow("issuer_not_given");
  await expect(acceptOffer(b.side, { offer: fromIssuer, certs: [ic], issuer: w.issuer() })).rejects.toThrow(); // not a root that is pinned here
  expect(nothing(b)).toBe(0);
  process.env.STET_TEST = "1";
  process.env.STET_TRUST_ROOTS = w.file(w.root.pem, "root.pem");
  const r = await acceptOffer(b.side, { offer: fromIssuer, certs: [ic], issuer: w.issuer() });
  expect(r.not_checked!.map((x) => x.code)).toEqual(["mandate_end", "no_limit", "certificate_status", "certificate_status"]); // three about this side, one about the first party
});

test("F135, (c): an offer is accepted once, also with --out and over MCP, and also when the saved file is gone", async () => {
  const [a, b] = [agent("a", {}), agent("b", {})];
  const offer = signed(await makeOffer(a.side, { terms: T() })); // v1
  const f = w.file(offer, "offer.json");
  const one = cli(b, ["deal", "accept", f, "--out", join(tmp, "one.json")]);
  expect(one.code).toBe(0);
  const deal = readFileSync(join(tmp, "one.json"), "utf8");
  const n = readReceipts(b.root).length;
  expect(cli(b, ["deal", "accept", f, "--out", join(tmp, "two.json")])).toMatchObject({ code: 0, json: { already_signed: true } });
  expect(readFileSync(join(tmp, "two.json"), "utf8")).toBe(deal);
  await mcp(b, async (call) => expect(await call("stet_deal_accept", { offer })).toMatchObject({ error: false, parts: [JSON.parse(deal), { already_signed: true }] }));
  // The same terms and id again with a new signature of the first party: old cancel records would hold for it (v1).
  rmSync(join(b.root, ".stet", "deals", `${offer.id}.json`));
  const again = raw.offerDeal(a.root, a.cert, T(), "buyer", false);
  const { cancel: _c, ...terms } = again.terms;
  const same = { ...again, id: offer.id };
  expect(dealSha({ ...same, terms: { ...terms, cancel: { mode: "mutual" } } })).toBe(dealSha(offer));
  await expect(acceptOffer(b.side, { offer })).rejects.toThrow("accepted here already");
  expect(cli(b, ["deal", "accept", f])).toMatchObject({ code: 2 });
  expect(readReceipts(b.root)).toHaveLength(n);
}, 60_000);

test("one pass is good for one draft and one signature", async () => {
  const [a, b] = [agent("a", {}), agent("b", {})];
  const { offerDeal, draftOffer } = await import("../src/deal");
  const draft = draftOffer(a.cert, T(), b.cert);
  expect(() => offerDeal(a.root, { ...draft, terms: T("9.00") }, raw.testPass(a.root, a.cert, "buyer", draft, 0))).toThrow("not the one that was checked");
  expect(() => offerDeal(a.root, draft, raw.testPass(a.root, a.cert, "seller", { ...draft, id: "deal_20261201_a1b2c3d4e5f6" }, 0))).toThrow("nothing was signed");
  expect(canonical(draft.to)).toBe(canonical({ agent: b.id, cert_sha256: certSha(b.cert) }));
});
