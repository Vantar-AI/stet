// The review of the deal gate, G7-001 to G7-007 (DEALS.md, "Before Stet signs").
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { buildRequest, selfDeclare, type AgentCert } from "../src/agentcert";
import { draftOffer, signedBody, verifyDeal, type Deal, type DealTerms } from "../src/deal";
import { acceptOffer, isNotSigned, makeOffer, ownCertificate, type NotSigned, type Signed } from "../src/dealgate";
import { hideFields, present } from "../src/disclose";
import { generateEd25519, sealWith, signWith } from "../src/keys";
import { folderPrivateKey, readReceipts } from "../src/receipts";
import { verifyDocument } from "../src/agentverify";
import { certStatus } from "../src/killswitch";
import { keyOnlyRevoked } from "../src/registry";
import { forgetRegistry } from "../src/seen";
import { trustRoots } from "../src/trust";
import { renewIntoState } from "./helpers/agentcert";
import * as raw from "./helpers/deals";
import { at, day, OFFICIAL, PASS, useHosts, world, type World } from "./helpers/registry-world";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const T = (amount = "100.00", x: Partial<DealTerms> = {}): DealTerms => ({ action: "place_order", amount, currency: "USD", ...x });
const LIMIT = { action: "place_order", max_per_action: "500.00", max_per_day: "800.00", currency: "USD" };
const boss = generateEd25519();
const BOSS = { id: "person:boss@a.example", key: boss.publicPem };
const keep = { ...process.env };
let tmp: string;
let w: World;
let net: ReturnType<typeof useHosts> | undefined;
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-g7r-")));
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_MANDATE", "STET_CERT", "STET_STOP"]) delete process.env[k];
  w = world(tmp);
  process.env.STET_TEST = "1";
  process.env.STET_TRUST_ROOTS = w.file(w.root.pem, "root.pem");
});
afterEach(() => {
  net?.restore();
  net = undefined;
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});

const put = (root: string, name: string, v: unknown) => {
  mkdirSync(join(root, ".stet", "agent"), { recursive: true });
  const f = join(root, ".stet", "agent", name);
  writeFileSync(f, typeof v === "string" ? v : JSON.stringify(v));
  return f;
};
function agent(n: string, extra: object = { limits: [LIMIT] }) {
  const o = w.op(n, ["place_order"], extra);
  const cert = selfDeclare(o.root, buildRequest(o.root, { id: o.id, operator: n, domain: o.domain, mandateFile: o.mandate }, at(-60)), { issued: at(-60) });
  put(o.root, "self-declared.json", cert);
  return { ...o, cert, side: { root: o.root, cert } };
}
type Agent = ReturnType<typeof agent>;
function issued(n: string, extra: object = { limits: [LIMIT] }, key = w.iss) {
  const o = w.op(n, ["place_order"], extra);
  const cert = w.issue(o, key);
  put(o.root, "certificate.json", cert);
  return { ...o, cert };
}
const registry = () => {
  w.refresh();
  w.build();
  net?.restore();
  net = useHosts({ [OFFICIAL]: w.reg });
  process.env.STET_REGISTRY = `https://${OFFICIAL}`;
};
const signed = (r: Signed | NotSigned): Signed => {
  if (isNotSigned(r)) throw new Error(`not signed: ${r.why}`);
  return r;
};
const refused = (r: Signed | NotSigned): NotSigned => {
  if (!isNotSigned(r)) throw new Error("signed");
  return r;
};
const codes = (r: Signed | NotSigned) => (r.not_checked ?? []).map((x) => x.code);
const count = (a: { root: string }, tool: string) => readReceipts(a.root).filter(({ receipt: r }) => r.tool === tool).length;
const deals = (a: { root: string }) => join(a.root, ".stet", "deals");
/** `d` with new fields in party `i`, signed with the key of `root`. */
const resign = (d: Deal, i: number, root: string, x: object): Deal => {
  const parties = d.parties.map((p, k) => (k === i ? { ...p, ...x } : p));
  parties[i] = { ...parties[i]!, sig: signWith(folderPrivateKey(root), signedBody({ ...d, parties }, i)) };
  return { ...d, parties };
};
const cli = (a: { root: string }, ...args: string[]) => {
  const r = Bun.spawnSync(["bun", CLI, ...args, "--root", a.root], { cwd: tmp, env: { ...process.env } });
  const text = r.stdout.toString();
  return { code: r.exitCode, err: r.stderr.toString(), json: (() => { try { return JSON.parse(text); } catch { return text; } })() };
};
const sh = (cmd: string, key: string) => Bun.spawnSync(["sh", "-c", cmd.replace(/^stet/, `bun ${CLI}`).replace("person:<you>", BOSS.id).replace("<your person.pem>", key)], { cwd: tmp, env: { ...process.env } });

test("G7-001: another offer with the same id does not take the place of the draft that a person reads", async () => {
  const [a, b] = [agent("a", { limits: [{ ...LIMIT, max_per_action: "900.00", max_per_day: "9000.00" }] }), agent("b", { limits: [LIMIT], human_approval_over: "250.00 USD", approvers: [BOSS] })];
  const key = w.file(boss.privatePem, "boss.pem");
  const one = raw.offerDeal(a.root, a.cert, T("300.00", { payment: { provider: "invoice", ref: "GOOD" } }), "buyer", false, b.cert);
  const two = resign({ ...one, terms: { ...one.terms, payment: { provider: "invoice", ref: "EVIL" } } }, 0, a.root, {});
  const ask1 = refused(await acceptOffer(b.side, { offer: one, certs: [a.cert] }));
  const read = readFileSync(ask1.draft!, "utf8");
  const ask2 = refused(await acceptOffer(b.side, { offer: two, certs: [a.cert] }));
  expect(ask2.draft).not.toBe(ask1.draft);
  expect(ask2.approve_command).not.toBe(ask1.approve_command);
  expect(readFileSync(ask1.draft!, "utf8")).toBe(read);
  for (const x of [ask1, ask2]) {
    expect(x.draft).toContain(x.draft_sha256!.slice(0, 16));
    expect(x.approve_command).toContain(`--args-sha256 ${x.draft_sha256}`);
  }
  // The file was changed after the question: the command approves nothing.
  cpSync(ask2.draft!, ask1.draft!);
  const bad = sh(ask1.approve_command!, key);
  expect([bad.exitCode, bad.stdout.toString() + bad.stderr.toString()]).toEqual([2, expect.stringContaining("not the ones of --args-sha256")]);
  expect(readdirSync(deals(b)).filter((f) => f.endsWith(".approval.json"))).toEqual([]);
  await expect(acceptOffer(b.side, { offer: one, certs: [a.cert] })).rejects.toThrow("was changed");
  writeFileSync(ask1.draft!, read);
  expect(sh(ask1.approve_command!, key).exitCode).toBe(0);
  const approval = JSON.parse(readFileSync(ask1.draft!.replace(".accept-draft.json", ".approval.json"), "utf8"));
  expect(isNotSigned(await acceptOffer({ ...b.side, approval }, { offer: two, certs: [a.cert] }))).toBe(true);
  expect(signed(await acceptOffer({ ...b.side, approval }, { offer: one, certs: [a.cert] })).deal.terms.payment!.ref).toBe("GOOD");
  // The draft of an offer: the same.
  const own = refused(await makeOffer(b.side, { terms: T("300.00") }));
  expect([own.draft!.includes(own.draft_sha256!.slice(0, 16)), own.approve_command!.includes(`--args-sha256 ${own.draft_sha256}`)]).toEqual([true, true]);
}, 30_000);

test("G7-002: the first party's certificate must be good today too, whatever time its offer has", async () => {
  const b = agent("b", {});
  const back = at(-3);
  const offers = (["key_compromise", "non_payment"] as const).map((reason, i) => {
    const a = issued(`r${i}`);
    return [reason, a, resign(raw.offerDeal(a.root, a.cert, T(), "buyer", false, b.cert), 0, a.root, { ts: back })] as const;
  });
  const good = issued("good");
  registry();
  const online = { forAgent: true };
  for (const [reason, a] of offers) w.revoke(a.cert.serial, at(-1), reason);
  registry();
  for (const [reason, a, offer] of offers) {
    await expect(acceptOffer(b.side, { offer, certs: [a.cert], online })).rejects.toThrow(new RegExp(`not signed.*revoked.*${reason}`, "s"));
    // Without --online it is said.
    const open = await acceptOffer({ ...b.side, mandateFile: b.mandate }, { offer: { ...offer }, certs: [a.cert], issuer: w.issuer() });
    expect(signed(open).not_checked!.filter((x) => !x.detail.startsWith(`${b.id}: `))).toEqual([expect.objectContaining({ code: "certificate_status", detail: expect.stringMatching(/nobody asked if its certificate was revoked.*add --online/) })]);
  }
  const ok = resign(raw.offerDeal(good.root, good.cert, T(), "buyer", false, b.cert), 0, good.root, { ts: back });
  expect(codes(signed(await acceptOffer(b.side, { offer: ok, certs: [good.cert], online })))).toEqual(["mandate_end", "no_limit", "certificate_status"]); // all about this side

  // Expired since the time of the offer: no network needed.
  const e = agent("e");
  const { sig: _s, ...body } = e.cert;
  const old = sealWith(folderPrivateKey(e.root), { ...body, not_before: day(-30), expires: day(-1) }) as unknown as AgentCert;
  const late = resign(raw.offerDeal(e.root, old, T(), "buyer", false, b.cert), 0, e.root, { ts: back });
  expect(verifyDeal(late, { certs: [old], offer: true }).status).toBe("valid");
  await expect(acceptOffer(b.side, { offer: late, certs: [old] })).rejects.toThrow(/not good today.*expired/);
  // An offer from the future, and a v1 offer without the certificate.
  const v1 = raw.offerDeal(e.root, e.cert, T(), "buyer", false);
  await expect(acceptOffer(b.side, { offer: resign(v1, 0, e.root, { ts: at(1) }) })).rejects.toThrow("in the future");
  const r = signed(await acceptOffer(b.side, { offer: v1 }));
  expect(r.not_checked!.find((x) => x.code === "offer")!.detail).toMatch(/nothing about it was checked.*expired or revoked.*--certs/);
}, 30_000);

test("G7-003: two accepts at once give one signature; an offer id stands for one offer", async () => {
  const [a, b] = [agent("a"), agent("b")];
  const offer = raw.offerDeal(a.root, a.cert, T("400.00"), "buyer", false, b.cert);
  const [f, c] = [w.file(offer, "offer.json"), w.file(a.cert, "a.json")];
  const run = () => Bun.spawn(["bun", CLI, "deal", "accept", f, "--certs", c, "--root", b.root], { cwd: tmp, env: { ...process.env }, stdout: "pipe", stderr: "ignore" });
  const all = await Promise.all([run(), run(), run(), run()].map(async (p) => [await p.exited, JSON.parse(await new Response(p.stdout).text())] as const));
  expect(all.map(([code]) => code)).toEqual([0, 0, 0, 0]);
  expect(all.filter(([, r]) => !r.already_signed)).toHaveLength(1);
  expect([count(b, "stet_deal_accept"), count(b, "deal_accept")]).toEqual([1, 1]);
  expect(readdirSync(deals(b))).toEqual([`${offer.id}.json`]);
  // The first look falls between the receipt and the file of another accept: not an error, the look under the lock counts.
  const saved = join(deals(b), `${offer.id}.json`);
  renameSync(saved, join(tmp, "away.json"));
  const late = acceptOffer(b.side, { offer, certs: [a.cert] });
  renameSync(join(tmp, "away.json"), saved);
  expect(signed(await late).already_signed).toBe(true);
  renameSync(saved, join(tmp, "away.json"));
  await expect(acceptOffer(b.side, { offer, certs: [a.cert] })).rejects.toThrow("accepted here already");

  // Three offers with one id, by the tool that takes a draft: the first one is signed, the same one comes back.
  const draft = (amount: string) => {
    const d = { ...draftOffer(a.cert, T(amount), b.cert), id: "deal_20261224_a1b2c3d4e5f6" };
    return { v: 1, type: "stet-deal-draft", deal: { v: d.v, type: d.type, id: d.id, terms: d.terms, to: d.to }, party: { role: "buyer", agent: a.id, cert_sha256: offer.parties[0]!.cert_sha256 } };
  };
  const client = new Client({ name: "t", version: "1" });
  await client.connect(new StdioClientTransport({ command: "bun", args: [CLI, "mcp", "--root", a.root], env: { ...process.env } as Record<string, string> }));
  try {
    const got = await Promise.all(["1.00", "1.00", "2.00"].map(async (x) => (await client.callTool({ name: "stet_deal_offer", arguments: { draft: draft(x) } })) as { isError?: boolean; content: { text: string }[] }));
    expect(got.map((r) => r.isError === true)).toEqual([false, false, true]);
    expect(got[2]!.content[0]!.text).toContain("another offer with the same id");
    expect(got[1]!.content[0]!.text).toBe(got[0]!.content[0]!.text);
  } finally {
    await client.close();
  }
  expect(count(a, "deal_offer")).toBe(1);
}, 60_000);

test("G7-004: the folder's own certificate is checked too: revoked refuses, unknown is said", async () => {
  const [a, b] = [issued("a"), agent("b")];
  const side = () => ({ root: a.root, mandateFile: a.mandate, ...ownCertificate(a.root)! });
  registry();
  expect(signed(await makeOffer(side(), { terms: T("1.00") })).not_checked).toBeUndefined();
  // The registry is not there, and this folder never saw it.
  rmSync(join(a.root, ".stet", "cache"), { recursive: true, force: true });
  net!.restore();
  net = useHosts({});
  expect(codes(signed(await makeOffer(side(), { terms: T("1.00") })))).toEqual(["own_certificate_status"]);
  // Named with --cert it must be known, as before.
  expect(refused(await makeOffer({ root: a.root, cert: a.cert, certFile: join(a.root, ".stet", "agent", "certificate.json") }, { terms: T("1.00") }))).toMatchObject({ kill_switch: true });
  w.revoke(a.cert.serial, at(-1), "non_payment");
  registry();
  expect(refused(await makeOffer(side(), { terms: T("1.00") })).why).toContain("revoked");
  const offer = raw.offerDeal(b.root, b.cert, T("1.00"), "buyer", false, a.cert);
  expect(refused(await acceptOffer(side(), { offer, certs: [b.cert] })).why).toContain("revoked");
  // Known from the last answer, and now nobody answers.
  net!.restore();
  net = useHosts({});
  expect(refused(await makeOffer(side(), { terms: T("1.00") })).why).toContain("revoked");
});

test("G7-010: a revocation, a renewal or a revoked key that was seen before counts when nobody answers now, however old it is", async () => {
  const [a, c, k] = [issued("a"), issued("c"), issued("k", undefined, w.aud)];
  const side = (x: { root: string; mandate: string }) => ({ root: x.root, mandateFile: x.mandate, ...ownCertificate(x.root)! });
  const offer = (x: { root: string; mandate: string }) => makeOffer(side(x), { terms: T("1.00") });
  const status = (x: { root: string; cert: AgentCert }) => certStatus(x.root, w.file(x.cert, "s.json"));
  const old = (root: string) => {
    const f = join(root, ".stet", "cache", "status.json");
    writeFileSync(f, JSON.stringify({ ...JSON.parse(readFileSync(f, "utf8")), fetched_at: at(-1) }));
  };
  const offline = () => {
    net!.restore();
    net = useHosts({});
  };
  registry();
  signed(await offer(a));
  // Nothing bad was seen: unknown is a point.
  old(a.root);
  offline();
  expect(codes(signed(await offer(a)))).toEqual(["own_certificate_status"]);

  w.revoke(a.cert.serial, at(-0.01), "non_payment");
  renewIntoState(w.state, c.cert.serial, c.req(), { reason: "scheduled", level: "verified", checks: PASS, priv: w.iss.priv, registry: `https://${OFFICIAL}`, issued: at(-0.009), days: 365 } as Parameters<typeof renewIntoState>[3]);
  registry();
  for (const x of [a, c]) expect(refused(await offer(x)).kill_switch).toBe(true);
  offline();
  for (const x of [a, c]) old(x.root);
  expect(refused(await offer(a)).why).toMatch(/revoked \(non_payment at .*; seen at .*seen before and is final; now: status unknown/);
  expect(refused(await offer(c)).why).toMatch(/superseded \(renewed as .* seen before and is final/);
  expect((await status(a)).reasons).toEqual(["revoked", "status_unchecked"]);
  // The same from the machine memory alone, for the folder and for stet agent verify, also with only the issuer document.
  rmSync(join(a.root, ".stet", "cache"), { recursive: true });
  expect(refused(await offer(a)).why).toContain("revoked (non_payment");
  expect((await status(a)).reasons).toEqual(["revoked", "status_unchecked"]);
  const verify = async (o: object) => (await verifyDocument(a.cert, { roots: trustRoots(), ...o })).results[0]!.reasons;
  expect(await verify({})).toEqual(expect.arrayContaining(["revoked", "status_unchecked"]));
  expect(await verify({ offline: true, issuerFile: join(w.state, "issuer.json") })).toEqual(["revoked"]);
  // A person forgets it: unknown again.
  forgetRegistry(`https://${OFFICIAL}`);
  expect(codes(signed(await offer(a)))).toEqual(["own_certificate_status"]);

  // The key that signed the certificate was revoked.
  w.stopKey("aud-1", "key_compromise", at(-0.005));
  registry();
  refused(await offer(k));
  offline();
  old(k.root);
  expect(refused(await offer(k)).why).toContain("the root revoked the key aud-1");
  // G7-014: a certificate that only names this key was not signed by it.
  const other = structuredClone(k.cert);
  other.issuer.key_id = "aud-1";
  other.sig = c.cert.sig;
  expect(keyOnlyRevoked(k.cert, w.issuer(), [w.root.pem], new Map())).toBe("aud-1");
  expect(keyOnlyRevoked(other, w.issuer(), [w.root.pem], new Map())).toBeUndefined();
  rmSync(join(k.root, ".stet", "cache"), { recursive: true });
  expect(refused(await offer(k)).why).toContain("the root revoked the key aud-1, which it names");
});

test("the status has one time limit for all files of the registry", async () => {
  const a = issued("a");
  registry();
  net!.restore();
  const slow = async (u: URL) => {
    await Bun.sleep(120);
    return new Response(readFileSync(join(w.reg, u.pathname)));
  };
  net = useHosts({ [OFFICIAL]: slow as never });
  const f = w.file(a.cert, "s.json");
  const s = await certStatus(a.root, f, { until: performance.now() + 200 });
  expect([s.reasons, s.why]).toEqual([["status_unchecked"], expect.stringMatching(/too slow|timeout/)]);
  expect(net.asked.length).toBeLessThan(3);
  expect((await certStatus(a.root, f)).ok).toBe(true);
});

test("G7-011: a folder, a device or null where a file of this folder must be: a plain message, nothing is read", async () => {
  const a = agent("a");
  const b = agent("b", { limits: [LIMIT], human_approval_over: "50.00 USD", approvers: [BOSS] });
  const offer = raw.offerDeal(a.root, a.cert, T("100.00"), "buyer", false, b.cert);
  const run = () => acceptOffer(b.side, { offer, certs: [a.cert] });
  const draft = refused(await run()).draft!;
  rmSync(draft);
  mkdirSync(draft);
  await expect(run()).rejects.toThrow(`${draft} is not a regular file`);
  rmSync(draft, { recursive: true });
  const copy = join(b.root, ".stet", "agent", "mandate.json");
  mkdirSync(copy);
  await expect(run()).rejects.toThrow(`${copy} is not a regular file`);
  rmSync(copy, { recursive: true });
  expect(refused(await run()).decision).toBe("ask");
  const own = join(b.root, ".stet", "agent", "self-declared.json");
  rmSync(own);
  symlinkSync("/dev/zero", own);
  expect(() => ownCertificate(b.root)).toThrow(`${own} is not a regular file`);
  rmSync(own);
  for (const text of ["null", "[]", "1", "{}"]) {
    writeFileSync(own, text);
    expect(() => ownCertificate(b.root)).toThrow(`${own} is not an agent certificate`);
  }
});

test("G7-005: a STET_MANDATE without a file refuses; the folder's copy of the mandate counts; else the end date is a point", async () => {
  const a = agent("a", { limits: [LIMIT], expires: day(-1) });
  const point = signed(await makeOffer(a.side, { terms: T("1.00") }));
  expect(point.not_checked).toEqual([expect.objectContaining({ code: "mandate_end", detail: expect.stringContaining("--mandate") })]);
  process.env.STET_MANDATE = join(tmp, "gone.json");
  expect(refused(await makeOffer(a.side, { terms: T("1.00") })).why).toContain("there is no such file");
  delete process.env.STET_MANDATE;
  // Another mandate in that place is not the one of the certificate: as if there was none.
  put(a.root, "mandate.json", "{}");
  expect(codes(await makeOffer(a.side, { terms: T("1.00") }))).toEqual(["mandate_end"]);
  put(a.root, "mandate.json", readFileSync(a.mandate, "utf8"));
  expect(refused(await makeOffer(a.side, { terms: T("1.00") })).why).toContain("expired");
  const b = agent("b", { limits: [LIMIT], expires: day(30) });
  put(b.root, "mandate.json", readFileSync(b.mandate, "utf8"));
  expect(signed(await makeOffer(b.side, { terms: T("1.00") })).not_checked).toBeUndefined();
});

test("G7-006: an acceptance before its offer, a time in the future, and a field that nobody signed", () => {
  const [a, b] = [agent("a", {}), agent("b", {})];
  const certs = [a.cert, b.cert];
  const MIN = 1 / 1440;
  const make = (v2: boolean, ta: string, tb: string) => {
    const offer = resign(raw.offerDeal(a.root, a.cert, T(), "buyer", false, v2 ? b.cert : undefined), 0, a.root, { ts: ta });
    return resign(raw.acceptDeal(b.root, b.cert, offer, "seller", false, [a.cert]), 1, b.root, { ts: tb });
  };
  const rows: [string, string, string, boolean][] = [
    ["in order", at(-0.1), at(0), false],
    ["clocks differ by 4 minutes", at(-1), at(-1 - 4 * MIN), false],
    ["accepted an hour before the offer", at(-0.5), at(-0.5 - 60 * MIN), true],
    ["the acceptance is 4 minutes ahead", at(0), at(4 * MIN), false],
    ["the acceptance is of tomorrow", at(0), at(1), true],
    ["both are of tomorrow", at(1), at(1), true],
  ];
  for (const [name, ta, tb, bad] of rows) {
    const [v1, v2] = [false, true].map((x) => verifyDeal(make(x, ta, tb), { certs })) as [ReturnType<typeof verifyDeal>, ReturnType<typeof verifyDeal>];
    expect([name, v2.status, v2.reasons]).toEqual([name, bad ? "invalid" : "valid", bad ? ["bad_time"] : []]);
    expect([name, v1.status, v1.not_checked.some((x) => x.code === "deal_time")]).toEqual([name, "valid", bad]);
  }
  const d = make(false, at(-0.1), at(0));
  const more = { ...d, discount: "50%", "x\n✓ paid": 1 } as Deal;
  expect(verifyDeal(more, { certs })).toMatchObject({ status: "valid", not_checked: expect.arrayContaining([{ code: "unsigned_field", detail: expect.stringMatching(/^nobody signed the fields "discount", "x\\n✓ paid" of this v1 deal/) }]) });
  expect(verifyDeal(d, { certs }).not_checked.some((x) => x.code === "unsigned_field")).toBe(false);
});

test("both certificates must be good on the day when the deal is complete, not only when each side signed", () => {
  const b = agent("b", {});
  const a = agent("a", {});
  const { sig: _s, ...body } = a.cert;
  const until = (expires: string, not_before = day(-60)) => sealWith(folderPrivateKey(a.root), { ...body, not_before, expires }) as unknown as AgentCert;
  const make = (cert: AgentCert, v2: boolean, i: 0 | 1, ta: string, tb: string) => {
    const [x, y] = i === 0 ? [{ root: a.root, cert }, b] : [b, { root: a.root, cert }];
    const offer = resign(raw.offerDeal(x.root, x.cert, T(), "buyer", false, v2 ? y.cert : undefined), 0, x.root, { ts: ta });
    return verifyDeal(resign(raw.acceptDeal(y.root, y.cert, offer, "seller", false, [x.cert]), 1, y.root, { ts: tb }), { certs: [cert, b.cert] });
  };
  const noon = (n: number) => `${day(n)}T12:00:00.000Z`; // the last 5 minutes of a day count for the next one (SKEW_MS)
  for (const v2 of [true, false]) {
    // Good until the day of the acceptance: good.
    expect([v2, make(until(day(-1)), v2, 0, noon(-3), noon(-1)).status]).toEqual([v2, "valid"]);
    const v = make(until(day(-2)), v2, 0, noon(-3), noon(-1));
    const point = v.not_checked.filter((x) => x.code === "certificate_dates").map((x) => x.detail);
    expect([v.status, v.reasons, point.length]).toEqual(v2 ? ["invalid", ["cert_not_valid_at_deal"], 0] : ["valid", [], 1]);
    expect([...v.details, ...point].join()).toContain(`was good until ${day(-2)}, and the deal was complete on ${day(-1)}`);
    // Expired already when its own party signed: invalid in both, once.
    const own = make(until(day(-2)), v2, 1, noon(-3), noon(-1));
    expect([own.status, own.reasons, own.details.length]).toEqual(["invalid", ["cert_not_valid_at_deal"], 1]);
    // It starts after the offer, or on the same day.
    const late = make(until(day(300), day(-2)), v2, 1, noon(-3), noon(-1));
    const start = late.not_checked.filter((x) => x.code === "certificate_dates").map((x) => x.detail);
    expect([late.status, late.reasons, start.length]).toEqual(v2 ? ["invalid", ["cert_not_valid_at_deal"], 0] : ["valid", [], 1]);
    expect([...late.details, ...start].join()).toContain(`was good from ${day(-2)}, and the offer is of ${day(-3)}`);
    expect(make(until(day(300), day(-3)), v2, 1, noon(-3), noon(-1)).status).toBe("valid");
  }
});

test("G7-007: a key twice is refused in every deal file, and verify says what the deal is about", () => {
  const [a, b] = [agent("a", {}), agent("b", {})];
  const offer = raw.offerDeal(a.root, a.cert, T("100.00", { payment: { provider: "stripe", ref: "pi_1\u001b[2J" } }), "buyer", false, b.cert);
  const deal = raw.acceptDeal(b.root, b.cert, offer, "seller", false, [a.cert]);
  const certs = `${w.file(a.cert, "a.json")},${w.file(b.cert, "b.json")}`;
  const twice = (v: unknown, n: string) => w.file(JSON.stringify(v).replace(/"v":\d,/, (x) => x + x), n);
  const good = w.file(deal, "deal.json");
  for (const args of [
    ["verify", twice(deal, "d2.json"), "--certs", certs],
    ["accept", twice(offer, "o2.json"), "--certs", w.file(a.cert, "a.json")],
    ["cancel", twice(deal, "d3.json"), "--reason", "x"],
    ["accept-cancel", good, twice({ v: 1, type: "stet-deal-cancel" }, "c2.json")],
    ["verify", good, twice({ v: 1, type: "stet-deal-cancel" }, "c3.json"), "--certs", certs],
  ]) {
    const r = cli(b, "deal", ...args);
    expect([args[0], r.code, JSON.stringify(r)]).toEqual([args[0], 2, expect.stringContaining("duplicate key")]);
  }
  expect(existsSync(deals(b))).toBe(false);
  expect(cli(b, "deal", "verify", good, "--certs", certs).json.terms).toEqual({ action: "place_order", amount: "100.00", currency: "USD", payment: { provider: "stripe", ref: "pi_1\u001b[2J" } });
  if (!Bun.which("python3")) return;
  const p = Bun.spawnSync(["python3", "-I", "-c", "import pty,sys; pty.spawn(sys.argv[1:])", "bun", CLI, "deal", "verify", good, "--certs", certs], { cwd: tmp, env: { ...process.env } });
  const text = p.stdout.toString();
  expect(text).toContain("  | place_order 100.00 USD, payment stripe pi_1\\u{1b}[2J");
  expect(text).toContain(`buyer: ${a.id}`);
  expect(text).toContain(`seller: ${b.id}`);
}, 30_000);

// ---------- the last confirm: G7-012 to G7-015 ----------

const held = (a: { root: string }) => {
  const f = join(a.root, ".stet", "deals");
  return existsSync(f) ? readdirSync(f) : [];
};
const nothingLeft = (a: { root: string }) => expect([readReceipts(a.root).length, held(a).filter((f) => !f.includes("draft"))]).toEqual([0, []]);
/** The certificate of `a` with other fields, signed again with the key of `a` (self-declared). */
const reissue = (a: Agent, x: object) => {
  const { sig: _s, ...body } = a.cert;
  const cert = sealWith(folderPrivateKey(a.root), { ...body, ...x }) as unknown as AgentCert;
  put(a.root, "self-declared.json", cert);
  return { ...a, cert, side: { root: a.root, cert } };
};

test("G7-012: no signature for a deal that stet deal verify would call invalid, whatever time the offer has", async () => {
  const a = agent("a");
  const b = reissue(agent("b", { limits: [LIMIT], human_approval_over: "50.00 USD", approvers: [BOSS] }), { not_before: day(0) });
  const old = resign(raw.offerDeal(a.root, a.cert, T(), "buyer", false, b.cert), 0, a.root, { ts: at(-2) });
  const no = refused(await acceptOffer(b.side, { offer: old, certs: [a.cert] }));
  // No person is asked, nothing is counted, no signature is in the answer.
  expect([no.decision, no.draft, no.why]).toEqual(["deny", undefined, expect.stringMatching(/stet deal verify would refuse the finished deal.*cert_not_valid_at_deal.*was good from/)]);
  nothingLeft(b);
  const file = w.file(old, "old.json");
  const run = cli(b, "deal", "accept", file, "--certs", w.file(a.cert, "a.json"));
  expect(run.code).toBe(3);
  expect(JSON.stringify(run.json)).not.toContain('"sig"');
  nothingLeft(b);
  // The offer of today: signed after the yes.
  const c = reissue(agent("c"), { not_before: day(0) });
  const now = raw.offerDeal(a.root, a.cert, T(), "buyer", false, c.cert);
  const r = signed(await acceptOffer(c.side, { offer: now, certs: [a.cert] }));
  expect(verifyDeal(r.deal, { certs: [a.cert, c.cert] })).toMatchObject({ status: "valid", reasons: [] });
  // The full amount of the day is free: the refused deal took nothing.
  expect(count(c, "stet_deal_accept")).toBe(1);
});

test("G7-012: the points of a signed deal are the ones that stet deal verify names, for both sides", async () => {
  const [a, b] = [agent("a"), agent("b", {})];
  const offer = signed(await makeOffer({ ...a.side, mandateFile: a.mandate }, { terms: T(), to: b.cert }));
  const r = signed(await acceptOffer({ ...b.side, mandateFile: b.mandate }, { offer: offer.deal, certs: [a.cert] }));
  const v = verifyDeal(r.deal, { certs: [a.cert, b.cert] });
  expect(v.status).toBe("valid");
  const text = (l: { code: string; detail: string }[] | undefined) => (l ?? []).map((x) => `${x.code} ${x.detail}`).sort();
  expect(text(r.not_checked)).toEqual(text(v.not_checked));
  expect(new Set(text(r.not_checked)).size).toBe(r.not_checked!.length);
  // The offer names the points about its own side.
  expect(text(v.not_checked)).toEqual(expect.arrayContaining(text(offer.not_checked)));
});

test("G7-012: an offer to a certificate that is not good today is not made", async () => {
  const [a, b] = [agent("a"), agent("b")];
  for (const x of [{ not_before: day(1) }, { expires: day(-1) }]) {
    await expect(makeOffer(a.side, { terms: T(), to: reissue(b, x).cert })).rejects.toThrow(/^--to: the certificate .* not today/);
    nothingLeft(a);
  }
  // A v1 offer names nobody: as before.
  signed(await makeOffer(a.side, { terms: T("1.00") }));
});

test("G7-012: a certificate with hidden limits signs with the mandate file, and the answer says what others do not see", async () => {
  const a = agent("a");
  const o = w.op("h", ["place_order"], { limits: [LIMIT] });
  const PATH = "mandate.summary.limits.place_order";
  const { sig: _s, ...body } = selfDeclare(o.root, buildRequest(o.root, { id: o.id, operator: "h", domain: o.domain, mandateFile: o.mandate }, at(-60)), { issued: at(-60) });
  const h = hideFields(body as never, [PATH]);
  const cert = sealWith(folderPrivateKey(o.root), h.body) as unknown as AgentCert;
  const offer = raw.offerDeal(a.root, a.cert, T(), "buyer", false, cert);
  const side = { root: o.root, cert, mandateFile: o.mandate };
  const r = signed(await acceptOffer(side, { offer, certs: [a.cert] }));
  expect(r.not_checked!.filter((x) => x.code === "limit_hidden")).toEqual([expect.objectContaining({ detail: expect.stringContaining(`(stet agent present --reveal ${PATH})`) })]);
  expect(verifyDeal(r.deal, { certs: [a.cert, cert] }).reasons).toEqual(["limit_hidden"]);
  expect(verifyDeal(r.deal, { certs: [a.cert, present(cert, h.disclosures, [PATH])] }).status).toBe("valid");
});

test("G7-013: a deal file is written as a whole, and a half one that another process is writing is waited for", async () => {
  const [a, b] = [agent("a"), agent("b")];
  const offer = raw.offerDeal(a.root, a.cert, T(), "buyer", false, b.cert);
  const file = join(deals(b), `${offer.id}.json`);
  mkdirSync(deals(b), { recursive: true });
  writeFileSync(file, '{"v":2,"type":"stet-de');
  const run = acceptOffer(b.side, { offer, certs: [a.cert] }); // the first look, without the lock, is over when this returns
  rmSync(file);
  signed(await run);
  expect(readdirSync(deals(b))).toEqual([`${offer.id}.json`]); // no temporary file stays
  // Under the lock nobody else is writing: a file that cannot be read is an error, as before.
  writeFileSync(file, '{"v":2,"type":"stet-de');
  await expect(acceptOffer(b.side, { offer, certs: [a.cert] })).rejects.toThrow("cannot be read");
});

test("G7-015: an empty certificate file: a plain message with the name of the file", () => {
  const a = agent("a");
  for (const text of ["", " \n"]) {
    const own = put(a.root, "self-declared.json", text);
    expect(() => ownCertificate(a.root)).toThrow(`${own} is empty`);
    const named = w.file(text, "empty.json");
    const run = cli(a, "deal", "offer", "--terms", w.file(T("1.00"), "t.json"), "--cert", named);
    expect([run.code, run.err + JSON.stringify(run.json)]).toEqual([2, expect.stringContaining(`${named} is empty`)]);
  }
});

test("a certificate that is newer than the fresh cache: the registry is asked once, not a deny for 5 minutes", async () => {
  const a = issued("a");
  registry();
  signed(await makeOffer({ root: a.root, mandateFile: a.mandate, ...ownCertificate(a.root)! }, { terms: T("1.00") }));
  // The certificate is renewed. The cache of this folder is some seconds old.
  const { cert: next } = renewIntoState(w.state, a.cert.serial, a.req(), { reason: "scheduled", level: "verified", checks: PASS, priv: w.iss.priv, registry: `https://${OFFICIAL}`, issued: at(-0.001), days: 365 } as Parameters<typeof renewIntoState>[3]);
  put(a.root, "certificate.json", next);
  const side = { root: a.root, mandateFile: a.mandate, ...ownCertificate(a.root)! };
  const file = w.file(next, "next.json");
  // The registry does not have it yet, or does not answer: the same deny, and it says that the registry was asked.
  const cache = join(a.root, ".stet", "cache", "status.json");
  const before = readFileSync(cache);
  net!.restore();
  net = useHosts({});
  const gone = await certStatus(a.root, file);
  expect([gone.ok, gone.reasons, gone.source, gone.why]).toEqual([false, ["not_in_log"], "cache", expect.stringMatching(/could not be asked again: /)]);
  expect(net.asked.length).toBeGreaterThan(0);
  expect(refused(await makeOffer(side, { terms: T("1.00") })).why).toContain("could not be asked again");
  expect((await certStatus(a.root, file, { offline: true })).why).not.toContain("asked again");
  net.restore();
  net = useHosts({ [OFFICIAL]: w.reg }); // still the old files
  const early = await certStatus(a.root, file);
  expect([early.ok, early.reasons, early.source]).toEqual([false, ["not_in_log"], "registry"]);
  // Now it is there: good at once, also for the first call, and without a doubled warning.
  registry();
  writeFileSync(cache, before);
  const s = await certStatus(a.root, file);
  expect([s.ok, s.source, new Set(s.warnings).size]).toEqual([true, "registry", s.warnings.length]);
  expect(net.asked.length).toBeLessThanOrEqual(4);
  const asked = net.asked.length;
  signed(await makeOffer(side, { terms: T("1.00") }));
  expect(net.asked.length).toBe(asked); // from the cache again
  // The old certificate is superseded, as before.
  expect((await certStatus(a.root, w.file(a.cert, "old.json"))).reasons).toContain("superseded");
});
