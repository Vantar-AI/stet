// Trust pages (PAGES.md): who may send, what a page shows, and links that the server cannot read.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pageWorld, type PageAgent, type PageWorld } from "./helpers/page-world";
import { at, day } from "./helpers/registry-world";
import * as P from "../src/page";
import { sealWith, signWith } from "../src/keys";
import { bundle } from "../scripts/build-web-verifier";

const SITE = "https://pages.example";
let tmp: string, W: PageWorld, pay: PageAgent, desk: PageAgent, bot: PageAgent;
const keep = { ...process.env };
beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-page-"));
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, "local");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS"]) delete process.env[k];
  W = pageWorld(tmp);
  pay = W.agent("acme.example", "pay", { level: "audited", money: true, purpose: "Pays checked invoices" });
  desk = W.agent("acme.example", "desk", { level: "verified" });
  bot = W.agent("acme.example", "bot", { hide: ["operator.responsible_person"] });
});
afterAll(() => {
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});
const pub = (a: PageAgent, o: Partial<P.Published> = {}): P.Published => ({ certificate: a.cert, answers: [], show: [], ...o });
const send = (a: PageAgent, o: { do?: P.PageAction; body?: unknown; now?: Date; site?: string; key?: PageAgent["key"]; agent?: string } = {}) =>
  P.signPageRequest(o.key ?? a.key, { site: o.site ?? SITE, agent: o.agent ?? a.id, do: o.do ?? "publish", body: (o.body ?? pub(a)) as never, now: o.now });
const all = () => [pay.entry(), desk.entry(), bot.entry()];

test("a request counts only with its own signature, for this server, and for ten minutes", () => {
  const now = new Date();
  const r = send(pay, { now });
  expect(P.checkPageRequest(r, { site: SITE, now })).toMatchObject({ ok: true });
  const code = (v: unknown, o: { site?: string; now?: Date } = {}) => (P.checkPageRequest(v, { site: o.site ?? SITE, now: o.now ?? now }) as { code?: string }).code;
  expect(code({ ...r, issued: new Date(now.getTime() + 1).toISOString() })).toBe("bad_signature");
  expect(code({ ...r, body: { ...(r.body as object), show: ["people"] } })).toBe("bad_signature");
  expect(code(r, { site: "https://other.example" })).toBe("wrong_site");
  expect(code(r, { now: new Date(now.getTime() + 11 * 60_000) })).toBe("wrong_time");
  expect(code(r, { now: new Date(now.getTime() - 6 * 60_000) })).toBe("wrong_time");
  for (const bad of [null, [], "x", {}, { ...r, extra: 1 }, { ...r, agent: "agent:other.example/pay" }, { ...r, do: "delete" }, { ...r, key: "x" }, { ...r, issued: "2026-12-24" }, { ...r, body: { ...(r.body as object), note: "x" } }, { ...r, body: { ...(r.body as object), show: ["files"] } }]) expect(code(bad)).toBe("bad_request");
});

test("the domain must name the agent, the key and the serial", () => {
  const r = send(bot);
  const stranger = W.agent("evil.example", "bot");
  expect(P.domainAllows(all(), r)).toBeUndefined();
  expect(P.domainAllows([], r)).toContain("does not name");
  // The serial alone is not enough: anybody can read it on a page.
  expect(P.domainAllows([{ id: bot.id, serial: bot.cert.serial }], r)).toContain("not with the key");
  expect(P.domainAllows([{ ...bot.entry(), serial: "self_0000000000000000" }], r)).toContain("change the file on the domain first");
  // A stranger signs for the agent of Acme: the key is not the one that the domain names.
  const forged = { ...r, key: stranger.cert.agent.receipt_key } as P.PageRequest;
  const { sig: _s, ...body } = forged;
  expect(P.domainAllows(all(), { ...body, sig: signWith(stranger.key, body) } as P.PageRequest)).toContain("not with the key");
  // The certificate of Acme, sent with a key that the domain names for another agent.
  expect(P.domainAllows([{ ...stranger.entry(), id: bot.id }], { ...body, sig: signWith(stranger.key, body) } as P.PageRequest)).toBeDefined();
  expect(() => P.agentsOfDomain(W.listFile("acme.example", []), "evil.example")).toThrow("another domain");
  expect(P.agentsOfDomain({ ...W.listFile("acme.example", [bot.entry(), { ...stranger.entry() }]), nonce: "x" }, "acme.example")).toEqual([bot.entry()]);
});

test("three levels: a self-declared certificate never says that Stet checked something", () => {
  const c = W.ctx(all());
  const [a, v, s] = [pay, desk, bot].map((x) => P.agentPage(pub(x), c));
  expect([a!.state, v!.state, s!.state]).toEqual(["current", "current", "current"]);
  expect([a!.label, v!.label, s!.label]).toEqual(["Stet Certified Agent: Audited", "Stet Certified Agent: Verified", "Self-declared, not checked by Stet"]);
  expect([a!.details!.company.by, v!.details!.company.by, s!.details!.company.by]).toEqual(["stet", "stet", "company"]);
  expect(s!.details!.answers.flatMap((r) => r.findings).some((f) => f.source === "stet" || f.source === "independent")).toBe(false);
  expect(a!.details!.answers.find((r) => r.id === "attacked_by_tester")!.findings[0]).toMatchObject({ answer: "yes", source: "independent", who: "redteam.example" });
  expect(a!.details!.signatures.map((x) => [x.what, x.counts])).toEqual([["certificate", true], ["mandate", true], ["test", true]]);
  expect(a!.details!.answers).toHaveLength(16);
});

test("names, amounts and notes stay out until the company shows them", () => {
  const signed = W.answers(pay, [{ id: "people_review", answer: "yes", on: day(-1), note: "Secret note: 20 payments each week" }]);
  const c = W.ctx(all());
  const secret = ["jane@", "ben@", "250.00", "2000", '"500"', "Secret note"];
  const closed = P.agentPage(pub(pay, { answers: [signed] }), c);
  for (const x of secret) expect([x, JSON.stringify(closed).includes(x)]).toEqual([x, false]);
  expect(closed.details!.held).toEqual(["people", "limits", "notes"]);
  expect(closed.details!.answers.find((r) => r.id === "people_review")).toMatchObject({ answer: "yes", findings: [{ source: "company", who: "the person who signed the mandate" }] });
  expect(closed.details!.answers.find((r) => r.id === "amounts_limited")!.answer).toBe("yes");
  // One at a time: each shows its own part only. The question with a name and an amount needs both.
  const only = (show: P.Show[]) => JSON.stringify(P.agentPage(pub(pay, { answers: [signed], show }), c));
  expect(["jane@", "ben@", "250.00", "2000", "Secret note"].map((x) => only(["people"]).includes(x))).toEqual([true, true, false, false, false]);
  expect(["jane@", "ben@", "250.00", "2000", "Secret note"].map((x) => only(["limits"]).includes(x))).toEqual([false, false, true, true, false]);
  expect(["jane@", "ben@", "250.00", "2000", "Secret note"].map((x) => only(["notes"]).includes(x))).toEqual([false, false, false, false, true]);
  const open = P.agentPage(pub(pay, { answers: [signed], show: [...P.SHOW] }), c);
  expect(open.details!.held).toEqual([]);
  expect(open.details!.files!.certificate).toEqual(pay.cert);
});

test("expired, revoked, replaced, unreadable registry and a domain that ends it", () => {
  const old = W.agent("states.example", "old", { level: "verified", issued: at(-100), days: 60 });
  const bad = W.agent("states.example", "bad", { level: "verified" });
  const fresh = W.agent("states.example", "fresh", { level: "verified" });
  W.w.revoke(bad.cert.serial, at(-1), "mandate_breach");
  const next = fresh.renew();
  const c = W.ctx([old.entry(), bad.entry(), fresh.entry()]);
  const st = (a: PageAgent, x = c) => P.agentPage(pub(a), x);
  expect([st(old).state, st(bad).state, st(fresh).state]).toEqual(["expired", "revoked", "replaced"]);
  expect(st(bad).details!.company.by).toBe("company"); // no claim of Stet stands on a revoked certificate
  expect(st(old).details!.answers.every((r) => r.answer === "not_checked")).toBe(true);
  // A registry that cannot be read, or an old list, is never "current".
  expect(st(desk, W.ctx(all(), { registry: undefined })).state).toBe("unknown");
  const late = { now: new Date(Date.now() + 4 * 86_400_000).toISOString() };
  expect(st(desk, W.ctx(all(), { ...late, domain: { agents: all(), read: late.now } })).state).toBe("unknown");
  // The domain names the agent no more, or with another key (a new owner of the domain): no names, no answers.
  for (const named of [[], [{ ...desk.entry(), key_sha256: "0".repeat(64) }], [{ id: desk.id, serial: desk.cert.serial }]]) {
    const p = st(desk, W.ctx(named));
    expect([p.state, p.details]).toEqual(["not_named", undefined]);
  }
  expect(st(bad, W.ctx([]))).toMatchObject({ state: "revoked" });
  expect(st(bad, W.ctx([])).details).toBeUndefined();
  expect(st(desk, W.ctx(all(), { domain: { agents: all(), read: at(-8) } })).state).toBe("unknown");
  // A domain that cannot be read: "Current" ends after 3 hours, the names after 7 days.
  const ago = (h: number) => W.ctx(all(), { domain: { agents: all(), read: new Date(Date.now() - h * 3_600_000).toISOString() } });
  expect([st(desk, ago(2)).state, st(desk, ago(4)).state, st(desk, ago(6 * 24)).state]).toEqual(["current", "unknown", "unknown"]);
  expect(st(desk, ago(6 * 24)).details!.company).toMatchObject({ name: "Acme GmbH", by: "company" });
  expect(st(desk, ago(8 * 24)).details).toBeUndefined();
  // What was replaced or withdrawn keeps a line, and a later revocation shows in it.
  const line = (cert = bad.cert, how: "replaced" | "withdrawn" = "withdrawn") => P.earlierLine(P.earlierOf(cert, at(0), how), c);
  expect(line().state).toBe("revoked");
  expect(line(old.cert).state).toBe("expired");
  expect(line(fresh.cert, "replaced").state).toBe("replaced");
  expect(line(next).state).toBe("ended");
  expect(JSON.stringify(line())).not.toMatch(/jane|Acme|payment/);
});

test("a changed certificate shows nothing", () => {
  const c = W.ctx(all());
  for (const change of [{ expires: day(400) }, { operator: { ...desk.cert.operator, legal_name: "Other Ltd" } }]) {
    const p = P.agentPage(pub(desk, { certificate: { ...desk.cert, ...change } as never }), c);
    expect([p.state, p.details]).toEqual(["invalid", undefined]);
  }
});

test("a private link: only the key in the link opens it, and it is bound to agent, end date, server and id", async () => {
  const s: P.Shared = { v: 1, type: "stet-page-share", for: "Buyer Ltd", agent: bot.id, until: day(10), made: at(0), certificate: bot.cert, disclosures: bot.disclosures(), answers: [] };
  const id = P.newId();
  const { sealed, key } = await P.sealShare(s, { site: SITE, id });
  const o = { site: SITE, id, agent: bot.id, until: day(10) };
  expect(sealed).not.toContain(Buffer.from("Buyer").toString("base64url").slice(0, 6));
  expect(await P.openShare(sealed, key, o)).toEqual(s);
  const flip = (x: string, i: number) => x.slice(0, i) + (x[i] === "A" ? "B" : "A") + x.slice(i + 1);
  for (const [b, k, x] of [[sealed, flip(key, 3), o], [flip(sealed, 40), key, o], [sealed, key.slice(1), o], [sealed, key, { ...o, until: day(80) }], [sealed, key, { ...o, agent: pay.id }], [sealed, key, { ...o, id: P.newId() }], [sealed, key, { ...o, site: "https://other.example" }]] as const)
    expect(P.openShare(b, k, x)).rejects.toThrow(P.BROKEN_LINK);
  const page = P.sharedPage(s, W.ctx(all()));
  // The hidden field is open here, and closed on the page.
  expect(page.details).toMatchObject({ hidden_fields: 0, held: [], people: { responsible: "jane@acme.example" } });
  expect(page.details!.answers.find((r) => r.id === "person_responsible")).toMatchObject({ answer: "yes" });
  expect(P.agentPage(pub(bot), W.ctx(all())).details!.hidden_fields).toBe(1);
  // A revealed value that somebody changed is no part of the certificate.
  const [d] = bot.disclosures();
  const [salt, path] = JSON.parse(Buffer.from(d!, "base64url").toString());
  const forged = Buffer.from(JSON.stringify([salt, path, "person:eve@acme.example"])).toString("base64url");
  expect(P.sharedPage({ ...s, disclosures: [forged] }, W.ctx(all())).state).toBe("invalid");
  expect(P.parseShareLink(`${SITE}/s/${id}#${key}`)).toEqual({ site: SITE, id, key });
  for (const l of [`${SITE}/s/${id}`, `${SITE}/s/${id}#${key}x`, `http://pages.example/s/${id}#${key}`, `${SITE}/s/${id}?a#${key}`]) expect(() => P.parseShareLink(l)).toThrow(P.BROKEN_LINK);
});

test("what a server reads for a certificate: nothing for one that nobody trusts, never the domain of the company as a tester", () => {
  const c = W.ctx(all());
  expect(P.outsideNeeds(pub(pay), c)).toEqual({ statements: [{ sha256: pay.cert.evidence![0]!.sha256, domain: "acme.example" }], keys: ["redteam.example"] });
  expect(P.outsideNeeds(pub(pay), { ...c, roots: [] })).toEqual({ statements: [], keys: [] });
  // Nobody asks an address for a certificate that anybody can make.
  const other = { ...W.answers(bot, [{ id: "people_review", answer: "yes", on: day(-1) }]), signer: "org:stranger.example" } as never;
  expect(P.outsideNeeds(pub(bot, { answers: [other] }), c)).toEqual({ statements: [], keys: [] });
  // Without the statement nobody says that a tester was there, and the level is not "Current".
  const p = P.agentPage(pub(pay), W.ctx(all(), { statements: {} }));
  expect(p.details!.answers.find((r) => r.id === "attacked_by_tester")!.answer).toBe("not_checked");
});

test("the bundle for a browser and a server gives the same pages, and calls no file or network function", async () => {
  const f = join(tmp, "page.mjs");
  writeFileSync(f, await bundle(join(import.meta.dir, "..", "src/browser/page.ts"), { minify: false }));
  const B = (await import(f)) as typeof P;
  const c = W.ctx(all());
  for (const a of [pay, desk, bot]) expect(JSON.parse(JSON.stringify(B.agentPage(pub(a), c)))).toEqual(JSON.parse(JSON.stringify(P.agentPage(pub(a), c))));
  const r = send(bot);
  expect(B.checkPageRequest(r, { site: SITE, now: new Date() }).ok).toBe(true);
  expect(B.checkPageRequest({ ...r, sig: r.sig.replace(/^./, (x) => (x === "A" ? "B" : "A")) }, { site: SITE, now: new Date() })).toMatchObject({ code: "bad_signature" });
  // The rules of a mandate about hosts and mail domains: the bundle must be able to read them.
  const { sig: _s, ...b } = JSON.parse(JSON.stringify(bot.cert));
  for (const rule of [{ url_host: ["acme.example", "*.b\u00fccher.example", "acme.example:8443"] }, { email_domain: ["acme.example", "*.acme.example"] }]) {
    const cert = sealWith(bot.key, { ...b, mandate: { sha256: b.mandate.sha256, summary: { ...b.mandate.summary, arg_rules: { answer: { to: rule } } } } }) as never;
    const q = P.signPageRequest(bot.key, { site: SITE, agent: bot.id, do: "publish", body: { certificate: cert, answers: [], show: [] } });
    expect(B.checkPageRequest(q, { site: SITE, now: new Date() })).toEqual(P.checkPageRequest(q, { site: SITE, now: new Date() }));
    expect(B.checkPageRequest(q, { site: SITE, now: new Date() }).ok).toBe(true);
    expect(B.agentPage({ certificate: cert, answers: [], show: [] }, c).state).toBe("current");
  }
  expect((globalThis as { __stetStubCalls?: string[] }).__stetStubCalls ?? []).toEqual([]);
  // Functions of Node that are missing in the bundle: only the ones that sign with a hardware key (hwkeys.ts). A new
  // name here can change a verdict on a page: look at it before you add it.
  const stubs = [...new Set([...(await Bun.file(f).text()).matchAll(/__stetStubCalls \?\?= \[\]\)\.push\("([^"]+)"/g)].map((m) => m[1]!))].sort();
  expect(stubs).toEqual(["node:child_process spawnSync", "node:fs constants", "node:fs existsSync", "node:fs lstatSync", "node:fs mkdirSync", "node:fs mkdtempSync", "node:fs readFileSync", "node:fs realpathSync", "node:fs renameSync", "node:fs rmSync", "node:fs statSync", "node:fs writeFileSync", "node:os homedir", "node:os platform", "node:os tmpdir", "node:path dirname", "node:path join", "node:path resolve"]);
});

test("a name of the company is short text, and it cannot say what only Stet says", () => {
  const named = (display: string, more: object = {}) => {
    const x = W.agent("names.example", `a${Math.random().toString(36).slice(2, 8)}`, { display, ...more });
    try {
      return P.pageRequestProblems(send(x)).join("; ");
    } catch (e) {
      return (e as Error).message;
    }
  };
  expect([named("Invoice helper"), named("Steady hands"), named("Stetson orders")]).toEqual(["", "", ""]);
  for (const n of ["Verified by Stet. Audited, current until 2030", "stet bot", "AUDITED agent", "Certified helper", "\uFF33\uFF34\uFF25\uFF34 bot", "S\u200Btet bot", "x".repeat(81), "two\nlines"]) expect([n.slice(0, 20), named(n) !== ""]).toEqual([n.slice(0, 20), true]);
  expect(named("Helper", { purpose: "p".repeat(501) })).toContain("purpose");
  expect(named("Helper", { legal: "Checked by Stet Ltd" })).toContain("legal_name");
  expect(named("Helper", { legal: "L".repeat(201) })).toContain("legal_name");
  // The same rule for a private link: its page has the same words around the name.
  const x = W.agent("names.example", "link", { display: "Verified by Stet" });
  expect(P.sharedProblems({ v: 1, type: "stet-page-share", for: "x", agent: x.id, until: day(1), made: at(0), certificate: x.cert, disclosures: [], answers: [] }).join()).toContain("agent.name");
});

test("whoever opens a private link proves that the key is there, and the server learns no key", async () => {
  const s: P.Shared = { v: 1, type: "stet-page-share", for: "Buyer Ltd", agent: bot.id, until: day(10), made: at(0), certificate: bot.cert, disclosures: [], answers: [] };
  const id = P.newId();
  const { sealed, key, proof_sha256 } = await P.sealShare(s, { site: SITE, id });
  const proof = await P.shareProof(key, id);
  expect(await P.proofFits(proof, proof_sha256)).toBe(true);
  expect([await P.proofFits(await P.shareProof(key, P.newId()), proof_sha256), await P.proofFits("", proof_sha256), await P.proofFits(key, proof_sha256)]).toEqual([false, false, false]);
  expect(proof).not.toBe(key);
  expect(P.pageRequestProblems(send(bot, { do: "share", body: { id, until: day(10), sealed, proof_sha256 } }))).toEqual([]);
  expect(() => send(bot, { do: "share", body: { id, until: day(10), sealed } })).toThrow("proof_sha256");
});

test("a company page knows which of its agents the domain names now", () => {
  const some = W.ctx([desk.entry()]);
  const pages = [pay, desk].map((a) => P.agentPage(pub(a), some));
  expect(P.companyPage("acme.example", pages, [], some).named).toEqual([desk.id]);
  const none = W.ctx([]);
  expect(P.companyPage("acme.example", pages.map((_, i) => P.agentPage(pub([pay, desk][i]!), none)), [], none).named).toEqual([]);
});
