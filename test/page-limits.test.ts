// What a stranger could send to a page server (PAGES.md): dates that are still to come, very long lists, names that
// look like a word of Stet. And what a server shows when it has many agents, or an old copy of the registry.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pageWorld, type PageAgent, type PageWorld } from "./helpers/page-world";
import { at, day } from "./helpers/registry-world";
import type { AgentCert } from "../src/agentcert";
import { waits } from "../src/answers";
import { sealWith } from "../src/keys";
import * as P from "../src/page";

let tmp: string, W: PageWorld, bot: PageAgent, pay: PageAgent, desk: PageAgent;
const SITE = "https://pages.example";
const MIN = 60_000;
beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-limits-"));
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, "local");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS"]) delete process.env[k];
  W = pageWorld(tmp);
  bot = W.agent("acme.example", "bot");
  pay = W.agent("acme.example", "pay", { money: true });
  desk = W.agent("acme.example", "desk", { level: "verified" });
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

const reseal = (a: PageAgent, x: object): AgentCert => {
  const { sig: _s, ...b } = JSON.parse(JSON.stringify(a.cert)) as AgentCert;
  return sealWith(a.key, { ...b, ...x } as never) as unknown as AgentCert;
};
/** Signed without the checks of our own command, as a stranger can do it. */
const raw = (a: PageAgent, certificate: AgentCert, answers: unknown[] = []) => sealWith(a.key, { v: 1, type: "stet-page-request", site: SITE, agent: a.id, do: "publish", issued: new Date().toISOString(), key: certificate.agent.receipt_key, body: { certificate, answers, show: [] } } as never);
const why = (v: unknown) => {
  const r = P.checkPageRequest(v, { site: SITE, now: new Date() });
  return r.ok ? "ok" : `${r.code}: ${r.why}`;
};
const iso = (ms: number) => `${new Date(Date.now() + ms).toISOString().slice(0, 19)}Z`;

test("a certificate or an answer dated more than five minutes ahead is refused", () => {
  expect(why(raw(bot, reseal(bot, { issued: iso(4 * MIN) })))).toBe("ok");
  expect(why(raw(bot, reseal(bot, { issued: iso(6 * MIN) })))).toStartWith("bad_certificate: the certificate is dated in the future");
  expect(why(raw(bot, reseal(bot, { issued: "2099-01-01T00:00:00Z" })))).toStartWith("bad_certificate");
  const a = W.answers(bot, [{ id: "people_review", answer: "yes", on: day(-1) }]);
  expect(why(raw(bot, bot.cert, [a]))).toBe("ok");
  expect(why(raw(bot, bot.cert, [{ ...a, issued: iso(6 * MIN) }]))).toStartWith("bad_certificate: a file of signed answers is dated in the future");
});

const mandate = (x: object) => ({ mandate: { ...pay.cert.mandate, summary: { ...pay.cert.mandate.summary, ...x } } });
const limit = (k: number) => ({ action: `l${k}`, max_per_action: "5", max_per_day: "9", currency: "EUR" });
test("the lists of a mandate have at most 200 entries on a page", () => {
  const n = (k: number) => Array.from({ length: k }, (_, i) => `a${i}`);
  expect(why(raw(pay, reseal(pay, mandate({ limits: n(200).map((_, i) => limit(i)), amount_actions: n(200) }))))).toBe("ok");
  expect(why(raw(pay, reseal(pay, mandate({ limits: n(201).map((_, i) => limit(i)) }))))).toContain("mandate.summary.limits has more than 200 entries");
  expect(why(raw(pay, reseal(pay, mandate({ amount_actions: n(201) }))))).toContain("mandate.summary.amount_actions has more than 200 entries");
  expect(why(raw(pay, reseal(pay, mandate({ amount_actions: ["a".repeat(101)] }))))).toContain("longer than 100");
});

test("the answers about a long mandate need time in proportion to its length", () => {
  const m = { human_approval_over: "250.00 EUR", limits: Array.from({ length: 20_000 }, (_, k) => limit(k)), amount_actions: Array.from({ length: 60_000 }, (_, k) => `a${k}`) };
  const t = performance.now();
  const w = waits(m);
  expect([w.yes.length, w.never.length]).toEqual([60_000, 20_000]);
  expect(performance.now() - t).toBeLessThan(1500);
});

test("the short form of a page has the same state and names, without answers and signatures", () => {
  const signed = W.answers(pay, [{ id: "people_review", answer: "yes", on: day(-1), note: "SECRETNOTE" }]);
  const c = W.ctx([pay.entry(), desk.entry()]);
  for (const [a, answers] of [[pay, [signed]], [desk, []]] as const) {
    const p = { certificate: a.cert, answers: [...answers], show: [] };
    const [long, short] = [P.agentPage(p, c), P.agentPage(p, c, { short: true })];
    expect(short.short).toBe(true);
    expect(long.short).toBeUndefined();
    expect([short.details!.answers, short.details!.signatures]).toEqual([[], []]);
    const same = ({ short: _x, details, ...x }: P.AgentPage) => ({ ...x, ...details, answers: 0, signatures: 0, counts: 0, notes: 0 });
    expect(same(short)).toEqual(same(long) as never);
  }
});

test("a copy of the registry older than three hours is never Current, and a revocation in it still counts", () => {
  const p = { certificate: desk.cert, answers: [], show: [] };
  const ctx = (h: number) => W.ctx([desk.entry()], { registry_read: new Date(Date.now() - h * 60 * MIN).toISOString() });
  expect(P.agentPage(p, ctx(2.9)).state).toBe("current");
  const old = P.agentPage(p, ctx(3.1));
  expect([old.state, old.state_note]).toEqual(["unknown", expect.stringContaining("registry of Stet could not be read since")]);
  // Our list is signed again every 12 hours: its own date says nothing about the reading.
  const c = ctx(0);
  expect(Date.parse(c.now) - Date.parse(c.registry!.revoked.updated)).toBeGreaterThanOrEqual(0);
  expect(P.agentPage({ certificate: bot.cert, answers: [], show: [] }, { ...W.ctx([bot.entry()]), registry_read: at(-1) }).state).toBe("current"); // self-declared: no registry
  const line = P.earlierOf(desk.cert, at(0), "withdrawn");
  expect([P.earlierLine(line, ctx(1)).state, P.earlierLine(line, ctx(4)).state]).toEqual(["ended", "unknown"]);
  W.w.revoke(desk.cert.serial);
  expect([P.agentPage(p, ctx(9)).state, P.earlierLine(line, ctx(9)).state]).toEqual(["revoked", "revoked"]);
});

test("a name that looks like a word of Stet is refused, also in letters of another alphabet", () => {
  const name = (n: string) => why(raw(bot, reseal(bot, { agent: { ...bot.cert.agent, name: n } })));
  for (const n of ["Verified", "V\u0435rified agent", "\u0410udited", "Veri\u034Ffied", "V e r i f i e d", "VerifiedAgent", "Cert1fied", "St\u0435t helper", "\u0405\u03A4\u0395\u03A4", "S.T.E.T.", "Vantar bot", "Ｓｔｅｔ"]) expect([n, name(n)]).toEqual([n, expect.stringContaining("agent.name must not say")]);
  for (const n of ["Stetson orders", "Vantara", "Unverified leads", "Помощник по счетам", "Βοηθός", "請求書", "Tested", "Statement reader"]) expect([n, name(n)]).toEqual([n, "ok"]);
  const legal = (n: string) => why(raw(bot, reseal(bot, { operator: { ...bot.cert.operator, legal_name: n } })));
  for (const n of ["Acme GmbH, checked by Stet", "St\u0435t Ltd", "Acme GmbH (Vantar Group LLC)", "V\u0430ntar", "Verified by Stet", "Stet Certified GmbH", "5tet Ltd", "Stet approved Ltd"]) expect([n, legal(n)]).toEqual([n, expect.stringContaining("operator.legal_name must not say Stet or Vantar")]);
  for (const n of ["Certified Laboratories GmbH", "Stetson Ltd", "ООО Ромашка", "Müller & Söhne KG", "S. E. A. Ltd", "Яндекс", "株式会社アクメ"]) expect([n, legal(n)]).toEqual([n, "ok"]);
  // Stet names itself on its own domain.
  const ours = reseal(bot, { agent: { ...bot.cert.agent, id: "agent:vantar.xyz/stet-helper", name: "Stet helper" }, operator: { ...bot.cert.operator, domain: "vantar.xyz", legal_name: "Vantar Group LLC" } });
  expect(P.textProblems(ours)).toEqual([]);
  for (const f of ["model", "host"]) expect(why(raw(bot, reseal(bot, { agent: { ...bot.cert.agent, runtime: { [f]: "checked by Stet" } } })))).toContain(`agent.runtime.${f} must not say`);
});

test("a company name with a word like Certified stays, with a plain warning next to it", () => {
  const page = (n: string) => P.agentPage({ certificate: reseal(bot, { operator: { ...bot.cert.operator, legal_name: n } }), answers: [], show: [] }, W.ctx([bot.entry()]));
  for (const [n, w] of [["Certified Laboratories GmbH", "Certified"], ["\u0410udited Agents Ltd", "Audited"], ["Verified by nobody", "Verified"]]) {
    const a = page(n!);
    expect(a.details!.company.warning).toBe(`The word ${w} is a part of this name. It does not say that somebody checked the company`);
    expect(P.companyPage("acme.example", [a], [], W.ctx([bot.entry()])).names).toEqual([{ name: n!, by: "company", warning: a.details!.company.warning! }]);
  }
  expect(page("Acme GmbH").details!.company.warning).toBeUndefined();
});

test("an honest name that has the word Stet or Vantar, or looks like it, stays with a warning", () => {
  const legal = (n: string) => P.agentPage({ certificate: reseal(bot, { operator: { ...bot.cert.operator, legal_name: n } }), answers: [], show: [] }, W.ctx([bot.entry()])).details!.company.warning;
  const sent = (n: string) => why(raw(bot, reseal(bot, { operator: { ...bot.cert.operator, legal_name: n } })));
  for (const [n, w] of [["V\u00e4ntar AB", "Vantar"], ["Va\u0308ntar AB", "Vantar"], ["Stet Oy", "Stet"], ["Banco Stet", "Stet"], ["S.T.E.T. SpA", "Stet"], ["Vantar Shoes Inc", "Vantar"]]) {
    expect([n, sent(n!)]).toEqual([n, "ok"]);
    expect([n, legal(n!)]).toEqual([n, `This name says ${w}, or looks like it. The company is not Vantar Group LLC, which runs Stet`]);
  }
  // "V\u00e4ntar" is the Swedish word for "waits".
  const purpose = (t: string) => why(raw(bot, reseal(bot, { agent: { ...bot.cert.agent, purpose: t } })));
  for (const t of ["Agenten v\u00e4ntar p\u00e5 svar", "V\u00e4ntar p\u00e5 godk\u00e4nnande", "Stetson hats"]) expect([t, purpose(t)]).toEqual([t, "ok"]);
  for (const t of ["checked by Stet", "St\u0435t agrees", "V\u00e2ntar", "\u0405tet"]) expect([t, purpose(t)]).toEqual([t, expect.stringContaining("agent.purpose must not say")]);
  expect(why(raw(bot, reseal(bot, { agent: { ...bot.cert.agent, name: "Svar v\u00e4ntar" } })))).toBe("ok");
});

test("l, 1 and I count as i, and a hyphen inside a word does not hide it", () => {
  const name = (n: string) => why(raw(bot, reseal(bot, { agent: { ...bot.cert.agent, name: n } })));
  for (const n of ["Verlfied", "VerIfIed", "Ver1f1ed", "Certlfied agent", "Audlted", "Ver-ified", "Veri\u2011fied", "V-e-r-i-f-i-e-d", "Audi\u2013ted"]) expect([n, name(n)]).toEqual([n, expect.stringContaining("agent.name must not say")]);
  for (const n of ["Pre-order helper", "All-in-one", "Level-1 support", "Mail filer", "A1 leads"]) expect([n, name(n)]).toEqual([n, "ok"]);
  const page = P.agentPage({ certificate: reseal(bot, { operator: { ...bot.cert.operator, legal_name: "Ver-lfied Ltd" } }), answers: [], show: [] }, W.ctx([bot.entry()]));
  expect(page.details!.company.warning).toContain("The word Verified");
});

test("a time in a request is an ISO time in UTC, and nothing else that a computer can read as a time", async () => {
  const cert = (x: object) => why(raw(bot, reseal(bot, x)));
  const bad = ["25 Dec 2026 (Audited by Stet)", "December 20, 2026 10:00:00", "2026-12-20T10:00:00+14:00", "2026-12-20", "+002026-12-20T00:00:00Z", "2026-12-20T10:00:00Z\n", "Sun, 20 Dec 2026 10:00:00 GMT", "2026-02-30T10:00:00Z", "2026-12-20T24:00:00Z", "2026-12-20T10:00Z"];
  for (const t of bad) {
    expect([t, cert({ issued: t })]).toEqual([t, expect.stringContaining("certificate: issued must be an ISO time")]);
    const m = { ...bot.cert.mandate, signature: { signed_at: t, key: bot.cert.agent.receipt_key, sig: "x" } };
    expect([t, cert({ mandate: m })]).toEqual([t, expect.stringContaining("certificate: mandate.signature.signed_at must be an ISO time in UTC")]);
    const link = { v: 1, type: "stet-page-share", for: "x", agent: bot.id, until: at(1).slice(0, 10), made: at(0), certificate: bot.cert, disclosures: [], answers: [] };
    expect(P.sharedProblems(link)).toEqual([]);
    expect([t, P.sharedProblems({ ...link, made: t }).join()]).toEqual([t, expect.stringContaining("made must be")]);
    expect([t, P.sharedProblems({ ...link, certificate: reseal(bot, { issued: t }) }).join()]).toEqual([t, expect.stringContaining("issued must be an ISO time")]);
  }
  for (const t of [at(-1), at(-1).slice(0, 19) + "Z", at(-1).slice(0, 19) + ".123456Z"]) expect([t, cert({ issued: t })]).toEqual([t, "ok"]);
  // `stet agent verify` reads a certificate as before: this rule is only for pages.
  const { certShapeProblems } = await import("../src/agentcert");
  expect(certShapeProblems(reseal(bot, { issued: "2026-12-20T10:00:00+02:00" }))).toEqual([]);
});
