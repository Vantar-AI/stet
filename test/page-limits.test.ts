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
  for (const n of ["Acme GmbH, checked by Stet", "St\u0435t Ltd", "Acme GmbH (Vantar Group LLC)", "V\u0430ntar"]) expect([n, legal(n)]).toEqual([n, expect.stringContaining("operator.legal_name must not say Stet or Vantar")]);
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
