// A trust page never says more than `stet agent verify --strict` with the same files (PAGES.md, "The state").
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterAll, beforeAll, expect, setSystemTime, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pageWorld, TESTER, type PageAgent, type PageWorld } from "./helpers/page-world";
import { at, day, keyPair } from "./helpers/registry-world";
import { applyStrict, verifyDocument } from "../src/agentverify";
import { addKey, statementUrl } from "../src/evidence";
import { signRevocations } from "../src/issuer";
import * as P from "../src/page";

let tmp: string, W: PageWorld, pay: PageAgent, desk: PageAgent, web: PageAgent, bot: PageAgent;
let web_: { files: Map<string, unknown>; server: ReturnType<typeof Bun.serve> };
beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-strict-"));
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, "local");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS"]) delete process.env[k];
  W = pageWorld(tmp);
  pay = W.agent("acme.example", "pay", { level: "audited", money: true });
  desk = W.agent("acme.example", "desk", { level: "verified" });
  web = W.agent("acme.example", "web", { level: "verified", wba: true });
  bot = W.agent("acme.example", "bot", { hide: ["operator.responsible_person"] });
  const files = new Map<string, unknown>();
  web_ = { files, server: Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: (r) => (files.has(new URL(r.url).pathname.slice(1)) ? Response.json(files.get(new URL(r.url).pathname.slice(1))) : new Response("no", { status: 404 })) }) };
});
afterAll(() => {
  void web_.server.stop(true);
  rmSync(tmp, { recursive: true, force: true });
});
const LIST = "acme.example/.well-known/stet-agent.json";
const KEYS = `${TESTER}/.well-known/stet-evidence-keys.json`;
const DIR = "acme.example/.well-known/http-message-signatures-directory";
const entries = () => [pay, desk, web, bot].map((a) => a.entry());

/** The same web for both: what a page server would have read, and what `stet agent verify` reads. */
async function both(a: PageAgent, change: (f: Map<string, unknown>, docs: P.RegistryDocs) => P.RegistryDocs | void = () => {}) {
  const f = web_.files;
  f.clear();
  const sts = new Map((pay.cert.evidence ?? []).map((e) => [e.sha256, new URL(statementUrl("acme.example", e.sha256)).pathname.slice(1)]));
  for (const [sha, path] of sts) f.set(`acme.example/${path}`, W.statements[sha]);
  f.set(LIST, W.listFile("acme.example", entries()));
  f.set(KEYS, W.testerKeys);
  f.set(DIR, web.wbaDirectory());
  let registry: P.RegistryDocs | undefined = JSON.parse(JSON.stringify(W.docs())) as P.RegistryDocs;
  registry = change(f, registry) ?? registry;
  f.set("reg/v1/issuer.json", registry.issuer);
  f.set("reg/v1/revoked.json", registry.revoked);
  const at0 = `http://127.0.0.1:${web_.server.port}`;
  const report = applyStrict(
    await verifyDocument(a.cert, {
      readFile: (p: string) => (p === "log" ? registry!.log.join("\n") : JSON.stringify(p === "issuer" ? registry!.issuer : registry!.revoked)),
      issuerFile: "issuer", revokedFile: "revoked", logFile: "log",
      noFiles: true,
      roots: W.w.roots,
      wellKnown: (d) => `${at0}/${d}/.well-known/stet-agent.json`,
      evidenceUrl: (d, s) => `${at0}/${d}/${new URL(statementUrl(d, s)).pathname.slice(1)}`,
      evidenceKeysUrl: (d) => `${at0}/${d}/.well-known/stet-evidence-keys.json`,
      wbaDirectory: (d) => `${at0}/${d}/.well-known/http-message-signatures-directory`,
    }),
  );
  const now = new Date().toISOString();
  const list = f.get(LIST);
  const c: P.PageContext = { now, roots: W.w.roots.roots, registry, domain: { agents: list ? P.agentsOfDomain(list, "acme.example") : [], read: now }, statements: {}, keys: {}, wba: {} };
  const p = { certificate: a.cert, answers: [], show: [] };
  const need = P.outsideNeeds(p, c);
  for (const s of need.statements) if (f.has(`${s.domain}/${sts.get(s.sha256)}`)) c.statements![s.sha256] = f.get(`${s.domain}/${sts.get(s.sha256)}`);
  for (const d of need.keys) if (f.has(`${d}/.well-known/stet-evidence-keys.json`)) c.keys![d] = f.get(`${d}/.well-known/stet-evidence-keys.json`);
  if (need.wba && f.has(DIR)) c.wba![need.wba] = f.get(DIR);
  const r = report.results[0]!;
  return { page: P.agentPage(p, c), strict: a.cert.level === "self_declared" ? r.status === "self_declared" : r.valid, why: r.reasons, r };
}

const list = (hours: number, from = at(-2)) => (_f: unknown, d: P.RegistryDocs): P.RegistryDocs => ({ ...d, revoked: signRevocations(W.w.iss.priv as never, d.revoked.key_id, d.revoked.entries, from, hours, d.revoked.log_head) });
const cases: [string, () => PageAgent, Parameters<typeof both>[1], P.PageState][] = [
  ["audited, all there", () => pay, undefined, "current"],
  ["verified, all there", () => desk, undefined, "current"],
  ["verified with a Web Bot Auth key", () => web, undefined, "current"],
  ["self-declared", () => bot, undefined, "current"],
  ["the statement of the tester is not served", () => pay, (f) => void [...f.keys()].filter((k) => k.includes("stet-evidence/")).forEach((k) => f.delete(k)), "unknown"],
  ["the keys of the tester are not served", () => pay, (f) => void f.delete(KEYS), "unknown"],
  ["the tester has other keys now", () => pay, (f) => void f.set(KEYS, addKey(undefined, TESTER, keyPair().pem, day(300))), "invalid"],
  ["the file with the keys of the tester is broken", () => pay, (f) => void f.set(KEYS, { v: 1 }), "invalid"],
  ["the directory of request keys is not served", () => web, (f) => void f.delete(DIR), "unknown"],
  ["the directory names another key", () => web, (f) => void f.set(DIR, { keys: [] }), "invalid"],
  ["the revocation list is a few hours late", () => desk, list(28), "unknown"],
  ["the revocation list is days late", () => desk, list(1), "unknown"],
  ["the domain names no agent", () => desk, (f) => void f.set(LIST, W.listFile("acme.example", [])), "invalid"],
  ["the domain has no file", () => desk, (f) => void f.delete(LIST), "invalid"],
  ["a line of the log is missing", () => desk, (_f, d) => ({ ...d, log: d.log.slice(0, -1) }), "invalid"],
];
for (const [name, who, change, state] of cases)
  test(`page and strict check: ${name}`, async () => {
    const x = await both(who(), change);
    expect([x.page.state === "current" && !x.strict, x.strict, x.page.state], x.why.join()).toEqual([false, state === "current", expect.stringMatching(state === "invalid" ? /^(invalid|not_named|unknown)$/ : new RegExp(`^${state}$`))]);
    if (x.page.state !== "current") {
      expect(x.page.details?.company.by).not.toBe("stet");
      expect(x.page.details?.answers.some((a) => a.answer !== "not_checked") ?? false).toBe(false);
      expect(x.page.state_note).toBeTruthy();
    }
  });

test("one reading of the registry is judged once, and nobody can change it after that", () => {
  const docs = P.oneReading(JSON.parse(JSON.stringify(W.docs())) as P.RegistryDocs);
  const c = { ...W.ctx([desk.entry()]), registry: docs };
  const p = { certificate: desk.cert, answers: [], show: [] };
  expect(P.agentPage(p, c).state).toBe("current");
  const parse = JSON.parse;
  let lines = 0;
  JSON.parse = ((t: string, r?: never) => (docs.log.includes(t) && lines++, parse(t, r))) as typeof JSON.parse;
  try {
    for (let i = 0; i < 20; i++) expect(P.agentPage(p, c).state).toBe("current");
    expect(P.earlierLine(P.earlierOf(desk.cert, at(0), "withdrawn"), c).state).toBe("ended");
  } finally {
    JSON.parse = parse;
  }
  expect(lines).toBe(0);
  expect(() => docs.log.push("x")).toThrow();
  expect(() => (docs.revoked.entries as unknown[]).push({})).toThrow();
  // Other roots, or another list for the same log, are another question.
  expect(P.agentPage(p, { ...c, roots: [] }).state).toBe("invalid");
  expect(P.agentPage(p, { ...c, registry: { ...docs, log: docs.log.slice(0, 2) } }).state).not.toBe("current");
});

test("the verdict of a reading stays while the clock cannot change it: a line dated later than now is looked at again", () => {
  const count = (docs: P.RegistryDocs, minutes: number) => {
    const c = { ...W.ctx([desk.entry()]), registry: docs };
    const p = { certificate: desk.cert, answers: [], show: [] };
    P.agentPage(p, c);
    const parse = JSON.parse;
    let lines = 0;
    JSON.parse = ((t: string, r?: never) => (docs.log.includes(t) && lines++, parse(t, r))) as typeof JSON.parse;
    try {
      setSystemTime(new Date(Date.now() + minutes * 60_000));
      P.agentPage(p, c);
    } finally {
      JSON.parse = parse;
      setSystemTime();
    }
    return lines;
  };
  const d = W.docs();
  const copy = () => JSON.parse(JSON.stringify(d)) as P.RegistryDocs;
  expect(count(P.oneReading(copy()), 600)).toBe(0);
  const later = copy();
  const last = JSON.parse(later.log.at(-1)!) as Record<string, unknown>;
  later.log[later.log.length - 1] = JSON.stringify({ ...last, ts: at(1) }); // its time is part of the verdict
  expect(count(P.oneReading(later), 0.5)).toBe(0);
  expect(count(P.oneReading(later), 2)).toBeGreaterThan(0);
});

test("a private link: the revealed person is in the answer, and stet agent verify --questions says the same", async () => {
  const { makeSheet } = await import("../src/sheet");
  const doc = { v: 1, type: "stet-agent-presentation", certificate: bot.cert, disclosures: bot.disclosures() };
  const ask = async (d: unknown) => {
    const r = (await verifyDocument(d, { noFiles: true, offline: true, roots: W.w.roots })).results[0]!;
    return (await makeSheet({ on: day(0), cert: r, signed: { offline: true } })).sheet.rows.find((x) => x.id === "person_responsible")!;
  };
  expect(await ask(doc)).toMatchObject({ answer: "yes", findings: [{ why: { en: "the company names person:jane@acme.example" } }] });
  expect((await ask(bot.cert)).findings[0]!.why.en).toContain("hides 1 field");
  const shared = P.sharedPage({ v: 1, type: "stet-page-share", for: "x", agent: bot.id, until: day(1), made: at(0), certificate: bot.cert, disclosures: bot.disclosures(), answers: [] }, W.ctx(entries()));
  expect(shared.details!.answers.find((x) => x.id === "person_responsible")).toMatchObject({ answer: "yes", findings: [{ why: "the company names person:jane@acme.example" }] });
});
