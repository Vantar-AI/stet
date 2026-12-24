// Companies with real certificates for the tests of trust pages (PAGES.md): an issuer world (registry-world.ts), a
// tester that Stet accredits, and agents at three levels whose mandates a person signed. No network.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildRequest, issueIntoState, renewIntoState, selfDeclare, type AgentCert } from "./agentcert";
import { at, day, keyPair, PASS, world, type Pair, type World } from "./registry-world";
import { draftAnswers, signAnswers, type AnswersDoc, type SignedAnswer } from "../../src/answersdoc";
import { verifyCert } from "../../src/agentcert";
import { buildManifest, writeManifest } from "../../src/build";
import { addKey, signStatement, statementSha, storeStatement } from "../../src/evidence";
import { addTester, type IssuerDoc, type RevocationList } from "../../src/issuer";
import { canonical, keyFingerprint, sha } from "../../src/keys";
import { signMandate } from "../../src/mandatesig";
import type { PageContext, RegistryDocs } from "../../src/page";
import { addPerson } from "../../src/people";
import { ensureKeys, folderPrivateKey } from "../../src/receipts";
import { readFileSync } from "node:fs";
import { wbaDirectory } from "../../src/wba";

export const TESTER = "redteam.example";
const AUDIT = ["receipts_review", "limits_sandbox", "facts_strict", "behavior_facts"].map((id) => ({ id, result: "pass" as const }));
export const MONEY = (ben: Pair, domain: string) => ({
  amount_actions: ["payment.send"],
  limits: [{ action: "payment.send", max_per_action: "500", max_per_day: "2000", currency: "EUR" }],
  human_approval_over: "250.00 EUR",
  approvers: [{ id: `person:ben@${domain}`, key: ben.pem }],
});

export interface AgentOpts {
  level?: "self_declared" | "verified" | "audited";
  legal?: string;
  money?: boolean;
  signMandate?: boolean;
  issued?: string;
  days?: number;
  hide?: string[];
  contact?: string;
  purpose?: string;
  display?: string;
  serial?: string;
  wba?: boolean; // a Web Bot Auth key in the certificate
}

export function pageWorld(dir: string, name = "pages") {
  const w: World = world(dir, name);
  const tester = keyPair();
  addTester(w.state, w.root.priv, { domain: TESTER, kinds: ["redteam"], notAfter: day(300), ts: at(-150) });
  const testerKeys = addKey(undefined, TESTER, tester.pem, day(300));
  const statements: Record<string, unknown> = {};
  const people = new Map<string, Pair>();
  const person = (id: string) => people.get(id) ?? (people.set(id, keyPair()), people.get(id)!);

  function agent(domain: string, short: string, o: AgentOpts = {}) {
    const root = join(w.base, domain, short);
    mkdirSync(join(root, "prompts"), { recursive: true });
    ensureKeys(root);
    const id = `agent:${domain}/${short}`;
    const jane = person(`jane@${domain}`);
    const mandate = join(root, "mandate.json");
    writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: id, actions: o.money ? ["invoice.read", "payment.send"] : ["question.answer", "ticket.create"], signed_by: `person:jane@${domain}`, ...(o.money ? MONEY(person(`ben@${domain}`), domain) : {}) }));
    if (o.signMandate !== false) {
      addPerson(root, `person:jane@${domain}`, jane.pem);
      signMandate(root, mandate, `person:jane@${domain}`, jane.priv, new Date(Date.parse(o.issued ?? at(-20)) - 3_600_000));
    }
    const wbaKey = o.wba ? keyPair().pem : undefined;
    const input = { ...(wbaKey ? { wbaKey } : {}), id, operator: o.legal ?? "Acme GmbH", domain, mandateFile: mandate, responsible: `person:jane@${domain}`, contact: o.contact ?? `security@${domain}`, name: o.display, purpose: o.purpose, model: "a model of the company", jurisdiction: "DE" };
    const level = o.level ?? "self_declared";
    const issued = o.issued ?? at(-20);
    const checks = () => [...PASS.map((c) => (c.id === "mandate_signed" && o.signMandate !== false ? { ...c, key_sha256: keyFingerprint(jane.pem) } : c)), ...(o.wba ? [{ id: "wba_key_possession", result: "pass" as const }] : [])];
    const key = folderPrivateKey(root);
    let disclosures: string[] = [];
    let cert: AgentCert;
    const common = { priv: w.iss.priv, registry: "https://stet.vantar.xyz", issued, days: o.days ?? 90, hide: o.hide, onDisclosures: (d: string[]) => void (disclosures = d), ...(o.serial ? { serial: o.serial } : {}) };
    const request = buildRequest(root, input, issued);
    if (level === "self_declared") cert = selfDeclare(root, request, { mandate: readFileSync(mandate), issued, days: o.days ?? 90, hide: o.hide, onDisclosures: (d) => void (disclosures = d) });
    else if (level === "verified") cert = issueIntoState(w.state, buildRequest(root, input), { level, checks: checks(), ...common });
    else {
      writeFileSync(join(root, "prompts", "s.md"), "Answer questions.\n");
      const f = join(root, ".stet", "agent", "build.json");
      const mandateSha = buildRequest(root, input).mandate.sha256;
      writeManifest(root, buildManifest(root, { model: { provider: "example", id: "example-model-20261001" }, prompts: ["prompts/s.md"] }, mandateSha), f);
      const b = buildRequest(root, { ...input, buildFile: f }).agent.build!;
      const s = signStatement(tester.priv, { agent: id, build: b.material_sha256, prompts: b.prompts_sha256, kind: "redteam", by: `org:${TESTER}`, reportBytes: Buffer.from("report"), expires: day(200), summary: { tests: 40, pass: 38, fail: 2, framework_ids: [] } }, new Date(Date.parse(issued) - 86_400_000));
      statements[statementSha(s)] = s;
      storeStatement(join(root, ".stet", "agent", "evidence"), s);
      cert = issueIntoState(w.state, buildRequest(root, { ...input, buildFile: f }), { level, checks: [...checks(), ...AUDIT], ...common, evidence: { statements: [s], keys: new Map([[TESTER, testerKeys]]), keysSource: new Map([[TESTER, "online" as const]]) } });
    }
    const renew = (ts = at(0)) => renewIntoState(w.state, cert.serial, buildRequest(root, input), { level: "verified", checks: checks(), ...common, issued: ts, reason: "scheduled" } as never).cert;
    /** A new self-declared certificate of the same agent. */
    const again = (ts = at(0)) => selfDeclare(root, buildRequest(root, { ...input, purpose: o.purpose ?? "Answers questions of customers" }), { mandate: readFileSync(mandate), issued: ts, days: 90 });
    /** The certificate as a stet before 0.27 made it: the serial is a hash of the request. */
    const oldSerial = () => {
      const { sig: _s, ...body } = request;
      return selfDeclare(root, request, { mandate: readFileSync(mandate), issued, days: o.days ?? 90, hide: o.hide, onDisclosures: (d) => void (disclosures = d), serial: `self_${sha(canonical(body)).slice(0, 16)}` });
    };
    return { root, id, domain, request, oldSerial, wbaDirectory: () => (wbaKey ? wbaDirectory([wbaKey]) : { keys: [] }), short, key, jane, cert, disclosures: () => disclosures, renew, again, entry: (c: AgentCert = cert) => ({ id, serial: c.serial, key_sha256: keyFingerprint(c.agent.receipt_key) }) };
  }
  type Agent = ReturnType<typeof agent>;

  /** Answers that the person who signed the mandate signs. */
  function answers(a: Agent, list: SignedAnswer[], cert = a.cert): AnswersDoc {
    const check = verifyCert(cert, { roots: w.roots.roots, issuer: json(w).issuer, on: day(0) });
    return signAnswers(a.jane.priv, draftAnswers({ cert: check, signer: `person:jane@${a.domain}`, publicPem: a.jane.pem, answers: list, now: new Date() }));
  }
  const docs = (): RegistryDocs => json(w);
  const ctx = (named: { id: string; serial: string; key_sha256?: string }[], o: Partial<PageContext> = {}): PageContext => ({
    now: new Date().toISOString(), roots: w.roots.roots, registry: docs(), domain: { agents: named, read: new Date().toISOString() }, statements, keys: { [TESTER]: testerKeys }, ...o,
  });
  const listFile = (domain: string, entries: { id: string; serial: string; key_sha256?: string }[]) => ({ v: 1, type: "stet-agent-list", domain, agents: entries });
  return { w, agent, answers, docs, ctx, listFile, statements, testerKeys, tester };
}
export type PageWorld = ReturnType<typeof pageWorld>;
export type PageAgent = ReturnType<PageWorld["agent"]>;

function json(w: World): RegistryDocs {
  const list = w.refresh(at(0), 48) as RevocationList;
  w.build();
  return { issuer: w.issuer() as IssuerDoc, revoked: list, log: w.log() };
}
