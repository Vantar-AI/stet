// Finds what the answer sheet needs, from files and the network (answers.ts itself reads nothing).
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { certCheckFacts, certSha, requestPath, selfDeclare, type AgentRequest, type CertCheck } from "./agentcert";
import { applyStrict, verifyDocument, type AgentVerifyOptions } from "./agentverify";
import { checkHead, readHead } from "./anchor";
import { sha } from "./keys";
import { answerSheet, logIsOf, ruleNeeds, type AnswerInput, type AnswerSheet, type Finding, type Text } from "./answers";
import { checkAnswers, MAX_ANSWER_DOCS, MAX_NOTE, type SignedAnswer } from "./answersdoc";
import { buildAuditReport, type AuditReport } from "./audit";
import { applyRule, RULES, ruleProblems, type BuyerRule, type RuleResult } from "./buyrule";
import { stetDir } from "./config";
import { evidenceDir, keysDocProblems, keysUrl, loadKeysFiles, operatorControlled, type EvidenceKeys } from "./evidence";
import { evidenceFacts } from "./frameworkmap";
import type { LedgerResult } from "./ledger";
import { readText } from "./net";
import { gatewayPemOfFolder, publicKeyPemOfFolder } from "./folderkeys";
import { readReceiptLines, type Receipt } from "./receipts";
import { addDays, today } from "./spec";
import { parseSigned } from "./strict-json";
import { DEFAULT_REGISTRY } from "./trust";

/** A rule by name, or from a file. An error in it is an error, never "fits". */
export function loadRule(v: string): BuyerRule {
  if (Object.hasOwn(RULES, v)) return RULES[v]!;
  if (!existsSync(v)) throw new Error(`no rule "${v}": use ${Object.keys(RULES).join(", ")}, or the name of a file`);
  const doc = parseSigned(readFileSync(v, "utf8"));
  const p = ruleProblems(doc);
  if (p.length) throw new Error(`${v}: ${p.join("; ")}`);
  return doc as unknown as BuyerRule;
}

export interface SignedOptions {
  files?: string[]; // answers files that the reader has
  keysFiles?: string[]; // stet-evidence-keys.json of auditors, for offline use
  auditors?: string[];
  offline?: boolean;
  on: string;
  answersUrl?: (domain: string) => string; // tests
  keysAt?: (domain: string) => string; // tests
}
export const answersAt = (domain: string) => `https://${domain}/.well-known/stet-answers.json`;

/** Signed answers: the files of the reader, and what the domain of the company publishes. */
export async function signedAnswers(cert: CertCheck | undefined, o: SignedOptions): Promise<{ signed: { id: string; finding: Finding }[]; notes: Text[] }> {
  const notes: Text[] = [];
  const note = (en: string, de: string) => notes.push({ en, de });
  const f = cert && certCheckFacts(cert);
  if (!cert || !f) return { signed: [], notes: o.files?.length ? [{ en: "the signed answers were not read: there is no certificate", de: "die unterschriebenen Antworten wurden nicht gelesen: es gibt kein Zertifikat" }] : [] };
  const docs: { from: string; doc: unknown }[] = [];
  const add = (from: string, doc: unknown) => {
    for (const d of Array.isArray(doc) ? doc : [doc]) docs.push({ from, doc: d });
  };
  for (const p of o.files ?? []) add(p, parseSigned(readFileSync(p, "utf8")));
  const domain = f.cert.operator.domain;
  // Anyone can write a self-declared certificate: its addresses are not asked (the same rule as for evidence).
  if (!o.offline && !f.self_declared && cert.valid) {
    try {
      const text = await readText((o.answersUrl ?? answersAt)(domain), { publicOnly: !o.answersUrl, max: 512 * 1024, timeoutMs: 10_000, headers: { accept: "application/json" } });
      if (text !== undefined) add(domain, parseSigned(text));
    } catch (e) {
      note(`the answers that ${domain} publishes were not read: ${(e as Error).message}`, `die Antworten auf ${domain} wurden nicht gelesen: ${(e as Error).message}`);
    }
  }
  if (docs.length > MAX_ANSWER_DOCS) throw new Error(`at most ${MAX_ANSWER_DOCS} files with signed answers`);
  const keys: Map<string, EvidenceKeys> = o.keysFiles?.length ? loadKeysFiles(o.keysFiles) : new Map();
  const keysErrors = new Map<string, string>();
  const domains = new Set(docs.map((d) => (d.doc as { signer?: unknown } | null)?.signer).filter((s): s is string => typeof s === "string" && /^org:[a-z0-9.-]{4,253}$/.test(s)).map((s) => s.slice(4)));
  await Promise.all(
    [...domains].filter((d) => !keys.has(d) && !operatorControlled(d, domain)).map(async (d) => {
      // The file of the company names this domain. Only a domain that the reader named is asked: else the company
      // would choose the addresses that a buyer's machine calls.
      if (!o.auditors?.includes(d)) return void keysErrors.set(d, `you did not name this company. If you trust it: --auditors ${d}`);
      if (o.offline) return void keysErrors.set(d, "offline");
      try {
        const text = await readText((o.keysAt ?? keysUrl)(d), { publicOnly: !o.keysAt, max: 256 * 1024, timeoutMs: 10_000, headers: { accept: "application/json" } });
        const doc = text === undefined ? undefined : parseSigned(text);
        if (doc === undefined || keysDocProblems(doc).length) throw new Error("no valid keys document");
        keys.set(d, doc as EvidenceKeys);
      } catch (e) {
        keysErrors.set(d, (e as Error).message);
      }
    }),
  );
  const signed: { id: string; finding: Finding }[] = [];
  for (const d of docs) {
    const r = checkAnswers(d.doc, { cert, on: o.on, keys, keysErrors, auditors: o.auditors });
    if (r.problem) note(`signed answers from ${d.from} do not count: ${r.problem}`, `unterschriebene Antworten aus ${d.from} zählen nicht: ${r.problem}`);
    signed.push(...r.findings);
  }
  return { signed, notes };
}

/** The audit report of a log, with the facts that the answers need. */
export function logInput(report: AuditReport, lines: string[], cert: CertCheck | undefined): NonNullable<AnswerInput["log"]> {
  const parsed = lines.flatMap((line) => {
    try {
      const r = JSON.parse(line) as Receipt;
      return r && typeof r === "object" && !Array.isArray(r) ? [{ line, r }] : [];
    } catch {
      return [];
    }
  });
  const inPeriod = parsed.filter((p) => typeof p.r.ts === "string" && p.r.ts.slice(0, 10) >= report.period.from && p.r.ts.slice(0, 10) <= report.period.to);
  const facts = evidenceFacts({ report, totalLines: lines.length, all: parsed, period: inPeriod, cert, stopFile: false });
  return { report, cert, facts, tie: tieTo(cert, report, lines, facts.log_verified) };
}

/**
 * Is this the log of this certificate? Every line must name its agent and carry a signature of its keys. In the period
 * also its mandate. Before and after it another mandate is normal: a company that renews keeps its log and its keys.
 */
function tieTo(cert: CertCheck | undefined, report: AuditReport, lines: string[], verified: boolean): NonNullable<AnswerInput["log"]>["tie"] {
  const f = cert && certCheckFacts(cert);
  const [inside, outside] = [new Set<string>(), new Set<string>()];
  let why = !f?.receipts_given || !lines.length ? "there is no certificate or no log" : !verified ? "a signature or the chain in the log fails" : undefined;
  lines.forEach((line, i) => {
    let r: Partial<Receipt> | null = null;
    try {
      r = JSON.parse(line) as Receipt;
    } catch {}
    const day = typeof r?.ts === "string" ? r.ts.slice(0, 10) : "";
    const out = /^\d{4}-\d{2}-\d{2}$/.test(day) && (day < report.period.from || day > report.period.to);
    if (typeof r?.id === "string") (out ? outside : inside).add(r.id);
    if (why || !f) return;
    if (r?.agent !== f.cert.agent.id) why = `line ${i + 1} of the log names another agent`;
    else if (!f.accepted.has(sha(line))) why = `line ${i + 1} of the log is not signed with a key of the certificate`;
    else if (!out && r.mandate_sha256 !== undefined && r.mandate_sha256 !== f.mandate_sha256) why = `line ${i + 1} of the log, in the period, was made under another mandate: make one report for the days of each certificate`;
  });
  inside.forEach((id) => outside.delete(id));
  const gateway_acts = why ? 0 : report.acts.filter((x) => x.signed_by !== "none" && !x.drill && f!.accepted.get(x.line_sha256) === "gateway").length;
  return { ok: !why, ...(why ? { why } : {}), gateway_acts, outside_ids: outside };
}

/** What `--answers-draft` writes: it names its certificate, so nobody signs it for another one by mistake. */
export interface RecordsDraft {
  agent: string;
  cert_sha256: string;
  answers: SignedAnswer[];
}
/** The answers that were calculated from the log, for the person who calculated them to sign. */
export function draftFromRecords(sheet: AnswerSheet, report: AuditReport, cert: CertCheck | undefined, log: AnswerInput["log"]): RecordsDraft {
  if (!cert || !logIsOf(cert, log)) throw new Error(`the log does not belong to this certificate as a whole: ${log?.tie.why ?? "it was checked with another certificate"}. There is nothing to sign about this agent`);
  const c = certCheckFacts(cert)!.cert;
  const head = report.log.head?.last_sha256;
  const answers = sheet.rows.flatMap((row) => {
    const f = row.findings.find((x) => x.source === "records" && (x.answer === "yes" || x.answer === "no"));
    // One "no" of any other source stays a "no" of that source: this is only what the log shows.
    if (!f) return [];
    const proof = [...(f.proof ?? []), ...(head ? [head] : [])];
    return [{ id: row.id, answer: f.answer as "yes" | "no", on: f.on ?? sheet.on, note: `${report.period.from} to ${report.period.to}: ${f.why.en}`.slice(0, MAX_NOTE), ...(proof.length ? { proof } : {}) }];
  });
  if (!answers.length) throw new Error("the log gives no answer to sign");
  return { agent: c.agent.id, cert_sha256: certSha(c), answers };
}
/** The file for `stet answers sign`: a list, or a draft that names its certificate. */
export function answersToSign(doc: unknown, cert: CertCheck): SignedAnswer[] {
  if (Array.isArray(doc)) return doc as SignedAnswer[];
  const d = doc as Partial<RecordsDraft> | null;
  if (!d || typeof d !== "object" || !Array.isArray(d.answers) || Object.keys(d).some((k) => !["agent", "cert_sha256", "answers"].includes(k))) throw new Error("the file must be a list of answers, or what --answers-draft wrote");
  const c = certCheckFacts(cert)!.cert;
  if (d.cert_sha256 !== certSha(c) || d.agent !== c.agent.id) throw new Error(`these answers were calculated for another certificate (${typeof d.agent === "string" ? d.agent : "no agent"}), not for this one of ${c.agent.id}`);
  return d.answers;
}

export interface SheetResult {
  sheet: AnswerSheet;
  rule?: RuleResult;
}
export async function makeSheet(i: { on: string; cert?: CertCheck; log?: AnswerInput["log"]; ledger?: LedgerResult; notes?: Text[]; rule?: BuyerRule; forOthers?: boolean; signed: Omit<SignedOptions, "on"> }): Promise<SheetResult> {
  const s = await signedAnswers(i.cert, { ...i.signed, on: i.on, auditors: [...(i.signed.auditors ?? []), ...(i.rule?.auditors ?? [])] });
  const sheet = answerSheet({ on: i.on, cert: i.cert, log: i.log, ledger: i.ledger, signed: s.signed, notes: [...(i.notes ?? []), ...s.notes] });
  if (!i.rule) return { sheet };
  return { sheet, rule: i.forOthers ? asOthersSee(sheet, answerSheet({ on: i.on, cert: i.cert, signed: s.signed }), i.rule) : applyRule(sheet, i.rule) };
}

/** `stet ready`: a buyer has no log, so what only the own log shows does not meet a rule. A "no" in the own log still counts. */
function asOthersSee(own: AnswerSheet, others: AnswerSheet, rule: BuyerRule): RuleResult {
  const r = applyRule(others, rule);
  const mine = (id: string) => own.rows.find((x) => x.id === id)!;
  const bad = r.met.map(mine).filter((x) => x.answer === "no");
  const missing = [
    ...r.missing.map((m) => (mine(m.id).findings.some((f) => f.source === "records" && f.answer === "yes") && others.rows.find((x) => x.id === m.id)!.answer !== "no" ? { ...m, why: ONLY_LOG } : m)),
    ...bad.map((x) => ({ id: x.id, no: x.no, question: x.question, why: x.findings.find((f) => f.answer === "no")!.why })),
  ].sort((a, b) => a.no - b.no);
  return { ...r, fits: missing.length === 0, met: r.met.filter((id) => !bad.some((x) => x.id === id)), missing };
}
const ONLY_LOG: Text = { en: "your log shows it, but others do not see your log: Stet or an auditor calculates it and signs", de: "Ihr Protokoll zeigt es, aber andere sehen Ihr Protokoll nicht: Stet oder ein Prüfer rechnet es nach und unterschreibt" };

export interface ReadyResult extends SheetResult {
  certificate: "stet" | "self_declared" | "draft" | "none";
  order: { ready: boolean; missing: Text[] }; // can the company order the level Verified now
}

/** `stet ready`: the folder of a company, before or after it has a certificate. Writes nothing. */
export async function ready(root: string, o: { rule?: BuyerRule; offline?: boolean; registry?: string; signed: Omit<SignedOptions, "on"> }): Promise<ReadyResult> {
  const on = today();
  const agent = (f: string) => join(stetDir(root), "agent", f);
  const notes: Text[] = [];
  const reqFile = requestPath(root);
  const req = existsSync(reqFile) ? (JSON.parse(readFileSync(reqFile, "utf8")) as AgentRequest) : undefined;
  const mandate = existsSync(agent("mandate.json")) ? agent("mandate.json") : undefined;
  const vo = { registry: o.registry ?? process.env.STET_REGISTRY ?? (o.offline ? undefined : DEFAULT_REGISTRY), offline: o.offline, on, evidenceDir: existsSync(evidenceDir(stetDir(root))) ? evidenceDir(stetDir(root)) : undefined } satisfies AgentVerifyOptions;
  let doc: object | undefined;
  let certificate: ReadyResult["certificate"] = "none";
  const saved = ["certificate.json", "self-declared.json"].map(agent).find((f) => existsSync(f));
  if (saved) {
    doc = JSON.parse(readFileSync(saved, "utf8")) as object;
    certificate = saved.endsWith("self-declared.json") ? "self_declared" : "stet";
  } else if (req) {
    // Not saved: only to answer as a certificate from this request would.
    doc = selfDeclare(root, req, mandate ? { mandate: readFileSync(mandate) } : {});
    certificate = "draft";
  } else notes.push({ en: "no request and no certificate yet: run stet agent init", de: "noch keine Anfrage und kein Zertifikat: stet agent init ausführen" });

  const { problem, lines } = readLog(root);
  let cert: CertCheck | undefined;
  let withLog: CertCheck | undefined;
  if (doc) {
    const one = async (x: Partial<AgentVerifyOptions>) => (await verifyDocument(doc!, { ...vo, ...x })).results[0];
    // A Stet certificate offline has no fresh list: it does not count, and the note says why.
    cert = await one({});
    if (cert && o.rule) applyStrict({ target: root, valid: cert.valid, results: [cert] }, ruleNeeds);
    if (lines.length) withLog = await withLines(lines, (receiptsFile) => one({ receiptsFile }));
  }
  let log: AnswerInput["log"];
  if (lines.length) {
    const start = cert?.not_before && cert.not_before > addDays(on, -89) && cert.not_before <= on ? cert.not_before : addDays(on, -89);
    const h = readHead(root);
    const from = certificate === "draft" ? addDays(on, -89) : start;
    const report = buildAuditReport({ lines, publicPem: publicKeyPemOfFolder(root), gatewayPem: gatewayPemOfFolder(root), from, to: on, source: root, folderHead: h ? { count: h.count, last_sha256: h.last_sha256 } : undefined, folderProblem: problem, cert: withLog });
    log = logInput(report, lines, withLog);
  }
  const missing: Text[] = [];
  const need = (ok: boolean, en: string, de: string) => ok || missing.push({ en, de });
  need(!!req, "the request: stet agent init", "die Anfrage: stet agent init");
  if (req) {
    need(!!req.operator?.responsible_person, "the responsible person: stet agent init … --responsible person:<email>", "die verantwortliche Person: stet agent init … --responsible person:<email>");
    need(!!mandate, "the copy of the mandate: run stet agent init again", "die Kopie des Mandats: stet agent init wiederholen");
    need(!!req.mandate?.signature, "the signature of the mandate: stet mandate sign, then stet agent init again", "die Unterschrift unter dem Mandat: stet mandate sign, dann stet agent init wiederholen");
  }
  need(!lines.length || !!log?.facts.log_verified, "a receipt log without problems: stet receipts verify", "ein Protokoll ohne Fehler: stet receipts verify");
  const s = await makeSheet({ on, cert, log, notes, rule: o.rule, forOthers: true, signed: { ...o.signed, offline: o.offline } });
  return { ...s, certificate, order: { ready: missing.length === 0, missing } };
}

function readLog(root: string) {
  let lines: string[] = [];
  if (!existsSync(join(stetDir(root), "keys", "public.pem"))) throw new Error(`no receipt key in ${stetDir(root)}: run in a Stet folder (stet init)`);
  const problem = checkHead(root, () => (lines = readReceiptLines(root))).problem;
  return { lines, problem };
}

/** stet agent verify reads receipts from a file: give it exactly these lines. */
export async function withLines<T>(lines: string[], run: (file: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "stet-answers-"));
  try {
    const file = join(dir, "receipts.jsonl");
    writeFileSync(file, lines.map((l) => `${l}\n`).join(""));
    return await run(file);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
