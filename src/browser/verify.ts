// Web verifier entry (vantar.xyz/stet/verify). Same checks as `stet agent verify`: it calls the CLI's
// verifyDocument / verifyTarget with the pinned roots and the public registry. The certificate is not sent
// anywhere. The page reads the public registry; for a certificate whose signature and issuer hold, it also
// reads the operator domain's list and Web Bot Auth keys, like the CLI (a forged one makes no such fetch).
import "./prelude";
import { verifyDocument, verifyTarget, type AgentVerifyReport } from "../agentverify";
import { AGENT_ID_RE } from "../agentcert";
import { SERIAL_RE } from "../issuer";
import { answerSheet, ANSWER_LABEL, SOURCE_LABEL, type AnswerSheet, type Finding, type Text } from "../answers";
import { checkAnswers, MAX_ANSWER_DOCS } from "../answersdoc";
import { applyRule, RULES, type RuleResult } from "../buyrule";
import { summary } from "../paper";
import { today } from "../spec";
import { hasKeyTwice, parseStrictJson } from "../strict-json";
import { DEFAULT_REGISTRY, PINNED_ROOTS } from "../trust";

export const STET_VERSION = "__STET_VERSION__";

const opts = () => ({ registry: DEFAULT_REGISTRY, roots: { roots: [...PINNED_ROOTS], source: "pinned" as const }, noFiles: true });

/** Check pasted JSON: a certificate, a registry record { certificate }, or a presentation. */
export async function verifyText(text: string): Promise<AgentVerifyReport> {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new Error("this is not JSON: paste the certificate file as it is");
  }
  if (hasKeyTwice(text, doc)) throw new Error("this file has a key twice: readers can see different values in it, so it is not accepted");
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw new Error("this is not a certificate: expected a JSON object");
  return verifyDocument(doc, opts());
}

/** Look up a serial (sac_YYYY_NNNNNN) or an agent id (agent:<domain>/<name>) in the public registry. */
export async function verifyLookup(input: string): Promise<AgentVerifyReport> {
  const t = input.trim();
  if (!SERIAL_RE.test(t) && !AGENT_ID_RE.test(t)) throw new Error("enter a serial (sac_2026_000001) or an agent id (agent:example.com/name)");
  return verifyTarget(t, opts());
}

export interface WebAnswers {
  sheet: AnswerSheet;
  rule?: RuleResult;
  summary: { en: string[]; de: string[] };
  labels: { answer: typeof ANSWER_LABEL; source: typeof SOURCE_LABEL };
}

/**
 * The 16 questions for a report of verifyText or verifyLookup (since 0.26), with the example rule of that name.
 * `signed`: signed answers that the reader pasted, one or a list. Nothing is fetched here, so the answers of another
 * company (org:<domain>) do not count on the page: its keys were not read, and the note says so. The CLI reads them.
 */
export function answers(report: AgentVerifyReport, o: { rule?: string; signed?: string } = {}): WebAnswers {
  const cert = report.results[0];
  const notes: Text[] = [];
  const signed: { id: string; finding: Finding }[] = [];
  if (o.signed?.trim()) {
    let doc: unknown;
    try {
      doc = parseStrictJson(o.signed);
    } catch {
      throw new Error("the signed answers are not JSON: paste the file as it is");
    }
    const docs = Array.isArray(doc) ? doc : [doc];
    if (docs.length > MAX_ANSWER_DOCS) throw new Error(`at most ${MAX_ANSWER_DOCS} files with signed answers`);
    for (const d of cert ? docs : []) {
      const r = checkAnswers(d, { cert: cert!, on: today() });
      if (r.problem) notes.push({ en: `signed answers do not count: ${r.problem}`, de: `unterschriebene Antworten zählen nicht: ${r.problem}` });
      signed.push(...r.findings);
    }
  }
  const sheet = answerSheet({ on: today(), cert, signed, notes });
  if (o.rule !== undefined && !Object.hasOwn(RULES, o.rule)) throw new Error(`no rule "${o.rule}"`);
  const rule = o.rule === undefined ? undefined : applyRule(sheet, RULES[o.rule]!);
  return { sheet, ...(rule ? { rule } : {}), summary: { en: summary(sheet, "en", rule), de: summary(sheet, "de", rule) }, labels: { answer: ANSWER_LABEL, source: SOURCE_LABEL } };
}

// The page loads this file with <script type="module" integrity=...> and calls window.StetVerify.
// Not writable, not configurable: if something on the page already took the name, this throws and the page
// shows "the checker did not start" instead of calling a stand-in (review S-005).
Object.defineProperty(globalThis, "StetVerify", { value: Object.freeze({ STET_VERSION, verifyText, verifyLookup, answers, RULE_NAMES: Object.freeze(Object.keys(RULES)) }), writable: false, configurable: false, enumerable: false });
