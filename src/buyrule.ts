// The rule of a buyer: which answers they need, and from whom (ANSWERS.md, Rules). The buyer decides, not Stet.
// It fails closed: an unknown question, field or source is an error, and one "no" of any source fails the point.
import type { AnswerSheet, Source, Text } from "./answers";
import { SOURCE_LABEL, SOURCES } from "./answers";
import { DOMAIN_RE } from "./answersdoc";
import { QUESTION_IDS, questionById } from "./questions";

export interface RuleItem {
  id: string;
  accept: Source[]; // whose word is enough
  max_age_days?: number;
}
export interface BuyerRule {
  v: 1;
  type: "stet-rule";
  name: string;
  need: RuleItem[];
  auditors?: string[]; // domains whose signed answers count as "independent" for this buyer
}
export interface RuleResult {
  rule: string;
  fits: boolean;
  met: string[];
  missing: { id: string; no: number; question: Text; why: Text }[];
}

const CHECKED: Source[] = ["records", "stet", "independent"];
const ANY: Source[] = ["company", ...CHECKED];

/** Examples to start from. Each one is short on purpose: a rule that nobody can pass helps nobody. */
export const RULES: Record<string, BuyerRule> = {
  payments: {
    v: 1, type: "stet-rule", name: "payments",
    need: [
      { id: "company_known", accept: CHECKED }, { id: "person_responsible", accept: CHECKED }, { id: "mandate_signed", accept: CHECKED },
      { id: "amounts_limited", accept: CHECKED }, { id: "person_approves", accept: CHECKED }, { id: "approver_separate", accept: ANY },
      { id: "stop_tested", accept: CHECKED, max_age_days: 90 },
    ],
  },
  accounting: {
    v: 1, type: "stet-rule", name: "accounting",
    need: [
      { id: "person_responsible", accept: CHECKED }, { id: "mandate_signed", accept: CHECKED }, { id: "amounts_limited", accept: CHECKED }, { id: "person_approves", accept: CHECKED },
      { id: "approver_separate", accept: ANY }, { id: "inside_limits", accept: CHECKED }, { id: "log_unchanged", accept: CHECKED }, { id: "log_complete", accept: CHECKED },
      { id: "stop_tested", accept: CHECKED, max_age_days: 90 }, { id: "changes_approved", accept: ANY }, { id: "people_review", accept: ANY },
    ],
  },
  "customer-service": {
    v: 1, type: "stet-rule", name: "customer-service",
    need: [
      { id: "company_known", accept: CHECKED }, { id: "person_responsible", accept: CHECKED }, { id: "mandate_signed", accept: CHECKED },
      { id: "build_named", accept: ANY }, { id: "tested_before_use", accept: ANY }, { id: "people_review", accept: ANY },
    ],
  },
};

export function ruleProblems(v: unknown): string[] {
  if (!v || typeof v !== "object" || Array.isArray(v)) return ["not a JSON object"];
  const x = v as Record<string, unknown>;
  const p = Object.keys(x).filter((k) => !["v", "type", "name", "need", "auditors"].includes(k)).map((k) => `unknown field ${k}`);
  if (x.v !== 1 || x.type !== "stet-rule") p.push('needs "v": 1 and "type": "stet-rule"');
  if (typeof x.name !== "string" || !/^[\w .-]{1,80}$/.test(x.name)) p.push("name must be 1 to 80 letters, digits, spaces, dots or dashes");
  if (!Array.isArray(x.need) || !x.need.length) p.push("need must be a list with at least one question");
  else {
    x.need.forEach((n, i) => {
      if (!n || typeof n !== "object" || Array.isArray(n)) return void p.push(`need[${i}] must be an object`);
      for (const k of Object.keys(n)) if (!["id", "accept", "max_age_days"].includes(k)) p.push(`unknown field need[${i}].${k}`);
      if (!QUESTION_IDS.includes(n.id)) p.push(`need[${i}].id: no question ${JSON.stringify(n.id)}`);
      if (!Array.isArray(n.accept) || !n.accept.length || !n.accept.every((s: unknown) => SOURCES.includes(s as Source))) p.push(`need[${i}].accept must be a list of ${SOURCES.join(", ")}`);
      if (n.max_age_days !== undefined && !(Number.isInteger(n.max_age_days) && n.max_age_days >= 1 && n.max_age_days <= 366)) p.push(`need[${i}].max_age_days must be 1 to 366`);
    });
    const ids = x.need.map((n) => n?.id);
    if (new Set(ids).size !== ids.length) p.push("need names a question twice");
  }
  if (x.auditors !== undefined && (!Array.isArray(x.auditors) || !x.auditors.every((d) => typeof d === "string" && DOMAIN_RE.test(d)))) p.push("auditors must be a list of domains in lower case");
  return p;
}

export function applyRule(sheet: AnswerSheet, rule: BuyerRule): RuleResult {
  const p = ruleProblems(rule);
  if (p.length) throw new Error(`the rule is not valid: ${p.join("; ")}`);
  const res: RuleResult = { rule: rule.name, fits: false, met: [], missing: [] };
  for (const n of rule.need) {
    const row = sheet.rows.find((r) => r.id === n.id)!;
    const q = questionById(n.id)!;
    const miss = (why: Text) => res.missing.push({ id: n.id, no: q.no, question: row.question, why });
    const bad = row.findings.find((f) => f.answer === "no");
    if (bad) {
      miss(bad.why);
      continue;
    }
    const good = row.findings.filter((f) => f.answer === "yes" || f.answer === "does_not_apply");
    const accepted = good.filter((f) => f.source !== undefined && n.accept.includes(f.source));
    const fresh = accepted.filter((f) => n.max_age_days === undefined || (f.on !== undefined && f.on <= sheet.on && (Date.parse(sheet.on) - Date.parse(f.on)) / 86_400_000 <= n.max_age_days));
    if (fresh.length) res.met.push(n.id);
    else if (accepted.length) miss({ en: `the answer is older than ${n.max_age_days} days, or has no date`, de: `die Antwort ist älter als ${n.max_age_days} Tage oder hat kein Datum` });
    else if (good.length) {
      const by = [...new Set(good.map((f) => f.source!))];
      miss({ en: `only ${by.map((s) => SOURCE_LABEL[s].en).join(", ")}. This rule needs: ${n.accept.map((s) => SOURCE_LABEL[s].en).join(", or ")}`, de: `nur: ${by.map((s) => SOURCE_LABEL[s].de).join(", ")}. Diese Regel verlangt: ${n.accept.map((s) => SOURCE_LABEL[s].de).join(" oder ")}` });
    } else miss(row.findings[0]!.why);
  }
  res.fits = res.missing.length === 0;
  return res;
}
