// The questions that a buyer or an auditor asks about an agent (ANSWERS.md). Data only: src/answers.ts finds the
// answers. The list has a version and a hash, so a signed answer always names the exact list it answers.
import { canonical, sha } from "./keys";

export interface QuestionRef {
  name: string;
  id?: string;
  url: string;
}

export interface Question {
  no: number;
  id: string;
  text: { en: string; de: string };
  /** records: signed records can show it. person: a person or a document must. both: records show a part of it. */
  how: "records" | "person" | "both";
  /** The answer counts for this many days, when it is about something that must be repeated. */
  max_age_days?: number;
  refs: QuestionRef[];
}

const SEC: QuestionRef = { name: "SEC Chief Accountant, staff statement of 2026-12-03", url: "https://www.sec.gov/newsroom/speeches-statements/hohl-statement-responsible-use-of-super-intelligence-in-financial-reporting-the-guiding-principles-still-hold-120326" };
const PS861: QuestionRef = { name: "IDW PS 861 (read in a public summary)", url: "https://www.roedl.com/insights/pruefung-ki-systeme-idw-ps-861/" };
const PH9315: QuestionRef = { name: "IDW PH 9.315DE.3 (read in a public summary)", url: "https://www.fgs.de/news-and-insights/blog/detail/ki-in-der-abschlusspruefung-neue-idw-pruefungshinweise-schaffen-orientierung" };
const aiuc = (id: string, page: string): QuestionRef => ({ name: "AIUC-1", id, url: `https://standard.aiuc-1.com/${page}` });
const ISA500: QuestionRef = { name: "ISA 500, information produced by the entity", url: "https://www.iaasb.org/" };

export const QUESTIONS_VERSION = "1";

export const QUESTIONS: readonly Question[] = [
  { no: 1, id: "company_known", how: "records", refs: [PS861], text: { en: "Is the company known, and does it control the domain?", de: "Ist das Unternehmen bekannt, und gehört ihm die Domain?" } },
  { no: 2, id: "person_responsible", how: "records", refs: [SEC, PH9315, aiuc("E004", "accountability")], text: { en: "Is a named person responsible for the agent?", de: "Ist eine benannte Person für den Agenten verantwortlich?" } },
  { no: 3, id: "mandate_signed", how: "records", refs: [SEC, aiuc("B006", "security")], text: { en: "Is there a signed list of what the agent may do?", de: "Gibt es eine unterschriebene Liste der erlaubten Handlungen?" } },
  { no: 4, id: "amounts_limited", how: "records", refs: [aiuc("B006", "security")], text: { en: "Are amounts limited per action and per day?", de: "Sind Beträge je Handlung und je Tag begrenzt?" } },
  { no: 5, id: "person_approves", how: "records", refs: [SEC, aiuc("D003", "reliability")], text: { en: "Must a person approve risky actions?", de: "Muss ein Mensch riskante Handlungen freigeben?" } },
  { no: 6, id: "approver_separate", how: "both", refs: [aiuc("A003", "data-and-privacy")], text: { en: "Is the approver another person than the one who signed the mandate, and is the approver's key out of the agent's reach?", de: "Ist die freigebende Person eine andere als die, die das Mandat unterschrieben hat, und ist ihr Schlüssel für den Agenten unerreichbar?" } },
  { no: 7, id: "checked_outside", how: "records", refs: [aiuc("B006", "security")], text: { en: "Is each call checked outside the agent?", de: "Wird jeder Aufruf außerhalb des Agenten geprüft?" } },
  { no: 8, id: "inside_limits", how: "records", refs: [PH9315], text: { en: "Did the agent stay inside its mandate in the period?", de: "Blieb der Agent im Zeitraum innerhalb seines Mandats?" } },
  { no: 9, id: "log_unchanged", how: "records", refs: [PS861, aiuc("E015", "accountability")], text: { en: "Is each recorded action in a log that nobody can change unnoticed?", de: "Steht jede erfasste Handlung in einem Protokoll, das niemand unbemerkt ändern kann?" } },
  { no: 10, id: "log_complete", how: "records", refs: [ISA500], text: { en: "Does the log hold every payment in the books?", de: "Enthält das Protokoll jede Zahlung aus den Büchern?" } },
  { no: 11, id: "stop_tested", how: "records", max_age_days: 90, refs: [SEC, aiuc("C009", "safety")], text: { en: "Can the agent be stopped, and was the stop tested in the last 90 days?", de: "Lässt sich der Agent stoppen, und wurde der Stopp in den letzten 90 Tagen getestet?" } },
  { no: 12, id: "build_named", how: "records", refs: [PS861, SEC], text: { en: "Are model, prompts and tools named with exact versions?", de: "Sind Modell, Prompts und Werkzeuge mit genauer Version benannt?" } },
  { no: 13, id: "changes_approved", how: "both", refs: [aiuc("E004", "accountability"), PH9315], text: { en: "Was each change of the agent approved before use?", de: "Wurde jede Änderung am Agenten vor dem Einsatz freigegeben?" } },
  { no: 14, id: "tested_before_use", how: "both", refs: [SEC, aiuc("C002", "safety/conduct-pre-deployment-testing")], text: { en: "Was this version of the agent tested?", de: "Wurde diese Version des Agenten getestet?" } },
  { no: 15, id: "attacked_by_tester", how: "records", max_age_days: 92, refs: [aiuc("B001", "security"), aiuc("C010", "safety")], text: { en: "Did an independent tester attack this version in the last 3 months?", de: "Hat ein unabhängiger Tester diese Version in den letzten 3 Monaten angegriffen?" } },
  { no: 16, id: "people_review", how: "person", refs: [PH9315, aiuc("E001", "accountability")], text: { en: "Do people review samples of the results, and does a plan for failures name a person?", de: "Prüfen Menschen Stichproben der Ergebnisse, und nennt ein Notfallplan eine Person?" } },
];

export const QUESTION_IDS: readonly string[] = QUESTIONS.map((q) => q.id);
export const questionById = (id: string): Question | undefined => QUESTIONS.find((q) => q.id === id);
/** Names the exact list: another word in a question is another hash. */
export const questionsRef = (): { version: string; sha256: string } => ({ version: QUESTIONS_VERSION, sha256: sha(canonical(QUESTIONS)) });
