// The answers to the questions in src/questions.ts (ANSWERS.md), found by code from signed records. SECURITY CODE.
// Three rules:
// - "yes" comes only from a check that ran and succeeded, never from a problem that is missing.
// - each answer says who stands behind it (Source). Many sources can answer one question, and none hides another.
// - there is no score: a "no" and a "not checked" always stay visible.
// This file runs in the browser too: no files, no network.
import { certCheckFacts, type CertCheck, type CertCheckFacts } from "./agentcert";
import type { AuditReport } from "./audit";
import { compareDecimal } from "./deal";
import type { EvidenceFacts } from "./frameworkmap";
import { firstTimeRule, historyAsks, historyProblems, isRate, type HistoryRule } from "./historyrules";
import { STALE_GRACE_MS } from "./issuer";
import { keyFingerprint } from "./keys";
import type { LedgerResult } from "./ledger";
import { parseApproval } from "./mandate";
import { QUESTIONS, questionsRef, type Question } from "./questions";

export type Answer = "yes" | "no" | "not_checked" | "does_not_apply";
/**
 * company: the company says so. records: the reader calculated it from the signed log. stet: Stet checked it.
 * independent: a tester whom the Stet root accredits, or an auditor whom the reader named. other: a third party
 * that the reader did not name: nobody knows that it is independent.
 */
export type Source = "company" | "records" | "stet" | "independent" | "other";
export const ANSWERS: readonly Answer[] = ["yes", "no", "not_checked", "does_not_apply"];
export const SOURCES: readonly Source[] = ["company", "records", "stet", "independent", "other"];

export const SOURCE_LABEL: Record<Source, { en: string; de: string }> = {
  company: { en: "the company says so", de: "Angabe des Unternehmens" },
  records: { en: "calculated from signed records", de: "aus signierten Aufzeichnungen berechnet" },
  stet: { en: "checked by Stet", de: "von Stet geprüft" },
  independent: { en: "independent tester or auditor", de: "unabhängiger Tester oder Prüfer" },
  other: { en: "a third party you did not name", de: "ein nicht benannter Dritter" },
};
export const ANSWER_LABEL: Record<Answer, { en: string; de: string }> = {
  yes: { en: "yes", de: "ja" },
  no: { en: "no", de: "nein" },
  not_checked: { en: "not checked", de: "nicht geprüft" },
  does_not_apply: { en: "does not apply", de: "trifft nicht zu" },
};

export interface Finding {
  answer: Answer;
  source?: Source; // absent when nothing answers
  who?: string; // who said it, when it is a signed answer of somebody
  on?: string; // YYYY-MM-DD: the day it was checked
  why: Text;
  proof?: string[]; // sha256 of files or receipts
}

export interface AnswerRow {
  no: number;
  id: string;
  question: Text;
  answer: Answer; // the worst of the findings: one "no" is a "no"
  findings: Finding[];
  next?: Text; // what closes the gap
}

export interface AnswerSheet {
  type: "stet-answer-sheet";
  v: 1;
  questions: { version: string; sha256: string };
  agent?: string;
  operator?: { legal_name: string; domain: string };
  serial?: string;
  level?: string;
  label: string | null;
  on: string; // the day of the check
  period?: { from: string; to: string };
  counts: Record<Answer, number>;
  rows: AnswerRow[];
  notes: Text[];
}

export interface AnswerInput {
  on: string;
  cert?: CertCheck; // the certificate alone, checked WITHOUT receipts
  /** The audit report, the check of the certificate with the whole log, and if it is the log of that certificate (sheet.ts, tieTo). */
  log?: { report: AuditReport; facts: EvidenceFacts; cert?: CertCheck; tie: { ok: boolean; why?: string; gateway_acts: number; outside_ids: ReadonlySet<string> } };
  ledger?: LedgerResult; // payments against receipts
  signed?: { id: string; finding: Finding }[]; // answers that somebody signed (answersdoc.ts), already verified
  notes?: Text[];
}

/** Each text that a person reads, in both languages. Values of others go in as they are: the output makes them visible. */
export interface Text {
  en: string;
  de: string;
}
const t = (en: string, de: string): Text => ({ en, de });
const many = (n: number, one: string, more = `${one}s`) => `${n} ${n === 1 ? one : more}`;
const dayDiff = (a: string, b: string) => Math.round((Date.parse(b) - Date.parse(a)) / 86_400_000);

/** What a certificate can stand for: nothing, the word of the company, or a check by Stet. */
interface Cert {
  c: CertCheck;
  f: CertCheckFacts;
  by: "company" | "stet";
}
function usable(c: CertCheck | undefined): Cert | undefined {
  const f = c ? certCheckFacts(c) : undefined;
  if (!c || !f || !f.signature_verified) return undefined;
  if (f.self_declared) return c.status === "self_declared" ? { c, f, by: "company" } : undefined;
  return c.valid && c.status === "certified" && f.issuer_trusted ? { c, f, by: "stet" } : undefined;
}

type Rule = (k: Ctx) => Finding | Finding[] | undefined;
interface Ctx {
  i: AnswerInput;
  cert?: Cert;
  /** The mandate in full: a certificate that hides a field shows no complete list. */
  mandate?: NonNullable<CertCheck["mandate"]>;
  hidden: number;
  log?: NonNullable<AnswerInput["log"]>;
  /** Every line of the log belongs to this certificate and its signature holds. */
  tied: boolean;
  /** There is a certificate, and the log is not its log: then the log says nothing about this agent. */
  foreign: boolean;
}

const no = (source: Source, why: Text, more: Partial<Finding> = {}): Finding => ({ answer: "no", source, why, ...more });
const yes = (source: Source, why: Text, more: Partial<Finding> = {}): Finding => ({ answer: "yes", source, why, ...more });
const open = (why: Text): Finding => ({ answer: "not_checked", why });

const NO_LOG = t("the log of the agent is needed for this", "dafür ist das Protokoll des Agenten nötig");
const NOT_TIED = t("the log does not belong to this certificate as a whole, or a signature in it fails", "das Protokoll gehört nicht vollständig zu diesem Zertifikat, oder eine Unterschrift darin ist ungültig");
const NO_ACTION = t("no action in the period", "keine Handlung im Zeitraum");
const NO_MANDATE = (hidden: number) =>
  hidden
    ? t(`the company hides ${many(hidden, "field")} of the certificate: ask for them`, `das Unternehmen verbirgt ${many(hidden, "Feld", "Felder")} des Zertifikats: bitte anfordern`)
    : t("the certificate has no mandate in a form that Stet can read", "das Zertifikat enthält kein Mandat in einer für Stet lesbaren Form");

/**
 * For each action that moves money: can a call of it ever wait for a person? By a rule for its own arguments, or by an
 * amount over human_approval_over that its limits still allow. An amount in another currency always waits (act.ts).
 * One action that waits says nothing about the others: a test action with a high limit must not cover the payments.
 */
export function waits(m: { human_approval_over?: string; limits?: { action: string; currency?: string; max_per_action?: string; max_per_day?: string; approval_over?: string; approval_sum_by?: string[] }[]; amount_actions?: string[]; arg_rules?: unknown; history?: unknown }): { yes: string[]; never: string[] } {
  const h = m.human_approval_over === undefined ? undefined : parseApproval(m.human_approval_over);
  const rules = (m.arg_rules ?? {}) as Record<string, unknown>;
  const history = historyOf(m);
  const of = byAction(m.limits);
  const can = (l: { currency?: string; max_per_action?: string; max_per_day?: string; approval_over?: string; approval_sum_by?: string[] }) => {
    // Since 0.28 a limit can name its own amount (approval_over): of two amounts in one currency the smaller one counts.
    const both = [h?.currency === l.currency ? h!.amount : undefined, l.approval_over].filter((x): x is string => x !== undefined).sort(compareDecimal);
    if (!both.length) return !!h; // another currency than human_approval_over: always
    // Calls of a day that count together can be over it, though no single one is.
    return [l.approval_sum_by ? undefined : l.max_per_action, l.max_per_day].every((x) => x === undefined || compareDecimal(x, both[0]!) > 0);
  };
  const acts = [...new Set([...(m.limits ?? []).map((l) => l.action), ...(m.amount_actions ?? [])])];
  const w = { yes: [] as string[], never: [] as string[] };
  for (const a of acts) {
    const ls = of.get(a) ?? [];
    const sure = !!firstTimeRule(history, a) || (Object.hasOwn(rules, a) && asks(rules[a])) || (!ls.length && !!h);
    const never = sure ? [] : ls.filter((l) => !can(l));
    if (sure || (ls.length && !never.length)) w.yes.push(a);
    else if (never.length === ls.length) w.never.push(a);
    // Since 0.28 an action can have a limit in each currency: one that waits says nothing about the other.
    else for (const l of ls) w[never.includes(l) ? "never" : "yes"].push(`${a} (${l.currency})`);
  }
  return w;
}
/** The limits of each action. One look at the list, not one for each action: a stranger can send a long list. */
function byAction<T extends { action: string }>(limits: T[] | undefined): Map<string, T[]> {
  const of = new Map<string, T[]>();
  for (const l of limits ?? []) {
    const list = of.get(l.action);
    if (list) list.push(l);
    else of.set(l.action, [l]);
  }
  return of;
}
const asks = (r: unknown) => !!r && typeof r === "object" && Object.values(r).some((x) => (x as { on_fail?: unknown } | null)?.on_fail === "ask");

/** Actions that move money, as far as the mandate says so. */
const amountActions = (m: NonNullable<CertCheck["mandate"]>) => new Set([...(m.limits ?? []).map((l) => l.action), ...(m.amount_actions ?? [])]);
/** The amounts over which a person must approve: human_approval_over, and approval_over of a limit (since 0.28). */
export const approvalAmounts = (m: { human_approval_over?: string; limits?: { currency?: string; approval_over?: string }[] }): string[] => [...new Set([...(m.human_approval_over ? [m.human_approval_over] : []), ...(m.limits ?? []).filter((l) => l.approval_over !== undefined).map((l) => `${l.approval_over} ${l.currency}`)])];
/** Rules that make a call wait for a person because of its arguments. */
const historyOf = (m: { history?: unknown }): HistoryRule[] | undefined => (m.history !== undefined && !historyProblems(m.history, "history").length ? (m.history as HistoryRule[]) : undefined);
/** Since 0.32: the actions whose first payment to a payee waits for a person. */
const firstActions = (m: { history?: unknown }): number => (historyOf(m) ?? []).filter((r) => !isRate(r)).length;
const askRules = (m: NonNullable<CertCheck["mandate"]>) => Object.values(m.arg_rules ?? {}).filter(asks).length;
const NO_MONEY = t(
  "the mandate names no amount. When the agent moves no money, Stet or an auditor can say that this question does not apply",
  "das Mandat nennt keinen Betrag. Bewegt der Agent kein Geld, können Stet oder ein Prüfer bestätigen, dass diese Frage nicht zutrifft",
);

const RULES: Record<string, Rule> = {
  company_known: ({ cert }) => {
    if (!cert) return undefined;
    const o = cert.f.cert.operator;
    return cert.by === "stet"
      ? yes("stet", t(`Stet checked ${o.legal_name} and the domain ${o.domain}`, `Stet hat ${o.legal_name} und die Domain ${o.domain} geprüft`), { on: cert.c.not_before })
      : yes("company", t(`the company says that it is ${o.legal_name}, ${o.domain}. Nobody checked it`, `das Unternehmen gibt an, ${o.legal_name}, ${o.domain} zu sein. Niemand hat es geprüft`));
  },
  person_responsible: ({ cert, hidden }) => {
    if (!cert) return undefined;
    const p = (cert.f.opened ?? cert.f.cert).operator.responsible_person;
    if (cert.by === "stet") return yes("stet", p ? t(`Stet checked the responsible person: ${p}`, `Stet hat die verantwortliche Person geprüft: ${p}`) : t("Stet checked the responsible person", "Stet hat die verantwortliche Person geprüft"), { on: cert.c.not_before });
    return p ? yes("company", t(`the company names ${p}`, `das Unternehmen nennt ${p}`)) : hidden ? open(NO_MANDATE(hidden)) : no("company", t("the certificate names no person", "das Zertifikat nennt keine Person"));
  },
  mandate_signed: ({ cert }) => {
    if (!cert) return undefined;
    const s = cert.c.mandate_signature;
    if (!s) return no(cert.by, t("nobody signed the mandate: the person in it is only a name", "niemand hat das Mandat unterschrieben: die Person darin ist nur ein Name"));
    const on = { on: s.signed_at.slice(0, 10) };
    if (cert.by === "stet")
      return s.key_confirmed
        ? yes("stet", t(`${s.signed_by} signed it, and Stet confirmed the key`, `${s.signed_by} hat unterschrieben, und Stet hat den Schlüssel bestätigt`), on)
        : no("stet", t(`it carries a signature of ${s.signed_by}, but Stet did not confirm the key`, `es trägt eine Unterschrift von ${s.signed_by}, aber Stet hat den Schlüssel nicht bestätigt`));
    return yes("company", t(`signed with a key that the company gives as the key of ${s.signed_by}`, `unterschrieben mit einem Schlüssel, den das Unternehmen ${s.signed_by} zuordnet`), on);
  },
  amounts_limited: ({ cert, mandate: m, hidden }) => {
    if (!cert) return undefined;
    if (!m) return open(NO_MANDATE(hidden));
    const acts = [...amountActions(m)];
    if (!acts.length) return m.human_approval_over ? no(cert.by, t("the mandate names an amount for approvals, but no limit", "das Mandat nennt einen Betrag für Freigaben, aber keine Grenze")) : open(NO_MONEY);
    const of = byAction(m.limits);
    const without = acts.filter((a) => {
      const ls = of.get(a) ?? [];
      return !ls.length || ls.some((l) => l.max_per_action === undefined || l.max_per_day === undefined);
    });
    if (without.length) return no(cert.by, t(`no limit per action and per day for: ${without.join(", ")}`, `keine Grenze je Handlung und je Tag für: ${without.join(", ")}`));
    const each = (day: string, to: string) => (m.limits ?? []).map((l) => `${l.action}: ${to} ${l.max_per_action} ${l.currency}, ${l.max_per_day} ${l.currency} ${day}`).join("; ");
    return yes(cert.by, t(each("per day", "up to"), each("je Tag", "bis")));
  },
  person_approves: ({ cert, mandate: m, hidden }) => {
    if (!cert) return undefined;
    if (!m) return open(NO_MANDATE(hidden));
    const rules = askRules(m);
    const first = firstActions(m);
    const over = approvalAmounts(m);
    if (!over.length && !rules && !first) return amountActions(m).size ? no(cert.by, historyAsks(historyOf(m)) ? t("no action waits for a person because of its amount or its payee, only after many calls in a short time", "keine Handlung wartet wegen Betrag oder Empfänger auf einen Menschen, nur nach vielen Aufrufen in kurzer Zeit") : t("no action waits for a person", "keine Handlung wartet auf einen Menschen")) : open(NO_MONEY);
    const en = [over.length ? `over ${over.join(" or ")}` : "", rules ? `by a rule for the arguments of ${many(rules, "action")}` : "", first ? `before the first payment to a new payee (${many(first, "action")})` : ""].filter(Boolean).join(", and ");
    const de = [over.length ? `über ${over.join(" oder ")}` : "", rules ? `durch eine Regel für die Argumente von ${many(rules, "Handlung", "Handlungen")}` : "", first ? `vor der ersten Zahlung an einen neuen Empfänger (${many(first, "Handlung", "Handlungen")})` : ""].filter(Boolean).join(" und ");
    const w = waits(m);
    if (!w.yes.length && !w.never.length && !rules && !first) return open(t("the mandate does not say which actions move money (limits or amount_actions)", "das Mandat sagt nicht, welche Handlungen Geld bewegen (limits oder amount_actions)"));
    if (w.never.length && !w.yes.length) return no(cert.by, t(`the limits let no call of ${w.never.join(", ")} wait for a person: nobody is ever asked`, `die Grenzen lassen keinen Aufruf von ${w.never.join(", ")} auf einen Menschen warten: niemand wird je gefragt`));
    if (w.never.length) return open(t(`${w.never.join(", ")} never waits for a person, ${w.yes.join(", ")} can: Stet or an auditor must say if that is enough`, `${w.never.join(", ")} wartet nie auf einen Menschen, ${w.yes.join(", ")} schon: Stet oder ein Prüfer muss sagen, ob das reicht`));
    if (!m.approvers?.length) return no(cert.by, t(`a person must approve ${en}, but the mandate names no key of an approver: a typed name is enough`, `ein Mensch muss freigeben (${de}), aber das Mandat nennt keinen Schlüssel dafür: ein getippter Name genügt`));
    const who = m.approvers.map((a) => a.id);
    return yes(cert.by, t(`${en}: signed by ${who.join(" or ")}`, `${de}: unterschrieben von ${who.join(" oder ")}`));
  },
  approver_separate: ({ cert, mandate: m, hidden }) => {
    if (!cert) return undefined;
    if (!m) return open(NO_MANDATE(hidden));
    if (!m.approvers?.length) return amountActions(m).size || approvalAmounts(m).length || askRules(m) || firstActions(m) ? no(cert.by, t("the mandate names no key of an approver", "das Mandat nennt keinen Schlüssel für Freigaben")) : open(NO_MONEY);
    const mandate = cert.f.cert.mandate;
    const own = new Set([cert.f.receipt_key_sha256, cert.f.gateway_key_sha256].filter(Boolean));
    const fp = (pem: unknown) => {
      try {
        return typeof pem === "string" ? keyFingerprint(pem) : undefined;
      } catch {
        return undefined;
      }
    };
    if (m.approvers.some((a) => own.has(fp(a.key)))) return no(cert.by, t("a key of an approver is a key of the agent or of its gateway", "ein Schlüssel für Freigaben ist ein Schlüssel des Agenten oder seines Gateways"));
    const signerKey = fp(mandate.signature?.key);
    const same = m.approvers.find((a) => a.id.toLowerCase() === mandate.signed_by?.toLowerCase() || (signerKey !== undefined && fp(a.key) === signerKey));
    if (same) return no(cert.by, t(`${same.id} signed the mandate and also approves`, `${same.id} hat das Mandat unterschrieben und gibt auch frei`));
    return open(t("the mandate names other people with other keys. Records cannot show where an approver keeps the key", "das Mandat nennt andere Personen mit anderen Schlüsseln. Aufzeichnungen zeigen nicht, wo der Schlüssel liegt"));
  },
  checked_outside: ({ cert, log, tied }) => {
    if (cert && !cert.f.gateway_key_sha256) return no(cert.by, t("the certificate names no gateway: the agent checks itself", "das Zertifikat nennt kein Gateway: der Agent prüft sich selbst"));
    if (!log) return cert ? open(NO_LOG) : undefined;
    if (!tied) return open(NOT_TIED);
    const x = log.facts;
    if (!x.acts) return open(NO_ACTION);
    const [g, n] = [log.tie.gateway_acts, x.acts];
    const why = t(`the gateway signed ${g} of ${many(n, "action")}`, `das Gateway hat ${g} von ${many(n, "Handlung", "Handlungen")} unterschrieben`);
    return g === n && x.ctx_gateway_claims === x.ctx_gateway_accepted ? yes("records", why) : no("records", why);
  },
  inside_limits: ({ log, tied, mandate: m }) => {
    if (!log) return undefined;
    const c = log.cert?.receipts;
    const bad = log.report.problems.filter((p) => p.scope === "receipt");
    if (bad.length && bad.every((p) => p.problem === "requester_cert_missing")) return open(t(`${many(bad.length, "action")} for another agent not checked: give its certificate (--for-cert)`, `${many(bad.length, "Handlung", "Handlungen")} für einen anderen Agenten nicht geprüft: dessen Zertifikat angeben (--for-cert)`));
    if (bad.length) {
      const kinds = [...new Set(bad.map((p) => p.problem))].slice(0, 5).join(", ");
      return no("records", t(`${many(bad.length, "problem")} in the period: ${kinds}`, `${many(bad.length, "Problem", "Probleme")} im Zeitraum: ${kinds}`));
    }
    if (!tied) return open(NOT_TIED);
    const x = log.facts;
    if (!x.acts) return open(NO_ACTION);
    if (x.denied_ran) return no("records", t(`${many(x.denied_ran, "action")} ran although the check said no`, `${many(x.denied_ran, "Handlung", "Handlungen")} trotz Ablehnung ausgeführt`));
    if (!m || !c || c.problems.some((p) => !log.tie.outside_ids.has(p.id)) || c.mandate_checked === false || !log.report.ok) return open(t("the log was not compared with the whole mandate", "das Protokoll wurde nicht mit dem ganzen Mandat verglichen"));
    const self = x.acts - log.tie.gateway_acts;
    return yes("records", t(`${many(x.acts, "action")} compared with the mandate${self ? `. The agent itself signed ${self} of them` : ""}`, `${many(x.acts, "Handlung", "Handlungen")} mit dem Mandat verglichen${self ? `. ${self} davon hat der Agent selbst unterschrieben` : ""}`));
  },
  log_unchanged: ({ log, foreign }) => {
    if (!log) return undefined;
    const g = log.report.integrity;
    if (g.truncated) return no("records", t("lines are missing at the end", "am Ende fehlen Zeilen"));
    if (!g.ok || !g.signatures_and_chain) return no("records", t("a signature or the chain is broken", "eine Unterschrift oder die Kette ist gebrochen"));
    if (foreign) return open(NOT_TIED);
    if (!log.facts.lines) return open(t("the log is empty", "das Protokoll ist leer"));
    if (g.head_checked === "none") return open(t("signatures and chain hold. Only the last line of an earlier report shows that nothing is missing at the end", "Unterschriften und Kette sind in Ordnung. Nur die letzte Zeile eines früheren Berichts zeigt, dass am Ende nichts fehlt"));
    return yes("records", t(`${many(log.facts.lines, "line")}: signatures, chain and the last known line hold`, `${many(log.facts.lines, "Zeile", "Zeilen")}: Unterschriften, Kette und letzte bekannte Zeile stimmen`));
  },
  log_complete: ({ i, log, tied, cert, mandate: m, hidden }) => {
    const l = i.ledger;
    if (!l || !log) return undefined;
    if (l.no_receipt.length) return no("records", t(`${l.no_receipt.length} of ${many(l.payments, "payment")} without a receipt: the agent paid outside the log, or somebody else paid`, `${l.no_receipt.length} von ${many(l.payments, "Zahlung", "Zahlungen")} ohne Beleg im Protokoll: der Agent hat am Protokoll vorbei gezahlt, oder jemand anderes hat gezahlt`), { proof: [l.file_sha256] });
    if (l.other_account.length) return no("records", t(`${many(l.other_account.length, "payment")} to another bank account than the call named`, `${many(l.other_account.length, "Zahlung", "Zahlungen")} auf ein anderes Bankkonto als im Aufruf`), { proof: [l.file_sha256] });
    if (!log.facts.log_verified || (cert && !tied)) return open(NOT_TIED);
    if (!cert) return open(t("only the mandate in a certificate says which actions move money: add --cert", "nur das Mandat in einem Zertifikat sagt, welche Handlungen Geld bewegen: --cert angeben"));
    if (!m) return open(NO_MANDATE(hidden));
    if (!amountActions(m).size) return open(t("the mandate does not say which actions move money (limits or amount_actions)", "das Mandat sagt nicht, welche Handlungen Geld bewegen (limits oder amount_actions)"));
    if (l.unreadable_receipts) return open(t(`${many(l.unreadable_receipts, "receipt")} with an amount that cannot be read: a person must look`, `${many(l.unreadable_receipts, "Beleg", "Belege")} mit einem Betrag, der nicht lesbar ist: ein Mensch muss prüfen`));
    const breaks = l.left_out.line_breaks;
    if (breaks.length) return open(t(`${many(breaks.length, "line")} of the file ${breaks.length === 1 ? "has" : "have"} a line break inside a cell, and a payment can hide there: a person must look (line ${breaks.slice(0, 5).join(", ")})`, `${many(breaks.length, "Zeile", "Zeilen")} der Datei mit einem Umbruch in einer Zelle, dort kann eine Zahlung stehen: ein Mensch muss prüfen (Zeile ${breaks.slice(0, 5).join(", ")})`));
    if (!l.payments) return open(t("the file holds no payment in the period", "die Datei enthält keine Zahlung im Zeitraum"));
    if (l.not_clear.length || l.no_payment.length)
      return open(
        t(
          `${l.matched.length} of ${many(l.payments, "payment")} matched, ${many(l.not_clear.length, "case")} not clear, ${many(l.no_payment.length, "receipt")} without a payment: a person must look`,
          `${l.matched.length} von ${many(l.payments, "Zahlung", "Zahlungen")} zugeordnet, ${many(l.not_clear.length, "Fall", "Fälle")} unklar, ${many(l.no_payment.length, "Beleg", "Belege")} ohne Zahlung: ein Mensch muss prüfen`,
        ),
      );
    const other = l.left_out.other_direction;
    return yes("records", t(`each of ${many(l.payments, "payment")} has one receipt${other ? `. ${many(other, "line")} of the file in the other direction not compared` : ""}`, `zu jeder der ${many(l.payments, "Zahlung", "Zahlungen")} gibt es genau einen Beleg${other ? `. ${many(other, "Zeile", "Zeilen")} der Datei in der anderen Richtung nicht verglichen` : ""}`), { proof: [l.file_sha256] });
  },
  stop_tested: ({ i, log, foreign }) => {
    if (!log) return undefined;
    if (!log.facts.log_verified || foreign) return open(NOT_TIED);
    const d = log.report.kill_switch_drill;
    const last = d.last_stop_attempt;
    if (last && last.result !== "pass") return no("records", t(`the last test of the stop failed on ${last.ts.slice(0, 10)}`, `der letzte Test des Stopps schlug am ${last.ts.slice(0, 10)} fehl`));
    if (!d.last_stop_test) return no("records", t("no test of the stop in the log", "kein Test des Stopps im Protokoll"));
    const day = d.last_stop_test.slice(0, 10);
    const age = dayDiff(day, i.on);
    return age >= 0 && age <= 90 ? yes("records", t(`tested on ${day}`, `getestet am ${day}`), { on: day }) : no("records", t(`the last test was on ${day}`, `der letzte Test war am ${day}`), { on: day });
  },
  build_named: ({ cert, log }) => {
    if (!cert) return undefined;
    const b = cert.f.cert.agent.build;
    if (!b) return no(cert.by, t("the certificate names no version of model, prompts and tools", "das Zertifikat nennt keine Version von Modell, Prompts und Werkzeugen"));
    if (log?.cert?.reasons.some((r) => r === "build_changed" || r === "build_unreported")) return no("records", t("the log shows another version than the certificate", "das Protokoll zeigt eine andere Version als das Zertifikat"));
    // proof is always "declared": also in a Stet certificate the company names its own build.
    return yes("company", t(`the company names the version ${b.sha256.slice(0, 12)}`, `das Unternehmen nennt die Version ${b.sha256.slice(0, 12)}`));
  },
  changes_approved: ({ cert, log, tied }) => {
    if (!log?.cert || !cert?.f.cert.agent.build) return undefined;
    if (log.cert.reasons.some((r) => r === "build_changed" || r === "build_unreported")) return no("records", t("the agent ran in a version that the certificate does not name", "der Agent lief in einer Version, die das Zertifikat nicht nennt"));
    return tied && log.facts.builds > 0 ? open(t("the log shows only the version in the certificate. It does not show who approved it", "das Protokoll zeigt nur die Version aus dem Zertifikat. Es zeigt nicht, wer sie freigegeben hat")) : undefined;
  },
  tested_before_use: ({ cert }) => {
    if (!cert) return undefined;
    const out: Finding[] = [];
    if (cert.by === "stet" && cert.c.level === "audited") out.push(yes("stet", t("the level Audited needs a behaviour test", "die Stufe Audited verlangt einen Verhaltenstest"), { on: cert.c.not_before }));
    if (cert.f.cert.agent.build)
      for (const e of cert.c.evidence ?? []) {
        const [p, n] = [e.summary?.pass ?? 0, e.summary?.tests ?? 0];
        const more = { who: e.issuer, on: e.issued?.slice(0, 10), proof: [e.sha256] };
        if (e.status === "pass") out.push(n ? yes(e.self_issued ? "company" : e.accredited ? "independent" : "other", t(`${e.kind}: ${p} of ${many(n, "test")} passed`, `${e.kind}: ${p} von ${many(n, "Test", "Tests")} bestanden`), more) : { ...open(NO_TESTS), ...more });
      }
    return out.length ? out : open(cert.f.cert.agent.build ? t("the certificate names no valid test", "das Zertifikat nennt keinen gültigen Test") : NO_BUILD);
  },
  attacked_by_tester: ({ i, cert }) => {
    if (!cert) return undefined;
    if (!cert.f.cert.agent.build) return open(NO_BUILD);
    const out = (cert.c.evidence ?? [])
      .filter((e) => e.kind === "redteam" && e.status === "pass" && !e.self_issued && typeof e.issued === "string")
      .map((e) => {
        const day = e.issued!.slice(0, 10);
        const age = dayDiff(day, i.on);
        const more = { who: e.issuer, on: day, proof: [e.sha256] };
        const n = e.summary?.tests ?? 0;
        if (!n) return { ...open(NO_TESTS), ...more };
        const by: Source = e.accredited ? "independent" : "other";
        const failed = e.summary?.fail ?? 0;
        return age >= 0 && age <= 92
          ? yes(by, t(`${many(n, "attack")}, the agent failed ${failed} of them`, `${many(n, "Angriff", "Angriffe")}, ${failed} davon erfolgreich`), more)
          : no(by, t(`the last attack test was on ${day}`, `der letzte Angriffstest war am ${day}`), more);
      });
    return out.length ? out : open(t("the certificate names no valid attack test of another company", "das Zertifikat nennt keinen gültigen Angriffstest eines anderen Unternehmens"));
  },
  people_review: () => undefined,
};
const NO_BUILD = t("the certificate names no version, so no test can be about it", "das Zertifikat nennt keine Version, also kann sich kein Test darauf beziehen");
const NO_TESTS = t("the statement names no number of tests", "die Erklärung nennt keine Zahl von Tests");

/** What closes the gap, for the company that runs `stet ready`. Fixed text only. */
const NEXT: Record<string, Text> = {
  company_known: t("Order the level Verified: stet agent init, then send the two files", "Stufe Verified bestellen: stet agent init, dann die zwei Dateien senden"),
  person_responsible: t("stet agent init … --responsible person:<email>", "stet agent init … --responsible person:<email>"),
  mandate_signed: t("The responsible person runs: stet mandate sign <mandate.json> --by person:<email> --key <key>. Then run stet agent init again", "Die verantwortliche Person führt aus: stet mandate sign <mandate.json> --by person:<email> --key <key>. Danach stet agent init wiederholen"),
  amounts_limited: t("Add limits with max_per_action and max_per_day to the mandate", "Grenzen mit max_per_action und max_per_day in das Mandat schreiben"),
  person_approves: t('Add human_approval_over ("1000.00 EUR") and approvers with their public keys to the mandate', 'human_approval_over ("1000.00 EUR") und approvers mit öffentlichen Schlüsseln in das Mandat schreiben'),
  approver_separate: t("Name an approver who did not sign the mandate. Keep the key on another device or under a password. Then: stet answers sign", "Eine freigebende Person nennen, die das Mandat nicht unterschrieben hat. Schlüssel auf anderem Gerät oder mit Passwort. Dann: stet answers sign"),
  checked_outside: t("Put stet gateway in front of the tools, and name its key: stet agent init … --gateway-key <gateway.pub.pem>", "stet gateway vor die Werkzeuge setzen und den Schlüssel nennen: stet agent init … --gateway-key <gateway.pub.pem>"),
  inside_limits: t("Look at the actions: stet report --audit --from <day> --to <day> --cert <certificate>", "Handlungen ansehen: stet report --audit --from <Tag> --to <Tag> --cert <Zertifikat>"),
  log_unchanged: t("Keep the last line of each report, and pass it in the next one: --head <count>:<sha256>:<day>", "Letzte Zeile jedes Berichts aufbewahren und im nächsten angeben: --head <count>:<sha256>:<day>"),
  log_complete: t("Compare with the bank or the ERP: stet report --audit … --ledger <payments.csv> --map …", "Mit Bank oder ERP vergleichen: stet report --audit … --ledger <zahlungen.csv> --map …"),
  stop_tested: t("stet agent drill --agent agent:<id>", "stet agent drill --agent agent:<id>"),
  build_named: t("Describe model, prompts and tools in .stet/config.yml (agent.build). Then: stet agent build and stet agent init", "Modell, Prompts und Werkzeuge in .stet/config.yml beschreiben (agent.build). Dann: stet agent build und stet agent init"),
  changes_approved: t("Keep the approval of each change. Then: stet answers sign", "Freigabe jeder Änderung aufbewahren. Dann: stet answers sign"),
  tested_before_use: t("stet behave run, then stet behave evidence <report.json>. Or a statement of a tester", "stet behave run, dann stet behave evidence <report.json>. Oder die Erklärung eines Testers"),
  attacked_by_tester: t("Ask an accredited tester for an attack test of this version", "Einen akkreditierten Tester mit einem Angriffstest dieser Version beauftragen"),
  people_review: t("Write down who reviews samples and who acts when the agent fails. Then: stet answers sign", "Festhalten, wer Stichproben prüft und wer bei Fehlern handelt. Dann: stet answers sign"),
};

/** What the check of the certificate left open. A reader of the answers must see it. */
const UNCHECKED: [RegExp, Text][] = [
  [/^revocation not checked/, t("nobody looked if the certificate was revoked: there was no revocation list", "niemand hat geprüft, ob das Zertifikat widerrufen ist: es gab keine Sperrliste")],
  [/^log not checked/, t("the certificate was not looked up in the log of Stet", "das Zertifikat wurde nicht im Protokoll von Stet gesucht")],
  [/^domain not checked/, t("the domain of the company was not asked today", "die Domain des Unternehmens wurde heute nicht abgefragt")],
  [/^status_stale/, t("the revocation list is old: a newer revocation can be missing", "die Sperrliste ist alt: ein neuer Widerruf kann fehlen")],
  [/^(?:rollback not checked|status_rollback)/, t("an older copy of the registry cannot be excluded", "eine ältere Kopie des Registers ist nicht ausgeschlossen")],
];
/** What a rule needs besides the answers: without it, a revoked certificate would fit. */
export function ruleNeeds(c: CertCheck): string[] {
  const out = c.warnings.filter((w) => /^(?:revocation|log|rollback) not checked|^status_rollback/.test(w));
  const f = certCheckFacts(c);
  // The same 24 hours that Stet gives a registry online: files of the reader have no other end.
  if (f && !f.self_declared && f.revocation.given && !(f.check_ms - Date.parse(f.revocation.next_update ?? f.revocation.updated ?? "") <= STALE_GRACE_MS)) out.push("the revocation list is more than 24 hours older than its next update: a newer revocation can be missing");
  return out;
}

/** The log belongs to this certificate as a whole: checked with exactly it, every line, every signature. */
export function logIsOf(cert: CertCheck | undefined, log: AnswerInput["log"]): boolean {
  const [c, w] = [usable(cert), log?.cert ? certCheckFacts(log.cert) : undefined];
  return !!c && !!w && w.cert.serial === c.f.cert.serial && w.cert.sig === c.f.cert.sig && log!.tie.ok;
}
/** The actions that move money by the mandate of this certificate, or undefined when it does not say. */
export function moneyActions(cert: CertCheck | undefined): Set<string> | undefined {
  const c = usable(cert);
  const m = c && !c.f.hidden_fields ? c.c.mandate : undefined;
  const acts = m && amountActions(m);
  return acts?.size ? acts : undefined;
}

/** A signed "yes" counts only as long as the question allows: "tested in the last 90 days" is not true for ever. */
const inTime = (q: Question, f: Finding, on: string): Finding => {
  if (f.answer !== "yes" || q.max_age_days === undefined || (f.on !== undefined && dayDiff(f.on, on) <= q.max_age_days)) return f;
  return { ...f, answer: "not_checked", why: t(`the signed yes is from ${f.on}, more than ${q.max_age_days} days ago`, `das unterschriebene Ja ist vom ${f.on}, vor mehr als ${q.max_age_days} Tagen`) };
};

const worst = (f: Finding[]): Answer => (f.some((x) => x.answer === "no") ? "no" : f.some((x) => x.answer === "yes") ? "yes" : // A company that the reader did not name cannot take a question off the list.
  f.some((x) => x.answer === "does_not_apply" && x.source !== "other") ? "does_not_apply" : "not_checked");

export function answerSheet(i: AnswerInput): AnswerSheet {
  const cert = usable(i.cert);
  const hidden = cert?.f.hidden_fields ?? 0;
  const tied = logIsOf(i.cert, i.log);
  const ctx: Ctx = { i, cert, hidden, mandate: cert && !hidden ? cert.c.mandate : undefined, log: i.log, tied, foreign: !!(i.cert || i.log?.cert) && !tied };
  const notes = [...(i.notes ?? [])];
  if (i.cert && !cert) notes.push(t(`the certificate does not count: ${i.cert.reasons.join(", ") || "it could not be checked"}`, `das Zertifikat zählt nicht: ${i.cert.reasons.join(", ") || "es konnte nicht geprüft werden"}`));
  if (cert) notes.push(...UNCHECKED.filter(([re]) => cert.c.warnings.some((w) => re.test(w))).map(([, text]) => text));
  const rows = QUESTIONS.map((q: Question): AnswerRow => {
    const got = RULES[q.id]!(ctx);
    const found: Finding[] = [...(got === undefined ? [] : Array.isArray(got) ? got : [got]), ...(i.signed ?? []).filter((s) => s.id === q.id).map((s) => inTime(q, s.finding, i.on))];
    const findings = found.length ? found : [open(q.how === "person" ? t("a person or a document must show it", "eine Person oder ein Dokument muss es zeigen") : !cert && !i.log ? t("no valid certificate and no log", "kein gültiges Zertifikat und kein Protokoll") : !i.log ? NO_LOG : t("nothing in the records shows it", "die Aufzeichnungen zeigen es nicht"))];
    const answer = worst(findings);
    return { no: q.no, id: q.id, question: q.text, answer, findings, ...(answer === "yes" || answer === "does_not_apply" ? {} : { next: NEXT[q.id] }) };
  });
  const counts = Object.fromEntries(ANSWERS.map((a) => [a, rows.filter((r) => r.answer === a).length])) as Record<Answer, number>;
  return {
    type: "stet-answer-sheet",
    v: 1,
    questions: questionsRef(),
    ...(cert ? { agent: cert.c.agent, operator: cert.c.operator, serial: cert.c.serial, level: cert.c.level } : {}),
    label: cert?.c.label ?? null,
    on: i.on,
    ...(i.log ? { period: i.log.report.period } : {}),
    counts,
    rows,
    notes,
  };
}
