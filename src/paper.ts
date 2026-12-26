// What people read: the answer sheet as text, the plain summary, and the working paper (ANSWERS.md). Code writes every
// sentence from the answers, so the same input gives the same text. No LLM. Values of others are shown, never obeyed.
import { ANSWER_LABEL, SOURCE_LABEL, type AnswerRow, type AnswerSheet, type Finding } from "./answers";
import type { AuditReport } from "./audit";
import type { RuleResult } from "./buyrule";
import type { LedgerResult } from "./ledger";
import { questionById } from "./questions";
import { clean, joined, md, ours, say, type Shown } from "./show";

/** The names of the two certified levels stay as they are. "Self-declared" is a statement, so it needs the language of the reader. */
const labelText = (label: string | null | undefined, l: Lang) => (l === "de" ? (label ?? "").replace(/^Self-declared, not checked by Stet/, "Selbstauskunft, nicht von Stet geprüft") : (label ?? ""));

export type Lang = "en" | "de";
const w = {
  en: { who: "Who says so", proof: "Proof", answer: "Answer", question: "Question", next: "Next", fits: "fits the rule", not: "does not fit the rule", missing: "missing", by: "by", on: "on" },
  de: { who: "Wer steht dafür ein", proof: "Nachweis", answer: "Antwort", question: "Frage", next: "Nächster Schritt", fits: "erfüllt die Regel", not: "erfüllt die Regel nicht", missing: "fehlt", by: "durch", on: "am" },
} as const;

const mark: Record<AnswerRow["answer"], string> = { yes: "✓", no: "✗", not_checked: "?", does_not_apply: "–" };
const source = (f: Finding, l: Lang) => (f.source ? `${SOURCE_LABEL[f.source][l]}${f.who ? ` (${f.who})` : ""}${f.on ? `, ${f.on}` : ""}` : "");

/** For a terminal. */
export function sheetText(s: AnswerSheet, l: Lang, rule?: RuleResult): Shown {
  const out: Shown[] = [];
  out.push(s.agent ? say`${s.agent} · ${s.operator?.legal_name} · ${labelText(s.label, l)}` : ours(l === "de" ? "kein gültiges Zertifikat" : "no valid certificate"));
  for (const n of s.notes) out.push(say`  ! ${n[l]}`);
  for (const r of s.rows) {
    out.push(say`${ours(mark[r.answer])} ${r.no}. ${ours(r.question[l])} ${ours(ANSWER_LABEL[r.answer][l].toUpperCase())}`);
    for (const f of r.findings) out.push(say`     ${f.why[l]}${f.source ? say` [${source(f, l)}]` : ""}`);
    if (r.next) out.push(say`     ${ours(w[l].next)}: ${ours(r.next[l])}`);
  }
  out.push(ours(summaryCounts(s, l)));
  if (rule) out.push(...ruleText(rule, l));
  return joined(out, "\n");
}
const summaryCounts = (s: AnswerSheet, l: Lang) => {
  const c = s.counts;
  return l === "de" ? `${c.yes} ja, ${c.no} nein, ${c.not_checked} nicht geprüft${c.does_not_apply ? `, ${c.does_not_apply} nicht zutreffend` : ""}` : `${c.yes} yes, ${c.no} no, ${c.not_checked} not checked${c.does_not_apply ? `, ${c.does_not_apply} do not apply` : ""}`;
};
export function ruleText(r: RuleResult, l: Lang): Shown[] {
  return [
    r.fits ? say`✓ ${ours(w[l].fits)} "${r.rule}" (${r.met.length})` : say`✗ ${ours(w[l].not)} "${r.rule}": ${r.missing.length} ${ours(w[l].missing)}`,
    ...r.missing.map((m) => say`  ✗ ${m.no}. ${ours(m.question[l])} ${m.why[l]}`),
  ];
}

/** Six sentences at most, for a person who reads no table. */
export function summary(s: AnswerSheet, l: Lang, rule?: RuleResult): string[] {
  const row = (id: string) => s.rows.find((r) => r.id === id)!;
  const q = (rows: AnswerRow[]) => rows.map((r) => r.no).join(", ");
  const nos = s.rows.filter((r) => r.answer === "no");
  const open = s.rows.filter((r) => r.answer === "not_checked");
  const onlyCompany = s.rows.filter((r) => r.answer === "yes" && r.findings.filter((f) => f.answer === "yes").every((f) => f.source === "company" || f.source === "other"));
  const out: string[] = [];
  if (!s.agent) return [l === "de" ? "Es gibt kein gültiges Zertifikat. Verlassen Sie sich nicht auf diesen Agenten." : "There is no valid certificate. Do not rely on this agent."];
  const name = clean(s.operator?.legal_name);
  out.push(l === "de" ? `${name} betreibt den Agenten ${clean(s.agent)}. ${clean(labelText(s.label, "de"))}.` : `${name} runs the agent ${clean(s.agent)}. ${clean(s.label)}.`);
  if (rule) out.push(rule.fits ? (l === "de" ? `Der Agent erfüllt die Regel "${rule.rule}".` : `The agent fits the rule "${rule.rule}".`) : l === "de" ? `Der Agent erfüllt die Regel "${rule.rule}" nicht. Es fehlen die Fragen ${rule.missing.map((m) => m.no).join(", ")}.` : `The agent does not fit the rule "${rule.rule}". Missing: questions ${rule.missing.map((m) => m.no).join(", ")}.`);
  const limits = row("amounts_limited");
  if (limits.answer === "yes") out.push(`${l === "de" ? "Grenzen" : "Limits"}: ${clean(limits.findings.find((f) => f.answer === "yes")!.why[l])}.`);
  if (nos.length) out.push(l === "de" ? `Ein klares Nein gibt es bei den Fragen ${q(nos)}.` : `The answer is no for questions ${q(nos)}.`);
  if (open.length) out.push(l === "de" ? `Niemand hat die Fragen ${q(open)} geprüft.` : `Nobody checked questions ${q(open)}.`);
  if (onlyCompany.length) out.push(l === "de" ? `Bei den Fragen ${q(onlyCompany)} steht nur eine Angabe des Unternehmens oder eines nicht benannten Dritten dahinter.` : `For questions ${q(onlyCompany)} there is only the word of the company, or of a third party you did not name.`);
  return out;
}

const cell = (v: string) => md(v);
// The agent holds the key of its receipts, so also a currency can be any text.
const money = (x: { amount: string; currency: string }) => cell(`${x.amount} ${x.currency}`);
const lines = (n: number[]) => (n.length ? `${n.slice(0, 20).join(", ")}${n.length > 20 ? `, … (+${n.length - 20})` : ""}` : "-");
const table = (head: string[], rows: string[][]) => [`| ${head.join(" | ")} |`, `|${head.map(() => "---").join("|")}|`, ...rows.map((r) => `| ${r.join(" | ")} |`), ""];

/** The working paper of an auditor. It is a list of evidence, and it says itself that it is no audit opinion. */
export function workingPaper(s: AnswerSheet, r: AuditReport, l: Lang, x: { rule?: RuleResult; ledger?: LedgerResult; map?: string } = {}): string {
  const de = l === "de";
  const o: string[] = [];
  o.push(de ? `# Arbeitspapier: KI-Agent, ${r.period.from} bis ${r.period.to} (UTC)` : `# Working paper: AI agent, ${r.period.from} to ${r.period.to} (UTC)`, "");
  o.push(
    de
      ? "Dieses Papier listet Nachweise auf. Es ist kein Prüfungsurteil und kein Testat. Der Prüfer entscheidet, ob die Nachweise ausreichen."
      : "This paper lists evidence. It is not an audit opinion. The auditor decides if the evidence is enough.",
    "",
  );
  o.push(de ? "## Zusammenfassung" : "## Summary", "", ...summary(s, l, x.rule).map((v) => `- ${cell(v)}`), ...s.notes.map((n) => `- ${cell(n[l])}`), "");
  o.push(de ? "## Beschreibung des Agenten (vom Unternehmen zu ergänzen und zu unterschreiben)" : "## Description of the agent (the company completes and signs it)", "");
  const c = r.certificate && r.certificate.checked ? r.certificate : undefined;
  const blank = "________________";
  o.push(
    ...table(de ? ["Punkt", "Inhalt"] : ["Item", "Content"], [
      [de ? "Unternehmen" : "Company", cell(s.operator ? `${s.operator.legal_name}, ${s.operator.domain}` : blank)],
      ["Agent", cell(s.agent ?? blank)],
      [de ? "Zertifikat" : "Certificate", cell(s.serial ? `${s.serial}, ${labelText(s.label, l)}` : blank)],
      [de ? "Erlaubte Handlungen" : "Allowed actions", cell(c?.mandate?.actions.join(", ") ?? blank)],
      [de ? "Betroffene Konten und Abschlussposten" : "Accounts and items of the financial statements", blank],
      [de ? "Quellen der Daten" : "Sources of the data", blank],
      [de ? "Vor- und nachgelagerte Kontrollen durch Menschen" : "Controls by people before and after the agent", blank],
      [de ? "Vertretung bei Ausfall des Agenten" : "What happens when the agent fails", blank],
    ]),
  );
  o.push(de ? "## Fragen und Antworten" : "## Questions and answers", "");
  o.push(
    ...table(["Nr.", w[l].question, w[l].answer, de ? "Begründung" : "Reason", w[l].who, w[l].proof], s.rows.flatMap((row) => row.findings.map((f, i) => [i ? "" : String(row.no), i ? "" : cell(row.question[l]), ANSWER_LABEL[f.answer][l], cell(f.why[l]), cell(source(f, l) || "-"), (f.proof ?? []).map((h) => `\`${h.slice(0, 16)}\``).join(" ") || "-"]))),
  );
  if (x.ledger) {
    const g = x.ledger;
    o.push(de ? "## Zahlungen und Belege" : "## Payments and receipts", "");
    o.push(
      de
        ? `Datei mit der Prüfsumme \`${g.file_sha256}\`${x.map ? `, gelesen mit ${cell(x.map)}` : ""}. Eine Zahlung passt zu einem Beleg, wenn Betrag und Währung gleich sind und die Zahlung höchstens einen Tag vor und ${g.days} Tage nach dem Beleg liegt.`
        : `File with the checksum \`${g.file_sha256}\`${x.map ? `, read with ${cell(x.map)}` : ""}. A payment fits a receipt when amount and currency are equal, and the payment is at most one day before and ${g.days} days after the receipt.`,
      "",
    );
    o.push(...table(de ? ["Ergebnis", "Anzahl"] : ["Result", "Number"], [
      [de ? "Zahlungen im Zeitraum" : "Payments in the period", String(g.payments)],
      [de ? "Zahlungen außerhalb des Zeitraums (nicht verglichen)" : "Payments outside the period (not compared)", String(g.outside_period)],
      [de ? "Zeilen in der anderen Richtung (nicht verglichen)" : "Lines in the other direction (not compared)", String(g.left_out.other_direction)],
      [de ? "Zeilen mit Betrag 0 (nicht verglichen)" : "Lines with the amount 0 (not compared)", String(g.left_out.zero)],
      [de ? "Zeilen mit einem Umbruch in einer Zelle (bitte ansehen: dort kann eine Zahlung stehen)" : "Lines with a line break inside a cell (look at them: a payment can hide there)", lines(g.left_out.line_breaks)],
      [de ? "Zugeordnet" : "Matched", String(g.matched.length)],
      [de ? "Zahlung ohne Beleg" : "Payment without a receipt", String(g.no_receipt.length)],
      [de ? "Zahlung auf ein anderes Konto als im Aufruf" : "Payment to another account than the call named", String(g.other_account.length)],
      [de ? "Zugeordnet, aber das Konto wurde nicht verglichen" : "Matched, but the account was not compared", String(g.account_not_checked)],
      [de ? "Zugeordnet, aber der Verwendungszweck nennt nichts aus dem Aufruf" : "Matched, but the reference names nothing of the call", String(g.reference_not_found)],
      [de ? "Beleg ohne Zahlung" : "Receipt without a payment", String(g.no_payment.length)],
      [de ? "Belege mit Betrag, deren Handlung laut Mandat kein Geld bewegt (nicht verglichen)" : "Receipts with an amount whose action moves no money by the mandate (not compared)", String(g.other_actions.length)],
      [de ? "Belege mit unlesbarem Betrag" : "Receipts with an amount that cannot be read", String(g.unreadable_receipts)],
      [de ? "Unklare Fälle" : "Cases that are not clear", String(g.not_clear.length)],
    ]));
    if (g.no_receipt.length) o.push(de ? "### Zahlungen ohne Beleg" : "### Payments without a receipt", "", ...table(de ? ["Zeile", "Datum", "Betrag", "Verwendungszweck"] : ["Line", "Day", "Amount", "Reference"], g.no_receipt.slice(0, 200).map((p) => [String(p.row), p.date, money(p), cell(p.ref ?? "-")])));
    if (g.other_account.length) o.push(de ? "### Zahlungen auf ein anderes Konto" : "### Payments to another account", "", ...table(de ? ["Zeile", "Datum", "Betrag", "Konto laut Bank", "Protokollzeile"] : ["Line", "Day", "Amount", "Account in the bank file", "Log line"], g.other_account.slice(0, 200).map((x) => [String(x.payment.row), x.payment.date, money(x.payment), cell(x.payment.account ?? "-"), String(x.receipt.line)])));
    if (g.no_payment.length) o.push(de ? "### Belege ohne Zahlung" : "### Receipts without a payment", "", ...table(de ? ["Protokollzeile", "Datum", "Betrag", "Handlung"] : ["Log line", "Day", "Amount", "Action"], g.no_payment.slice(0, 200).map((p) => [String(p.line), p.date, money(p), cell(p.action)])));
    if (g.not_clear.length) o.push(de ? "### Unklare Fälle" : "### Cases that are not clear", "", ...table(de ? ["Zahlungen (Zeilen)", "Belege (Protokollzeilen)", "Betrag", "Handlung", "Grund"] : ["Payments (lines)", "Receipts (log lines)", "Amount", "Action", "Reason"], g.not_clear.slice(0, 200).map((n) => [lines(n.payments.map((p) => p.row)), lines(n.receipts.map((p) => p.line)), money((n.payments[0] ?? n.receipts[0])!), cell([...new Set(n.receipts.map((p) => p.action))].slice(0, 3).join(", ") || "-"), n.why[l]])));
    if (Math.max(g.no_receipt.length, g.other_account.length, g.no_payment.length, g.not_clear.length) > 200) o.push(de ? "Jede Liste zeigt die ersten 200 Einträge. Alle stehen in der JSON-Ausgabe." : "Each list shows the first 200 entries. The JSON output has all of them.", "");
  }
  if (r.sample) {
    o.push(de ? "## Stichprobe" : "## Sample", "", de ? `${r.sample.n} von ${r.sample.population} Handlungen, Startwert \`${cell(r.sample.seed)}\`. Mit demselben Protokoll und Startwert entsteht dieselbe Stichprobe.` : `${r.sample.n} of ${r.sample.population} actions, seed \`${cell(r.sample.seed)}\`. The same log and seed give the same sample.`, "");
    o.push(...table(de ? ["Protokollzeile", "Zeit (UTC)", "Handlung", "Betrag", "Freigabe durch", "Prüfer: Ergebnis"] : ["Log line", "Time (UTC)", "Action", "Amount", "Approved by", "Auditor: result"], r.sample.rows.map((a) => [String(a.index), cell(a.ts), cell(a.action), cell(a.amount ? `${a.amount} ${a.currency ?? ""}` : "-"), cell(a.approver ?? "-"), blank])));
  }
  o.push(de ? "## Für die nächste Periode aufbewahren" : "## Keep for the next period", "");
  o.push(r.log.head ? `\`--head ${r.log.head.count}:${r.log.head.last_sha256}${r.log.head.to ? `:${r.log.head.to}` : ""}\`` : "-", "");
  o.push(de ? "## Woher die Fragen kommen" : "## Where the questions come from", "");
  o.push(de ? `Fragenliste Version ${s.questions.version}, Prüfsumme \`${s.questions.sha256}\`. Auswahl durch Stet. Die genannten Stellen prüfen oder empfehlen Stet nicht.` : `List of questions version ${s.questions.version}, checksum \`${s.questions.sha256}\`. Stet chose them. The sources named here do not review or endorse Stet.`, "");
  o.push(...table(["Nr.", de ? "Quelle" : "Source"], s.rows.map((row) => [String(row.no), questionById(row.id)!.refs.map((f) => cell(`${f.name}${f.id ? ` ${f.id}` : ""}`)).join("; ")])));
  o.push(de ? "Geprüft von: ________________  Datum: ____________" : "Reviewed by: ________________  Date: ____________");
  return o.join("\n") + "\n";
}
