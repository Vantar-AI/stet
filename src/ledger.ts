// Payments from the bank or the ERP against the receipts of the agent (AUDITORS.md, Payments against receipts).
// An auditor needs both directions: a payment without a receipt went around the log, and a receipt without a payment
// did not happen or stands elsewhere. A pair is "matched" only when no other pair is possible. The rest is "not clear".
import type { ActRow } from "./audit";
import { AMOUNT_RE, CURRENCY_RE } from "./bounds";
import { compareDecimal } from "./deal";
import { canonical, sha } from "./keys";

export interface LedgerMap {
  date: string;
  amount: string;
  currency: string; // a column, or a fixed code like EUR when no column has that name
  ref?: string;
  account?: string; // since 0.28: the bank account that got the money
  decimal?: "," | "."; // when the file does not show it
  only?: "negative" | "positive"; // a bank file has both directions: which one are the payments out
}
export interface Payment {
  row: number; // the line of the file, the head line is 1
  date: string; // YYYY-MM-DD
  amount: string; // without sign and without zeros at the end
  currency: string;
  ref?: string;
  account?: string;
}
export interface ReceiptRef {
  id: string;
  line: number;
  date: string;
  amount: string;
  currency: string;
  action: string;
  failed?: true; // the receipt says that the call failed
}
export interface LedgerResult {
  file_sha256: string;
  days: number;
  payments: number; // in the period
  outside_period: number;
  /** Lines of the file that are no payment here. Every one is counted: nothing disappears without a number. */
  left_out: LeftOut;
  receipts: number; // receipts of money actions that ran or may have run
  other_actions: ReceiptRef[]; // they name an amount, but by the mandate their action moves no money: they cover no payment
  unreadable_receipts: number; // the amount or the currency is not in the form of Stet
  matched: { payment: Payment; receipt: ReceiptRef; by: "amount_and_day" | "reference" | "account" }[];
  /** Since 0.28: the payment and the receipt belong together, but the money went to another account than the call named. */
  other_account: { payment: Payment; receipt: ReceiptRef }[];
  /** Since 0.28, with account= in --map: matched payments whose account nobody could compare (no arguments, or no account in them). */
  account_not_checked: number;
  /** Since 0.28, with the arguments: matched payments whose reference names nothing of the call. Not proof of anything: many banks cut or change the text. Not counted when the account is the one of the call. */
  reference_not_found: number;
  no_receipt: Payment[];
  no_payment: ReceiptRef[];
  not_clear: { payments: Payment[]; receipts: ReceiptRef[]; why: { en: string; de: string } }[];
}

export interface LeftOut {
  other_direction: number; // only=negative or only=positive
  zero: number;
  line_breaks: number[]; // lines that were compared, but a cell in quotes goes over several lines: a quote can swallow a payment, so a person looks
}
export const MAX_LEDGER_BYTES = 50 * 1024 * 1024;
export const DEFAULT_LEDGER_DAYS = 3;
const MAX_ROWS = 200_000;

/** CSV as spreadsheets write it: quotes, line breaks inside quotes, "," or ";" or a tab between the cells. */
export function parseCsv(text: string): { row: number; cells: string[] }[] {
  // A single CR ends a line too: other programs read it so, and a payment behind it must not disappear.
  const s = text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  const head = /^[^\n]*/.exec(s)![0].replace(/"[^"]*"/g, "");
  const count = (c: string) => head.split(c).length - 1;
  const sep = [";", "\t", ","].sort((a, b) => count(b) - count(a))[0]!;
  const out: { row: number; cells: string[] }[] = [];
  let [cells, cell, inQuotes, line, start] = [[] as string[], "", false, 1, 1];
  const endRow = () => {
    cells.push(cell);
    if (cells.some((c) => c.trim() !== "")) out.push({ row: start, cells });
    if (out.length > MAX_ROWS) throw new Error(`the file has more than ${MAX_ROWS} lines: split it by period`);
    [cells, cell] = [[], ""];
  };
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (c === "\n") line++;
    if (inQuotes) {
      if (c !== '"') cell += c;
      else if (s[i + 1] === '"') [cell, i] = [cell + '"', i + 1];
      else inQuotes = false;
    } else if (c === '"' && cell === "") inQuotes = true;
    else if (c === sep) [cells, cell] = [[...cells, cell], ""];
    else if (c === "\n") {
      endRow();
      start = line;
    } else cell += c;
  }
  if (inQuotes) throw new Error(`a quote that opens in the line ${start} never closes`);
  if (cell !== "" || cells.length) endRow();
  return out;
}

/** "date=Buchungstag,amount=Betrag,currency=EUR,ref=Zweck,decimal=comma,only=negative" */
export function parseMap(v: string): LedgerMap {
  const m: Record<string, string> = {};
  for (const part of v.split(",")) {
    const at = part.indexOf("=");
    const k = part.slice(0, at).trim();
    const x = part.slice(at + 1).trim();
    if (at < 1 || !x || !["date", "amount", "currency", "ref", "account", "decimal", "only"].includes(k) || m[k] !== undefined) throw new Error(`--map: "${part.trim()}" is not one of date=, amount=, currency=, ref=, account=, decimal=comma|point, only=negative|positive (each once)`);
    m[k] = x;
  }
  for (const k of ["date", "amount", "currency"]) if (!m[k]) throw new Error(`--map needs ${k}=<name of the column>${k === "currency" ? " or a fixed code, like currency=EUR" : ""}`);
  if (m.decimal && !["comma", "point"].includes(m.decimal)) throw new Error("--map: decimal must be comma or point");
  if (m.only && !["negative", "positive"].includes(m.only)) throw new Error("--map: only must be negative or positive");
  return { date: m.date!, amount: m.amount!, currency: m.currency!, ...(m.ref ? { ref: m.ref } : {}), ...(m.account ? { account: m.account } : {}), ...(m.decimal ? { decimal: m.decimal === "comma" ? "," : "." } : {}), ...(m.only ? { only: m.only as LedgerMap["only"] } : {}) };
}

const trimmed = (a: string) => {
  const [i, f = ""] = a.split(".");
  const frac = f.replace(/0+$/, "");
  return `${i!.replace(/^0+(?=\d)/, "")}${frac ? `.${frac}` : ""}`;
};

/** An amount as banks write it: 1.234,56 or 1,234.56 or -900.00. "1.234" can be two amounts: an error, never a guess. */
export function readAmount(v: string, decimal?: "," | "."): { amount: string; negative: boolean } {
  let s = v.replace(/[\s\u00a0\u202f']/g, "").replace(/\u2212/g, "-");
  const negative = /^-|-$|^\(.*\)$/.test(s);
  s = s.replace(/^[-+(]|[-+)]$/g, "");
  const bad = (why: string) => new Error(`"${v}" ${why}`);
  if (!/^\d[\d.,]*$/.test(s)) throw bad("is not an amount");
  let d = decimal;
  if (!d) {
    const [c, p] = [s.lastIndexOf(","), s.lastIndexOf(".")];
    if (c >= 0 && p >= 0) d = c > p ? "," : ".";
    else if (c >= 0 || p >= 0) {
      const mark = c >= 0 ? "," : ".";
      if (s.split(mark).length > 2) d = mark === "," ? "." : ",";
      else if (s.length - 1 - s.lastIndexOf(mark) === 3) throw bad("can mean two amounts: add decimal=comma or decimal=point to --map");
      else d = mark;
    } else d = ".";
  }
  const group = d === "," ? "." : ",";
  const [whole = "", frac, more] = s.split(d);
  if (more !== undefined || (frac !== undefined && frac.includes(group))) throw bad("is not an amount");
  if (whole.includes(group) && !new RegExp(`^\\d{1,3}(\\${group}\\d{3})+$`).test(whole)) throw bad("is not an amount");
  const amount = `${whole.replaceAll(group, "") || "0"}${frac ? `.${frac}` : ""}`;
  if (!AMOUNT_RE.test(amount)) throw bad("is not an amount");
  return { amount: trimmed(amount), negative };
}

/** 2026-12-24, 24.12.2026 or 2026-12-24T…: 01/02/2026 is two different days, so it is an error. */
export function readDate(v: string): string {
  const s = v.trim();
  const iso = /^(\d{4}-\d{2}-\d{2})(?:$|[T ]\d)/.exec(s)?.[1];
  const de = /^(\d{1,2})\.(\d{1,2})\.(\d{4})$/.exec(s);
  const day = iso ?? (de ? `${de[3]}-${de[2]!.padStart(2, "0")}-${de[1]!.padStart(2, "0")}` : undefined);
  const at = day ? Date.parse(`${day}T00:00:00Z`) : NaN;
  if (Number.isNaN(at) || new Date(at).toISOString().slice(0, 10) !== day) throw new Error(`"${v}" is not a day like 2026-12-24 or 24.12.2026`);
  return day!;
}

export const readPayments = (text: string, m: LedgerMap): Payment[] => readLedger(text, m).payments;
const BREAK = /[\n\v\f\u0085\u2028\u2029]/; // what a program can show as a new line

export function readLedger(text: string, m: LedgerMap): { payments: Payment[]; left_out: LeftOut } {
  const rows = parseCsv(text);
  if (!rows.length) throw new Error("the file is empty");
  const head = rows[0]!.cells.map((c) => c.trim());
  const col = (name: string) => {
    const at = head.flatMap((h, i) => (h === name ? [i] : []));
    if (at.length > 1) throw new Error(`the column "${name}" stands ${at.length} times in the first line`);
    return at[0] ?? -1;
  };
  const need = (name: string) => {
    const i = col(name);
    if (i < 0) throw new Error(`no column "${name}" in the first line. It has: ${head.join(", ").slice(0, 300)}`);
    return i;
  };
  const [d, a] = [need(m.date), need(m.amount)];
  const c = col(m.currency);
  if (c < 0 && !/^[A-Z]{3}$/.test(m.currency)) need(m.currency);
  const r = m.ref ? need(m.ref) : -1;
  const to = m.account ? need(m.account) : -1;
  const out: (Payment & { negative: boolean })[] = [];
  const line_breaks = rows[0]!.cells.some((x) => BREAK.test(x)) ? [1] : [];
  for (const { row, cells } of rows.slice(1)) {
    try {
      if (cells.some((x, at) => !head[at] && x.trim() !== "")) throw new Error("it has a cell that belongs to no column of the first line: a payment could hide there");
      if (cells.some((x) => BREAK.test(x))) line_breaks.push(row);
      const { amount, negative } = readAmount(cells[a] ?? "", m.decimal);
      const currency = c < 0 ? m.currency : (cells[c] ?? "").trim().toUpperCase();
      if (!/^[A-Z]{3}$/.test(currency)) throw new Error(`"${currency}" is not a currency code`);
      const ref = r < 0 ? undefined : (cells[r] ?? "").trim() || undefined;
      const account = to < 0 ? undefined : (cells[to] ?? "").trim(); // an empty cell is kept: its account was not compared
      out.push({ row, date: readDate(cells[d] ?? ""), amount, currency, ...(ref ? { ref } : {}), ...(account !== undefined ? { account } : {}), negative });
    } catch (e) {
      throw new Error(`line ${row}: ${(e as Error).message}. Nothing was compared`);
    }
  }
  const counted = out.filter((p) => p.amount !== "0");
  if (!m.only && counted.some((p) => p.negative) && counted.some((p) => !p.negative)) throw new Error("the file has amounts with and without a minus: add only=negative or only=positive to --map, for the payments that go out");
  const payments = counted.filter((p) => !m.only || p.negative === (m.only === "negative")).map(({ negative: _n, ...p }) => p);
  return { payments, left_out: { other_direction: counted.length - payments.length, zero: out.length - counted.length, line_breaks } };
}

/** Arguments of calls that the company exports ({"id","args"} per line). They count only when their hash is in the receipt. */
export function readArgs(text: string, hashOf: (id: string) => string | undefined): Map<string, string[]> {
  const out = new Map<string, string[]>();
  text.split("\n").forEach((l, i) => {
    if (!l.trim()) return;
    let x: { id?: unknown; args?: unknown };
    try {
      x = JSON.parse(l);
    } catch {
      throw new Error(`the arguments file, line ${i + 1}: not JSON`);
    }
    if (typeof x?.id !== "string" || !x.args || typeof x.args !== "object") throw new Error(`the arguments file, line ${i + 1}: needs {"id": "<receipt id>", "args": {…}}`);
    const want = hashOf(x.id);
    if (want === undefined) return;
    if (sha(canonical(x.args)) !== want) throw new Error(`the arguments of ${x.id} are not the ones in its receipt`);
    const texts: string[] = [];
    const walk = (v: unknown) => {
      if (typeof v === "string" && v.trim().length >= 4) texts.push(v.trim());
      else if (v && typeof v === "object") Object.values(v).forEach(walk);
    };
    walk(x.args);
    out.set(x.id, texts);
  });
  return out;
}

const DAY = 86_400_000;
const days = (from: string, to: string) => Math.round((Date.parse(to) - Date.parse(from)) / DAY);
/** The reference as a whole word of the text in the bank file: INV-10 is not INV-100. */
const names = (text: string, ref: string) => {
  for (let at = text.indexOf(ref); at >= 0; at = text.indexOf(ref, at + 1)) if (!/[\p{L}\p{N}]/u.test(text[at - 1] ?? "") && !/[\p{L}\p{N}]/u.test(text[at + ref.length] ?? "")) return true;
  return false;
};

/** An account number without spaces and signs: "DE12 3456" is "DE123456". */
const plain = (s: string) => s.toUpperCase().replace(/[^A-Z0-9]/g, "");
/** An IBAN with the right check digits (ISO 13616): another long word is not taken for an account. RF is a creditor reference (ISO 11649) with the same check, and no country. */
export function isIban(s: string): boolean {
  const x = plain(s);
  if (!/^(?!RF)[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(x)) return false;
  let rest = 0;
  for (const c of x.slice(4) + x.slice(0, 4)) rest = Number(`${rest}${/\d/.test(c) ? c : c.charCodeAt(0) - 55}`) % 97;
  return rest === 1;
}
/**
 * Does a call name this account? undefined: it names none, or the file has a form that cannot be compared (hidden digits,
 * a short part, a national number that is not the end of the IBAN). `said`: named(texts of the call), so that a file
 * with thousands of rows reads each text once.
 */
interface Named { all: Set<string>; ibans: string[] }
const named = (texts: string[]): Named => ({ all: new Set(texts.map(plain)), ibans: texts.filter(isIban).map(plain) });
interface Account { plain: string; iban: boolean; ok: boolean }
const readAccount = (account: string): Account => {
  const a = plain(account);
  return { plain: a, iban: isIban(account), ok: a.length >= 8 && !/[^\p{L}\p{N}\s./-]/u.test(account) }; // not "****3000"
};
function sameAccount(a: Account, said: Named): boolean | undefined {
  if (!a.ok) return undefined;
  if (said.all.has(a.plain)) return true;
  if (!said.ibans.length) return undefined;
  if (a.iban) return false;
  return said.ibans.some((x) => x.endsWith(a.plain)) ? true : undefined; // a national number stands at the end of its IBAN
}
const letters = (s: string) => s.normalize("NFKC").toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");

/**
 * The most pairs that are possible at the same time: the payments beyond that number have no receipt for sure. Each
 * payment can have a receipt of the same number of days around it, so the first free one for the first payment is best.
 */
function mostPairs(ps: Payment[], rs: ReceiptRef[], near: (p: Payment, r: ReceiptRef) => boolean): [Payment, ReceiptRef][] {
  const byDate = <T extends { date: string }>(xs: T[]) => [...xs].sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : 0));
  const out: [Payment, ReceiptRef][] = [];
  const receipts = byDate(rs);
  let at = 0;
  for (const p of byDate(ps)) {
    while (at < receipts.length && !near(p, receipts[at]!) && receipts[at]!.date < p.date) at++; // too old for this one and all later ones
    if (at < receipts.length && near(p, receipts[at]!)) out.push([p, receipts[at++]!]);
  }
  return out;
}

/**
 * `money`: the actions that move money by the mandate. Only their receipts can cover a payment: else a call that only
 * reads an invoice could cover one. Without a mandate every receipt with an amount takes part, and answers.ts says no "yes".
 * `acts` must also hold the acts of the days around the period (LEDGER_EDGE days before and after).
 */
export const LEDGER_EDGE = 32;
export function compareLedger(all: Payment[], acts: ActRow[], o: { from: string; to: string; days?: number; fileSha256: string; args?: Map<string, string[]>; money?: ReadonlySet<string>; leftOut?: LeftOut }): LedgerResult {
  const window = o.days ?? DEFAULT_LEDGER_DAYS;
  const inPeriod = (d: string) => d >= o.from && d <= o.to;
  // Payments and receipts just outside the period take part, so that each finds its partner. They are not reported.
  const payments = all.filter((p) => days(p.date, o.from) <= window + 1 && days(o.to, p.date) <= window + 1);
  const counted = payments.filter((p) => inPeriod(p.date));
  const ran = acts.filter((x) => (x.amount !== undefined || x.currency !== undefined) && x.outcome !== "blocked" && !x.drill && x.signed_by !== "none");
  const readable = ran.filter((x) => AMOUNT_RE.test(x.amount ?? "") && CURRENCY_RE.test(x.currency ?? ""));
  const all_receipts: ReceiptRef[] = readable
    .map((x) => ({ id: x.id, line: x.index, date: x.ts.slice(0, 10), amount: trimmed(x.amount!), currency: x.currency!, action: x.action, ...(x.outcome === "error" ? { failed: true as const } : {}) }));
  const moves = (r: ReceiptRef) => !o.money || o.money.has(r.action);
  const receipts = all_receipts.filter(moves);
  const res: LedgerResult = { file_sha256: o.fileSha256, days: window, payments: counted.length, outside_period: all.length - counted.length, left_out: o.leftOut ?? { other_direction: 0, zero: 0, line_breaks: [] }, other_actions: all_receipts.filter((r) => !moves(r) && inPeriod(r.date)), unreadable_receipts: ran.filter((x) => !readable.includes(x) && inPeriod(x.ts.slice(0, 10))).length, receipts: receipts.filter((r) => !r.failed && inPeriod(r.date)).length, matched: [], other_account: [], account_not_checked: 0, reference_not_found: 0, no_receipt: [], no_payment: [], not_clear: [] };
  const usedP = new Set<Payment>();
  const usedR = new Set<ReceiptRef>();
  const near = (p: Payment, r: ReceiptRef) => days(r.date, p.date) >= -1 && days(r.date, p.date) <= window;
  const key = (x: { amount: string; currency: string }) => `${x.currency} ${x.amount}`;
  const byKey = new Map<string, { p: Payment[]; r: ReceiptRef[] }>();
  const group = (k: string) => byKey.get(k) ?? byKey.set(k, { p: [], r: [] }).get(k)!;
  for (const p of payments) group(key(p)).p.push(p);
  for (const r of receipts) group(key(r)).r.push(r);

  // Each text and each account is read once, and compared many times.
  const said = new Map<string, Named>();
  const saidOf = (r: ReceiptRef) => said.get(r.id) ?? said.set(r.id, named(o.args?.get(r.id) ?? [])).get(r.id)!;
  const accounts = new Map<string, Account>();
  const accountOf = (p: Payment) => accounts.get(p.account!) ?? accounts.set(p.account!, readAccount(p.account!)).get(p.account!)!;
  const same = (p: Payment, r: ReceiptRef) => sameAccount(accountOf(p), saidOf(r));

  const pair = (payment: Payment, receipt: ReceiptRef, by: "amount_and_day" | "reference" | "account") => {
    // The arguments of the call, when the company gave them and they are the ones in the receipt.
    const texts = o.args?.get(receipt.id);
    const account = payment.account === undefined ? undefined : same(payment, receipt);
    if (receipt.failed) res.not_clear.push({ payments: [payment], receipts: [receipt], why: { en: "the receipt says that the call failed, but there is a payment", de: "laut Beleg schlug der Aufruf fehl, aber es gibt eine Zahlung" } });
    else if (account === false) res.other_account.push({ payment, receipt });
    else {
      res.matched.push({ payment, receipt, by });
      if (!inPeriod(payment.date)) return;
      if (payment.account !== undefined && account === undefined) res.account_not_checked++;
      // Words of the call that could stand in the reference: not an account, not the amount.
      const words = (texts ?? []).filter((t) => !isIban(t) && !(AMOUNT_RE.test(t) && compareDecimal(t, receipt.amount) === 0));
      if (account !== true && payment.ref !== undefined && words.length && !words.some((t) => letters(payment.ref!).includes(letters(t)))) res.reference_not_found++;
    }
  };

  for (const g of byKey.values()) {
    // 1. A reference that the receipt proves (its arguments have the hash in it) and that only one pair shares.
    // Then the same with the account (since 0.28): two equal amounts to two suppliers are two pairs.
    for (const by of o.args ? (["reference", "account"] as const) : []) {
      const free = g.r.filter((r) => !usedR.has(r));
      const [ofP, ofR] = [new Map<Payment, { r: ReceiptRef; n: number }>(), new Map<ReceiptRef, number>()];
      for (const p of g.p) {
        if (usedP.has(p) || (by === "reference" ? p.ref : p.account) === undefined) continue;
        for (const r of free) {
          if (by === "reference" ? !(o.args!.get(r.id) ?? []).some((t) => names(p.ref!, t)) : same(p, r) !== true) continue;
          ofP.set(p, { r, n: (ofP.get(p)?.n ?? 0) + 1 });
          ofR.set(r, (ofR.get(r) ?? 0) + 1);
        }
      }
      for (const [p, { r, n }] of ofP) {
        if (n !== 1 || ofR.get(r) !== 1 || !near(p, r)) continue;
        pair(p, r, by);
        usedP.add(p);
        usedR.add(r);
      }
    }
    // Since 0.28: a payment whose account no call of these days names went to another account, whichever call it was.
    // Not a call that an equal payment to the right account needs: then this payment has no receipt.
    if (o.args) {
      const [ps, rs] = [g.p.filter((p) => p.account && !usedP.has(p)), g.r.filter((r) => !usedR.has(r) && !r.failed)];
      const foreign = ps.filter((p) => {
        const could = rs.filter((r) => near(p, r));
        return could.length > 0 && could.every((r) => same(p, r) === false);
      });
      if (foreign.length) {
        const right = new Map<string, Payment[]>();
        for (const p of ps) if (!foreign.includes(p)) right.set(accountOf(p).plain, [...(right.get(accountOf(p).plain) ?? []), p]);
        const taken = new Set<ReceiptRef>();
        for (const list of right.values()) for (const [, r] of mostPairs(list, rs.filter((r) => !taken.has(r) && same(list[0]!, r) === true), near)) taken.add(r);
        for (const p of foreign) {
          const receipt = rs.find((r) => !taken.has(r) && near(p, r));
          if (receipt) {
            res.other_account.push({ payment: p, receipt });
            taken.add(receipt);
            usedR.add(receipt);
          } else res.no_receipt.push(p);
          usedP.add(p);
        }
      }
    }
    // 2. The rest by amount, currency and day: groups of payments and receipts that could belong together.
    const [ps, rs] = [g.p.filter((p) => !usedP.has(p)).sort((a, b) => (a.date < b.date ? -1 : 1)), g.r.filter((r) => !usedR.has(r))];
    const seen = new Set<Payment>();
    for (const first of ps) {
      if (seen.has(first)) continue;
      const [cp, cr] = [new Set([first]), new Set<ReceiptRef>()];
      for (const p of cp) for (const r of rs) if (!cr.has(r) && near(p, r)) {
        cr.add(r);
        for (const q of ps) if (near(q, r)) cp.add(q);
      }
      cp.forEach((p) => seen.add(p));
      cr.forEach((r) => usedR.add(r));
      const [lp, lr] = [[...cp], [...cr]];
      if (!lr.length) {
        res.no_receipt.push(first); // the caller gives receipts from before the period too, so nothing can hide there
      } else if (lp.length === 1 && lr.length === 1) pair(lp[0]!, lr[0]!, "amount_and_day");
      else {
        const pairs = mostPairs(lp, lr, near).length;
        const over = lp.length - pairs;
        res.not_clear.push({ payments: lp, receipts: lr, why: {
          en: over ? `${lp.length} equal payments and ${lr.length} receipts: at least ${over} payment${over === 1 ? " has" : "s have"} no receipt` : `${lp.length} payments and ${lr.length} receipts with the same amount in these days`,
          de: over ? `${lp.length} gleiche Zahlungen und ${lr.length} Belege: mindestens ${over} ohne Beleg` : `${lp.length} Zahlungen und ${lr.length} Belege mit demselben Betrag in diesen Tagen`,
        } });
        // For sure too few receipts. Which payment it is, nobody can say from the amounts: name the last ones.
        if (over) res.no_receipt.push(...lp.slice(-over));
      }
    }
  }
  for (const r of receipts) {
    if (usedR.has(r) || r.failed) continue;
    if (days(r.date, o.to) < window) res.not_clear.push({ payments: [], receipts: [r], why: { en: "no payment in the period: it can stand after the last day", de: "keine Zahlung im Zeitraum: sie kann nach dem letzten Tag stehen" } });
    else res.no_payment.push(r);
  }
  // A receipt with this amount is there, but by the mandate its action moves no money. It covers nothing, and it would
  // be wrong to say that the log is silent: a person looks. Each such receipt speaks for one payment only.
  const others = all_receipts.filter((r) => !moves(r));
  res.no_receipt = res.no_receipt.filter((p) => {
    const at = others.findIndex((r) => key(r) === key(p) && near(p, r));
    if (at < 0) return true;
    res.not_clear.push({ payments: [p], receipts: others.splice(at, 1), why: { en: "the only receipt with this amount is of an action that moves no money by the mandate (limits, amount_actions)", de: "der einzige Beleg mit diesem Betrag gehört zu einer Handlung, die laut Mandat kein Geld bewegt (limits, amount_actions)" } });
    return false;
  });
  // Only what touches the period.
  const touches = (ps: Payment[], rs: ReceiptRef[]) => ps.some((p) => inPeriod(p.date)) || rs.some((r) => inPeriod(r.date));
  res.no_receipt = res.no_receipt.filter((p) => inPeriod(p.date));
  res.no_payment = res.no_payment.filter((r) => inPeriod(r.date));
  res.matched = res.matched.filter((m) => inPeriod(m.payment.date));
  res.other_account = res.other_account.filter((m) => inPeriod(m.payment.date));
  res.not_clear = res.not_clear.filter((n) => touches(n.payments, n.receipts));
  const order = (a: { row: number }, b: { row: number }) => a.row - b.row;
  res.no_receipt.sort(order);
  res.matched.sort((a, b) => order(a.payment, b.payment));
  return res;
}

/** Since 0.28: what a reader must know before "the log verifies": that line is about the log, not about the payments. */
export function ledgerNotes(l: LedgerResult): string[] {
  const n = (x: number, one: string, more = `${one}s`) => `${x} ${x === 1 ? one : more}`;
  const parts = [
    l.no_receipt.length ? `${n(l.no_receipt.length, "payment")} without a receipt` : "",
    l.other_account.length ? `${n(l.other_account.length, "payment")} to another account than the call named` : "",
    l.no_payment.length ? `${n(l.no_payment.length, "receipt")} without a payment` : "",
    l.not_clear.length ? `${n(l.not_clear.length, "case")} not clear` : "",
  ].filter(Boolean);
  return [
    ...(parts.length ? [`bank payments: only ${l.matched.length} of ${l.payments} matched (${parts.join(", ")}). A person must look at the others: the result line is about the log, not about the payments`] : []),
    ...(l.account_not_checked ? [`bank payments: the account of ${n(l.account_not_checked, "matched payment")} was not compared: the call names no IBAN, --ledger-args does not have the call, or the bank file has the account in another form`] : []),
    ...(l.reference_not_found ? [`bank payments: the reference of ${n(l.reference_not_found, "matched payment")} names nothing of the call, and no equal account confirms the payment. Banks cut and change such texts: look at a sample`] : []),
  ];
}
