// The strict mandate parser (since 0.24). Every reader of a stet-mandate v1 goes through parseMandate: stet act check,
// stet act record, stet gateway, stet mandate sign|verify and stet agent init. The mandate summary a certificate
// carries is checked with mandatePartProblems (the verifier and the issuer).
// SECURITY CODE (rope 1): a mandate decides what an agent may do. A field this code does not know, a key that appears
// twice, or a value of the wrong type must never be read as "no limit". Everything here fails closed.
import type { MandateLimit } from "./agentcert";
import { parseApprovers, type Approver } from "./approval";
import { parseArgRules, type ArgRules } from "./argrules";
import { parseOnBehalf, type OnBehalfPolicy } from "./onbehalf";
import { parseStrictJson } from "./strict-json";

/** A decimal amount: digits, and at most 8 decimals (the same rule as receipts, approvals and deals). */
export const MANDATE_AMOUNT_RE = /^\d+(?:\.\d{1,8})?$/;
const CURRENCY_RE = /^[A-Z]{3}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

// Notes for people: strings at the top level only. They cannot change what is enforced and are not copied into the
// certificate summary; the mandate hash and signature cover them like every other byte of the file.
const NOTE_KEYS = ["$schema", "description", "comment"];
const MANDATE_KEYS = [...NOTE_KEYS, "v", "type", "agent", "actions", "limits", "counterparties", "human_approval_over", "approvers", "tool_map", "on_behalf", "on_behalf_actions", "on_behalf_requires_signature", "arg_rules", "expires", "signed_by"];
const LIMIT_KEYS = ["action", "max_per_action", "max_per_day", "currency"];
/** The fields of a certificate's `mandate` and `mandate.summary` (schema/agent-cert.v1.schema.json). */
const PART_KEYS = ["summary", "uri", "sha256", "format", "signed_by", "signature"];
const SUMMARY_KEYS = ["actions", "limits", "counterparties", "human_approval_over", "approvers", "arg_rules", "on_behalf", "on_behalf_actions", "on_behalf_requires_signature"];

/** YYYY-MM-DD that is a day of the calendar (2027-02-31 is not). */
const isRealDate = (v: string): boolean => {
  if (!DATE_RE.test(v)) return false;
  const t = Date.parse(`${v}T00:00:00Z`);
  return !Number.isNaN(t) && new Date(t).toISOString().slice(0, 10) === v;
};

const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);

/** Edit distance, for the "did you mean" hint only. */
function distance(a: string, b: string): number {
  const row = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    let prev = row[0]!;
    row[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const cur = row[j]!;
      row[j] = Math.min(row[j]! + 1, row[j - 1]! + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = cur;
    }
  }
  return row[b.length]!;
}

/** `unknown field "limit" (did you mean "limits"?)`; `at` is the path of the object that holds it ("" for the top). */
function unknownField(k: string, known: string[], at: string): string {
  const near = known.map((n) => [n, distance(k.toLowerCase(), n)] as const).filter((x) => x[1] <= 2).sort((a, b) => a[1] - b[1])[0];
  return `${at ? `${at}: ` : ""}unknown field ${JSON.stringify(k)}${near ? ` (did you mean ${JSON.stringify(near[0])}?)` : ""}`;
}

/** "250.00 USD" → { amount, currency }, else undefined. */
export function parseApproval(v: string): { amount: string; currency: string } | undefined {
  const m = /^(\d+(?:\.\d{1,8})?)\s+([A-Z]{3})$/.exec(v.trim());
  return m ? { amount: m[1]!, currency: m[2]! } : undefined;
}

export interface LimitRules {
  isoCurrency: boolean; // the currency must be three capital letters
  needMax: boolean; // a limit must set max_per_action or max_per_day
  /**
   * Certificates issued before LEGACY_SUMMARY_BEFORE only: an unknown field in a limit entry and a second limit for
   * one action are reported here (a warning) and are not problems. 0.23.0 enforced such summaries correctly.
   */
  tolerate?: (warning: string) => void;
}

/**
 * Problems of a `limits` list, each with its path (`limits[0].max_per_action ...`). `at`: the path of the list.
 * A mandate file and a new request use the strict rules. A certificate summary keeps the looser rule "a string" for
 * the currency, so a certificate issued before 0.24 does not turn invalid over the letter case of a currency.
 */
export function limitsProblems(v: unknown, at: string, o: LimitRules): string[] {
  if (!Array.isArray(v)) return [`${at} must be a list of { action, max_per_action, max_per_day, currency }`];
  const p: string[] = [];
  const seen = new Set<string>();
  v.forEach((l, i) => {
    const here = `${at}[${i}]`;
    if (!isObj(l)) return void p.push(`${here} must be an object { action, max_per_action, max_per_day, currency }`);
    const extra = Object.keys(l).filter((k) => !LIMIT_KEYS.includes(k));
    if (extra.length && o.tolerate) o.tolerate(`${here}: limit entry has fields this verifier does not know: ${extra.join(", ")}`);
    else for (const k of extra) p.push(unknownField(k, LIMIT_KEYS, here));
    if (typeof l.action !== "string" || !l.action) p.push(`${here}.action must be an action name (a non-empty string)`);
    else if (seen.has(l.action)) {
      if (o.tolerate) o.tolerate(`${here}.action: a second limit for ${JSON.stringify(l.action)}: every limit for the action must hold`);
      else p.push(`${here}.action: a second limit for ${JSON.stringify(l.action)}: one limit per action`);
    } else seen.add(l.action);
    if (typeof l.currency !== "string" || (o.isoCurrency ? !CURRENCY_RE.test(l.currency) : !l.currency)) p.push(`${here}.currency must be ${o.isoCurrency ? "an ISO 4217 code like USD (three capital letters)" : "a currency code (a non-empty string)"}`);
    for (const k of ["max_per_action", "max_per_day"]) {
      if (l[k] !== undefined && (typeof l[k] !== "string" || !MANDATE_AMOUNT_RE.test(l[k] as string))) p.push(`${here}.${k} must be a decimal string with at most 8 decimals like "250.00", not ${JSON.stringify(l[k])}`);
    }
    if (o.needMax && l.max_per_action === undefined && l.max_per_day === undefined) p.push(`${here} sets neither max_per_action nor max_per_day: add one of them (0.23 read such a limit as "an amount in this currency is needed"; write the amount limit you mean)`);
  });
  return p;
}

// ---------- tool_map (GATEWAY.md, Mapping) ----------

export interface ToolMapEntry {
  action: string;
  amount_arg?: string;
  currency_arg?: string;
  strict_args?: boolean; // only allowed_args (plus amount_arg and currency_arg) may be passed (review F-5)
  allowed_args?: string[];
  arg_names?: Record<string, string>; // since 0.15: argument name in the mandate's arg_rules -> the tool's argument name
}

const ENTRY_KEYS = ["action", "amount_arg", "currency_arg", "strict_args", "allowed_args", "arg_names"];

/** The mandate's optional tool_map. undefined when absent; throws when it is malformed (never a silent fallback). */
export function parseToolMap(v: unknown, where = "mandate"): Map<string, ToolMapEntry> | undefined {
  if (v === undefined) return undefined;
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error(`${where}: tool_map must be an object { "<tool>": { "action": "..." } }`);
  const out = new Map<string, ToolMapEntry>();
  for (const [tool, e] of Object.entries(v as Record<string, unknown>)) {
    if (!e || typeof e !== "object" || Array.isArray(e)) throw new Error(`${where}: tool_map.${tool} must be an object`);
    const x = e as Record<string, unknown>;
    for (const k of Object.keys(x)) if (!ENTRY_KEYS.includes(k)) throw new Error(`${where}: tool_map.${tool}: unknown field ${k}`);
    if (typeof x.action !== "string" || !x.action) throw new Error(`${where}: tool_map.${tool}.action must be a non-empty string`);
    for (const k of ["amount_arg", "currency_arg"]) if (x[k] !== undefined && (typeof x[k] !== "string" || !x[k])) throw new Error(`${where}: tool_map.${tool}.${k} must be a non-empty string`);
    if ((x.amount_arg === undefined) !== (x.currency_arg === undefined)) throw new Error(`${where}: tool_map.${tool}: amount_arg and currency_arg go together`);
    if (x.strict_args !== undefined && x.strict_args !== true) throw new Error(`${where}: tool_map.${tool}.strict_args must be true or left out`);
    if (x.allowed_args !== undefined && (!Array.isArray(x.allowed_args) || !x.allowed_args.every((a) => typeof a === "string" && a))) throw new Error(`${where}: tool_map.${tool}.allowed_args must be a list of argument names`);
    if ((x.strict_args === true) !== (x.allowed_args !== undefined)) throw new Error(`${where}: tool_map.${tool}: strict_args and allowed_args go together`);
    let arg_names: Record<string, string> | undefined;
    if (x.arg_names !== undefined) {
      const n = x.arg_names;
      if (!n || typeof n !== "object" || Array.isArray(n) || !Object.entries(n).every(([k, v]) => k && typeof v === "string" && v)) throw new Error(`${where}: tool_map.${tool}.arg_names must be an object { "<rule argument>": "<tool argument>" }`);
      arg_names = Object.fromEntries(Object.entries(n as Record<string, string>));
      // A target that is another mapped rule name, or an allowed_args entry that is a rule name mapped elsewhere,
      // would let the tool read an argument that no rule checked (review F-4).
      for (const [k, v] of Object.entries(arg_names)) {
        if (v !== k && Object.prototype.hasOwnProperty.call(arg_names, v) && arg_names[v] !== v) throw new Error(`${where}: tool_map.${tool}.arg_names: ${JSON.stringify(v)} is both a target and a mapped rule name`);
        if (v !== k && (x.allowed_args as string[] | undefined)?.includes(k)) throw new Error(`${where}: tool_map.${tool}: allowed_args lists ${JSON.stringify(k)}, which arg_names maps to ${JSON.stringify(v)}: list ${JSON.stringify(v)} instead`);
      }
    }
    out.set(tool, { action: x.action, amount_arg: x.amount_arg as string | undefined, currency_arg: x.currency_arg as string | undefined, ...(x.strict_args ? { strict_args: true, allowed_args: x.allowed_args as string[] } : {}), ...(arg_names ? { arg_names } : {}) });
  }
  // One action, two tools, one with an amount and one without: the second would skip the amount check (review F-4).
  const withAmount = new Map<string, boolean>();
  for (const [tool, e] of out) {
    const has = e.amount_arg !== undefined;
    if (withAmount.has(e.action) && withAmount.get(e.action) !== has) throw new Error(`${where}: tool_map maps ${e.action} with and without amount_arg (${tool}): every tool of a money action needs amount_arg and currency_arg`);
    withAmount.set(e.action, has);
  }
  return out;
}

// ---------- the mandate file ----------

/** A stet-mandate v1 after the strict check. `raw` is the document as written (no key twice, no unknown field). */
export interface ParsedMandate extends Partial<OnBehalfPolicy> {
  raw: Record<string, unknown>;
  agent?: string;
  actions: string[];
  limits?: MandateLimit[];
  counterparties?: string;
  human_approval_over?: string;
  approvers?: Approver[];
  tool_map?: Map<string, ToolMapEntry>;
  arg_rules?: ArgRules;
  arg_rules_raw?: Record<string, unknown>;
  expires?: string;
  signed_by?: string;
}

const NEAR_TYPE_RE = /^stet[-_ ]?mandat/i;
const PAIR_RE = /("(?:[^"\\]|\\.)*")\s*:\s*("(?:[^"\\]|\\.)*")/g;

/**
 * Does the file claim to be a Stet mandate? Then it must pass parseMandate: stet agent init never files such a
 * document as format "other", where no summary exists and no receipt can be checked against it.
 * The answer comes from the parsed document, not from the text: a JSON object whose top-level `type`, after JSON
 * decoding and under a UTF-8 byte order mark, starts like "stet-mandate" in any letter case ("Stet-Mandate",
 * "stet_mandate", "stet-mandat"). A key that appears twice is looked at in every copy. A mention of the word in
 * another field, in a nested object or in a text file is not a claim. A UTF-16 file throws: Stet reads UTF-8, and a
 * UTF-16 mandate would pass as an unreadable document.
 */
export function claimsStetMandate(bytes: Buffer, file: string): boolean {
  const utf16 = (bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes[0] === 0xfe && bytes[1] === 0xff) || (bytes.length >= 4 && ((bytes[0] !== 0 && bytes[1] === 0 && bytes[2] !== 0 && bytes[3] === 0) || (bytes[0] === 0 && bytes[1] !== 0 && bytes[2] === 0 && bytes[3] !== 0)));
  if (utf16) throw new Error(`${file} is UTF-16 text (it has NUL bytes): save it as UTF-8`);
  const text = bytes.toString("utf8").replace(/^\uFEFF/, "");
  let d: unknown;
  try {
    d = JSON.parse(text);
  } catch {
    return false;
  }
  if (!isObj(d)) return false;
  if (typeof d.type === "string" && NEAR_TYPE_RE.test(d.type.trim())) return true;
  // `type` twice (JSON.parse kept the last one): look at every "type": "<string>" pair of a document with a
  // duplicate key. Only then, so a nested `type` in a well-formed document of another kind is not a claim.
  try {
    parseStrictJson(text);
    return false;
  } catch {
    for (const m of text.matchAll(PAIR_RE)) {
      try {
        if (JSON.parse(m[1]!) === "type" && NEAR_TYPE_RE.test(String(JSON.parse(m[2]!)).trim())) return true;
      } catch {
        // not a JSON string: skip
      }
    }
    return false;
  }
}

/**
 * Parse a stet-mandate v1 strictly (schema/mandate.v1.schema.json). Throws with the file, the path and the field:
 * a key that appears twice at any depth, an unknown field at any level, a value of the wrong type, an amount with
 * more than 8 decimals, two limits for one action, and a limit, argument rule or on_behalf entry for an action that
 * `actions` does not list (each is a typo that would silently remove a restriction).
 */
export function parseMandate(text: string, where: string): ParsedMandate {
  if (text.charCodeAt(0) === 0xfeff) throw new Error(`${where} starts with a byte order mark (BOM): save it as UTF-8 without a BOM`);
  let d: unknown;
  try {
    d = parseStrictJson(text);
  } catch (e) {
    const msg = (e as Error).message;
    throw new Error(/^duplicate key /.test(msg) ? `${where}: ${msg}: a key may appear only once in a mandate (the second one would silently replace the first)` : `${where} is not valid JSON: ${msg}`);
  }
  if (!isObj(d) || d.type !== "stet-mandate" || d.v !== 1) throw new Error(`${where} is not a stet-mandate v1`);
  const p: string[] = [];
  for (const k of Object.keys(d)) if (!MANDATE_KEYS.includes(k)) p.push(unknownField(k, MANDATE_KEYS, ""));
  const str = (k: string) => {
    if (d[k] !== undefined && typeof d[k] !== "string") p.push(`${k} must be a string, not ${JSON.stringify(d[k])}`);
  };
  for (const k of [...NOTE_KEYS, "agent", "counterparties", "human_approval_over", "expires", "signed_by"]) str(k);
  const actionsOk = Array.isArray(d.actions) && d.actions.every((a) => typeof a === "string" && a);
  if (!actionsOk) p.push("actions must be a list of action names (non-empty strings)");
  const actions = actionsOk ? (d.actions as string[]) : [];
  const listed = (action: string, at: string) => {
    if (actionsOk && !actions.includes(action)) p.push(`${at}: ${JSON.stringify(action)} is not in actions (${actions.join(", ")}): a rule for an action the mandate does not list never applies`);
  };
  if (d.limits !== undefined) {
    const lp = limitsProblems(d.limits, "limits", { isoCurrency: true, needMax: true });
    p.push(...lp);
    if (!lp.length) (d.limits as MandateLimit[]).forEach((l, i) => listed(l.action, `limits[${i}].action`));
  }
  if (typeof d.human_approval_over === "string" && !parseApproval(d.human_approval_over)) p.push(`human_approval_over must be "<amount> <currency>" like "250.00 USD" (at most 8 decimals), not ${JSON.stringify(d.human_approval_over)}`);
  if (typeof d.expires === "string" && !isRealDate(d.expires)) p.push(`expires must be a date YYYY-MM-DD, not ${JSON.stringify(d.expires)}`);
  if (p.length) throw new Error(`${where}: ${p.join("; ")}`);
  // The parsers below throw with `where` and the path (approvers[0], tool_map.<tool>, arg_rules.<action>.<argument>).
  const approvers = parseApprovers(d.approvers, where);
  const tool_map = parseToolMap(d.tool_map, where);
  const arg_rules = parseArgRules(d.arg_rules, where);
  const onBehalf = parseOnBehalf(d, where);
  for (const [tool, e] of tool_map ?? []) listed(e.action, `tool_map.${tool}.action`);
  for (const action of arg_rules?.keys() ?? []) listed(action, `arg_rules.${action}`);
  for (const action of Object.keys(onBehalf?.on_behalf_actions ?? {})) listed(action, `on_behalf_actions.${action}`);
  if (p.length) throw new Error(`${where}: ${p.join("; ")}`);
  return {
    raw: d,
    agent: d.agent as string | undefined,
    actions,
    limits: d.limits as MandateLimit[] | undefined,
    counterparties: d.counterparties as string | undefined,
    human_approval_over: d.human_approval_over as string | undefined,
    approvers,
    tool_map,
    arg_rules,
    arg_rules_raw: d.arg_rules as Record<string, unknown> | undefined,
    expires: d.expires as string | undefined,
    signed_by: d.signed_by as string | undefined,
    ...onBehalf,
  };
}

// ---------- the mandate part of a certificate ----------

/**
 * Certificates whose `issued` is before this time were made by 0.23 or older, which copied `limits` from the mandate
 * into the signed summary as written. For them only, the verifier keeps two things 0.23.0 enforced correctly and
 * reports each as a warning, never silently: unknown fields inside a `summary.limits[]` entry, and a second limit for
 * one action (every limit must hold). Also a stet-mandate-v1 certificate without a summary (0.23 could issue one).
 * New issuance has no such tolerance. AGENT-CERT.md, "Certificates issued before 0.24".
 */
export const LEGACY_SUMMARY_BEFORE = "2027-02-01T00:00:00Z";

export interface PartRules {
  hidden: boolean; // the certificate has hidden fields (_sd), so summary.actions may be one of them
  /** "new": a request at issuance (strict, as a mandate file). "verify": a certificate someone else issued. */
  mode: "new" | "verify";
  /** verify only: the certificate's `issued`. Before LEGACY_SUMMARY_BEFORE the legacy tolerance applies. */
  issued?: unknown;
  warnings?: string[]; // receives the legacy warnings
}

/**
 * Shape problems of a certificate's (or request's) `mandate`: unknown fields in `mandate` and `mandate.summary`, and
 * the types of summary.actions, limits, counterparties and human_approval_over. approvers, on_behalf and arg_rules
 * have their own checks (certShapeProblems). Never throws.
 */
export function mandatePartProblems(m: unknown, o: PartRules): string[] {
  if (!isObj(m)) return [];
  const strict = o.mode === "new";
  const legacy = !strict && typeof o.issued === "string" && Date.parse(o.issued) < Date.parse(LEGACY_SUMMARY_BEFORE);
  const warn = (w: string) => o.warnings?.push(`mandate.summary: ${w} (certificate issued before ${LEGACY_SUMMARY_BEFORE.slice(0, 10)}: accepted, since 0.24 new certificates cannot carry this)`);
  const p: string[] = [];
  for (const k of Object.keys(m)) if (!PART_KEYS.includes(k)) p.push(`unknown field mandate.${k}`);
  const s = m.summary;
  if (s === undefined) {
    // A Stet mandate without a summary: no verifier can check a receipt against it.
    if (m.format === "stet-mandate-v1") {
      if (legacy) warn("format stet-mandate-v1 without a summary: act receipts cannot be checked against this mandate");
      else p.push("mandate.format stet-mandate-v1 needs mandate.summary");
    }
    return p;
  }
  if (!isObj(s)) return [...p, "mandate.summary must be an object"];
  for (const k of Object.keys(s)) if (!SUMMARY_KEYS.includes(k)) p.push(`unknown field mandate.summary.${k}`);
  const actionsOk = Array.isArray(s.actions) && s.actions.every((a) => typeof a === "string" && (!strict || a));
  if (s.actions === undefined ? !o.hidden : !actionsOk) p.push(`mandate.summary.actions must be a list of ${strict ? "action names (non-empty strings)" : "strings"}`);
  if (s.limits !== undefined) {
    const lp = limitsProblems(s.limits, "mandate.summary.limits", { isoCurrency: strict, needMax: strict, ...(legacy ? { tolerate: (w: string) => warn(w.replace(/^mandate\.summary\./, "")) } : {}) });
    p.push(...lp);
    if (strict && !lp.length && actionsOk) (s.limits as MandateLimit[]).forEach((l, i) => !(s.actions as string[]).includes(l.action) && p.push(`mandate.summary.limits[${i}].action: ${JSON.stringify(l.action)} is not in actions`));
  }
  if (s.counterparties !== undefined && typeof s.counterparties !== "string") p.push("mandate.summary.counterparties must be a string");
  if (s.human_approval_over !== undefined && (typeof s.human_approval_over !== "string" || !parseApproval(s.human_approval_over))) p.push('mandate.summary.human_approval_over must be "<amount> <currency>" like "250.00 USD"');
  return p;
}
