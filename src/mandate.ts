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

const MANDATE_KEYS = ["v", "type", "agent", "actions", "limits", "counterparties", "human_approval_over", "approvers", "tool_map", "on_behalf", "on_behalf_actions", "on_behalf_requires_signature", "arg_rules", "expires", "signed_by"];
const LIMIT_KEYS = ["action", "max_per_action", "max_per_day", "currency"];
/** The fields of a certificate's `mandate` and `mandate.summary` (schema/agent-cert.v1.schema.json). */
const PART_KEYS = ["summary", "uri", "sha256", "format", "signed_by", "signature"];
const SUMMARY_KEYS = ["actions", "limits", "counterparties", "human_approval_over", "approvers", "arg_rules", "on_behalf", "on_behalf_actions", "on_behalf_requires_signature"];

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

/**
 * Problems of a `limits` list, each with its path (`limits[0].max_per_action ...`). `at`: the path of the list.
 * `isoCurrency`: the currency must be three capital letters (a mandate file). A certificate summary keeps the looser
 * rule "a string", so a certificate issued before 0.24 does not turn invalid over the letter case of a currency.
 */
export function limitsProblems(v: unknown, at: string, isoCurrency: boolean): string[] {
  if (!Array.isArray(v)) return [`${at} must be a list of { action, max_per_action, max_per_day, currency }`];
  const p: string[] = [];
  const seen = new Set<string>();
  v.forEach((l, i) => {
    const here = `${at}[${i}]`;
    if (!isObj(l)) return void p.push(`${here} must be an object { action, max_per_action, max_per_day, currency }`);
    for (const k of Object.keys(l)) if (!LIMIT_KEYS.includes(k)) p.push(unknownField(k, LIMIT_KEYS, here));
    if (typeof l.action !== "string" || !l.action) p.push(`${here}.action must be an action name (a non-empty string)`);
    else if (seen.has(l.action)) p.push(`${here}.action: a second limit for ${JSON.stringify(l.action)}: one limit per action`);
    else seen.add(l.action);
    if (typeof l.currency !== "string" || (isoCurrency ? !CURRENCY_RE.test(l.currency) : !l.currency)) p.push(`${here}.currency must be ${isoCurrency ? "an ISO 4217 code like USD (three capital letters)" : "a currency code (a non-empty string)"}`);
    for (const k of ["max_per_action", "max_per_day"]) {
      if (l[k] !== undefined && (typeof l[k] !== "string" || !MANDATE_AMOUNT_RE.test(l[k] as string))) p.push(`${here}.${k} must be a decimal string with at most 8 decimals like "250.00", not ${JSON.stringify(l[k])}`);
    }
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

/**
 * Does this text read as a stet-mandate v1 at all (type and v)? Only to tell a Stet mandate from another format
 * (stet agent init --mandate-format other). A document that says it is one must then pass parseMandate.
 */
export function looksLikeStetMandate(text: string): boolean {
  try {
    const d = JSON.parse(text) as unknown;
    return isObj(d) && d.type === "stet-mandate" && d.v === 1;
  } catch {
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
  for (const k of ["agent", "counterparties", "human_approval_over", "expires", "signed_by"]) str(k);
  const actionsOk = Array.isArray(d.actions) && d.actions.every((a) => typeof a === "string" && a);
  if (!actionsOk) p.push("actions must be a list of action names (non-empty strings)");
  const actions = actionsOk ? (d.actions as string[]) : [];
  const listed = (action: string, at: string) => {
    if (actionsOk && !actions.includes(action)) p.push(`${at}: ${JSON.stringify(action)} is not in actions (${actions.join(", ")}): a rule for an action the mandate does not list never applies`);
  };
  if (d.limits !== undefined) {
    const lp = limitsProblems(d.limits, "limits", true);
    p.push(...lp);
    if (!lp.length) (d.limits as MandateLimit[]).forEach((l, i) => listed(l.action, `limits[${i}].action`));
  }
  if (typeof d.human_approval_over === "string" && !parseApproval(d.human_approval_over)) p.push(`human_approval_over must be "<amount> <currency>" like "250.00 USD" (at most 8 decimals), not ${JSON.stringify(d.human_approval_over)}`);
  if (typeof d.expires === "string" && (!DATE_RE.test(d.expires) || Number.isNaN(Date.parse(`${d.expires}T00:00:00Z`)))) p.push(`expires must be a date YYYY-MM-DD, not ${JSON.stringify(d.expires)}`);
  if (p.length) throw new Error(`${where}: ${p.join("; ")}`);
  // The parsers below throw with `where` and the path (approvers[0], tool_map.<tool>, arg_rules.<action>.<argument>).
  const approvers = parseApprovers(d.approvers, where);
  const tool_map = parseToolMap(d.tool_map, where);
  const arg_rules = parseArgRules(d.arg_rules, where);
  const onBehalf = parseOnBehalf(d, where);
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
 * Shape problems of a certificate's (or request's) `mandate`: unknown fields in `mandate` and `mandate.summary`, and
 * the types of summary.actions, limits, counterparties and human_approval_over. approvers, on_behalf and arg_rules
 * have their own checks (certShapeProblems). `hidden`: the certificate has hidden fields (`_sd`), so `actions` may
 * be one of them. Never throws.
 */
export function mandatePartProblems(m: unknown, hidden: boolean): string[] {
  if (!isObj(m)) return [];
  const p: string[] = [];
  for (const k of Object.keys(m)) if (!PART_KEYS.includes(k)) p.push(`unknown field mandate.${k}`);
  const s = m.summary;
  if (s === undefined) return p;
  if (!isObj(s)) return [...p, "mandate.summary must be an object"];
  for (const k of Object.keys(s)) if (!SUMMARY_KEYS.includes(k)) p.push(`unknown field mandate.summary.${k}`);
  if (s.actions === undefined ? !hidden : !Array.isArray(s.actions) || !s.actions.every((a) => typeof a === "string")) p.push("mandate.summary.actions must be a list of strings");
  if (s.limits !== undefined) p.push(...limitsProblems(s.limits, "mandate.summary.limits", false));
  if (s.counterparties !== undefined && typeof s.counterparties !== "string") p.push("mandate.summary.counterparties must be a string");
  if (s.human_approval_over !== undefined && (typeof s.human_approval_over !== "string" || !parseApproval(s.human_approval_over))) p.push('mandate.summary.human_approval_over must be "<amount> <currency>" like "250.00 USD"');
  return p;
}
