// Delegation chain, the pure core (DELEGATION.md; draft, no command uses it).
// An agent hands a part of its mandate to a sub-agent's key for a short time: one signed `stet-delegation` link.
// A chain is the root certificate plus 1 to 3 links. This file holds the link format, its signature, the chain
// rules, the subset rule (grantSubset) and the run-time intersection (decideChain).
// NOTHING CALLS THIS FILE YET: no command, no gateway path, no receipt and no certificate field uses it.
// SECURITY CODE (rope 1): these checks will decide whether a sub-agent's call may run. Everything fails closed:
// what the code cannot read or cannot decide is refused. No file access, no network, no new crypto.
import { createPublicKey, randomBytes } from "node:crypto";
import { decide, mandateFromBytes, type ActInput, type Decided, type Decision, type MandateDoc } from "./act";
import { certSha, verifyCert, type AgentCert, type MandateLimit, type MandateSummary } from "./agentcert";
import { parseTtl } from "./approval";
import { firstTimeRule, historyProblems, rateRules, type HistoryRule } from "./historyrules";
import { AGENT_LEVELS, checkArgs, parseArgRules, RULE_KEYS, type ArgRule, type ArgRules } from "./argrules";
import { compareDecimal } from "./deal";
import { deepFreeze, isMarkedChain, isMarkedRoot, markChain, markMandate, markRoot, markedMandate } from "./delegation-internal";
import { logHeadProblem, logKeyStops, verifyLog, verifyRevocations, type IssuerDoc, type RevocationList } from "./issuer";
import { canonical, keyFingerprint, publicKeyAlg, publicPemOf, sealWith, sha, verifySealed, type SigningKey } from "./keys";
import { limitsProblems, parseApproval } from "./mandate";
import { AGENT_RE, isSignedOnly } from "./onbehalf";
import { parseSigned } from "./strict-json";

export const LINK_TYPE = "stet-delegation";
export const CHAIN_TYPE = "stet-delegation-chain";
/** Hard limits of version 1. A mandate can only lower them (the `delegation` policy). */
export const MAX_LINKS = 3;
export const MAX_WINDOW_MS = 24 * 3600 * 1000;
export const MAX_LINK_BYTES = 64 * 1024; // the canonical JSON of one link
export const MAX_CHAIN_BYTES = 256 * 1024; // a chain file
/** A link may be used this long before its not_before (clocks differ). There is no grace after not_after. */
/** How old the certificate check of a root may be when a chain is checked or used: the status max age (killswitch.ts). */
export const MAX_ROOT_AGE_S = 300;
export const CLOCK_SKEW_MS = 60 * 1000;
const MIN_TTL_MS = 30 * 1000;
const MAX_ACTIONS = 1000;

export type DelegationCode =
  | "delegation_bad_format"
  | "delegation_too_long"
  | "delegation_root_invalid"
  | "delegation_parent_hidden"
  | "delegation_not_allowed"
  | "delegation_root_mismatch"
  | "delegation_broken_chain"
  | "delegation_bad_signature"
  | "delegation_key_reuse"
  | "delegation_cross_operator"
  | "delegation_delegate_id"
  | "delegation_audience"
  | "delegation_window"
  | "delegation_not_yet_valid"
  | "delegation_expired"
  | "delegation_depth"
  | "delegation_widened"
  | "delegation_undecidable";

export class DelegationError extends Error {
  constructor(
    readonly code: DelegationCode,
    message: string,
  ) {
    super(message);
    this.name = "DelegationError";
  }
}

const HEX64 = /^[0-9a-f]{64}$/;
const ID_RE = /^[0-9a-f]{32}$/;
const SIG_RE = /^[A-Za-z0-9+/]{86}==$/;
const ACTION_RE = /^[^\s]{1,128}$/; // the rule of on_behalf_actions (onbehalf.ts)
/** The last part of a delegate id: the delegator's id, a dot, and this label (no dot inside). */
const LABEL_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const SERIAL_RE = /^[^\s]{1,128}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
// One form per time: UTC with Z, whole seconds or milliseconds.
const TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
// One form per amount: "<amount> <currency>" with one space (parseApproval also takes more spaces).
const SUM_RE = /^\d+(?:\.\d+)?$/; // a sum of amounts: plain digits (addDecimal reads "" and "-5" without an error)
const APPROVAL_RE = /^\d{1,18}(?:\.\d{1,8})? [A-Z]{3}$/;

/** The text of anything thrown, without a second throw. */
function errText(e: unknown): string {
  try {
    return String((e as Error)?.message ?? e);
  } catch {
    return "error";
  }
}
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);
const isInt = (v: unknown, min: number, max: number): v is number => typeof v === "number" && Number.isInteger(v) && !Object.is(v, -0) && v >= min && v <= max;

/** Milliseconds of a time string in the one accepted form that is a real instant, else undefined. */
function timeMs(v: unknown): number | undefined {
  if (typeof v !== "string" || !TIME_RE.test(v)) return undefined;
  const t = Date.parse(v);
  if (Number.isNaN(t)) return undefined;
  const iso = new Date(t).toISOString();
  return (v.length === 20 ? `${iso.slice(0, 19)}Z` : iso) === v ? t : undefined;
}
const isoSeconds = (ms: number) => `${new Date(ms).toISOString().slice(0, 19)}Z`;

/** YYYY-MM-DD that is a day of the calendar. */
const isRealDate = (v: unknown): v is string => typeof v === "string" && DATE_RE.test(v) && !Number.isNaN(Date.parse(`${v}T00:00:00Z`)) && new Date(Date.parse(`${v}T00:00:00Z`)).toISOString().slice(0, 10) === v;

/** The path of a member named __proto__ anywhere in a parsed JSON value, or undefined. */
function protoPath(v: unknown, at = ""): string | undefined {
  if (Array.isArray(v)) {
    for (let i = 0; i < v.length; i++) {
      const p = protoPath(v[i], `${at}[${i}]`);
      if (p !== undefined) return p;
    }
    return undefined;
  }
  if (!isObj(v)) return undefined;
  for (const k of Object.keys(v)) {
    if (k === "__proto__") return at || "the top level";
    const p = protoPath(v[k], at ? `${at}.${k}` : k);
    if (p !== undefined) return p;
  }
  return undefined;
}

/** A public key PEM in the one form Stet writes (SPKI, Ed25519 or P-256, not of small order), else why not. */
function keyProblem(pem: unknown): string | undefined {
  if (typeof pem !== "string") return "must be a public key (SPKI PEM)";
  if (!publicKeyAlg(pem)) return "must be an Ed25519 or P-256 public key (SPKI PEM), not of small order";
  try {
    const key = createPublicKey(pem);
    if (key.export({ type: "spki", format: "pem" }).toString() !== pem) return "must be written in the normal PEM form (64 characters per line, one final newline, nothing else)";
    // One encoding per key: Ed25519 is 44 bytes of SPKI DER, P-256 is 91 bytes with the uncompressed point. OpenSSL
    // (Node) also reads compressed and hybrid points and named-or-explicit curve forms: the same key, other bytes.
    const der = key.export({ type: "spki", format: "der" }) as Buffer;
    if (der.length !== (publicKeyAlg(pem) === "p256" ? 91 : 44) || (publicKeyAlg(pem) === "p256" && der[26] !== 0x04)) return "must be in the one normal SPKI form (P-256: the uncompressed point)";
  } catch {
    return "is not a valid public key PEM";
  }
  return undefined;
}

/**
 * The key itself, whatever its encoding: the public numbers (JWK), not the SPKI bytes. Two PEM forms of one P-256
 * key (compressed or uncompressed point) have two fingerprints and one identity. Used for "a key appears once".
 */
function keyIdentity(pem: string): string {
  return canonical(createPublicKey(pem).export({ format: "jwk" }));
}

/**
 * A delegate's id is its delegator's id, a dot and one label: agent:acme.com/buyer -> agent:acme.com/buyer.s1 ->
 * agent:acme.com/buyer.s1.x. So a delegator cannot give a delegate the name of an agent outside its own name space
 * (for example another certified agent of the same operator). Certified ids may hold dots themselves, so this rule
 * alone does not make a delegate id unique: see DELEGATION.md, "Requirement for PR 3".
 */
function delegateIdProblem(delegator: string, delegate: string): string | undefined {
  if (typeof delegator !== "string" || typeof delegate !== "string" || !delegate.startsWith(`${delegator}.`) || !LABEL_RE.test(delegate.slice(delegator.length + 1)) || !AGENT_RE.test(delegate)) return `the delegate id must be the delegator's id, a dot and one label (${delegator}.<label>, the label 1 to 32 characters of a-z, 0-9, _ and -, and the whole name at most 64 characters)`;
  return undefined;
}

// ---------- the grant ----------

/**
 * What a link hands on. Only these five fields: everything else of a mandate (approvers, tool_map, the on_behalf
 * fields, counterparties, expires) stays with the root and cannot be set by a link.
 */
export interface Grant {
  actions: string[];
  limits?: MandateLimit[];
  human_approval_over?: string;
  arg_rules?: Record<string, unknown>; // as written, the form of a mandate's arg_rules
  history?: unknown[]; // since 0.32: as written, the form of a mandate's history
}

const GRANT_KEYS = ["actions", "limits", "human_approval_over", "arg_rules", "history"];

/**
 * Shape problems of a grant, each with its path. Strict, as the mandate parser (mandate.ts): an unknown field, an
 * amount with more than 8 decimals, two limits for one action, a limit without a maximum, and a limit or argument
 * rule for an action the grant does not list are all refused. Never throws.
 */
export function grantProblems(v: unknown, at = "grant"): string[] {
  try {
    return grantProblemsInner(v, at);
  } catch (e) {
    return [`${at} cannot be read: ${errText(e)}`];
  }
}

function grantProblemsInner(v: unknown, at: string): string[] {
  if (!isObj(v)) return [`${at} must be an object { actions, limits, human_approval_over, arg_rules, history }`];
  const p: string[] = [];
  for (const k of Object.keys(v)) if (!GRANT_KEYS.includes(k)) p.push(`${at}: unknown field ${JSON.stringify(k)} (a grant holds only ${GRANT_KEYS.join(", ")}; everything else stays with the root mandate)`);
  const a = v.actions;
  const actionsOk = Array.isArray(a) && a.length >= 1 && a.length <= MAX_ACTIONS && a.every((x) => typeof x === "string" && ACTION_RE.test(x));
  if (!actionsOk) p.push(`${at}.actions must be a list of 1 to ${MAX_ACTIONS} action names (1 to 128 characters, no whitespace)`);
  const actions = actionsOk ? (a as string[]) : [];
  if (actionsOk && new Set(actions).size !== actions.length) p.push(`${at}.actions names an action twice`);
  const listed = (action: string, where: string) => {
    if (actionsOk && !actions.includes(action)) p.push(`${where}: ${JSON.stringify(action)} is not in actions: a rule for an action the grant does not list never applies`);
  };
  if (v.limits !== undefined) {
    const lp = limitsProblems(v.limits, `${at}.limits`, { isoCurrency: true, needMax: true });
    p.push(...lp);
    if (!lp.length) (v.limits as MandateLimit[]).forEach((l, i) => listed(l.action, `${at}.limits[${i}].action`));
  }
  if (v.human_approval_over !== undefined && (typeof v.human_approval_over !== "string" || !APPROVAL_RE.test(v.human_approval_over))) p.push(`${at}.human_approval_over must be "<amount> <currency>" with one space, like "250.00 USD" (at most 8 decimals)`);
  if (v.history !== undefined) p.push(...historyProblems(v.history, `${at}.history`, actionsOk ? actions : undefined));
  if (v.arg_rules !== undefined) {
    try {
      for (const action of parseArgRules(v.arg_rules, at)?.keys() ?? []) listed(action, `${at}.arg_rules.${action}`);
    } catch (e) {
      p.push((e as Error).message);
    }
  }
  return p;
}

/** The grant as a mandate for decide(). Throws when the grant is malformed. */
export function grantAsMandate(g: Grant): MandateDoc {
  const p = grantProblems(g);
  if (p.length) throw new Error(p.join("; "));
  return {
    actions: [...g.actions],
    ...(g.limits ? { limits: g.limits } : {}),
    ...(g.human_approval_over !== undefined ? { human_approval_over: g.human_approval_over } : {}),
    ...(g.arg_rules ? { arg_rules: parseArgRules(g.arg_rules, "grant"), arg_rules_raw: g.arg_rules } : {}),
    ...(g.history ? { history: g.history as HistoryRule[] } : {}),
  };
}

/** The part of a root mandate summary that a link can narrow: the parent of link 1 in grantSubset. */
export function grantFromSummary(s: MandateSummary): Grant {
  return {
    actions: s.actions,
    ...(s.limits !== undefined ? { limits: s.limits } : {}),
    ...(s.human_approval_over !== undefined ? { human_approval_over: s.human_approval_over } : {}),
    ...(s.arg_rules !== undefined ? { arg_rules: s.arg_rules } : {}),
    ...(s.history !== undefined ? { history: s.history } : {}),
  };
}

// ---------- the subset rule ----------

export type SubsetResult =
  | { result: "ok"; narrowed: boolean } // narrowed false: the two grants allow exactly the same
  | { result: "widened" | "undecidable"; path: string; why: string };

type Refusal = Extract<SubsetResult, { path: string }>;

interface NormGrant {
  actions: string[];
  limits: Map<string, MandateLimit[]>; // one per currency
  approval?: { amount: string; currency: string };
  rules: ArgRules;
  history: HistoryRule[];
}

/**
 * Read one side for the comparison. The child is read with the strict grant rules. The parent may be a root mandate
 * summary of a certificate issued before 0.24, so its limits are read with the looser summary rules (a currency that
 * is any string, a limit without a maximum); a parent with two limits for one action and currency, a bad amount, a bad rule or
 * an unknown field is not decided.
 */
function normGrant(v: unknown, side: "grant" | "parent"): NormGrant | string {
  if (side === "grant") {
    const p = grantProblems(v);
    if (p.length) return p.join("; ");
  } else {
    if (!isObj(v)) return "the parent is not an object";
    const extra = Object.keys(v).filter((k) => !GRANT_KEYS.includes(k));
    if (extra.length) return `the parent has fields this check does not know: ${extra.join(", ")}`;
    if (!Array.isArray(v.actions) || !v.actions.every((a) => typeof a === "string")) return "the parent's actions are not a list of strings";
    if (v.limits !== undefined) {
      const lp = limitsProblems(v.limits, "limits", { isoCurrency: false, needMax: false });
      if (lp.length) return lp.join("; ");
    }
    if (v.human_approval_over !== undefined && (typeof v.human_approval_over !== "string" || !parseApproval(v.human_approval_over))) return "the parent's human_approval_over cannot be read";
    if (v.history !== undefined) {
      const hp = historyProblems(v.history, "history");
      if (hp.length) return hp.join("; ");
    }
  }
  const g = v as Grant;
  let rules: ArgRules | undefined;
  try {
    rules = parseArgRules(g.arg_rules, side);
  } catch (e) {
    return (e as Error).message;
  }
  const limits = new Map<string, MandateLimit[]>();
  for (const l of g.limits ?? []) limits.set(l.action, [...(limits.get(l.action) ?? []), l]);
  return { actions: g.actions, limits, approval: g.human_approval_over !== undefined ? parseApproval(g.human_approval_over) : undefined, rules: rules ?? new Map(), history: (g.history ?? []) as HistoryRule[] };
}

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/** Does the rule let this one string value pass? The rule's own check (argrules.ts) decides, not a copy of it. */
function passes(rule: ArgRule, value: string): boolean {
  const c = checkArgs(new Map([["v", { ...rule, optional: false }]]), { v: value });
  return c.deny.length === 0 && c.ask.length === 0;
}

/** A normalized domain entry `c` ("d" or "*.d") is covered by the entry `p`. A wildcard is subdomains only. */
function domainCovered(c: string, p: string): boolean {
  if (!p.startsWith("*.")) return c === p; // an exact entry covers only itself (never a wildcard)
  const suffix = p.slice(1); // ".x"
  if (c.startsWith("*.")) return c === p || c.endsWith(suffix);
  return c.endsWith(suffix) && c.length > suffix.length;
}

/** A normalized url_host entry as host and port text ("" for none). The split of urlProblem (argrules.ts). */
function hostPort(e: string): { host: string; port: string; ip: boolean } {
  if (e.startsWith("[")) {
    const end = e.indexOf("]");
    return { host: e.slice(0, end + 1), port: e.slice(end + 1), ip: true };
  }
  const i = e.indexOf(":");
  const host = i < 0 ? e : e.slice(0, i);
  return { host, port: i < 0 ? "" : e.slice(i), ip: IPV4.test(host) };
}

function hostCovered(c: string, p: string): boolean {
  const x = hostPort(c);
  const y = hostPort(p);
  if (x.port !== y.port) return false;
  if (x.ip || y.ip) return x.ip && y.ip && x.host === y.host;
  return domainCovered(x.host, y.host);
}

/** One argument's rule: every value the child lets pass, the parent lets pass, and the child fails no softer. */
function ruleSubset(c: ArgRule, p: ArgRule, at: string): Refusal | undefined {
  const widened = (k: string, why: string): Refusal => ({ result: "widened", path: `${at}.${k}`, why });
  const undecidable = (k: string, why: string): Refusal => ({ result: "undecidable", path: `${at}.${k}`, why });
  for (const [side, r] of [["child", c], ["parent", p]] as const) {
    const extra = Object.keys(r).filter((k) => !RULE_KEYS.includes(k) && (r as unknown as Record<string, unknown>)[k] !== undefined);
    if (extra.length) return undecidable(extra[0]!, `the ${side} has a rule kind this check does not know`);
  }
  if (c.optional && !p.optional) return widened("optional", "the child makes the argument optional, the parent requires it");
  if (c.on_fail === "ask" && p.on_fail !== "ask") return widened("on_fail", "the child asks a person where the parent denies");
  // Since 0.30: the child asks for a certificate of the same or a higher level. Then the other rules are compared without
  // it: the comparison below asks the rules about values, and there nobody looks up a certificate.
  if (p.certified_agent) {
    if (!c.certified_agent) return widened("certified_agent", "the parent needs a certificate of the agent, the child does not");
    if (AGENT_LEVELS.indexOf(c.certified_agent) < AGENT_LEVELS.indexOf(p.certified_agent)) return widened("certified_agent", `the parent needs the level ${p.certified_agent}, the child ${c.certified_agent}`);
  }
  // Since 0.32: the same list. Nobody reads a list here either.
  if (p.payee_list !== undefined && c.payee_list !== p.payee_list) return widened("payee_list", `the parent needs a payee of its list ${p.payee_list}, the child ${c.payee_list === undefined ? "has no list" : `has the list ${c.payee_list}`}`);
  c = { ...c, certified_agent: undefined, payee_list: undefined };
  p = { ...p, certified_agent: undefined, payee_list: undefined };
  if (p.any) return undefined;
  if (c.any) return widened("any", "the child lets any value pass, the parent has a rule");
  if (c.one_of) {
    // A finite child: exact. Each literal the child's own rule lets pass must pass the parent's whole rule.
    for (const v of c.one_of) if (passes(c, v) && !passes(p, v)) return widened("one_of", `${JSON.stringify(v.length > 80 ? `${v.slice(0, 80)}…` : v)} does not pass the parent's rule`);
    return undefined;
  }
  if (p.one_of) return widened("one_of", "the parent has a list of values, the child has none");
  if (p.max_length !== undefined) {
    if (c.max_length === undefined) return widened("max_length", "the parent limits the length, the child does not");
    if (c.max_length > p.max_length) return widened("max_length", `${c.max_length} is over the parent's ${p.max_length}`);
  }
  if (p.email_domain) {
    if (!c.email_domain) return undecidable("email_domain", "the parent has email_domain, the child has another kind of rule");
    for (const e of c.email_domain) if (!p.email_domain.some((x) => domainCovered(e, x))) return widened("email_domain", `${e} is not covered by the parent's list`);
  }
  if (p.url_host) {
    if (!c.url_host) return undecidable("url_host", "the parent has url_host, the child has another kind of rule");
    for (const e of c.url_host) if (!p.url_host.some((x) => hostCovered(e, x))) return widened("url_host", `${e} is not covered by the parent's list`);
  }
  return undefined;
}

function subsetInner(c: NormGrant, p: NormGrant): Refusal | undefined {
  const widened = (path: string, why: string): Refusal => ({ result: "widened", path, why });
  for (const a of c.actions) if (!p.actions.includes(a)) return widened("actions", `${JSON.stringify(a)} is not in the parent's actions`);
  for (const a of c.actions) {
    const pls = p.limits.get(a);
    const cls = c.limits.get(a) ?? [];
    const at = `limits[${a}]`;
    if (pls && !cls.length) return widened(at, "the parent has a limit for this action, the child has none (no limit means no ceiling)");
    // Each currency of the child must be one of the parent. A currency that only the parent has is one that the child denies.
    for (const cl of cls) {
      const pl = pls?.find((x) => x.currency === cl.currency);
      if (pls && !pl) return widened(`${at}.currency`, `${cl.currency} is not the parent's ${pls.map((x) => x.currency).join(" or ")}`);
      // approval_over gives a currency its own amount: without it, an amount in another currency than human_approval_over always asks.
      if (cl.approval_over !== undefined && pl?.approval_over === undefined && p.approval && p.approval.currency !== cl.currency) return widened(`${at}.approval_over`, `the parent asks a person for every amount in ${cl.currency}`);
      if (!pl) continue;
      for (const k of ["max_per_action", "max_per_day", "approval_over"] as const) {
        const pv = pl[k];
        if (pv === undefined) continue;
        const cv = cl[k];
        if (cv === undefined) return widened(`${at}.${k}`, "the parent sets it, the child does not");
        if (compareDecimal(cv, pv) > 0) return widened(`${at}.${k}`, `${cv} is over the parent's ${pv}`);
      }
      for (const name of pl.approval_sum_by ?? []) if (!cl.approval_sum_by?.includes(name)) return widened(`${at}.approval_sum_by`, `the parent adds up by ${JSON.stringify(name)}, the child does not`);
      // The same names. One more makes more calls new ones, and with one less a call that does not have it is no longer denied.
      if (pl.once_by && JSON.stringify([...pl.once_by].sort()) !== JSON.stringify([...(cl.once_by ?? [])].sort())) return widened(`${at}.once_by`, `the parent allows the same ${pl.once_by.join(" and ")} once, the child ${cl.once_by ? `compares ${cl.once_by.join(" and ")}` : "does not"}`);
    }
  }
  if (p.approval) {
    if (!c.approval) return widened("human_approval_over", "the parent sets it, the child does not");
    if (c.approval.currency !== p.approval.currency) return widened("human_approval_over", `${c.approval.currency} is not the parent's ${p.approval.currency}`);
    if (compareDecimal(c.approval.amount, p.approval.amount) > 0) return widened("human_approval_over", `${c.approval.amount} is over the parent's ${p.approval.amount}`);
  }
  for (const a of c.actions) {
    // One name more makes more payees new ones. One less knows a payee that the parent does not.
    const pf = firstTimeRule(p.history, a);
    const cf = firstTimeRule(c.history, a);
    for (const name of pf?.first_time_by ?? []) if (!cf?.first_time_by.includes(name)) return widened(`history[${a}].first_time_by`, `the parent asks a person at the first ${a} with a new ${JSON.stringify(name)}, the child does not`);
    if (pf?.approval_days !== undefined && !(cf?.approval_days !== undefined && cf.approval_days <= pf.approval_days)) return widened(`history[${a}].approval_days`, `the parent asks a person again after ${pf.approval_days} days, the child ${cf?.approval_days === undefined ? "never" : `after ${cf.approval_days}`}`);
    // Payees on a signed list do not ask. The child may have such a list only where the parent has the same one.
    const lists = (g: NormGrant, names: string[]) => names.every((n) => g.rules.get(a)?.get(n)?.payee_list !== undefined);
    if (pf && cf && lists(c, cf.first_time_by) && !lists(p, pf.first_time_by)) return widened(`history[${a}].first_time_by`, `the child has a payee list for ${cf.first_time_by.join(" and ")}, so a new payee on it asks nobody; the parent asks a person`);
    for (const pr of rateRules(p.history, a)) {
      const at = `history[${a}].max_calls`;
      const cr = rateRules(c.history, a).find((r) => r.per_minutes === pr.per_minutes);
      if (!cr) return widened(at, `the parent limits the calls in ${pr.per_minutes} minutes, the child does not`);
      if (cr.max_calls > pr.max_calls) return widened(at, `${cr.max_calls} is over the parent's ${pr.max_calls}`);
      if (cr.on_over === "ask" && pr.on_over !== "ask") return widened(`history[${a}].on_over`, "the child asks a person where the parent denies");
    }
  }
  for (const a of c.actions) {
    const pr = p.rules.get(a);
    if (!pr) continue;
    const cr = c.rules.get(a);
    const at = `arg_rules.${a}`;
    if (!cr) return widened(at, "the parent has argument rules for this action, the child has none");
    for (const name of cr.keys()) if (!pr.has(name)) return widened(`${at}.${name}`, "an argument the parent's rules do not name");
    // Every parent argument, also an optional one: an enforcement point may let an argument without a rule pass
    // (allowedArgs: tool_map allowed_args, amount arguments), and then a child without the rule would not check a
    // value that the parent checks.
    for (const name of pr.keys()) if (!cr.has(name)) return widened(`${at}.${name}`, "the parent has a rule for this argument, the child has none");
    for (const [name, r] of cr) {
      const bad = ruleSubset(r, pr.get(name)!, `${at}.${name}`);
      if (bad) return bad;
    }
  }
  return undefined;
}

/**
 * The subset rule (DELEGATION.md, "The subset rule"): is `child` ⊆ `parent`? ok means: for every call and every
 * equal sum spent today, decide() on the child is at least as strict as decide() on the parent (allow < ask < deny).
 * `widened`: the child allows more, at `path`. `undecidable`: the code cannot prove it. Both must be refused.
 * `parent` is the grant of the link above, or grantFromSummary(root summary) for link 1. Never throws.
 */
export function grantSubset(child: unknown, parent: unknown): SubsetResult {
  try {
    const c = normGrant(child, "grant");
    if (typeof c === "string") return { result: "undecidable", path: "grant", why: c };
    const p = normGrant(parent, "parent");
    if (typeof p === "string") return { result: "undecidable", path: "parent", why: p };
    const bad = subsetInner(c, p);
    if (bad) return bad;
    // Equal when the parent is also a subset of the child (the looser parent form may make this undecidable: then
    // the child counts as narrower).
    let back: Refusal | undefined;
    try {
      back = subsetInner(p, c);
    } catch {
      back = { result: "undecidable", path: "parent", why: "" };
    }
    return { result: "ok", narrowed: back !== undefined };
  } catch (e) {
    return { result: "undecidable", path: "grant", why: `the check failed: ${errText(e)}` };
  }
}

// ---------- the run-time intersection ----------

const RANK: Record<Decision, number> = { allow: 0, ask: 1, deny: 2 };

type HistoryFacts = Pick<ActInput, "known" | "calls">;
export interface ChainSpent {
  root: string; // today's sum of the whole folder for this action and currency (spentToday)
  // Since 0.32, for history rules: `known` and `calls` of todaySpend, for the root and for each link (each has its own rules). Left out: a layer with such a rule denies.
  history?: { root: HistoryFacts; links: HistoryFacts[] };
  links: string[]; // per link, in chain order: today's sum of every call made under that link AND under the links below it (its whole subtree)
}

export type ChainDecided = Omit<Decided, "code"> & {
  code?: "internal_error" | "mandate_deny" | "delegation_denied" | "delegation_expired" | "delegation_not_yet_valid";
  /** Which layer gave the strictest decision: the root mandate, or the link at this position (1-based). */
  layer?: "root" | number;
  /** The decision of each layer: the root mandate first, then every link. */
  decisions: Decision[];
};

/**
 * The decision for one call of a delegate: the root mandate and every link's grant must allow it (DELEGATION.md,
 * "Run-time intersection"). `root` is the mandate that rootMandate made from the mandate bytes; `chain` is the valid
 * result of verifyChain for this call's chain (its `grants`); `now` is the time of the call. A result is refused for
 * another mandate than its root's, after its first link ends, and when the root's certificate check is too old. Each layer is asked with its own sum; the strictest answer wins, the earliest layer on a
 * tie. Every layer is asked, so a subset rule that missed a widening would not let a call through.
 * NOT checked here (PR 3 must): that a link's sum is at most the sum of the layer above (sums over the whole
 * subtree), and the call request. Never throws; any failure is deny.
 */
export function decideChain(handle: MandateDoc, chain: ChainResult, a: ActInput, now: Date, spent: ChainSpent): ChainDecided {
  const fail = (why: string): ChainDecided => ({ decision: "deny", code: "internal_error", why: `the delegation check failed (${why}): denied`, decisions: [] });
  try {
    // Only the result of verifyChain, and only a valid one: the grants are the checked copy, not a caller's list.
    if (!isObj(chain) || !isMarkedChain(chain) || chain.valid !== true || chain.problems.length !== 0) return fail("the chain is not a valid result of verifyChain");
    // Only the mandate that the chain hangs on: the document rootMandate made from the bytes with the root's mandate hash.
    const bound = markedMandate(handle);
    if (bound === undefined) return fail("the root mandate was not made by rootMandate");
    // The decision uses the private parse of the mandate bytes, never the object the caller holds (it may have changed).
    const root = bound.doc as MandateDoc;
    if (typeof chain.mandate_sha256 !== "string" || bound.sha256 !== chain.mandate_sha256) return fail("the root mandate is not the mandate of the chain's root certificate (another sha256)");
    // The result holds for a time only: until the first link ends, and while the root's certificate check is fresh.
    const t = now instanceof Date ? now.getTime() : NaN;
    if (Number.isNaN(t)) return fail("the time of the call is missing (now)");
    const until = Math.min(timeMs(chain.valid_until) ?? NaN, timeMs(chain.root_fresh_until) ?? NaN);
    if (Number.isNaN(until)) return fail("the chain result holds no time");
    // And from a time on: not before the chain check, and not before every link has started (the same 60 s as for links).
    // Without this a caller's early `now` would pass the mandate's expires and move the day of the daily sums.
    const from = Math.max(timeMs(chain.checked_at) ?? NaN, timeMs(chain.valid_from) ?? NaN);
    if (Number.isNaN(from)) return fail("the chain result holds no start time");
    if (t < from - CLOCK_SKEW_MS) return { decision: "deny", code: "delegation_not_yet_valid", why: `the time of the call is before the chain result is good (chain checked at ${chain.checked_at}, links from ${chain.valid_from})`, decisions: [] };
    if (t > until) return { decision: "deny", code: "delegation_expired", why: `the chain result is no longer good (links until ${chain.valid_until}, root check fresh until ${chain.root_fresh_until}): check the chain again`, decisions: [] };
    const on = new Date(t).toISOString().slice(0, 10); // UTC day, as today() in spec.ts
    const grants = chain.grants;
    if (!Array.isArray(grants) || grants.length < 1 || grants.length > MAX_LINKS) return fail(`a chain has 1 to ${MAX_LINKS} links`);
    const isSum = (x: unknown) => typeof x === "string" && SUM_RE.test(x);
    if (!spent || !isSum(spent.root) || !Array.isArray(spent.links) || spent.links.length !== grants.length || !spent.links.every(isSum)) return fail("one sum (a plain decimal) for the root and one for each link is needed");
    const layers = grants.map((g) => grantAsMandate(g)); // throws on a malformed grant
    const facts = (f: HistoryFacts | undefined): ActInput => ({ ...a, known: f?.known, calls: f?.calls });
    const rootDecided = decide(root, facts(spent.history?.root), on, spent.root);
    const all: Decided[] = [rootDecided, ...layers.map((m, i) => decide(m, facts(spent.history?.links[i]), on, spent.links[i]!))];
    const decisions = all.map((d) => d.decision);
    // A signed_only action never runs for a delegate: no link can carry it.
    if (isSignedOnly(root, a.action)) return { decision: "deny", code: "delegation_denied", layer: "root", why: `${a.action} is signed_only in the root mandate: it cannot be delegated`, decisions };
    let worst = 0;
    for (let i = 1; i < all.length; i++) if (RANK[all[i]!.decision] > RANK[all[worst]!.decision]) worst = i;
    const w = all[worst]!;
    const layer = worst === 0 ? ("root" as const) : worst;
    const { code: _code, signed_after: _after, cert_since: _since, ...rootResult } = rootDecided;
    // An approval must know of the last earlier call that any layer found (once_by).
    const known = all.filter((d) => d.signed_after !== undefined).sort((x, y) => Date.parse(y.signed_after!) - Date.parse(x.signed_after!))[0];
    const certAsks = all.filter((d) => d.cert_since !== undefined && d !== w && d !== known);
    const certSince = all.map((d) => d.cert_since).filter((x) => x !== undefined).sort((x, y) => Date.parse(y) - Date.parse(x))[0];
    return {
      ...rootResult, // args_checked and args_rules_sha256 are the root mandate's, as on every act receipt
      decision: w.decision,
      why: `${worst === 0 ? w.why : `link ${worst}: ${w.why}`}${known && known !== w && w.decision === "ask" ? `. Also: ${known.why}` : ""}${w.decision === "ask" ? certAsks.map((d) => `. Also: ${d.why}`).join("") : ""}`,
      ...(known ? { signed_after: known.signed_after } : {}),
      ...(certSince !== undefined ? { cert_since: certSince } : {}),
      layer,
      decisions,
      ...(all.some((d) => d.code === "internal_error") ? { code: "internal_error" as const } : w.decision === "deny" ? { code: worst === 0 ? ("mandate_deny" as const) : ("delegation_denied" as const) } : {}),
    };
  } catch (e) {
    return fail(errText(e));
  }
}

// ---------- the opt-in policy ----------

/** The root mandate's `delegation` field. Absent: this agent may not delegate. (The mandate field itself is PR 2.) */
export interface DelegationPolicy {
  max_depth: number; // 1 to 3: how many links may hang below the root. Default 1
  max_ttl: string; // 30s to 24h: the longest window of one link
  actions?: string[]; // only these may be delegated; left out: all but signed_only ones
}

const POLICY_KEYS = ["max_depth", "max_ttl", "actions"];

/** Read a delegation policy strictly. Throws delegation_not_allowed: a policy that cannot be read allows nothing. */
export function parseDelegationPolicy(v: unknown, where = "delegation"): DelegationPolicy {
  const no = (why: string): never => {
    throw new DelegationError("delegation_not_allowed", `${where}: ${why}`);
  };
  if (!isObj(v)) return no("must be an object { max_depth, max_ttl, actions }");
  for (const k of Object.keys(v)) if (!POLICY_KEYS.includes(k)) no(`unknown field ${JSON.stringify(k)}`);
  if (v.max_depth !== undefined && !isInt(v.max_depth, 1, MAX_LINKS)) no(`max_depth must be a whole number from 1 to ${MAX_LINKS}`);
  if (typeof v.max_ttl !== "string" || !/^\d{1,6}(?:s|m|h)$/.test(v.max_ttl)) return no('max_ttl must look like "30s", "15m" or "24h"');
  let ms = 0;
  try {
    ms = parseTtl(v.max_ttl);
  } catch {
    no("max_ttl must be between 30s and 24h");
  }
  if (ms < MIN_TTL_MS || ms > MAX_WINDOW_MS) no("max_ttl must be between 30s and 24h");
  if (v.actions !== undefined) {
    const a = v.actions;
    if (!Array.isArray(a) || !a.length || a.length > MAX_ACTIONS || !a.every((x) => typeof x === "string" && ACTION_RE.test(x)) || new Set(a).size !== a.length) no("actions must be a list of distinct action names, or left out");
  }
  return { max_depth: (v.max_depth as number | undefined) ?? 1, max_ttl: v.max_ttl, ...(v.actions !== undefined ? { actions: [...(v.actions as string[])] } : {}) };
}

// ---------- the link ----------

/** One signed delegation (`stet-delegation` v1). The delegator's agent key signs all fields but `sig`. */
export interface DelegationLink {
  type: typeof LINK_TYPE;
  v: 1;
  id: string; // 32 hex characters, random
  root: { serial: string; cert_sha256: string; mandate_sha256: string }; // the root certificate this chain hangs on
  depth: number; // the position in the chain: 1, 2 or 3
  parent_sha256?: string; // only when depth > 1: linkSha of the link above
  delegator: { agent: string; key_sha256: string }; // who hands on, and the fingerprint of the key that signs
  delegate: { agent: string; key: string }; // who receives: an id in the root operator's domain, and its public key
  audience: { executor_key_sha256: string }; // the one enforcement point where the link counts
  issued_at: string;
  not_before: string;
  not_after: string;
  max_depth: number; // how many more links the delegate may hang below this one
  grant: Grant;
  sig: string;
}

const LINK_KEYS = ["type", "v", "id", "root", "depth", "parent_sha256", "delegator", "delegate", "audience", "issued_at", "not_before", "not_after", "max_depth", "grant", "sig"];

/** sha256 of the canonical JSON of the whole link, `sig` included: the name of a link (parent_sha256). */
export const linkSha = (l: DelegationLink) => sha(canonical(l));

/** Shape problems of one link, each with its path. Unknown fields at every level are problems. Never throws. */
export function linkShapeProblems(v: unknown): string[] {
  try {
    return linkShapeInner(v);
  } catch (e) {
    return [`the link cannot be read: ${errText(e)}`]; // for example nesting so deep that the walk runs out of stack
  }
}

function linkShapeInner(v: unknown): string[] {
  if (!isObj(v)) return ["a link must be a JSON object"];
  const proto = protoPath(v);
  if (proto !== undefined) return [`the member name "__proto__" is not allowed (at ${proto})`];
  const p: string[] = [];
  const part = (name: string, keys: string[]): Record<string, unknown> | undefined => {
    const x = v[name];
    if (!isObj(x)) return void p.push(`${name} must be an object { ${keys.join(", ")} }`);
    for (const k of Object.keys(x)) if (!keys.includes(k)) p.push(`${name}: unknown field ${JSON.stringify(k)}`);
    return x;
  };
  for (const k of Object.keys(v)) if (!LINK_KEYS.includes(k)) p.push(`unknown field ${JSON.stringify(k)}`);
  if (v.type !== LINK_TYPE || v.v !== 1) p.push(`not a ${LINK_TYPE} v1`);
  if (typeof v.id !== "string" || !ID_RE.test(v.id)) p.push("id must be 32 lowercase hex characters");
  const root = part("root", ["serial", "cert_sha256", "mandate_sha256"]);
  if (root) {
    if (typeof root.serial !== "string" || !SERIAL_RE.test(root.serial)) p.push("root.serial must be the root certificate's serial");
    for (const k of ["cert_sha256", "mandate_sha256"]) if (typeof root[k] !== "string" || !HEX64.test(root[k] as string)) p.push(`root.${k} must be a sha256 (64 lowercase hex characters)`);
  }
  const depthOk = isInt(v.depth, 1, MAX_LINKS);
  if (!depthOk) p.push(`depth must be a whole number from 1 to ${MAX_LINKS}`);
  if (v.depth === 1 ? v.parent_sha256 !== undefined : typeof v.parent_sha256 !== "string" || !HEX64.test(v.parent_sha256)) p.push("parent_sha256 must be the sha256 of the link above, and absent on link 1");
  const delegator = part("delegator", ["agent", "key_sha256"]);
  if (delegator) {
    if (typeof delegator.agent !== "string" || !AGENT_RE.test(delegator.agent)) p.push("delegator.agent must be agent:<domain>/<name>");
    if (typeof delegator.key_sha256 !== "string" || !HEX64.test(delegator.key_sha256)) p.push("delegator.key_sha256 must be a sha256 (64 lowercase hex characters)");
  }
  const delegate = part("delegate", ["agent", "key"]);
  if (delegate) {
    if (typeof delegate.agent !== "string" || !AGENT_RE.test(delegate.agent)) p.push("delegate.agent must be agent:<domain>/<name>");
    const kp = keyProblem(delegate.key);
    if (kp) p.push(`delegate.key ${kp}`);
  }
  const audience = part("audience", ["executor_key_sha256"]);
  if (audience && (typeof audience.executor_key_sha256 !== "string" || !HEX64.test(audience.executor_key_sha256))) p.push("audience.executor_key_sha256 must be a sha256 (64 lowercase hex characters)");
  for (const k of ["issued_at", "not_before", "not_after"]) if (timeMs(v[k]) === undefined) p.push(`${k} must be a UTC time like 2026-12-23T10:00:00Z (whole seconds or milliseconds)`);
  if (!isInt(v.max_depth, 0, MAX_LINKS - 1)) p.push(`max_depth must be a whole number from 0 to ${MAX_LINKS - 1}`);
  else if (depthOk && (v.depth as number) + v.max_depth > MAX_LINKS) p.push(`depth ${v.depth as number} with max_depth ${v.max_depth} would allow more than ${MAX_LINKS} links`);
  p.push(...grantProblems(v.grant, "grant"));
  if (typeof v.sig !== "string" || !SIG_RE.test(v.sig)) p.push("sig must be a base64 signature of 64 bytes");
  return p;
}

/**
 * Read one link from JSON text (at most 256 KiB of text). Throws DelegationError: delegation_too_long (over 64 KiB of
 * canonical JSON), delegation_bad_format
 * (not JSON, a key twice at any depth, an unknown field, a wrong type). The signature is NOT checked here.
 */
export function parseLink(text: string): DelegationLink {
  if (typeof text !== "string") throw new DelegationError("delegation_bad_format", "a link must be JSON text");
  if (Buffer.byteLength(text) > MAX_CHAIN_BYTES) throw new DelegationError("delegation_too_long", `a link file is at most ${MAX_CHAIN_BYTES} bytes`);
  let d: unknown;
  try {
    d = parseSigned(text);
  } catch (e) {
    throw new DelegationError("delegation_bad_format", `not valid JSON for a link: ${(e as Error).message}`);
  }
  return checkedLink(d, "link");
}

function checkedLink(d: unknown, where: string): DelegationLink {
  let size = 0;
  try {
    size = isObj(d) ? Buffer.byteLength(canonical(d)) : 0;
  } catch (e) {
    throw new DelegationError("delegation_bad_format", `${where}: cannot be read: ${errText(e)}`);
  }
  if (size > MAX_LINK_BYTES) throw new DelegationError("delegation_too_long", `${where}: a link is at most ${MAX_LINK_BYTES} bytes of canonical JSON`);
  const p = linkShapeProblems(d);
  if (p.length) throw new DelegationError("delegation_bad_format", `${where}: ${p.join("; ")}`);
  return d as DelegationLink;
}

export interface LinkInput {
  root: DelegationLink["root"];
  parent?: DelegationLink; // the link above; left out for link 1
  delegatorAgent: string; // the signer's agent id
  delegate: { agent: string; key: string };
  audience: string; // fingerprint of the root's enforcement key
  notBefore?: Date; // default: now
  ttlMs: number; // the window's length, at most 24 h
  maxDepth?: number; // default 0: the delegate cannot delegate
  grant: Grant;
  id?: string; // default: 16 random bytes
}

/**
 * Sign one link with the delegator's agent key (the folder key of the root agent for link 1, the delegate key of the
 * link above after that). Refuses a body that is not a well-formed link. It does NOT check the chain: the caller runs
 * verifyChain on the result before it hands the link out.
 */
export function signLink(priv: SigningKey, i: LinkInput, now = new Date()): DelegationLink {
  if (!isObj(i) || !isObj(i.root) || !isObj(i.delegate) || (i.parent !== undefined && linkShapeProblems(i.parent).length > 0)) throw new DelegationError("delegation_bad_format", "signLink needs root, delegate and, below link 1, a well-formed parent link");
  if (Number.isNaN(now.getTime()) || (i.notBefore !== undefined && Number.isNaN(i.notBefore.getTime()))) throw new DelegationError("delegation_window", "the time is not a valid date");
  const key = publicPemOf(priv);
  const signerFp = keyFingerprint(key);
  const depth = i.parent ? i.parent.depth + 1 : 1;
  const maxDepth = i.maxDepth ?? 0;
  if (depth > MAX_LINKS || !isInt(maxDepth, 0, MAX_LINKS - 1) || depth + maxDepth > MAX_LINKS || (i.parent && maxDepth > i.parent.max_depth - 1)) throw new DelegationError("delegation_depth", `a link at depth ${depth} with max_depth ${maxDepth} is not allowed (at most ${MAX_LINKS} links, and at most the parent's max_depth minus 1)`);
  if (i.parent && i.parent.delegate.agent !== i.delegatorAgent) throw new DelegationError("delegation_broken_chain", "the signer is not the delegate of the parent link");
  if (i.parent && keyFingerprint(i.parent.delegate.key) !== signerFp) throw new DelegationError("delegation_broken_chain", "the signing key is not the delegate key of the parent link");
  if (!Number.isFinite(i.ttlMs) || i.ttlMs < 1000 || i.ttlMs > MAX_WINDOW_MS) throw new DelegationError("delegation_window", "a link's window is between 1 second and 24 hours");
  const kp = keyProblem(i.delegate?.key);
  if (kp) throw new DelegationError("delegation_bad_format", `delegate.key ${kp}`);
  if (i.delegate.agent === i.delegatorAgent || keyIdentity(i.delegate.key) === keyIdentity(key)) throw new DelegationError("delegation_key_reuse", "an agent does not delegate to itself or to its own key");
  const idBad = delegateIdProblem(i.delegatorAgent, i.delegate.agent);
  if (idBad) throw new DelegationError("delegation_delegate_id", idBad);
  const start = Math.floor((i.notBefore ?? now).getTime() / 1000) * 1000;
  const body: Omit<DelegationLink, "sig"> = {
    type: LINK_TYPE,
    v: 1,
    id: i.id ?? randomBytes(16).toString("hex"),
    root: { serial: i.root.serial, cert_sha256: i.root.cert_sha256, mandate_sha256: i.root.mandate_sha256 },
    depth,
    ...(i.parent ? { parent_sha256: linkSha(i.parent) } : {}),
    delegator: { agent: i.delegatorAgent, key_sha256: signerFp },
    delegate: { agent: i.delegate.agent, key: i.delegate.key },
    audience: { executor_key_sha256: i.audience },
    issued_at: isoSeconds(now.getTime()),
    not_before: isoSeconds(start),
    not_after: isoSeconds(start + i.ttlMs),
    max_depth: maxDepth,
    grant: i.grant,
  };
  return checkedLink(sealWith(priv, body), "the new link");
}

// ---------- the chain file ----------

export interface ChainFile {
  v: 1;
  type: typeof CHAIN_TYPE;
  root_certificate: Record<string, unknown>; // NOT verified here: the caller verifies it as a certificate
  disclosures?: string[];
  links: DelegationLink[];
}

const CHAIN_KEYS = ["v", "type", "root_certificate", "disclosures", "links"];

/**
 * Read a chain file. Throws DelegationError. The member is `root_certificate`, never `certificate`: a verifier before
 * this feature reads any object with a `certificate` member as a certificate wrapper and would report the parent as
 * valid and ignore the links. Only the shape is checked here: no signature, not the root certificate, no rule.
 */
export function parseChain(text: string): ChainFile {
  const bad = (why: string): never => {
    throw new DelegationError("delegation_bad_format", `chain file: ${why}`);
  };
  if (typeof text !== "string") return bad("must be JSON text");
  if (Buffer.byteLength(text) > MAX_CHAIN_BYTES) throw new DelegationError("delegation_too_long", `a chain file is at most ${MAX_CHAIN_BYTES} bytes`);
  let d: unknown;
  try {
    d = parseSigned(text);
  } catch (e) {
    return bad(`not valid JSON: ${(e as Error).message}`);
  }
  if (!isObj(d)) return bad("must be a JSON object");
  if (own(d, "certificate")) bad('the root certificate goes in "root_certificate", not "certificate"');
  for (const k of Object.keys(d)) if (!CHAIN_KEYS.includes(k)) bad(`unknown field ${JSON.stringify(k)}`);
  if (d.type !== CHAIN_TYPE || d.v !== 1) bad(`not a ${CHAIN_TYPE} v1`);
  if (!isObj(d.root_certificate)) bad("root_certificate must be the root agent's certificate (an object)");
  if (d.disclosures !== undefined && (!Array.isArray(d.disclosures) || !d.disclosures.every((x) => typeof x === "string"))) bad("disclosures must be a list of strings");
  if (!Array.isArray(d.links) || d.links.length < 1) return bad(`links must be a list of 1 to ${MAX_LINKS} links`);
  if (d.links.length > MAX_LINKS) throw new DelegationError("delegation_too_long", `a chain has at most ${MAX_LINKS} links`);
  d.links.forEach((l, i) => checkedLink(l, `links[${i}]`));
  return d as unknown as ChainFile;
}

// ---------- chain verification ----------

/**
 * What verifyChain needs from the root certificate. Only verifiedRoot makes one that verifyChain accepts: it takes
 * the result of the certificate check (signature, issuer, revocation, expiry) and refuses without a good one.
 */
export interface ChainRoot {
  serial: string;
  cert_sha256: string; // certSha(cert): a renewed certificate has another hash, so every old link ends at renewal
  mandate_sha256: string; // the certificate's mandate.sha256
  agent: string; // the root agent's id
  operator_domain: string;
  receipt_key: string; // the root agent's key: it signs link 1
  gateway_key?: string; // when named, the audience of every link
  not_before: string; // YYYY-MM-DD
  expires: string; // YYYY-MM-DD, the last valid day
  summary: MandateSummary; // the root mandate summary, with every field disclosed
  policy?: DelegationPolicy; // the root mandate's opt-in. Absent: no delegation
  checked_at: string; // ISO time of the certificate check that made this root (RootCheck.now)
}

declare const verifiedRootBrand: unique symbol;
/** A ChainRoot that verifiedRoot made. verifyChain accepts nothing else. */
export type VerifiedRoot = ChainRoot & { readonly [verifiedRootBrand]: true };

/**
 * The documents for the certificate check of a root, all required: the trust roots, the issuer document, the signed
 * revocation list, the issuance log, and the time of the check. The caller reads them (registry, cache, files); this
 * module reads no file and no network.
 */
export interface RootCheck {
  roots: string[];
  rootsSource?: "pinned" | "override";
  issuer: IssuerDoc;
  revoked: RevocationList;
  log: string[];
  domainSerials?: string[]; // serials listed at the operator's domain, when the caller has them
  now: Date;
}

/**
 * The only way to a root that verifyChain accepts. It runs the certificate check ITSELF (verifyCert) on the documents
 * it is given, and takes no result from its caller. It decides from facts it has established, never from the absence
 * of a warning:
 *   1. status checked: the revocation list is signed by a trusted key and matches the log head;
 *   2. status fresh: the list was signed before `now`, and `now` is not after its next_update (a list without
 *      next_update: signed at most 300 s before `now`);
 *   3. log checked: the log verifies line by line, and it holds the issue or renew entry of exactly this certificate
 *      (its hash). Supersession, log revocation and "not in the log" come only from the log;
 *   4. the certificate check on these documents says valid and "certified" with no reason;
 *   5. the level is verified or audited (never self_declared), and no field is hidden.
 * The root holds `checked_at` (= now): verifyChain refuses it when it is older than 300 s.
 * `policy`: the mandate's `delegation` opt-in (until PR 2 puts it into the mandate and the certificate summary, the
 * caller passes it). Throws DelegationError; never another error.
 */
export function verifiedRoot(cert: AgentCert, o: RootCheck, policy?: unknown): VerifiedRoot {
  const no = (why: string): never => {
    throw new DelegationError("delegation_root_invalid", `the root certificate cannot carry a chain: ${why}`);
  };
  try {
    if (!isObj(cert) || !isObj(cert.agent) || !isObj(cert.operator) || !isObj(cert.mandate)) return no("not an agent certificate");
    if (!isObj(o)) return no("the documents for the certificate check are missing");
    const now = o.now instanceof Date ? o.now.getTime() : NaN;
    if (Number.isNaN(now)) return no("the time of the check is missing (now)");
    if (!Array.isArray(o.roots) || o.roots.length < 1 || !o.roots.every((r) => typeof r === "string")) return no("no trust root");
    if (!isObj(o.issuer)) return no("no issuer document");
    if (!isObj(o.revoked)) return no("no revocation list: the status cannot be checked");
    if (!Array.isArray(o.log) || o.log.length < 1 || !o.log.every((l) => typeof l === "string")) return no("no issuance log: supersession and log revocation cannot be checked");
    if (cert.level !== "verified" && cert.level !== "audited") return no("only a verified or audited certificate can be a root (a self-declared one is not checked by an issuer)");
    // 1. status checked
    const list = verifyRevocations(o.revoked, o.issuer, o.roots, logKeyStops(o.log, o.issuer, o.roots));
    if (list.ok !== true) return no(`the revocation list does not verify (${list.why ?? "invalid"})`);
    const head = logHeadProblem(o.revoked, o.log);
    if (head !== undefined) return no(`the revocation list and the log do not match (${head})`);
    // 2. status fresh
    const signed = typeof o.revoked.updated === "string" ? Date.parse(o.revoked.updated) : NaN;
    if (Number.isNaN(signed)) return no("the revocation list has no signing time");
    if (signed > now + CLOCK_SKEW_MS) return no("the revocation list was signed after the time of the check");
    if (o.revoked.next_update !== undefined) {
      const due = typeof o.revoked.next_update === "string" ? Date.parse(o.revoked.next_update) : NaN;
      if (Number.isNaN(due) || due <= signed) return no("the revocation list has a bad next_update");
      if (now > due) return no(`the revocation list is stale (due for an update at ${o.revoked.next_update})`);
    } else if (now - signed > MAX_ROOT_AGE_S * 1000) return no(`the revocation list has no next_update and is older than ${MAX_ROOT_AGE_S} s`);
    // 3. log checked, and this certificate is in it
    const log = verifyLog(o.log, o.issuer, o.roots, undefined, o.revoked);
    if (log.ok !== true) return no("the issuance log does not verify");
    const hash = certSha(cert);
    if (!log.entries.some((e) => (e.event === "issue" || e.event === "renew") && e.serial === cert.serial && e.cert_sha256 === hash)) return no("the issuance log has no entry for this certificate");
    // 4. the certificate check itself, on the same documents
    const check = verifyCert(cert, { roots: o.roots, ...(o.rootsSource !== undefined ? { rootsSource: o.rootsSource } : {}), issuer: o.issuer, revoked: o.revoked, log: o.log, ...(o.domainSerials !== undefined ? { domainSerials: o.domainSerials } : {}), now: new Date(now), on: new Date(now).toISOString().slice(0, 10) });
    if (check.valid !== true || check.status !== "certified" || check.reasons.length !== 0) return no(`the certificate check did not say valid (${check.reasons.join(", ") || String(check.status)})`);
    // 5. With hidden fields the summary shown is not the whole mandate: a limit may be among the hidden ones.
    if (own(cert, "_sd") || own(cert, "sd_alg")) throw new DelegationError("delegation_parent_hidden", "the root certificate has hidden fields: a chain needs the whole mandate summary");
    if (!isObj(cert.mandate.summary)) return no("it has no mandate summary");
    return markRoot<ChainRoot>({
      serial: cert.serial,
      cert_sha256: hash,
      mandate_sha256: cert.mandate.sha256,
      agent: cert.agent.id,
      operator_domain: cert.operator.domain,
      receipt_key: cert.agent.receipt_key,
      ...(cert.agent.gateway_key !== undefined ? { gateway_key: cert.agent.gateway_key } : {}),
      not_before: cert.not_before,
      expires: cert.expires,
      summary: cert.mandate.summary,
      ...(policy !== undefined ? { policy: parseDelegationPolicy(policy) } : {}),
      checked_at: new Date(now).toISOString(),
    }) as VerifiedRoot;
  } catch (e) {
    if (e instanceof DelegationError) throw e;
    return no(`the check failed (${errText(e)})`);
  }
}

/**
 * The root mandate for decideChain, parsed from the mandate's bytes (the same strict parser as `stet act check`). The
 * document remembers the sha256 of those bytes: decideChain uses it only for a chain whose root certificate names
 * that hash. Throws DelegationError.
 */
export function rootMandate(bytes: Buffer | string): MandateDoc {
  try {
    const buf = typeof bytes === "string" ? Buffer.from(bytes, "utf8") : bytes;
    if (!Buffer.isBuffer(buf)) throw new Error("the mandate bytes are missing");
    // Two parses of the same bytes: the caller gets one (frozen at the top), the decision uses the other.
    return markMandate(mandateFromBytes(buf, "the root mandate"), sha(buf), mandateFromBytes(buf, "the root mandate"));
  } catch (e) {
    throw new DelegationError("delegation_root_invalid", `the root mandate cannot be read: ${errText(e)}`);
  }
}

// The fields of a certificate's mandate summary that this check knows (mandate.ts SUMMARY_KEYS). A summary with
// another field may carry a restriction this code would not see: not decided.
const SUMMARY_KEYS = ["actions", "limits", "counterparties", "human_approval_over", "approvers", "arg_rules", "history", "on_behalf", "on_behalf_actions", "on_behalf_requires_signature", "approval_binds", "amount_actions"];

function rootProblems(r: unknown): string[] {
  if (!isObj(r)) return ["the root view is not an object"];
  const p: string[] = [];
  if (typeof r.serial !== "string" || !SERIAL_RE.test(r.serial)) p.push("serial");
  for (const k of ["cert_sha256", "mandate_sha256"]) if (typeof r[k] !== "string" || !HEX64.test(r[k] as string)) p.push(k);
  const m = typeof r.agent === "string" ? AGENT_RE.exec(r.agent) : null;
  if (!m) p.push("agent");
  if (typeof r.operator_domain !== "string" || !m || m[1] !== r.operator_domain) p.push("operator_domain (must be the domain of the agent id)");
  // The one normal SPKI form, as for delegate.key: Bun and Node read other forms of one key differently.
  const receiptBad = keyProblem(r.receipt_key);
  if (receiptBad) p.push(`receipt_key (${receiptBad})`);
  if (r.gateway_key !== undefined && (keyProblem(r.gateway_key) !== undefined || (!receiptBad && keyIdentity(r.gateway_key as string) === keyIdentity(r.receipt_key as string)))) p.push("gateway_key (the one normal SPKI form, and another key than the receipt key)");
  if (!isRealDate(r.not_before)) p.push("not_before");
  if (!isRealDate(r.expires)) p.push("expires");
  if (typeof r.checked_at !== "string" || Number.isNaN(Date.parse(r.checked_at)) || new Date(Date.parse(r.checked_at)).toISOString() !== r.checked_at) p.push("checked_at");
  if (!isObj(r.summary) || !Array.isArray(r.summary.actions) || !r.summary.actions.every((a) => typeof a === "string")) p.push("summary (with every field disclosed)");
  return p;
}

export interface Problem {
  code: DelegationCode;
  link?: number; // 1-based position in the chain
  path?: string; // for delegation_widened and delegation_undecidable: where in the grant
  detail: string;
}

export interface VerifyContext {
  now: Date; // the time of the check (at an enforcement point: the call's started_at)
  /** At an enforcement point: the fingerprint of its own key. A chain for another point is refused. */
  executorKeySha256?: string;
  /** Seconds the root's certificate check may be old. Default and maximum: 300 (MAX_ROOT_AGE_S). A caller may only lower it. */
  maxRootAgeS?: number;
}

export interface ChainResult {
  valid: boolean;
  problems: Problem[];
  /** The links whose binding, order and signature hold, in chain order. */
  links: { sha256: string; delegate: string; not_after: string; narrowed: boolean }[];
  effective?: Grant; // only when valid: the leaf link's grant
  /** Only when valid: the grant of every link in chain order, from the checked copy. decideChain reads these. */
  grants?: Grant[];
  /** Only when valid: the lowest not_after of the links. After it decideChain refuses the result. */
  valid_until?: string;
  /** Only when valid: the root's checked_at plus the maximum root age. After it decideChain refuses the result. */
  root_fresh_until?: string;
  /** Only when valid: the mandate hash of the root certificate. decideChain takes only that mandate. */
  mandate_sha256?: string;
  /** Only when valid: the time of this chain check (ctx.now). decideChain refuses a call more than 60 s before it. */
  checked_at?: string;
  /** Only when valid: the highest not_before of the links. decideChain refuses a call more than 60 s before it. */
  valid_from?: string;
}

/**
 * Check the links of a chain against a root that verifiedRoot made (DELEGATION.md, "What a verifier must
 * check"). Any other root object is refused. Pure: no file, no network, no clock but ctx.now. Order: size and shape, then the opt-in, then per link
 * root binding, chain order, signature (the check stops at the first link that fails one of these three), then
 * keys, operator, delegate id, audience, window, clock, depth and the subset rule. NOT checked here: revocation of
 * single links, and that the delegate holds its key (PR 3). The root certificate and its revocation status are
 * checked by the caller, and verifiedRoot takes that result.
 * Never throws.
 */
export function verifyChain(root: VerifiedRoot, links: unknown, ctx: VerifyContext): ChainResult {
  const problems: Problem[] = [];
  const infos: ChainResult["links"] = [];
  const bad = (code: DelegationCode, detail: string, link?: number, path?: string) => void problems.push({ code, ...(link !== undefined ? { link } : {}), ...(path !== undefined ? { path } : {}), detail });
  let freshUntil: string | undefined;
  let checkedAtIso: string | undefined;
  const done = (checked?: DelegationLink[]): ChainResult => {
    const ok = problems.length === 0 && checked !== undefined && checked.length > 0 && freshUntil !== undefined && checkedAtIso !== undefined;
    if (!ok && problems.length === 0) problems.push({ code: "delegation_bad_format", detail: "the check ended without a result" });
    if (!ok) return deepFreeze<ChainResult>({ valid: false, problems, links: infos });
    const grants = checked!.map((l) => l.grant);
    const validFrom = checked!.reduce((a, l) => (Date.parse(l.not_before) > Date.parse(a) ? l.not_before : a), checked![0]!.not_before);
    const validUntil = checked!.reduce((a, l) => (Date.parse(l.not_after) < Date.parse(a) ? l.not_after : a), checked![0]!.not_after);
    return markChain<ChainResult>({ valid: true, problems, links: infos, effective: grants[grants.length - 1]!, grants, valid_until: validUntil, root_fresh_until: freshUntil!, mandate_sha256: root.mandate_sha256, checked_at: checkedAtIso!, valid_from: validFrom });
  };
  try {
    const now = ctx?.now instanceof Date ? ctx.now.getTime() : NaN;
    if (Number.isNaN(now)) {
      bad("delegation_bad_format", "the time of the check is missing (ctx.now)");
      return done();
    }
    // 0. size and shape, before any signature work
    if (!Array.isArray(links) || links.length < 1) {
      bad("delegation_bad_format", `a chain has 1 to ${MAX_LINKS} links`);
      return done();
    }
    if (links.length > MAX_LINKS) {
      bad("delegation_too_long", `a chain has at most ${MAX_LINKS} links, this one has ${links.length}`);
      return done();
    }
    // One plain copy: every later step reads the same data (a caller's object with getters could answer two ways).
    // The count is checked before, the total size on the way: nothing over the limit is parsed again.
    const text = JSON.stringify(links);
    if (typeof text !== "string" || Buffer.byteLength(text) > MAX_CHAIN_BYTES) {
      bad("delegation_too_long", `the links of a chain are at most ${MAX_CHAIN_BYTES} bytes`);
      return done();
    }
    links = JSON.parse(text) as unknown[];
    if (!Array.isArray(links) || links.length < 1) {
      bad("delegation_bad_format", `a chain has 1 to ${MAX_LINKS} links`);
      return done();
    }
    if (links.length > MAX_LINKS) {
      bad("delegation_too_long", `a chain has at most ${MAX_LINKS} links, this one has ${links.length}`);
      return done();
    }
    links.forEach((l, i) => {
      if (isObj(l) && Buffer.byteLength(canonical(l)) > MAX_LINK_BYTES) return bad("delegation_too_long", `a link is at most ${MAX_LINK_BYTES} bytes of canonical JSON`, i + 1);
      for (const p of linkShapeProblems(l)) bad("delegation_bad_format", p, i + 1);
    });
    if (problems.length) return done();
    const chain = links as DelegationLink[];
    if (new Set(chain.map((l) => l.id)).size !== chain.length) {
      bad("delegation_bad_format", "two links of the chain have the same id");
      return done();
    }
    // the root view: only one that verifiedRoot made
    if (!isObj(root) || !isMarkedRoot(root)) {
      bad("delegation_root_invalid", "the root was not made by verifiedRoot (it runs the certificate check)");
      return done();
    }
    const rp = rootProblems(root);
    if (rp.length) {
      bad("delegation_root_invalid", `the root view cannot be used: ${rp.join(", ")}`);
      return done();
    }
    // the age of the root's certificate check: revocation is known only as of checked_at
    const maxAge = ctx.maxRootAgeS === undefined ? MAX_ROOT_AGE_S : ctx.maxRootAgeS;
    if (typeof maxAge !== "number" || !Number.isSafeInteger(maxAge) || maxAge < 1) {
      bad("delegation_bad_format", "maxRootAgeS must be a whole number of seconds, at least 1");
      return done();
    }
    const checkedAt = Date.parse(root.checked_at);
    const ageLimit = Math.min(MAX_ROOT_AGE_S, maxAge) * 1000;
    if (now - checkedAt > ageLimit) {
      bad("delegation_root_invalid", `the certificate check of the root is older than ${ageLimit / 1000} s (${root.checked_at}): run verifiedRoot again`);
      return done();
    }
    if (checkedAt - now > CLOCK_SKEW_MS) {
      bad("delegation_root_invalid", `the certificate check of the root (${root.checked_at}) is later than the time of this check`);
      return done();
    }
    freshUntil = new Date(checkedAt + ageLimit).toISOString();
    checkedAtIso = new Date(now).toISOString();
    const extra = Object.keys(root.summary).filter((k) => !SUMMARY_KEYS.includes(k));
    if (extra.length) {
      bad("delegation_undecidable", `the root mandate summary has fields this check does not know: ${extra.join(", ")}`, undefined, "parent");
      return done();
    }
    // 4. the opt-in
    if (root.policy === undefined) {
      bad("delegation_not_allowed", "the root mandate does not allow delegation (no delegation policy)");
      return done();
    }
    let policy: DelegationPolicy;
    try {
      policy = parseDelegationPolicy(root.policy);
    } catch (e) {
      bad("delegation_not_allowed", (e as Error).message);
      return done();
    }
    const maxWindow = Math.min(MAX_WINDOW_MS, parseTtl(policy.max_ttl));
    const audience = keyFingerprint(root.gateway_key ?? root.receipt_key);
    const seenKeys = [keyIdentity(root.receipt_key), ...(root.gateway_key !== undefined ? [keyIdentity(root.gateway_key)] : [])];
    const seenIds = [root.agent];
    const certFrom = Date.parse(`${root.not_before}T00:00:00Z`);

    let signerKey = root.receipt_key;
    let signerAgent = root.agent;
    let parentGrant = grantFromSummary(root.summary);
    let parentMaxDepth = policy.max_depth;
    let parent: DelegationLink | undefined;

    for (let i = 0; i < chain.length; i++) {
      const l = chain[i]!;
      const n = i + 1;
      // 5. root binding
      if (l.root.serial !== root.serial || l.root.cert_sha256 !== root.cert_sha256 || l.root.mandate_sha256 !== root.mandate_sha256) {
        bad("delegation_root_mismatch", "the link names another root certificate or another mandate", n);
        break;
      }
      // 6. chain order
      if (l.depth !== n) {
        bad("delegation_broken_chain", `the link at position ${n} says depth ${l.depth}`, n);
        break;
      }
      if (parent ? l.parent_sha256 !== linkSha(parent) : l.parent_sha256 !== undefined) {
        bad("delegation_broken_chain", "parent_sha256 is not the hash of the link above", n);
        break;
      }
      if (l.delegator.agent !== signerAgent || l.delegator.key_sha256 !== keyFingerprint(signerKey)) {
        bad("delegation_broken_chain", n === 1 ? "the delegator is not the root agent with its receipt key" : "the delegator is not the delegate of the link above", n);
        break;
      }
      // 7. signature, by the key the root certificate or the link above names
      if (!verifySealed(signerKey, l, { allowP256: true })) {
        bad("delegation_bad_signature", n === 1 ? "the link is not signed by the root agent's receipt key" : "the link is not signed by the delegate key of the link above", n);
        break;
      }
      // 8. a key and an id appear once (this also makes a cycle impossible)
      const fp = keyIdentity(l.delegate.key);
      if (seenKeys.includes(fp)) bad("delegation_key_reuse", "the delegate key is the root's receipt key, its gateway key or a key higher in the chain", n);
      if (seenIds.includes(l.delegate.agent)) bad("delegation_key_reuse", "the delegate id is the root agent's id or an id higher in the chain", n);
      // 9. same operator
      if (AGENT_RE.exec(l.delegate.agent)?.[1] !== root.operator_domain) bad("delegation_cross_operator", `the delegate id is not in the operator's domain ${root.operator_domain}`, n);
      else {
        // the delegate's name hangs below the delegator's name
        const idBad = delegateIdProblem(l.delegator.agent, l.delegate.agent);
        if (idBad) bad("delegation_delegate_id", idBad, n);
      }
      // 10. audience
      if (l.audience.executor_key_sha256 !== audience) bad("delegation_audience", "the audience is not the root agent's enforcement key (its gateway key, else its receipt key)", n);
      else if (ctx.executorKeySha256 !== undefined && ctx.executorKeySha256 !== audience) bad("delegation_audience", "the link is for another enforcement point than this one", n);
      // 11. the window
      const issued = timeMs(l.issued_at)!;
      const from = timeMs(l.not_before)!;
      const to = timeMs(l.not_after)!;
      const window: string[] = [];
      if (from >= to) window.push("not_before is not before not_after");
      if (to - from > maxWindow) window.push(`the window is longer than ${maxWindow === MAX_WINDOW_MS ? "24 hours" : `the mandate's max_ttl ${policy.max_ttl}`}`);
      if (from < issued) window.push("not_before is before issued_at");
      if (parent && (from < timeMs(parent.not_before)! || to > timeMs(parent.not_after)!)) window.push("the window is not inside the window of the link above");
      if (from < certFrom || l.not_after.slice(0, 10) > root.expires) window.push(`the window is not inside the root certificate's days (${root.not_before} to ${root.expires})`);
      if (window.length) bad("delegation_window", window.join("; "), n);
      // 12. the clock: no grace after not_after
      if (now < from - CLOCK_SKEW_MS) bad("delegation_not_yet_valid", `the link starts at ${l.not_before}`, n);
      if (now > to) bad("delegation_expired", `the link ended at ${l.not_after}`, n);
      // 13. depth: strictly less than the layer above
      if (l.max_depth > parentMaxDepth - 1) bad("delegation_depth", `max_depth ${l.max_depth} is over ${parentMaxDepth - 1} (the layer above allows ${parentMaxDepth} more ${parentMaxDepth === 1 ? "link" : "links"})`, n);
      // 14. the subset rule
      let narrowed = true;
      // Root actions that are closed for delegation (an action the root does not have at all is a widening, below).
      const closed = n === 1 ? l.grant.actions.filter((a) => root.summary.actions.includes(a) && (isSignedOnly(root.summary, a) || (policy.actions !== undefined && !policy.actions.includes(a)))) : [];
      if (closed.length) bad("delegation_not_allowed", `the root mandate does not allow to delegate ${closed.join(", ")}`, n, "actions");
      else {
        const s = grantSubset(l.grant, parentGrant);
        if (s.result === "ok") narrowed = s.narrowed;
        else bad(s.result === "widened" ? "delegation_widened" : "delegation_undecidable", s.why, n, s.path);
      }
      infos.push({ sha256: linkSha(l), delegate: l.delegate.agent, not_after: l.not_after, narrowed });
      seenKeys.push(fp);
      seenIds.push(l.delegate.agent);
      signerKey = l.delegate.key;
      signerAgent = l.delegate.agent;
      parentGrant = l.grant;
      parentMaxDepth = l.max_depth;
      parent = l;
    }
    return done(chain);
  } catch (e) {
    bad("delegation_bad_format", `the check failed: ${errText(e)}`);
    return done();
  }
}
