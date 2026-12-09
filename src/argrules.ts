// Argument rules (RECEIPTS.md, "Argument rules", since 0.16): a mandate limits not only which action and how much,
// but also the values of named arguments, for example who an email goes to. A small closed rule set; an unknown rule
// makes the mandate invalid. Every check fails closed: a value the rule cannot read for sure does not pass.
// SECURITY CODE: these checks decide whether a tool call may run.
import { domainToASCII } from "node:url";
import { canonical, sha } from "./keys";

export type OnFail = "deny" | "ask";

/** One rule for one argument, after parsing. Allow-list entries are normalized. */
export interface ArgRule {
  email_domain?: string[]; // normalized: lowercase ASCII (punycode), no trailing dot; "*.x" for subdomains of x
  one_of?: string[];
  url_host?: string[]; // normalized like email_domain, optional ":port"; IP literals only when listed
  max_length?: number;
  on_fail: OnFail;
  optional: boolean;
}

/** action -> argument name -> rule. */
export type ArgRules = Map<string, Map<string, ArgRule>>;

const KINDS = ["email_domain", "one_of", "url_host", "max_length"] as const;
const RULE_KEYS = [...KINDS, "on_fail", "optional"];
const MAX_LIST = 1000;
const MAX_VALUES = 1000; // values in one array argument
const MAX_VALUE_CHARS = 64 * 1024;
const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/**
 * A domain as lowercase ASCII: lowercase, one trailing dot removed, IDNA (UTS 46) to punycode, then each label checked.
 * undefined when it is not a plain DNS name (IP literal, empty label, bad characters).
 */
export function normDomain(d: string): string | undefined {
  if (typeof d !== "string" || !d || d.length > 253 + 1) return undefined;
  let x = d.toLowerCase();
  if (x.endsWith(".")) x = x.slice(0, -1);
  if (!x || x.startsWith("[")) return undefined;
  const a = domainToASCII(x).toLowerCase();
  if (!a || a.length > 253) return undefined;
  const labels = a.split(".");
  if (labels.length < 2 || !labels.every((l) => LABEL.test(l))) return undefined;
  if (/^\d+$/.test(labels.at(-1)!)) return undefined; // 1.2.3.4 and friends are not domains
  return a;
}

/** A domain allow-list entry: "acme.com" or "*.acme.com" (subdomains only). */
function normDomainEntry(e: unknown): string | undefined {
  if (typeof e !== "string") return undefined;
  const wild = e.startsWith("*.");
  const d = normDomain(wild ? e.slice(2) : e);
  return d ? (wild ? `*.${d}` : d) : undefined;
}

const domainMatches = (d: string, list: string[]) => list.some((e) => (e.startsWith("*.") ? d.endsWith(e.slice(1)) && d.length > e.length - 1 : d === e));

/** A url_host entry: a domain (or *.domain), an IPv4 or [IPv6] literal, each with an optional :port. */
function normHostEntry(e: unknown): string | undefined {
  if (typeof e !== "string" || !e || /[\s/\\@?#]/.test(e)) return undefined;
  let u: URL;
  try {
    u = new URL(`https://${e.startsWith("*.") ? `wild.${e.slice(2)}` : e}/`);
  } catch {
    return undefined;
  }
  if (u.username || u.password) return undefined;
  const port = u.port ? `:${u.port}` : "";
  const host = u.hostname;
  if (host.startsWith("[") || IPV4.test(host)) return e.startsWith("*.") ? undefined : host + port;
  const d = normDomain(host);
  if (!d) return undefined;
  return (e.startsWith("*.") ? `*.${d.slice("wild.".length)}` : d) + port;
}

/** Parse the mandate's `arg_rules`. undefined when absent; throws when anything is malformed or unknown. */
export function parseArgRules(v: unknown, where = "mandate"): ArgRules | undefined {
  if (v === undefined) return undefined;
  const obj = (x: unknown) => !!x && typeof x === "object" && !Array.isArray(x);
  if (!obj(v)) throw new Error(`${where}: arg_rules must be an object { "<action>": { "<argument>": { <rule> } } }`);
  const out: ArgRules = new Map();
  for (const [action, args] of Object.entries(v as Record<string, unknown>)) {
    if (!obj(args) || !Object.keys(args as object).length) throw new Error(`${where}: arg_rules.${action} must be an object with at least one argument`);
    const m = new Map<string, ArgRule>();
    for (const [name, r] of Object.entries(args as Record<string, unknown>)) {
      const at = `${where}: arg_rules.${action}.${name}`;
      if (!name) throw new Error(`${where}: arg_rules.${action}: an argument name must not be empty`);
      if (!obj(r)) throw new Error(`${at} must be an object like { "email_domain": ["acme.com"] }`);
      const x = r as Record<string, unknown>;
      for (const k of Object.keys(x)) if (!RULE_KEYS.includes(k)) throw new Error(`${at}: unknown rule ${k} (known: ${KINDS.join(", ")}; options on_fail, optional)`);
      if (!KINDS.some((k) => x[k] !== undefined)) throw new Error(`${at}: needs at least one rule (${KINDS.join(", ")})`);
      if (x.on_fail !== undefined && x.on_fail !== "deny" && x.on_fail !== "ask") throw new Error(`${at}.on_fail must be deny or ask`);
      if (x.optional !== undefined && x.optional !== true) throw new Error(`${at}.optional must be true or left out`);
      const list = (k: string, norm: (e: unknown) => string | undefined): string[] | undefined => {
        if (x[k] === undefined) return undefined;
        const a = x[k];
        if (!Array.isArray(a) || !a.length || a.length > MAX_LIST) throw new Error(`${at}.${k} must be a list of 1 to ${MAX_LIST} values`);
        return a.map((e) => {
          const n = norm(e);
          if (n === undefined) throw new Error(`${at}.${k}: ${JSON.stringify(e)} is not valid`);
          return n;
        });
      };
      const rule: ArgRule = { on_fail: (x.on_fail as OnFail | undefined) ?? "deny", optional: x.optional === true };
      rule.email_domain = list("email_domain", normDomainEntry);
      rule.url_host = list("url_host", normHostEntry);
      rule.one_of = list("one_of", (e) => (typeof e === "string" ? e : undefined));
      if (x.max_length !== undefined) {
        if (typeof x.max_length !== "number" || !Number.isSafeInteger(x.max_length) || x.max_length < 1) throw new Error(`${at}.max_length must be a whole number of at least 1`);
        rule.max_length = x.max_length;
      }
      m.set(name, rule);
    }
    out.set(action, m);
  }
  return out;
}

/** sha256 of the canonical JSON of one action's rules, exactly as written in the mandate (receipt args_rules_sha256). */
export const argRulesHash = (raw: unknown) => sha(canonical(raw));

// Characters that can never be part of a plain address: whitespace and controls, quotes, angle brackets, comments,
// list separators, and the old relay forms (% and !). A string with one is not read as an address at all.
const ADDR_BAD = /[\s\p{Cc}\p{Cf}"<>(),;:\\[\]%!]/u;
const LOCAL = /^[A-Za-z0-9#$&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9#$&'*+/=?^_`{|}~-]+)*$/;

/** Why `v` is not one plain address (local@domain) whose domain is in `list`, or undefined when it passes. */
export function emailProblem(v: string, list: string[]): string | undefined {
  if (ADDR_BAD.test(v)) return "not one plain address (display names, quotes, comments, lists and spaces are not allowed: pass several addresses as a JSON array)";
  const at = v.lastIndexOf("@");
  if (at <= 0 || v.indexOf("@") !== at) return "not one plain address local@domain";
  const local = v.slice(0, at);
  if (local.length > 64 || !LOCAL.test(local)) return "the part before @ is not a plain local part";
  const d = normDomain(v.slice(at + 1));
  if (!d) return "the domain is not a plain DNS name";
  if (!domainMatches(d, list)) return `domain ${d} is not allowed`;
  return undefined;
}

/** Why `v` is not an https URL whose host is in `list`, or undefined when it passes. */
export function urlProblem(v: string, list: string[]): string | undefined {
  if (/[\s\p{Cc}\p{Cf}\\]/u.test(v) || /[^\x21-\x7e]/.test(v)) return "not a plain https URL (spaces, backslashes and non-ASCII characters are not allowed: write the host in punycode)";
  const m = /^https:\/\/([^/?#]*)/i.exec(v);
  if (!m) return "not an https URL";
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    return "not a valid URL";
  }
  if (u.protocol !== "https:") return "not an https URL";
  if (u.username || u.password || m[1]!.includes("@")) return "a URL with user info is not allowed";
  // The written host must be the host the URL parser reads (no percent escapes, no 0x7f.1, no :443 spelled out).
  if (m[1]!.toLowerCase() !== u.host) return `the host is not written plainly (read as ${u.host})`;
  const port = u.port ? `:${u.port}` : "";
  let host = u.hostname;
  if (host.startsWith("[") || IPV4.test(host)) return list.includes(host + port) ? undefined : `host ${host + port} is not allowed (IP addresses only when listed)`;
  if (host.endsWith(".")) host = host.slice(0, -1);
  const d = normDomain(host);
  if (!d) return "the host is not a plain DNS name";
  const ok = list.some((e) => {
    const [h, p = ""] = e.startsWith("[") ? [e.slice(0, e.indexOf("]") + 1), e.slice(e.indexOf("]") + 2)] : e.split(":");
    return (p ? `:${p}` : "") === port && domainMatches(d, [h!]);
  });
  return ok ? undefined : `host ${d}${port} is not allowed`;
}

/** Why one string value breaks the rule, or undefined. */
function valueProblem(v: string, r: ArgRule): string | undefined {
  if (v.length > MAX_VALUE_CHARS) return `longer than ${MAX_VALUE_CHARS} characters`;
  if (r.max_length !== undefined && [...v].length > r.max_length) return `longer than ${r.max_length} characters`;
  if (r.one_of && !r.one_of.includes(v)) return "not one of the allowed values";
  if (r.email_domain) {
    const p = emailProblem(v, r.email_domain);
    if (p) return p;
  }
  if (r.url_host) {
    const p = urlProblem(v, r.url_host);
    if (p) return p;
  }
  return undefined;
}

export interface ArgCheck {
  checked: string[]; // argument names whose rule passed (sorted)
  deny: string[]; // why, for failed rules with on_fail deny
  ask: string[]; // why, for failed rules with on_fail ask
}

/**
 * Check the arguments of one call against one action's rules. `args` is the argument object as the tool gets it
 * (only own properties count). A value is a string, or an array of strings where every element must pass.
 */
export function checkArgs(rules: Map<string, ArgRule>, args: Record<string, unknown>): ArgCheck {
  const out: ArgCheck = { checked: [], deny: [], ask: [] };
  for (const [name, r] of rules) {
    const fail = (why: string) => (r.on_fail === "ask" ? out.ask : out.deny).push(`argument ${JSON.stringify(name)}: ${why}`);
    if (!Object.prototype.hasOwnProperty.call(args, name)) {
      if (r.optional) out.checked.push(name);
      else fail("missing (the mandate has a rule for it)");
      continue;
    }
    const v = args[name];
    const values = Array.isArray(v) ? v : [v];
    if (values.length > MAX_VALUES) {
      fail(`more than ${MAX_VALUES} values`);
      continue;
    }
    let bad: string | undefined;
    for (let i = 0; i < values.length && !bad; i++) {
      const x = values[i];
      const at = Array.isArray(v) ? `[${i}] ` : "";
      if (typeof x !== "string") bad = `${at}must be a string${Array.isArray(v) ? "" : " or a list of strings"}`;
      else {
        const p = valueProblem(x, r);
        if (p) bad = `${at}${JSON.stringify(x.length > 200 ? `${x.slice(0, 200)}…` : x)}: ${p}`;
      }
    }
    if (bad) fail(bad);
    else out.checked.push(name);
  }
  out.checked.sort();
  return out;
}
