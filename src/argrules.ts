// Argument rules (RECEIPTS.md, "Argument rules", since 0.15): a mandate limits not only which action and how much,
// but also the values of named arguments, for example who an email goes to. A small closed rule set; an unknown rule
// makes the mandate invalid. Every check fails closed: a value the rule cannot read for sure does not pass.
// SECURITY CODE: these checks decide whether a tool call may run.
import { domainToASCII } from "./browser/url-shim"; // not node:url: Node 24 takes names that Node 20 refuses
import { canonical, sha } from "./keys";
import { AGENT_RE as AGENT_ID_RE } from "./onbehalf";
import { LIST_NAME, listProblem, payeeProblem, type PayeeRule, type Payees } from "./payeelist";

export type OnFail = "deny" | "ask";

/** Since 0.30: the levels that a certified_agent rule can ask for, the lower one first. */
export const AGENT_LEVELS = ["verified", "audited"] as const;
export type AgentLevel = (typeof AGENT_LEVELS)[number];

/** Since 0.30: what the check of the certificates that a call needs found, per agent id (peercheck.ts). */
export type Peers = ReadonlyMap<string, Peer>;
export interface Peer {
  ok: boolean;
  level?: string;
  why: string;
  since?: string; // with on_fail ask: when this folder first saw the certificate as it is now. A person who approved before that did not know
}

/** One rule for one argument, after parsing. Allow-list entries are normalized. */
export interface ArgRule {
  email_domain?: string[]; // normalized: lowercase ASCII (punycode), no trailing dot; "*.x" for subdomains of x
  one_of?: string[];
  url_host?: string[]; // normalized like email_domain, optional ":port"; IP literals only when listed
  max_length?: number;
  certified_agent?: AgentLevel; // since 0.30: the id of an agent whose certificate is good now, of this level or higher
  payee_list?: string; // since 0.32: the name of a signed list of payees (payeelist.ts)
  any?: true; // the argument is allowed, its value is not checked (still: present unless optional)
  on_fail: OnFail;
  optional: boolean;
}

/** action -> argument name -> rule. */
export type ArgRules = Map<string, Map<string, ArgRule>>;

const KINDS = ["email_domain", "one_of", "url_host", "max_length", "certified_agent", "payee_list", "any"] as const;
export const RULE_KEYS: readonly string[] = [...KINDS, "on_fail", "optional"];
const MAX_LIST = 1000;
const MAX_VALUES = 1000; // values in one array argument
const MAX_TOLD = 20; // problems of one argument that the reason names
const MAX_VALUE_CHARS = 64 * 1024;
const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/** RFC 3492 punycode decode of one label body (without "xn--"). undefined when it is not valid punycode. */
function punyDecode(input: string): string | undefined {
  const base = 36, tmin = 1, tmax = 26, skew = 38, damp = 700;
  const out: number[] = [];
  const dash = input.lastIndexOf("-");
  for (let j = 0; j < Math.max(dash, 0); j++) {
    const c = input.charCodeAt(j);
    if (c >= 0x80) return undefined;
    out.push(c);
  }
  const digit = (c: number) => (c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : c >= 65 && c <= 90 ? c - 65 : base);
  const adapt = (delta: number, num: number, first: boolean) => {
    delta = first ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / num);
    let k = 0;
    for (; delta > ((base - tmin) * tmax) >> 1; k += base) delta = Math.floor(delta / (base - tmin));
    return k + Math.floor(((base - tmin + 1) * delta) / (delta + skew));
  };
  let n = 128, i = 0, bias = 72;
  for (let idx = dash > 0 ? dash + 1 : 0; idx < input.length; ) {
    const oldi = i;
    for (let w = 1, k = base; ; k += base) {
      if (idx >= input.length) return undefined;
      const d = digit(input.charCodeAt(idx++));
      if (d >= base) return undefined;
      i += d * w;
      const t = k <= bias ? tmin : k >= bias + tmax ? tmax : k - bias;
      if (d < t) break;
      w *= base - t;
      if (w > 0x7fffffff || i > 0x7fffffff) return undefined;
    }
    bias = adapt(i - oldi, out.length + 1, oldi === 0);
    n += Math.floor(i / (out.length + 1));
    i %= out.length + 1;
    if (n > 0x10ffff) return undefined;
    out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}

/** A lowercase ASCII domain back to Unicode (xn-- labels decoded). undefined on bad punycode. */
function toUnicodeDomain(a: string): string | undefined {
  const labels = a.split(".").map((l) => (l.startsWith("xn--") ? punyDecode(l.slice(4)) : l));
  return labels.some((l) => l === undefined) ? undefined : labels.join(".");
}

// IDNA deviation characters: UTS 46 maps them differently in transitional and nontransitional processing.
const DEVIATION = /[\u00df\u03c2\u200c\u200d]/;

/**
 * A domain as lowercase ASCII: lowercase, one trailing dot removed, IDNA (UTS 46) to punycode, then each label checked.
 * A non-ASCII domain counts only when it decodes back to itself (NFC): fullwidth letters, ideographic dots and
 * ignored or joiner characters are refused, not mapped. undefined when it is not a plain DNS name.
 */
export function normDomain(d: string): string | undefined {
  if (typeof d !== "string" || !d || d.length > 253 + 1) return undefined;
  let x = d.toLowerCase();
  if (x.endsWith(".")) x = x.slice(0, -1);
  if (!x || x.startsWith("[")) return undefined;
  // Letters, digits, dot and hyphen only: Node's domainToASCII cuts at / ? # \ and drops tabs and line ends, Bun does not.
  if (/[\x00-\x7f]/.test(x.replace(/[a-z0-9.-]/g, ""))) return undefined;
  // ß, ς, ZWJ, ZWNJ: transitional IDNA tools map them to other domains (straße.de -> strasse.de). Refused (review N-2).
  if (DEVIATION.test(x)) return undefined;
  const a = domainToASCII(x).toLowerCase();
  if (/[^\x00-\x7f]/.test(x) && (!a || toUnicodeDomain(a) !== x.normalize("NFC"))) return undefined;
  if (!a || a.length > 253) return undefined;
  const labels = a.split(".");
  if (labels.length < 2 || !labels.every((l) => LABEL.test(l))) return undefined;
  if (/^\d+$/.test(labels.at(-1)!)) return undefined; // 1.2.3.4 and friends are not domains
  return a;
}

/** A domain allow-list entry: "acme.com" or "*.acme.com" (subdomains only). */
function normDomainEntry(e: unknown): string | undefined {
  if (typeof e !== "string") return undefined;
  if (DEVIATION.test(e.toLowerCase())) throw new Error(`${JSON.stringify(e)} has an IDNA deviation character (ß, ς, ZWJ, ZWNJ): write the domain in punycode (xn--…) or the target domain explicitly`);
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
          let n: string | undefined;
          try {
            n = norm(e);
          } catch (err) {
            throw new Error(`${at}.${k}: ${(err as Error).message}`);
          }
          if (n === undefined) throw new Error(`${at}.${k}: ${JSON.stringify(e)} is not valid`);
          return n;
        });
      };
      const rule: ArgRule = { on_fail: (x.on_fail as OnFail | undefined) ?? "deny", optional: x.optional === true };
      rule.email_domain = list("email_domain", normDomainEntry);
      rule.url_host = list("url_host", normHostEntry);
      rule.one_of = list("one_of", (e) => (typeof e === "string" ? e : undefined));
      if (x.any !== undefined) {
        if (x.any !== true) throw new Error(`${at}.any must be true or left out`);
        if (KINDS.some((k) => k !== "any" && x[k] !== undefined)) throw new Error(`${at}: any cannot be combined with other rules`);
        rule.any = true;
      }
      if (x.max_length !== undefined) {
        if (typeof x.max_length !== "number" || !Number.isSafeInteger(x.max_length) || x.max_length < 1) throw new Error(`${at}.max_length must be a whole number of at least 1`);
        rule.max_length = x.max_length;
      }
      if (x.certified_agent !== undefined) {
        const level = AGENT_LEVELS.find((l) => l === x.certified_agent);
        if (!level) throw new Error(`${at}.certified_agent must be ${AGENT_LEVELS.join(" or ")}`);
        rule.certified_agent = level;
      }
      if (x.payee_list !== undefined) {
        if (typeof x.payee_list !== "string" || !LIST_NAME.test(x.payee_list)) throw new Error(`${at}.payee_list must be the name of a list: small letters, digits, - and _`);
        rule.payee_list = x.payee_list;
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
  // "=?" opens an encoded word (RFC 2047): some mail libraries decode it into another address.
  if (local.includes("=?")) return "the part before @ has an encoded word (=?)";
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

/**
 * Since 0.30: why `v` is not the id of an agent with a good certificate of `level` or higher, or undefined when it
 * passes. These rules read no registry: `peers` holds what peercheck.ts found. Nobody looked: it does not pass.
 */
function agentProblem(v: string, level: AgentLevel, peers?: Peers): string | undefined {
  if (!AGENT_ID_RE.test(v)) return "not an agent id like agent:<domain>/<name>";
  const p = peers?.get(v);
  if (!p) return "nobody checked the certificate of this agent";
  if (!p.ok) return `no good certificate: ${p.why}`;
  const has = AGENT_LEVELS.findIndex((l) => l === p.level);
  return has >= 0 && has >= AGENT_LEVELS.indexOf(level) ? undefined : `its certificate has the level ${String(p.level)}, the mandate needs ${level}`;
}

/** Since 0.30: the agent ids in the arguments of a call whose certificates a certified_agent rule needs, each once. */
export function agentsToCheck(rules: Map<string, ArgRule> | undefined, args: Record<string, unknown> | undefined): string[] {
  const out = new Set<string>();
  for (const [name, r] of rules ?? []) {
    if (!r.certified_agent || !args || !Object.prototype.hasOwnProperty.call(args, name)) continue;
    const v = args[name];
    // A value that another rule of this argument refuses is not looked up.
    for (const x of (Array.isArray(v) ? v : [v]).slice(0, MAX_VALUES)) if (typeof x === "string" && AGENT_ID_RE.test(x) && valueProblem(x, { ...r, certified_agent: undefined }) === undefined) out.add(x);
  }
  return [...out];
}

/** Why one string value breaks the rule, or undefined. */
function valueProblem(v: string, r: ArgRule, peers?: Peers): string | undefined {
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
  if (r.certified_agent) return agentProblem(v, r.certified_agent, peers);
  return undefined;
}

export interface ArgCheck {
  checked: string[]; // argument names whose rule passed (sorted); empty when an argument without a rule was passed
  deny: string[]; // why, for failed rules with on_fail deny, and for arguments without a rule
  ask: string[]; // why, for failed rules with on_fail ask
  rule?: PayeeRule; // since 0.32: the payee list is the reason of the first problem in deny, or else in ask
  cert_since?: string; // the newest `since` of the agents that failed a certified_agent rule with on_fail ask
}

/**
 * Check the arguments of one call against one action's rules. `args` is the argument object as the tool gets it
 * (only own properties count). A value is a string, or an array of strings where every element must pass; an empty
 * array counts as missing. Every argument needs a rule (use { "any": true } for one whose value is free): an
 * argument without a rule (a bcc, a nested options object) denies. `allowed`: more argument names that may pass
 * without a rule (the gateway's tool_map allowed_args and amount arguments). `peers`: for certified_agent rules.
 * `payees`: for payee_list rules. A blocked payee and a list that cannot be trusted are a deny, whatever on_fail says.
 */
export function checkArgs(rules: Map<string, ArgRule>, args: Record<string, unknown>, allowed: ReadonlySet<string> = new Set(), peers?: Peers, payees?: Payees): ArgCheck {
  const out: ArgCheck = { checked: [], deny: [], ask: [] };
  const unknown = Object.keys(args).filter((k) => !rules.has(k) && !allowed.has(k));
  for (const k of unknown) out.deny.push(`argument ${JSON.stringify(k)} has no rule in the mandate's arg_rules (add one, or { "any": true })`);
  for (const [name, r] of rules) {
    const fail = (why: string) => (r.on_fail === "ask" ? out.ask : out.deny).push(`argument ${JSON.stringify(name)}: ${why}`);
    const v = Object.prototype.hasOwnProperty.call(args, name) ? args[name] : undefined;
    const missing = v === undefined || (Array.isArray(v) && v.length === 0);
    // A list that does not count stops the action, also a call that names no payee: the receipt could not say which list it was.
    const list = r.payee_list ? listProblem(r.payee_list, payees) : undefined;
    if (missing && list) {
      out.deny.push(`argument ${JSON.stringify(name)}: ${list}`);
      if (out.deny.length === 1) out.rule = "payee_list_invalid";
      continue;
    }
    if (missing) {
      if (r.optional) out.checked.push(name);
      else fail(Array.isArray(v) ? "an empty list counts as missing (the mandate has a rule for it)" : "missing (the mandate has a rule for it)");
      continue;
    }
    if (r.any) {
      out.checked.push(name);
      continue;
    }
    const values = Array.isArray(v) ? v : [v];
    // An ask would hide from the person that one of them is blocked, or that nobody can say so.
    const unread = values.length > MAX_VALUES ? `more than ${MAX_VALUES} values` : r.payee_list && values.some((x) => typeof x !== "string") ? "must be a string or a list of strings" : undefined;
    if (unread !== undefined) {
      if (r.payee_list) out.deny.push(`argument ${JSON.stringify(name)}: ${unread}`);
      else fail(unread);
      continue;
    }
    // The first bad value is enough, but a person who is asked about certificates must hear of each agent.
    const problems = new Map<unknown, string>();
    for (let i = 0; i < values.length && !(problems.size && !r.certified_agent) && problems.size < MAX_TOLD; i++) {
      const x = values[i];
      if (problems.has(x)) continue;
      const at = Array.isArray(v) ? `[${i}] ` : "";
      let bad: string | undefined;
      if (typeof x !== "string") bad = `${at}must be a string${Array.isArray(v) ? "" : " or a list of strings"}`;
      else {
        const p = valueProblem(x, r, peers);
        if (p) bad = `${at}${JSON.stringify(x.length > 200 ? `${x.slice(0, 200)}…` : x)}: ${p}`;
      }
      if (bad) problems.set(x, bad);
    }
    // Every value is looked up, also after another one failed: an ask must not hide a payee that a person blocked.
    if (r.payee_list) {
      const found = values.filter((x): x is string => typeof x === "string").map((x) => ({ x, p: payeeProblem(x, r.payee_list!, payees) })).filter((y) => y.p !== undefined);
      const worst = found.find((y) => y.p!.rule !== "payee_not_listed") ?? found[0];
      if (worst) {
        const text = `${JSON.stringify(worst.x.length > 200 ? `${worst.x.slice(0, 200)}…` : worst.x)}: ${worst.p!.why}`;
        if (worst.p!.rule !== "payee_not_listed") {
          out.deny.push(`argument ${JSON.stringify(name)}: ${text}`);
          if (out.deny.length === 1) out.rule = worst.p!.rule;
          continue;
        }
        if (!problems.size) {
          if (!(r.on_fail === "ask" ? out.ask : out.deny).length && (r.on_fail === "deny" || !out.deny.length)) out.rule = worst.p!.rule;
          problems.set(worst.x, text);
        }
      }
    }
    if (problems.size) fail([...problems.values(), ...(problems.size === MAX_TOLD ? ["there can be more, not named here"] : [])].join("; "));
    else out.checked.push(name);
    // An approval counts only from the time on when these certificates were as they are now. Nobody knows since when: now.
    // Only where the certificate is the reason: a value that another rule refuses was not looked up, and never changes.
    if (problems.size && r.certified_agent && r.on_fail === "ask")
      for (const x of values) {
        if (typeof x !== "string" || !AGENT_ID_RE.test(x) || valueProblem(x, { ...r, certified_agent: undefined }) !== undefined || agentProblem(x, r.certified_agent, peers) === undefined) continue;
        const since = peers?.get(x)?.since ?? new Date().toISOString();
        if (out.cert_since === undefined || !(Date.parse(since) <= Date.parse(out.cert_since))) out.cert_since = since;
      }
  }
  // A call with an argument outside the rules never counts as checked (verify then reports args_unchecked).
  out.checked = unknown.length ? [] : out.checked.sort();
  return out;
}
