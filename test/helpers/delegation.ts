// Helpers for the delegation tests: temporary keys, a root view built by hand, and a seeded random generator for
// grants, narrowing steps, widening steps and calls. No dependency; every random choice comes from `rng(seed)`.
import type { KeyObject } from "node:crypto";
import { generateEd25519, generateP256, keyFingerprint, privateKeyFromPem, sealWith, sha } from "../../src/keys";
import { signLink, type ChainResult, type ChainRoot, type DelegationLink, type DelegationPolicy, type Grant, type LinkInput, type VerifiedRoot } from "../../src/delegation";
import { markChain, markMandate, markRoot } from "../../src/delegation-internal";
import type { MandateDoc } from "../../src/act";
import { addDecimal, type ActInput } from "../../src/act";

// ---------- seeded random (mulberry32) ----------

export type Rng = () => number;
export function rng(seed: number): Rng {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
export const int = (r: Rng, n: number) => Math.floor(r() * n);
export const pick = <T>(r: Rng, a: readonly T[]): T => a[int(r, a.length)]!;
export const chance = (r: Rng, p: number) => r() < p;
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

// ---------- keys and the root ----------

export interface Party {
  agent: string;
  pub: string;
  priv: KeyObject;
  fp: string;
}
export function party(agent: string, alg: "ed25519" | "p256" = "ed25519"): Party {
  const k = alg === "p256" ? generateP256() : generateEd25519();
  return { agent, pub: k.publicPem, priv: privateKeyFromPem(k.privatePem, { allowP256: true }), fp: keyFingerprint(k.publicPem) };
}

export const T0 = new Date("2026-12-23T10:00:00Z");
export const at = (seconds: number) => new Date(T0.getTime() + seconds * 1000);
export const HOUR = 3600 * 1000;

export const BASE_SUMMARY = {
  actions: ["search", "refund", "send_email"],
  limits: [{ action: "refund", currency: "USD", max_per_action: "50.00", max_per_day: "100.00" }],
  human_approval_over: "25.00 USD",
  arg_rules: { send_email: { to: { email_domain: ["acme.com", "*.acme.com"] }, subject: { max_length: 80, optional: true } } },
};
export const BASE_GRANT: Grant = {
  actions: ["refund"],
  limits: [{ action: "refund", currency: "USD", max_per_action: "20.00", max_per_day: "40.00" }],
  human_approval_over: "10.00 USD",
};

export interface World {
  root: RootView;
  agent: Party; // the root agent (its receipt key signs link 1)
  gateway: Party; // the root agent's gateway (the audience)
  subs: Party[]; // three delegates; subs[1] has a P-256 key
}

/** A root view with temporary keys. `gateway: false`: the certificate names no gateway key. */
export function world(o: { summary?: unknown; policy?: DelegationPolicy | null; gateway?: boolean } = {}): World {
  const agent = party("agent:acme.com/buyer");
  const gateway = party("agent:acme.com/gateway");
  // Each delegate id is its delegator's id, a dot and one label.
  const subs = [party("agent:acme.com/buyer.s1"), party("agent:acme.com/buyer.s1.s2", "p256"), party("agent:acme.com/buyer.s1.s2.s3")];
  const root: RootView = {
    serial: "sac_2026_000123",
    cert_sha256: sha("test certificate A"),
    mandate_sha256: sha("test mandate A"),
    agent: agent.agent,
    operator_domain: "acme.com",
    receipt_key: agent.pub,
    ...(o.gateway === false ? {} : { gateway_key: gateway.pub }),
    not_before: "2026-12-01",
    expires: "2027-03-01",
    summary: clone(o.summary ?? BASE_SUMMARY) as ChainRoot["summary"],
    ...(o.policy === null ? {} : { policy: o.policy ?? { max_depth: 3, max_ttl: "24h" } }),
  };
  return { root, agent, gateway, subs };
}

/** The view of a root without the time of its check (the tests' `vr` adds it). */
export type RootView = Omit<ChainRoot, "checked_at"> & { checked_at?: string };
export const TEST_MANDATE_SHA = sha("test mandate A");
/**
 * TESTS ONLY: a root that verifyChain accepts, with NO certificate check behind it, checked "at" the time of the
 * test's chain check (default T0 + 60 s). The marks come from src/delegation-internal.ts, which only src/delegation.ts
 * and this helper import.
 */
export const vr = (root: unknown, checkedAt: Date = at(60)): VerifiedRoot => markRoot({ checked_at: Number.isNaN(checkedAt.getTime()) ? at(60).toISOString() : checkedAt.toISOString(), ...(root as object) }) as unknown as VerifiedRoot;
/** TESTS ONLY: a chain result for decideChain from loose grants (no chain check behind it), good for a long time. */
export const cr = (grants: unknown, mandateSha = TEST_MANDATE_SHA): ChainResult =>
  markChain<ChainResult>({ valid: true, problems: [], links: [], grants: JSON.parse(JSON.stringify(grants)) as Grant[], valid_until: "2099-01-01T00:00:00Z", root_fresh_until: "2099-01-01T00:00:00.000Z", mandate_sha256: mandateSha, checked_at: "2026-12-23T10:00:00.000Z", valid_from: "2026-12-23T10:00:00Z" });
/** TESTS ONLY: a mandate document for decideChain that no file was parsed for. */
export const md = <T>(doc: T, mandateSha = TEST_MANDATE_SHA): MandateDoc => (doc && typeof doc === "object" ? (markMandate({ ...(doc as object) }, mandateSha, { ...(doc as object) }) as MandateDoc) : (doc as unknown as MandateDoc));

export const audienceOf = (w: World) => keyFingerprint(w.root.gateway_key ?? w.root.receipt_key);

/** Sign one link below `parent` (or below the root). `over` changes the input before signing. */
export function link(w: World, signer: Party, to: Party, parent: DelegationLink | undefined, over: Partial<LinkInput> = {}, now = T0): DelegationLink {
  return signLink(
    signer.priv,
    {
      root: { serial: w.root.serial, cert_sha256: w.root.cert_sha256, mandate_sha256: w.root.mandate_sha256 },
      ...(parent ? { parent } : {}),
      delegatorAgent: signer.agent,
      delegate: { agent: to.agent, key: to.pub },
      audience: audienceOf(w),
      ttlMs: HOUR,
      maxDepth: parent ? parent.max_depth - 1 : 2,
      grant: clone(BASE_GRANT),
      ...over,
    },
    now,
  );
}

/** A valid chain of `n` links: buyer -> buyer.s1 -> buyer.s1.s2 (P-256) -> buyer.s1.s2.s3. */
export function chain(w: World, n: 1 | 2 | 3, grants: Grant[] = []): DelegationLink[] {
  const out: DelegationLink[] = [];
  const signers = [w.agent, w.subs[0]!, w.subs[1]!];
  for (let i = 0; i < n; i++) out.push(link(w, signers[i]!, w.subs[i]!, out[i - 1], grants[i] ? { grant: grants[i]! } : {}));
  return out;
}

/** Sign a changed copy of a link again with `signer` (so only the rule under test fails, not the signature). */
export function resign(signer: Party, l: DelegationLink, change: (x: Record<string, any>) => void): DelegationLink {
  const { sig: _drop, ...body } = clone(l) as Record<string, any>;
  change(body);
  // signLink would refuse a malformed body, so the tests seal by hand with the primitive the code uses.
  return sealWith(signer.priv, body) as unknown as DelegationLink;
}

// ---------- random grants ----------

export const ACTIONS = ["search", "refund", "send_email", "fetch_url", "pay"];
const ARGS = ["to", "url", "note", "order"];
const DOMAINS = ["acme.com", "*.acme.com", "mail.acme.com", "*.eu.acme.com", "a.eu.acme.com", "other.org", "*.other.org"];
const HOSTS = ["api.acme.com", "*.acme.com", "api.acme.com:8443", "*.acme.com:8443", "v2.api.acme.com", "other.org", "10.0.0.1", "10.0.0.1:8443", "[::1]", "[::1]:8443"];
const LENGTHS = [1, 5, 6, 20, 40];
export const LITERALS = [
  "",
  "a",
  "abcde",
  "abcdef",
  "x".repeat(20),
  "x".repeat(21),
  "x".repeat(40),
  "x".repeat(41),
  "A-1001",
  "A-1002",
  "bob@acme.com",
  "bob@mail.acme.com",
  "bob@a.eu.acme.com",
  "bob@x.a.eu.acme.com",
  "bob@other.org",
  "bob@sub.other.org",
  "bob@evil.com",
  "b@acme.com",
  "https://api.acme.com/x",
  "https://acme.com/",
  "https://v2.api.acme.com/p",
  "https://api.acme.com:8443/x",
  "https://x.acme.com:8443/",
  "https://other.org/",
  "https://10.0.0.1/",
  "https://10.0.0.1:8443/",
  "https://[::1]/",
  "https://[::1]:8443/",
  "https://evil.com/",
];
export const AMOUNTS = ["0", "0.01", "10", "10.00", "24.99", "25", "25.00", "25.01", "49.99", "50.0", "50.00", "50.01", "99.99", "100", "100.00000001", "100.01", "250.00", "1000"];
const CURRENCIES = ["USD", "EUR"];

type RawRule = Record<string, unknown>;
type RawRules = Record<string, Record<string, RawRule>>;

const subset = <T>(r: Rng, a: readonly T[], min = 1): T[] => {
  const out = a.filter(() => chance(r, 0.45));
  while (out.length < min) {
    const x = pick(r, a);
    if (!out.includes(x)) out.push(x);
  }
  return out;
};

export function genRule(r: Rng): RawRule {
  const rule: RawRule = {};
  if (chance(r, 0.1)) rule.any = true;
  else {
    if (chance(r, 0.35)) rule.one_of = subset(r, LITERALS).slice(0, 6);
    if (chance(r, 0.25)) rule.email_domain = subset(r, DOMAINS).slice(0, 3);
    else if (chance(r, 0.3)) rule.url_host = subset(r, HOSTS).slice(0, 3);
    if (chance(r, 0.4) || Object.keys(rule).length === 0) rule.max_length = pick(r, LENGTHS);
  }
  if (chance(r, 0.25)) rule.on_fail = "ask";
  if (chance(r, 0.3)) rule.optional = true;
  return rule;
}

const genLimit = (r: Rng, action: string) => {
  const l: Record<string, string> = { action, currency: pick(r, CURRENCIES) };
  if (chance(r, 0.6)) l.max_per_action = pick(r, AMOUNTS);
  if (chance(r, 0.6) || l.max_per_action === undefined) l.max_per_day = pick(r, AMOUNTS);
  return l as unknown as NonNullable<Grant["limits"]>[number];
};

const genArgs = (r: Rng) => Object.fromEntries(subset(r, ARGS).slice(0, 3).map((n) => [n, genRule(r)]));

export function genGrant(r: Rng): Grant {
  const actions = subset(r, ACTIONS);
  const g: Grant = { actions };
  const limits = actions.filter(() => chance(r, 0.5)).map((a) => genLimit(r, a));
  if (limits.length) g.limits = limits;
  if (chance(r, 0.4)) g.human_approval_over = `${pick(r, AMOUNTS)} ${pick(r, CURRENCIES)}`;
  const rules: RawRules = {};
  for (const a of actions) if (chance(r, 0.5)) rules[a] = genArgs(r);
  if (Object.keys(rules).length) g.arg_rules = rules;
  return g;
}

const num = (s: string) => Number(s);
const lower = (r: Rng, cur: string) => pick(r, AMOUNTS.filter((a) => num(a) <= num(cur)));

/** Every (action, argument, rule) of a grant. */
const rulesOf = (g: Grant) => Object.entries((g.arg_rules ?? {}) as RawRules).flatMap(([action, args]) => Object.entries(args).map(([name, rule]) => ({ action, name, rule, args })));

/** One random step that can only narrow. Returns its name, or undefined when it does not apply to this grant. */
function narrowOnce(r: Rng, g: Grant): string | undefined {
  const rules = rulesOf(g);
  const steps: [string, () => boolean][] = [
    ["drop_action", () => {
      if (g.actions.length < 2) return false;
      const a = pick(r, g.actions);
      g.actions = g.actions.filter((x) => x !== a);
      if (g.limits) g.limits = g.limits.filter((l) => l.action !== a);
      if (g.limits && !g.limits.length) delete g.limits;
      if (g.arg_rules) delete (g.arg_rules as RawRules)[a];
      if (g.arg_rules && !Object.keys(g.arg_rules).length) delete g.arg_rules;
      return true;
    }],
    ["lower_limit", () => {
      const l = g.limits?.length ? pick(r, g.limits) : undefined;
      if (!l) return false;
      const k = pick(r, ["max_per_action", "max_per_day"] as const);
      if (l[k] === undefined) l[k] = pick(r, AMOUNTS);
      else l[k] = lower(r, l[k]!);
      return true;
    }],
    ["add_limit", () => {
      const free = g.actions.filter((a) => !g.limits?.some((l) => l.action === a));
      if (!free.length) return false;
      (g.limits ??= []).push(genLimit(r, pick(r, free)));
      return true;
    }],
    ["approval", () => {
      if (g.human_approval_over === undefined) g.human_approval_over = `${pick(r, AMOUNTS)} ${pick(r, CURRENCIES)}`;
      else {
        const [amount, cur] = g.human_approval_over.split(" ");
        g.human_approval_over = `${lower(r, amount!)} ${cur}`;
      }
      return true;
    }],
    ["add_rules", () => {
      const free = g.actions.filter((a) => !(g.arg_rules as RawRules | undefined)?.[a]);
      if (!free.length) return false;
      ((g.arg_rules ??= {}) as RawRules)[pick(r, free)] = genArgs(r);
      return true;
    }],
    ["drop_list_entry", () => {
      const c = rules.flatMap((x) => (["one_of", "email_domain", "url_host"] as const).filter((k) => Array.isArray(x.rule[k]) && (x.rule[k] as unknown[]).length > 1).map((k) => ({ x, k })));
      if (!c.length) return false;
      const { x, k } = pick(r, c);
      const list = x.rule[k] as string[];
      list.splice(int(r, list.length), 1);
      return true;
    }],
    ["length", () => {
      const c = rules.filter((x) => !x.rule.any);
      if (!c.length) return false;
      const x = pick(r, c);
      const cur = x.rule.max_length as number | undefined;
      x.rule.max_length = pick(r, LENGTHS.filter((l) => cur === undefined || l <= cur));
      return true;
    }],
    ["any_to_rule", () => {
      const c = rules.filter((x) => x.rule.any);
      if (!c.length) return false;
      const x = pick(r, c);
      delete x.rule.any;
      x.rule.max_length = pick(r, LENGTHS);
      return true;
    }],
    ["required", () => {
      const c = rules.filter((x) => x.rule.optional);
      if (!c.length) return false;
      delete pick(r, c).rule.optional;
      return true;
    }],
    ["deny_on_fail", () => {
      const c = rules.filter((x) => x.rule.on_fail === "ask");
      if (!c.length) return false;
      delete pick(r, c).rule.on_fail;
      return true;
    }],
    ["subdomain", () => {
      const c = rules.filter((x) => Array.isArray(x.rule.email_domain) && (x.rule.email_domain as string[]).includes("*.acme.com"));
      if (!c.length) return false;
      const list = pick(r, c).rule.email_domain as string[];
      list[list.indexOf("*.acme.com")] = pick(r, ["mail.acme.com", "*.eu.acme.com", "a.eu.acme.com"]);
      return true;
    }],
    ["length_on_literals", () => {
      // A one_of rule gets a length limit too: fewer of its literals pass.
      const c = rules.filter((x) => Array.isArray(x.rule.one_of) && Object.keys(x.rule).filter((k) => ["email_domain", "url_host", "max_length"].includes(k)).length === 0);
      if (!c.length) return false;
      const x = pick(r, c);
      x.rule.max_length = pick(r, LENGTHS);
      return true;
    }],
  ];
  const [name, run] = pick(r, steps);
  return run() ? name : undefined;
}

/** A child made from `parent` by 1 to 4 narrowing steps. `steps`: what was done. */
export function narrow(r: Rng, parent: Grant): { grant: Grant; steps: string[] } {
  const grant = clone(parent);
  const steps: string[] = [];
  const want = 1 + int(r, 4);
  for (let tries = 0; steps.length < want && tries < 30; tries++) {
    const s = narrowOnce(r, grant);
    if (s) steps.push(s);
  }
  return { grant, steps };
}

export const WIDENINGS = [
  "raise_limit",
  "drop_limit_field",
  "drop_limit",
  "limit_currency",
  "add_action",
  "drop_approval",
  "raise_approval",
  "approval_currency",
  "drop_rules",
  "drop_required_arg",
  "new_arg",
  "set_optional",
  "set_any",
  "ask_on_fail",
  "raise_length",
  "drop_length",
  "add_one_of",
  "add_email_domain",
  "add_url_host",
  "drop_one_of",
  "apex_for_wildcard",
  "wildcard_for_exact",
  "change_port",
  "swap_kind",
  "drop_optional_arg",
] as const;
export type Widening = (typeof WIDENINGS)[number];

/** An amount that is higher than `cur` for sure: its whole part plus one, and a half. */
const higher = (cur: string) => `${BigInt(cur.split(".")[0]!) + 1n}.5`;

/** One single change that widens `g`. Returns the changed copy, or undefined when the change does not apply. */
export function widen(r: Rng, g0: Grant, kind: Widening): Grant | undefined {
  const g = clone(g0);
  const rules = rulesOf(g);
  const real = rules.filter((x) => !x.rule.any);
  const noLiterals = real.filter((x) => !x.rule.one_of);
  const one = <T>(a: T[]): T | undefined => (a.length ? pick(r, a) : undefined);
  switch (kind) {
    case "raise_limit": {
      const c = (g.limits ?? []).flatMap((l) => (["max_per_action", "max_per_day"] as const).filter((k) => l[k] !== undefined).map((k) => ({ l, k })));
      const x = one(c);
      if (!x) return undefined;
      x.l[x.k] = higher(x.l[x.k]!);
      return g;
    }
    case "drop_limit_field": {
      const c = (g.limits ?? []).flatMap((l) => (["max_per_action", "max_per_day"] as const).filter((k) => l[k] !== undefined).map((k) => ({ l, k })));
      const x = one(c);
      if (!x) return undefined;
      delete x.l[x.k];
      return g;
    }
    case "drop_limit": {
      if (!g.limits?.length) return undefined;
      g.limits.splice(int(r, g.limits.length), 1);
      if (!g.limits.length) delete g.limits;
      return g;
    }
    case "limit_currency": {
      const l = one(g.limits ?? []);
      if (!l) return undefined;
      l.currency = l.currency === "USD" ? "EUR" : "USD";
      return g;
    }
    case "add_action":
      g.actions.push("delete_all");
      return g;
    case "drop_approval":
      if (g.human_approval_over === undefined) return undefined;
      delete g.human_approval_over;
      return g;
    case "raise_approval": {
      if (g.human_approval_over === undefined) return undefined;
      const [amount, cur] = g.human_approval_over.split(" ");
      g.human_approval_over = `${higher(amount!)} ${cur}`;
      return g;
    }
    case "approval_currency": {
      if (g.human_approval_over === undefined) return undefined;
      const [amount, cur] = g.human_approval_over.split(" ");
      g.human_approval_over = `${amount} ${cur === "USD" ? "EUR" : "USD"}`;
      return g;
    }
    case "drop_rules": {
      const a = one(Object.keys(g.arg_rules ?? {}));
      if (!a) return undefined;
      delete (g.arg_rules as RawRules)[a];
      if (!Object.keys(g.arg_rules!).length) delete g.arg_rules;
      return g;
    }
    case "drop_required_arg": {
      const x = one(rules.filter((y) => !y.rule.optional));
      if (!x) return undefined;
      delete x.args[x.name];
      return g;
    }
    case "new_arg": {
      const x = one(rules);
      if (!x || x.args.bcc) return undefined;
      x.args.bcc = { any: true, optional: true };
      return g;
    }
    case "set_optional": {
      const x = one(rules.filter((y) => !y.rule.optional));
      if (!x) return undefined;
      x.rule.optional = true;
      return g;
    }
    case "set_any": {
      const x = one(real);
      if (!x) return undefined;
      for (const k of ["one_of", "email_domain", "url_host", "max_length"]) delete x.rule[k];
      x.rule.any = true;
      return g;
    }
    case "ask_on_fail": {
      const x = one(rules.filter((y) => y.rule.on_fail !== "ask"));
      if (!x) return undefined;
      x.rule.on_fail = "ask";
      return g;
    }
    case "raise_length": {
      const x = one(noLiterals.filter((y) => y.rule.max_length !== undefined));
      if (!x) return undefined;
      x.rule.max_length = (x.rule.max_length as number) + 1;
      return g;
    }
    case "drop_length": {
      const x = one(noLiterals.filter((y) => y.rule.max_length !== undefined && (y.rule.email_domain || y.rule.url_host)));
      if (!x) return undefined;
      delete x.rule.max_length;
      return g;
    }
    case "add_one_of": {
      // Only a rule that is one_of alone: with another kind, the new literal may fail the child's own rule.
      const x = one(real.filter((y) => y.rule.one_of && !y.rule.email_domain && !y.rule.url_host && y.rule.max_length === undefined));
      if (!x) return undefined;
      (x.rule.one_of as string[]).push("ZZZ-new");
      return g;
    }
    case "add_email_domain": {
      const x = one(noLiterals.filter((y) => y.rule.email_domain));
      if (!x) return undefined;
      (x.rule.email_domain as string[]).push("uncovered.net");
      return g;
    }
    case "add_url_host": {
      const x = one(noLiterals.filter((y) => y.rule.url_host));
      if (!x) return undefined;
      (x.rule.url_host as string[]).push("uncovered.net");
      return g;
    }
    case "apex_for_wildcard":
    case "wildcard_for_exact": {
      // "*.d" becomes "d" (the apex is not a subdomain), or "d" becomes "*.d" (every subdomain is new).
      const wild = kind === "apex_for_wildcard";
      const c = noLiterals.flatMap((y) => (["email_domain", "url_host"] as const).flatMap((k) => ((y.rule[k] as string[] | undefined) ?? []).map((e, i) => ({ list: y.rule[k] as string[], e, i }))));
      // Only where no other entry of the list covers the new one: else nothing widens.
      const next = (e: string) => (wild ? e.slice(2) : `*.${e}`);
      const coveredByOther = (list: string[], i: number, e: string) => list.some((o, j) => j !== i && (o === e || (o.startsWith("*.") && e.endsWith(o.slice(1)))));
      const x = one(c.filter((y) => y.e.startsWith("*.") === wild && !/^[\d[]/.test(y.e) && !coveredByOther(y.list, y.i, next(y.e))));
      if (!x) return undefined;
      x.list[x.i] = next(x.e);
      return g;
    }
    case "change_port": {
      const c = noLiterals.flatMap((y) => ((y.rule.url_host as string[] | undefined) ?? []).map((e, i) => ({ list: y.rule.url_host as string[], e, i })));
      const x = one(c);
      if (!x) return undefined;
      x.list[x.i] = `${x.e.replace(/:\d+$/, "")}:9999`; // a port no other entry has
      return g;
    }
    case "swap_kind": {
      // The domain rule goes, a length rule stays: any short string passes now.
      const x = one(noLiterals.filter((y) => y.rule.email_domain || y.rule.url_host));
      if (!x) return undefined;
      delete x.rule.email_domain;
      delete x.rule.url_host;
      x.rule.max_length = Math.min((x.rule.max_length as number | undefined) ?? 40, 40);
      return g;
    }
    case "drop_optional_arg": {
      // Not a narrowing: an enforcement point may let an argument without a rule pass (allowedArgs), and then the
      // child no longer checks a value the parent checks.
      const x = one(rules.filter((y) => y.rule.optional && Object.keys(y.args).length > 1));
      if (!x) return undefined;
      delete x.args[x.name];
      return g;
    }
    case "drop_one_of": {
      const x = one(real.filter((y) => y.rule.one_of && (y.rule.email_domain || y.rule.url_host || y.rule.max_length !== undefined)));
      if (!x) return undefined;
      delete x.rule.one_of;
      return g;
    }
  }
}

// ---------- random calls ----------

export interface Call {
  input: ActInput;
  spent: string;
}

export function genCall(r: Rng): Call {
  const input: ActInput = { action: pick(r, [...ACTIONS, ...ACTIONS, "Refund", "delete_all"]) };
  if (chance(r, 0.6)) {
    input.amount = pick(r, [...AMOUNTS, "0.00000001", "1000.01"]);
    if (!chance(r, 0.05)) input.currency = pick(r, CURRENCIES);
  }
  if (!chance(r, 0.15)) {
    const args: Record<string, unknown> = {};
    for (const n of [...ARGS, "bcc"]) {
      if (!chance(r, n === "bcc" ? 0.08 : 0.5)) continue;
      const roll = r();
      args[n] = roll < 0.75 ? pick(r, LITERALS) : roll < 0.9 ? [pick(r, LITERALS), pick(r, LITERALS)] : roll < 0.95 ? [] : 42;
    }
    input.args = args;
  }
  // The gateway lets some arguments pass without a rule (tool_map allowed_args, amount arguments).
  if (chance(r, 0.3)) input.allowedArgs = subset(r, [...ARGS, "bcc"]).slice(0, 2);
  return { input, spent: pick(r, AMOUNTS) };
}

/** A value that the rule probably lets pass (built from the rule's own entries), sometimes changed a little. */
function valueFor(r: Rng, rule: RawRule): unknown {
  let v: unknown;
  if (rule.any) v = chance(r, 0.8) ? pick(r, LITERALS) : 42;
  else if (Array.isArray(rule.one_of)) v = pick(r, rule.one_of as string[]);
  else if (Array.isArray(rule.email_domain)) {
    const e = pick(r, rule.email_domain as string[]);
    v = `${pick(r, ["bob", "b"])}@${e.startsWith("*.") ? `${pick(r, ["x", "mail", "a.b"])}.${e.slice(2)}` : e}`;
  } else if (Array.isArray(rule.url_host)) {
    const e = pick(r, rule.url_host as string[]);
    v = `https://${e.startsWith("*.") ? `${pick(r, ["x", "v2.api"])}.${e.slice(2)}` : e}/${pick(r, ["", "p"])}`;
  } else {
    const max = rule.max_length as number;
    v = "x".repeat(pick(r, [max, max, Math.max(0, max - 1), max + 1]));
  }
  if (chance(r, 0.15)) v = pick(r, LITERALS);
  return chance(r, 0.12) ? [v, v] : v;
}

/**
 * A call aimed at one grant: an action it lists, an amount at or just over its limits, arguments built from its
 * rules. Most of these calls are allowed by `g`, so a property over them is not a property over denials only.
 */
export function genCallFor(r: Rng, g: Grant): Call {
  const action = pick(r, g.actions);
  const input: ActInput = { action };
  const lim = g.limits?.find((l) => l.action === action);
  const hao = g.human_approval_over?.split(" ");
  if (lim || chance(r, 0.5)) {
    const base = pick(r, [lim?.max_per_action, lim?.max_per_day, hao?.[0], "0", "0.01", "10"].filter((x): x is string => x !== undefined));
    input.amount = chance(r, 0.25) ? addDecimal(base, "0.01") : base;
    input.currency = chance(r, 0.9) ? (lim?.currency ?? hao?.[1] ?? pick(r, CURRENCIES)) : pick(r, CURRENCIES);
  }
  const rules = (g.arg_rules as RawRules | undefined)?.[action];
  if (rules) {
    const args: Record<string, unknown> = {};
    for (const [name, rule] of Object.entries(rules)) {
      if (chance(r, rule.optional ? 0.4 : 0.06)) continue;
      args[name] = valueFor(r, rule);
    }
    if (chance(r, 0.06)) args.bcc = "bob@evil.com";
    input.args = args;
  } else if (chance(r, 0.3)) input.args = genCall(r).input.args;
  if (chance(r, 0.3)) input.allowedArgs = subset(r, [...ARGS, "bcc"]).slice(0, 2);
  // Sometimes an argument that the grant has no rule for, with a value that most rules refuse.
  if (input.args && chance(r, 0.25)) input.args[pick(r, ARGS)] ??= pick(r, ["x".repeat(41), "bob@evil.com", "https://evil.com/"]);
  return { input, spent: chance(r, 0.6) ? "0" : pick(r, AMOUNTS) };
}

export const RANK = { allow: 0, ask: 1, deny: 2 } as const;
