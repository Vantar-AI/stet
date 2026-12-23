// Delegation chain, PR 1 (DELEGATION.md): the subset rule (grantSubset) and the run-time intersection (decideChain).
// Unit tests for every row of the rule table, then property tests with a seeded random generator (no dependency).
import { describe, expect, test } from "bun:test";
import { decide, type ActInput } from "../src/act";
import { decideChain, grantAsMandate, grantFromSummary, grantSubset, verifyChain, type Grant } from "../src/delegation";
import { RANK, WIDENINGS, at, chain, chance, cr, genCall, genCallFor, genGrant, narrow, pick, rng, widen, vr, world, type Rng, type Widening } from "./helpers/delegation";

const ok = (child: unknown, parent: unknown) => grantSubset(child, parent).result;
const pathOf = (child: unknown, parent: unknown) => {
  const r = grantSubset(child, parent);
  return r.result === "ok" ? "ok" : `${r.result} ${r.path}`;
};
const rule = (child: unknown, parent: unknown) => pathOf({ actions: ["a"], arg_rules: { a: { x: child } } }, { actions: ["a"], arg_rules: { a: { x: parent } } });
const lim = (child: object | undefined, parent: object | undefined) =>
  pathOf({ actions: ["pay"], ...(child ? { limits: [{ action: "pay", ...child }] } : {}) }, { actions: ["pay"], ...(parent ? { limits: [{ action: "pay", ...parent }] } : {}) });

describe("grantSubset: every rule of the table", () => {
  test("rule: equal grants are a subset, and narrowed is false", () => {
    const g = { actions: ["a", "b"], limits: [{ action: "a", currency: "USD", max_per_day: "5" }], human_approval_over: "2 USD", arg_rules: { b: { x: { one_of: ["1"] } } } };
    expect(grantSubset(g, g)).toEqual({ result: "ok", narrowed: false });
    expect(grantSubset({ actions: ["b", "a"], limits: [{ action: "a", currency: "USD", max_per_day: "5.00" }], human_approval_over: "2.0 USD", arg_rules: { b: { x: { one_of: ["1"] } } } }, g)).toEqual({ result: "ok", narrowed: false });
    expect(grantSubset({ ...g, actions: ["b"], limits: undefined }, g)).toEqual({ result: "ok", narrowed: true });
  });

  test("rule actions: every child action must be in the parent's list (exact string)", () => {
    expect(pathOf({ actions: ["a"] }, { actions: ["a", "b"] })).toBe("ok");
    expect(pathOf({ actions: ["a", "c"] }, { actions: ["a", "b"] })).toBe("widened actions");
    expect(pathOf({ actions: ["A"] }, { actions: ["a"] })).toBe("widened actions");
    expect(pathOf({ actions: ["a "] }, { actions: ["a"] })).toBe("undecidable grant");
    expect(pathOf({ actions: ["toString"] }, { actions: ["a"] })).toBe("widened actions");
    expect(pathOf({ actions: ["constructor"] }, { actions: ["a"] })).toBe("widened actions");
  });

  test("rule limits: a parent limit needs a child limit", () => {
    expect(lim(undefined, { currency: "USD", max_per_action: "5" })).toBe("widened limits[pay]");
    expect(lim({ currency: "USD", max_per_action: "5" }, undefined)).toBe("ok"); // a new limit only narrows
    expect(lim(undefined, undefined)).toBe("ok");
  });

  test("rule limits: the currency must be equal", () => {
    expect(lim({ currency: "EUR", max_per_action: "5" }, { currency: "USD", max_per_action: "5" })).toBe("widened limits[pay].currency");
    expect(lim({ currency: "EUR", max_per_action: "1" }, { currency: "USD", max_per_day: "5" })).toBe("widened limits[pay].currency");
  });

  test("rule limits: max_per_action must be present and not higher (decimal compare, no floats)", () => {
    const p = { currency: "USD", max_per_action: "50.00" };
    expect(lim({ currency: "USD", max_per_action: "50" }, p)).toBe("ok");
    expect(lim({ currency: "USD", max_per_action: "50.00000000" }, p)).toBe("ok");
    expect(lim({ currency: "USD", max_per_action: "49.99999999" }, p)).toBe("ok");
    expect(lim({ currency: "USD", max_per_action: "050" }, p)).toBe("ok");
    expect(lim({ currency: "USD", max_per_action: "50.00000001" }, p)).toBe("widened limits[pay].max_per_action");
    expect(lim({ currency: "USD", max_per_action: "500.0" }, p)).toBe("widened limits[pay].max_per_action");
    expect(lim({ currency: "USD", max_per_day: "1" }, p)).toBe("widened limits[pay].max_per_action"); // missing
    // Numbers a float cannot tell apart.
    expect(lim({ currency: "USD", max_per_action: "9007199254740993" }, { currency: "USD", max_per_action: "9007199254740992" })).toBe("widened limits[pay].max_per_action");
    expect(lim({ currency: "USD", max_per_action: "0.10000001" }, { currency: "USD", max_per_action: "0.1" })).toBe("widened limits[pay].max_per_action");
  });

  test("rule limits: max_per_day must be present and not higher", () => {
    const p = { currency: "USD", max_per_day: "100" };
    expect(lim({ currency: "USD", max_per_day: "100.0", max_per_action: "500" }, p)).toBe("ok"); // the parent has no per-action limit
    expect(lim({ currency: "USD", max_per_day: "100.01" }, p)).toBe("widened limits[pay].max_per_day");
    expect(lim({ currency: "USD", max_per_action: "1" }, p)).toBe("widened limits[pay].max_per_day");
  });

  test("rule limits: a child amount with 9 decimals, two entries for one action, or a limit for an unlisted action is not decided", () => {
    const p = { actions: ["pay"], limits: [{ action: "pay", currency: "USD", max_per_day: "100" }] };
    expect(pathOf({ actions: ["pay"], limits: [{ action: "pay", currency: "USD", max_per_day: "1.123456789" }] }, p)).toBe("undecidable grant");
    expect(pathOf({ actions: ["pay"], limits: [{ action: "pay", currency: "USD", max_per_day: "1" }, { action: "pay", currency: "USD", max_per_day: "2" }] }, p)).toBe("undecidable grant");
    expect(pathOf({ actions: ["pay"], limits: [{ action: "pay", currency: "USD", max_per_day: "1" }, { action: "other", currency: "USD", max_per_day: "2" }] }, p)).toBe("undecidable grant");
  });

  test("rule limits: a parent the check cannot read is not decided (two limits for one action, a bad amount)", () => {
    const c = { actions: ["pay"], limits: [{ action: "pay", currency: "USD", max_per_day: "1" }] };
    expect(pathOf(c, { actions: ["pay"], limits: [{ action: "pay", currency: "USD", max_per_day: "5" }, { action: "pay", currency: "USD", max_per_day: "9" }] })).toBe("undecidable parent");
    expect(pathOf(c, { actions: ["pay"], limits: [{ action: "pay", currency: "USD", max_per_day: "5.123456789" }] })).toBe("undecidable parent");
    expect(pathOf(c, { actions: ["pay"], limits: "none" })).toBe("undecidable parent");
    expect(pathOf(c, { actions: ["pay"], human_approval_over: "a lot" })).toBe("undecidable parent");
    expect(pathOf(c, { actions: ["pay"], arg_rules: { pay: { x: { regex: "." } } } })).toBe("undecidable parent");
    expect(pathOf(c, { actions: ["pay"], on_behalf: "both" })).toBe("undecidable parent");
    expect(pathOf(c, null)).toBe("undecidable parent");
    // A root summary from before 0.24 may carry a limit with no maximum ("an amount in this currency is needed").
    expect(pathOf(c, { actions: ["pay"], limits: [{ action: "pay", currency: "USD" }] })).toBe("ok");
    expect(pathOf({ actions: ["pay"] }, { actions: ["pay"], limits: [{ action: "pay", currency: "USD" }] })).toBe("widened limits[pay]");
  });

  test("rule human_approval_over: present, same currency, not higher", () => {
    const g = (h?: string) => ({ actions: ["a"], ...(h ? { human_approval_over: h } : {}) });
    expect(pathOf(g("25.00 USD"), g("25 USD"))).toBe("ok");
    expect(pathOf(g("0 USD"), g("25 USD"))).toBe("ok");
    expect(pathOf(g("5 USD"), g())).toBe("ok");
    expect(pathOf(g(), g("25 USD"))).toBe("widened human_approval_over");
    expect(pathOf(g("25.01 USD"), g("25 USD"))).toBe("widened human_approval_over");
    expect(pathOf(g("1 EUR"), g("25 USD"))).toBe("widened human_approval_over");
  });

  test("rule arg_rules, action level: a parent with rules needs a child with rules", () => {
    const p = { actions: ["a", "b"], arg_rules: { a: { x: { max_length: 5 } } } };
    expect(pathOf({ actions: ["a"] }, p)).toBe("widened arg_rules.a");
    expect(pathOf({ actions: ["b"] }, p)).toBe("ok"); // the rules are for an action the child does not take
    expect(pathOf({ actions: ["b"], arg_rules: { b: { y: { any: true } } } }, p)).toBe("ok"); // new rules only narrow
  });

  test("rule arg_rules, argument names: no new argument, and no parent argument left out (required or optional)", () => {
    const p = { actions: ["a"], arg_rules: { a: { x: { max_length: 5 }, note: { max_length: 9, optional: true } } } };
    expect(pathOf({ actions: ["a"], arg_rules: { a: { x: { max_length: 5 }, note: { max_length: 9, optional: true } } } }, p)).toBe("ok");
    expect(pathOf({ actions: ["a"], arg_rules: { a: { x: { max_length: 5 }, bcc: { max_length: 1 } } } }, p)).toBe("widened arg_rules.a.bcc");
    expect(pathOf({ actions: ["a"], arg_rules: { a: { note: { max_length: 9 } } } }, p)).toBe("widened arg_rules.a.x");
    expect(pathOf({ actions: ["a"], arg_rules: { a: { x: { max_length: 5 } } } }, p)).toBe("widened arg_rules.a.note");
  });

  test("rule arg_rules, argument names: why an optional argument may not be left out (allowedArgs at the enforcement point)", () => {
    // The gateway lets `note` pass without a rule (tool_map allowed_args). The parent still checks its value; a child
    // without the rule would not.
    const parent = { actions: ["a"], arg_rules: { a: { x: { max_length: 5 }, note: { max_length: 9, optional: true } } } };
    const child = { actions: ["a"], arg_rules: { a: { x: { max_length: 5 } } } };
    const call: ActInput = { action: "a", args: { x: "abc", note: "much longer than nine" }, allowedArgs: ["note"] };
    expect(decide(grantAsMandate(parent), call, "2026-12-23").decision).toBe("deny");
    expect(decide(grantAsMandate(child), call, "2026-12-23").decision).toBe("allow");
    expect(grantSubset(child, parent).result).toBe("widened");
  });

  test("rule optional: a child argument is optional only when the parent's is", () => {
    expect(rule({ max_length: 5, optional: true }, { max_length: 5 })).toBe("widened arg_rules.a.x.optional");
    expect(rule({ max_length: 5 }, { max_length: 5, optional: true })).toBe("ok");
    expect(rule({ max_length: 5, optional: true }, { max_length: 5, optional: true })).toBe("ok");
    expect(rule({ any: true, optional: true }, { any: true })).toBe("widened arg_rules.a.x.optional");
  });

  test("rule on_fail: a child asks only when the parent asks", () => {
    expect(rule({ max_length: 5, on_fail: "ask" }, { max_length: 5 })).toBe("widened arg_rules.a.x.on_fail");
    expect(rule({ max_length: 5, on_fail: "ask" }, { max_length: 5, on_fail: "deny" })).toBe("widened arg_rules.a.x.on_fail");
    expect(rule({ max_length: 5 }, { max_length: 5, on_fail: "ask" })).toBe("ok");
    expect(rule({ max_length: 5, on_fail: "ask" }, { max_length: 5, on_fail: "ask" })).toBe("ok");
    expect(rule({ any: true, on_fail: "ask" }, { any: true })).toBe("widened arg_rules.a.x.on_fail");
  });

  test("rule any: under a parent any the child may be anything; a child any needs a parent any", () => {
    expect(rule({ max_length: 5 }, { any: true })).toBe("ok");
    expect(rule({ one_of: ["x"] }, { any: true })).toBe("ok");
    expect(rule({ any: true }, { any: true })).toBe("ok");
    expect(rule({ any: true }, { max_length: 99999 })).toBe("widened arg_rules.a.x.any");
    expect(rule({ any: true }, { one_of: ["x"] })).toBe("widened arg_rules.a.x.any");
  });

  test("rule max_length: present and not higher", () => {
    expect(rule({ max_length: 5 }, { max_length: 5 })).toBe("ok");
    expect(rule({ max_length: 4 }, { max_length: 5 })).toBe("ok");
    expect(rule({ max_length: 6 }, { max_length: 5 })).toBe("widened arg_rules.a.x.max_length");
    expect(rule({ email_domain: ["acme.com"] }, { max_length: 5 })).toBe("widened arg_rules.a.x.max_length");
    expect(rule({ email_domain: ["acme.com"], max_length: 5 }, { max_length: 5 })).toBe("ok");
  });

  test("rule one_of: a child needs one_of, and every value must be in the parent's list", () => {
    expect(rule({ one_of: ["a"] }, { one_of: ["a", "b"] })).toBe("ok");
    expect(rule({ one_of: ["a", "c"] }, { one_of: ["a", "b"] })).toBe("widened arg_rules.a.x.one_of");
    expect(rule({ one_of: ["A"] }, { one_of: ["a"] })).toBe("widened arg_rules.a.x.one_of");
    expect(rule({ max_length: 1 }, { one_of: ["a", "b"] })).toBe("widened arg_rules.a.x.one_of");
    expect(rule({ one_of: ["a\u0301"] }, { one_of: ["\u00e1"] })).toBe("widened arg_rules.a.x.one_of"); // exact strings, no normalisation
  });

  test("rule email_domain: every child entry must be covered; a wildcard is subdomains only", () => {
    const e = (c: string[], p: string[]) => rule({ email_domain: c }, { email_domain: p });
    expect(e(["acme.com"], ["acme.com", "other.org"])).toBe("ok");
    expect(e(["ACME.com."], ["acme.com"])).toBe("ok"); // both sides go through the same normaliser
    expect(e(["mail.acme.com"], ["*.acme.com"])).toBe("ok");
    expect(e(["a.b.acme.com"], ["*.acme.com"])).toBe("ok");
    expect(e(["*.eu.acme.com"], ["*.acme.com"])).toBe("ok");
    expect(e(["*.acme.com"], ["*.acme.com"])).toBe("ok");
    expect(e(["acme.com"], ["*.acme.com"])).toBe("widened arg_rules.a.x.email_domain"); // d under *.d
    expect(e(["*.acme.com"], ["acme.com"])).toBe("widened arg_rules.a.x.email_domain"); // *.d under an exact d
    expect(e(["*.acme.com"], ["*.eu.acme.com"])).toBe("widened arg_rules.a.x.email_domain");
    expect(e(["notacme.com"], ["*.acme.com"])).toBe("widened arg_rules.a.x.email_domain");
    expect(e(["*.notacme.com"], ["*.acme.com"])).toBe("widened arg_rules.a.x.email_domain");
    expect(e(["acme.com", "evil.com"], ["acme.com"])).toBe("widened arg_rules.a.x.email_domain");
    expect(e(["acme.com.evil.com"], ["acme.com"])).toBe("widened arg_rules.a.x.email_domain");
    expect(e(["xn--mnchen-3ya.de"], ["münchen.de"])).toBe("ok"); // punycode and Unicode forms of one name
    expect(e(["munchen.de"], ["münchen.de"])).toBe("widened arg_rules.a.x.email_domain");
  });

  test("rule url_host: host covered as a domain, port text equal, IP literals equal", () => {
    const u = (c: string[], p: string[]) => rule({ url_host: c }, { url_host: p });
    expect(u(["api.acme.com"], ["api.acme.com"])).toBe("ok");
    expect(u(["api.acme.com"], ["*.acme.com"])).toBe("ok");
    expect(u(["*.api.acme.com:8443"], ["*.acme.com:8443"])).toBe("ok");
    expect(u(["api.acme.com:8443"], ["api.acme.com"])).toBe("widened arg_rules.a.x.url_host"); // another port
    expect(u(["api.acme.com"], ["api.acme.com:8443"])).toBe("widened arg_rules.a.x.url_host");
    expect(u(["api.acme.com:443"], ["api.acme.com"])).toBe("ok"); // :443 is the default port: both sides normalise to no port
    expect(u(["api.acme.com:8443"], ["api.acme.com:8444"])).toBe("widened arg_rules.a.x.url_host");
    expect(u(["acme.com"], ["*.acme.com"])).toBe("widened arg_rules.a.x.url_host");
    expect(u(["10.0.0.1"], ["10.0.0.1"])).toBe("ok");
    expect(u(["10.0.0.2"], ["10.0.0.1"])).toBe("widened arg_rules.a.x.url_host");
    expect(u(["10.0.0.1:8443"], ["10.0.0.1"])).toBe("widened arg_rules.a.x.url_host");
    expect(u(["[::1]:8443"], ["[::1]:8443"])).toBe("ok");
    expect(u(["[::1]"], ["[::1]:8443"])).toBe("widened arg_rules.a.x.url_host");
    expect(u(["[0:0:0:0:0:0:0:1]"], ["[::1]"])).toBe("ok"); // one address, two spellings: the normaliser makes them equal
    expect(u(["10.0.0.1"], ["*.0.0.1"])).not.toBe("ok");
  });

  test("rule literals: a child one_of passes when every literal passes the parent's whole rule", () => {
    expect(rule({ one_of: ["bob@acme.com", "amy@mail.acme.com"] }, { email_domain: ["acme.com", "*.acme.com"] })).toBe("ok");
    expect(rule({ one_of: ["bob@acme.com", "bob@evil.com"] }, { email_domain: ["acme.com"] })).toBe("widened arg_rules.a.x.one_of");
    expect(rule({ one_of: ["bob@acme.com"] }, { email_domain: ["acme.com"], max_length: 5 })).toBe("widened arg_rules.a.x.one_of");
    expect(rule({ one_of: ["https://api.acme.com/v1"] }, { url_host: ["api.acme.com"] })).toBe("ok");
    expect(rule({ one_of: ["https://api.acme.com:8443/v1"] }, { url_host: ["api.acme.com"] })).toBe("widened arg_rules.a.x.one_of");
    expect(rule({ one_of: ["http://api.acme.com/v1"] }, { url_host: ["api.acme.com"] })).toBe("widened arg_rules.a.x.one_of");
    expect(rule({ one_of: ["abc", "abcde"] }, { max_length: 5 })).toBe("ok");
    expect(rule({ one_of: ["abcdef"] }, { max_length: 5 })).toBe("widened arg_rules.a.x.one_of");
    // A literal that the child's own rule refuses is never allowed by the child, so it cannot widen.
    expect(rule({ one_of: ["abcdef", "abc"], max_length: 5 }, { max_length: 5 })).toBe("ok");
  });

  test("rule kinds that do not match are not decided", () => {
    expect(rule({ url_host: ["acme.com"] }, { email_domain: ["acme.com"] })).toBe("undecidable arg_rules.a.x.email_domain");
    expect(rule({ email_domain: ["acme.com"] }, { url_host: ["acme.com"] })).toBe("undecidable arg_rules.a.x.url_host");
    expect(rule({ max_length: 5 }, { email_domain: ["acme.com"] })).toBe("undecidable arg_rules.a.x.email_domain");
    expect(rule({ email_domain: ["acme.com"] }, { one_of: ["bob@acme.com"] })).toBe("widened arg_rules.a.x.one_of");
  });

  test("rule kind the code does not know: not decided, on either side", () => {
    expect(rule({ regex: "^a$" }, { max_length: 5 })).toBe("undecidable grant");
    expect(rule({ max_length: 5 }, { regex: "^a" })).toBe("undecidable parent");
    expect(rule({ regex: "^a$" }, { regex: "^a$" })).not.toBe("ok");
  });

  test("grant fields a link cannot set are not decided when they appear", () => {
    for (const k of ["expires", "on_behalf", "on_behalf_actions", "on_behalf_requires_signature", "approvers", "tool_map", "counterparties"]) {
      expect([k, pathOf({ actions: ["a"], [k]: "x" }, { actions: ["a"] })]).toEqual([k, "undecidable grant"]);
    }
  });

  test("grantFromSummary keeps only what a link can narrow", () => {
    const s = { actions: ["a"], limits: [{ action: "a", currency: "USD", max_per_day: "5" }], human_approval_over: "1 USD", arg_rules: { a: { x: { any: true } } }, counterparties: "anyone", approvers: [], on_behalf: "deny" as const };
    expect(grantFromSummary(s as any)).toEqual({ actions: ["a"], limits: s.limits, human_approval_over: "1 USD", arg_rules: s.arg_rules });
    expect(grantFromSummary({ actions: ["a"] })).toEqual({ actions: ["a"] });
  });
});

describe("decideChain: the run-time intersection", () => {
  const root = grantAsMandate({ actions: ["refund", "search"], limits: [{ action: "refund", currency: "USD", max_per_action: "50.00", max_per_day: "100.00" }], human_approval_over: "25.00 USD" });
  const g1: Grant = { actions: ["refund"], limits: [{ action: "refund", currency: "USD", max_per_action: "20.00", max_per_day: "40.00" }], human_approval_over: "10.00 USD" };
  const call = (amount: string): ActInput => ({ action: "refund", amount, currency: "USD" });
  const zero = { root: "0", links: ["0"] };

  test("intersection: the root mandate and every link must allow the call; the strictest decision wins", () => {
    expect(decideChain(root, cr([g1]), call("5.00"), "2026-12-23", zero)).toMatchObject({ decision: "allow", decisions: ["allow", "allow"] });
    expect(decideChain(root, cr([g1]), call("15.00"), "2026-12-23", zero)).toMatchObject({ decision: "ask", layer: 1, decisions: ["allow", "ask"] });
    expect(decideChain(root, cr([g1]), call("30.00"), "2026-12-23", zero)).toMatchObject({ decision: "deny", layer: 1, code: "delegation_denied", decisions: ["ask", "deny"] });
    expect(decideChain(root, cr([g1]), call("60.00"), "2026-12-23", zero)).toMatchObject({ decision: "deny", layer: "root", code: "mandate_deny" });
    expect(decideChain(root, cr([g1]), { action: "search" }, "2026-12-23", zero)).toMatchObject({ decision: "deny", layer: 1, code: "delegation_denied" });
  });

  test("intersection: each link has its own daily sum, and the root's sum counts every call", () => {
    // The link spent 30 of its 40: 15 more is over the link's limit, though the root has room.
    expect(decideChain(root, cr([g1]), call("15.00"), "2026-12-23", { root: "30", links: ["30"] })).toMatchObject({ decision: "deny", layer: 1 });
    // Other delegates spent 95 of the root's 100: the link has room, the root has not.
    expect(decideChain(root, cr([g1]), call("9.00"), "2026-12-23", { root: "95", links: ["0"] })).toMatchObject({ decision: "deny", layer: "root" });
    expect(decideChain(root, cr([g1]), call("5.00"), "2026-12-23", { root: "95", links: ["0"] })).toMatchObject({ decision: "allow" });
  });

  test("intersection: a wider link below a narrow one changes nothing (every link is checked)", () => {
    const wide: Grant = { actions: ["refund", "search"], limits: [{ action: "refund", currency: "USD", max_per_action: "5000" }] };
    expect(decideChain(root, cr([g1, wide]), call("30.00"), "2026-12-23", { root: "0", links: ["0", "0"] })).toMatchObject({ decision: "deny", layer: 1 });
    expect(decideChain(root, cr([wide, g1]), call("30.00"), "2026-12-23", { root: "0", links: ["0", "0"] })).toMatchObject({ decision: "deny", layer: 2 });
    expect(decideChain(root, cr([wide]), call("60.00"), "2026-12-23", zero)).toMatchObject({ decision: "deny", layer: "root" });
  });

  test("intersection: fails closed on no link, more than 3 links, a malformed grant or missing sums", () => {
    expect(decideChain(root, cr([]), call("1"), "2026-12-23", { root: "0", links: [] })).toMatchObject({ decision: "deny", code: "internal_error" });
    expect(decideChain(root, cr([g1, g1, g1, g1]), call("1"), "2026-12-23", { root: "0", links: ["0", "0", "0", "0"] })).toMatchObject({ decision: "deny", code: "internal_error" });
    expect(decideChain(root, cr([g1]), call("1"), "2026-12-23", { root: "0", links: [] })).toMatchObject({ decision: "deny", code: "internal_error" });
    expect(decideChain(root, cr([g1]), call("1"), "2026-12-23", { root: "0", links: ["many"] })).toMatchObject({ decision: "deny" });
    expect(decideChain(root, cr([{ actions: ["refund"], limit: [] }]), call("1"), "2026-12-23", zero)).toMatchObject({ decision: "deny", code: "internal_error" });
    expect(decideChain(root, cr([{ actions: ["refund"], limits: [{ action: "refund", currency: "USD", max_per_day: "1.123456789" }] }]), call("1"), "2026-12-23", zero)).toMatchObject({ decision: "deny", code: "internal_error" });
    expect(decideChain(undefined as any, cr([g1]), call("1"), "2026-12-23", zero)).toMatchObject({ decision: "deny" });
    expect(decideChain(root, cr("x" as any), call("1"), "2026-12-23", zero)).toMatchObject({ decision: "deny", code: "internal_error" });
  });

  test("intersection: a sum that is not a plain decimal is refused (an empty string or a minus sign would read as less spent)", () => {
    const r = grantAsMandate({ actions: ["pay"], limits: [{ action: "pay", currency: "USD", max_per_day: "100" }] });
    const g: Grant = { actions: ["pay"], limits: [{ action: "pay", currency: "USD", max_per_day: "100" }] };
    const pay: ActInput = { action: "pay", amount: "60", currency: "USD" };
    expect(decideChain(r, cr([g]), pay, "2026-12-23", { root: "60", links: ["0"] })).toMatchObject({ decision: "deny", layer: "root" });
    for (const s of ["", " ", "\n", "-5", "1e3", "60.", ".5"]) {
      expect([s, decideChain(r, cr([g]), pay, "2026-12-23", { root: s, links: ["0"] }).code]).toEqual([s, "internal_error"]);
      expect([s, decideChain(r, cr([g]), pay, "2026-12-23", { root: "0", links: [s] }).decision]).toEqual([s, "deny"]);
    }
  });

  test("intersection: an action the root marks signed_only is denied for a delegate", () => {
    const so = { ...grantAsMandate({ actions: ["refund"] }), on_behalf: "deny" as const, on_behalf_actions: { refund: "signed_only" as const } };
    expect(decideChain(so, cr([{ actions: ["refund"] }]), { action: "refund" }, "2026-12-23", zero)).toMatchObject({ decision: "deny", code: "delegation_denied" });
  });

  test("intersection: an expired root mandate denies every delegated call", () => {
    expect(decideChain({ ...root, expires: "2026-12-22" }, cr([g1]), call("5.00"), "2026-12-23", zero)).toMatchObject({ decision: "deny", layer: "root" });
  });

  test("grantAsMandate refuses a malformed grant", () => {
    expect(() => grantAsMandate({ actions: ["a"], limits: [{ action: "b", currency: "USD", max_per_day: "1" }] })).toThrow(/is not in actions/);
    expect(() => grantAsMandate({ actions: ["a"], extra: 1 } as any)).toThrow(/unknown field/);
  });
});

// ---------- property tests ----------

const SEEDS = [20261223, 88, 4242];
const PROPERTY_TIMEOUT = 120_000; // many cases; a loaded CI machine must not turn them into a false failure
const decideGrant = (g: Grant, c: { input: ActInput; spent: string }) => decide(grantAsMandate(g), c.input, "2026-12-23", c.spent).decision;

/** For `calls` random calls: the child is never less strict than the parent. Returns how many calls the child allowed. */
function sound(r: Rng, child: Grant, parent: Grant, calls: number, label: string): number {
  let allowed = 0;
  const cm = grantAsMandate(child);
  const pm = grantAsMandate(parent);
  for (let i = 0; i < calls; i++) {
    // Half of the calls aim at the child (what it allows), a quarter at the parent, a quarter are free.
    const c = i % 4 < 2 ? genCallFor(r, child) : i % 4 === 2 ? genCallFor(r, parent) : genCall(r);
    const dc = decide(cm, c.input, "2026-12-23", c.spent).decision;
    const dp = decide(pm, c.input, "2026-12-23", c.spent).decision;
    if (dc === "allow") allowed++;
    if (RANK[dc] < RANK[dp]) throw new Error(`${label}: the child says ${dc}, the parent says ${dp}\ncall ${JSON.stringify(c)}\nchild ${JSON.stringify(child)}\nparent ${JSON.stringify(parent)}`);
  }
  return allowed;
}

describe("property tests (seeded, no dependency)", () => {
  test("property: grantSubset is reflexive (600 random grants)", () => {
    for (const seed of SEEDS) {
      const r = rng(seed);
      for (let i = 0; i < 200; i++) {
        const g = genGrant(r);
        expect([seed, i, grantSubset(g, g)]).toEqual([seed, i, { result: "ok", narrowed: false }]);
      }
    }
  }, PROPERTY_TIMEOUT);

  test("property: narrowing steps keep the subset, and the subset is transitive (900 random triples)", () => {
    let strict = 0;
    for (const seed of SEEDS) {
      const r = rng(seed + 1);
      for (let i = 0; i < 300; i++) {
        const a = genGrant(r);
        const b = narrow(r, a);
        const c = narrow(r, b.grant);
        const where = `seed ${seed} case ${i} steps ${b.steps.join(",")} / ${c.steps.join(",")}\na ${JSON.stringify(a)}\nb ${JSON.stringify(b.grant)}\nc ${JSON.stringify(c.grant)}`;
        const ab = grantSubset(b.grant, a);
        const bc = grantSubset(c.grant, b.grant);
        const ac = grantSubset(c.grant, a);
        if (ab.result !== "ok" || bc.result !== "ok") throw new Error(`a narrowing step was refused: ${JSON.stringify([ab, bc])}\n${where}`);
        if (ac.result !== "ok") throw new Error(`not transitive: ${JSON.stringify(ac)}\n${where}`);
        if (ac.narrowed) strict++;
      }
    }
    expect(strict).toBeGreaterThan(600); // most triples really narrow
  }, PROPERTY_TIMEOUT);

  test("property: transitivity also holds for unrelated random grants (whenever a ⊆ b and b ⊆ c, then a ⊆ c)", () => {
    let chains = 0;
    for (const seed of SEEDS) {
      const r = rng(seed + 2);
      const pool = Array.from({ length: 60 }, () => genGrant(r));
      // Small grants are subsets of many others: add some.
      for (let i = 0; i < 40; i++) pool.push(narrow(r, narrow(r, pick(r, pool)).grant).grant);
      const sub = pool.map((x) => pool.map((y) => grantSubset(x, y).result === "ok"));
      for (let a = 0; a < pool.length; a++) for (let b = 0; b < pool.length; b++) if (a !== b && sub[a]![b]) for (let c = 0; c < pool.length; c++) {
        if (c === b || !sub[b]![c]) continue;
        chains++;
        if (!sub[a]![c]) throw new Error(`not transitive (seed ${seed}):\na ${JSON.stringify(pool[a])}\nb ${JSON.stringify(pool[b])}\nc ${JSON.stringify(pool[c])}`);
      }
    }
    expect(chains).toBeGreaterThan(300);
  }, PROPERTY_TIMEOUT);

  test("property: soundness. When grantSubset says ok, the child never allows a call the parent refuses (and never asks where the parent denies)", () => {
    let pairs = 0;
    let allowed = 0;
    let calls = 0;
    for (const seed of SEEDS) {
      const r = rng(seed + 3);
      for (let i = 0; i < 400; i++) {
        const parent = genGrant(r);
        // Three kinds of child: narrowed, unrelated, and a narrowed one with one widening step on top.
        const n = narrow(r, parent).grant;
        const candidates = [n, genGrant(r), widen(r, n, pick(r, WIDENINGS)) ?? n];
        for (const child of candidates) {
          if (grantSubset(child, parent).result !== "ok") continue;
          pairs++;
          allowed += sound(r, child, parent, 60, `seed ${seed} case ${i}`);
          calls += 60;
        }
      }
    }
    expect(pairs).toBeGreaterThan(1200);
    expect(allowed).toBeGreaterThan(2000); // the calls are not all denied: the property is not empty
    expect(calls).toBeGreaterThan(72000);
  }, PROPERTY_TIMEOUT);

  test("property: every single widening step turns ok into refused (mutation, 25 kinds)", () => {
    const hit = new Map<Widening, number>();
    for (const seed of SEEDS) {
      const r = rng(seed + 4);
      for (let i = 0; i < 400; i++) {
        const parent = genGrant(r);
        const base = chance(r, 0.5) ? parent : narrow(r, parent).grant;
        if (grantSubset(base, parent).result !== "ok") throw new Error("base must be a subset");
        for (const kind of WIDENINGS) {
          // A widening is measured against the grant it was applied to: child = widen(base), parent = base.
          const w = widen(r, base, kind);
          if (!w) continue;
          hit.set(kind, (hit.get(kind) ?? 0) + 1);
          const res = grantSubset(w, base);
          if (res.result === "ok") throw new Error(`widening ${kind} was accepted (seed ${seed} case ${i})\nbase ${JSON.stringify(base)}\nwidened ${JSON.stringify(w)}`);
        }
      }
    }
    for (const kind of WIDENINGS) expect([kind, (hit.get(kind) ?? 0) > 20]).toEqual([kind, true]);
  }, PROPERTY_TIMEOUT);

  test("property: the intersection is never less strict than any of its inputs (random, also invalid, chains)", () => {
    let cases = 0;
    let allow = 0;
    for (const seed of SEEDS) {
      const r = rng(seed + 5);
      for (let i = 0; i < 300; i++) {
        const root = genGrant(r);
        const n = 1 + Math.floor(r() * 3);
        // Links that are unrelated to the root and to each other: the intersection must hold without the static check.
        const grants = Array.from({ length: n }, () => (r() < 0.5 ? genGrant(r) : narrow(r, root).grant));
        const rootMandate = grantAsMandate(root);
        const mandates = grants.map((g) => grantAsMandate(g));
        for (let k = 0; k < 40; k++) {
          const c = k % 2 ? genCallFor(r, pick(r, [root, ...grants])) : genCall(r);
          const spent = { root: c.spent, links: grants.map(() => pick(r, ["0", "10", "49.99", "100"])) };
          const d = decideChain(rootMandate, cr(grants), c.input, "2026-12-23", spent);
          const each = [decide(rootMandate, c.input, "2026-12-23", spent.root).decision, ...mandates.map((m, j) => decide(m, c.input, "2026-12-23", spent.links[j]).decision)];
          cases++;
          if (d.decision === "allow") allow++;
          const strictest = Math.max(...each.map((x) => RANK[x]));
          if (RANK[d.decision] !== strictest) throw new Error(`seed ${seed} case ${i}: chain says ${d.decision}, inputs say ${each.join(",")}\ncall ${JSON.stringify(c)}\nroot ${JSON.stringify(root)}\ngrants ${JSON.stringify(grants)}`);
          // No chain allows a call the root mandate denies.
          if (RANK[d.decision] < RANK[each[0]!]) throw new Error("the chain is less strict than the root mandate");
          expect(d.decisions).toEqual(each);
        }
      }
    }
    expect(cases).toBe(36000);
    expect(allow).toBeGreaterThan(300);
  }, PROPERTY_TIMEOUT);

  test("property: a chain that verifies narrows at every step, and never allows a call the root mandate denies", () => {
    let chains = 0;
    let calls = 0;
    let allow = 0;
    for (const seed of SEEDS) {
      const r = rng(seed + 6);
      for (let i = 0; i < 60; i++) {
        const rootGrant = genGrant(r);
        const w = world({ summary: rootGrant });
        const n = (1 + Math.floor(r() * 3)) as 1 | 2 | 3;
        const grants: Grant[] = [];
        for (let k = 0; k < n; k++) grants.push(r() < 0.25 ? genGrant(r) : narrow(r, grants[k - 1] ?? rootGrant).grant);
        const links = chain(w, n, grants);
        const res = verifyChain(vr(w.root), links, { now: at(60) });
        // The static check and the pairwise subset must agree.
        const pairwise = grants.every((g, k) => grantSubset(g, grants[k - 1] ?? rootGrant).result === "ok");
        if (res.valid !== pairwise) throw new Error(`verifyChain says ${res.valid}, the pairwise subset says ${pairwise}: ${JSON.stringify(res.problems)}`);
        if (!res.valid) {
          expect(res.problems.every((p) => p.code === "delegation_widened" || p.code === "delegation_undecidable")).toBe(true);
          continue;
        }
        chains++;
        expect(res.effective).toEqual(grants[n - 1]!);
        // Monotonic: every later link is a subset of every earlier one, and of the root.
        const layers = [rootGrant, ...grants];
        for (let a = 0; a < layers.length; a++) for (let b = a + 1; b < layers.length; b++) expect(grantSubset(layers[b], layers[a]).result).toBe("ok");
        for (let k = 0; k < 50; k++) {
          const c = k % 3 ? genCallFor(r, pick(r, layers)) : genCall(r);
          const ranks = layers.map((g) => RANK[decideGrant(g, c)]);
          for (let a = 1; a < ranks.length; a++) if (ranks[a]! < ranks[a - 1]!) throw new Error(`seed ${seed} chain ${i}: layer ${a} is less strict than layer ${a - 1}\ncall ${JSON.stringify(c)}\nlayers ${JSON.stringify(layers)}`);
          // res is the checked result of verifyChain itself, not a test stand-in
          const d = decideChain(grantAsMandate(rootGrant), res, c.input, "2026-12-23", { root: c.spent, links: grants.map(() => c.spent) });
          // With equal sums the leaf alone decides: the chain result is the leaf's decision.
          expect(RANK[d.decision]).toBe(ranks[ranks.length - 1]!);
          if (RANK[d.decision] < ranks[0]!) throw new Error("the chain allows what the root mandate denies");
          if (d.decision === "allow") allow++;
          calls++;
        }
      }
    }
    expect(chains).toBeGreaterThan(90);
    expect(calls).toBeGreaterThan(4500);
    expect(allow).toBeGreaterThan(100);
  }, PROPERTY_TIMEOUT);
});
