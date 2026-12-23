// Delegation chain, PR 1 (DELEGATION.md): the link format, its signature, and the chain rules. Pure functions, no
// caller yet. Every test uses temporary keys and a root view built by hand: no issuer state, no registry.
import { describe, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { canonical, keyFingerprint, sha, verifySealed } from "../src/keys";
import {
  CHAIN_TYPE,
  DelegationError,
  LINK_TYPE,
  MAX_CHAIN_BYTES,
  MAX_LINK_BYTES,
  MAX_LINKS,
  MAX_WINDOW_MS,
  grantProblems,
  linkSha,
  linkShapeProblems,
  parseChain,
  parseDelegationPolicy,
  parseLink,
  decideChain,
  grantAsMandate,
  grantFromSummary,
  uncheckedChainForTestsOnly,
  unverifiedRootForTestsOnly,
  verifiedRoot,
  signLink,
  verifyChain,
  type DelegationLink,
  type Grant,
} from "../src/delegation";
import type { CertCheck } from "../src/agentcert";
import { compressedP256 } from "./helpers/delegation-crosscheck";
import { BASE_GRANT, HOUR, T0, at, audienceOf, chain, cr, link, party, resign, vr, world } from "./helpers/delegation";

const codes = (r: { problems: { code: string }[] }) => [...new Set(r.problems.map((p) => p.code))];
const ctx = { now: at(60) };
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;
const code = (f: () => unknown): string => {
  try {
    f();
  } catch (e) {
    return e instanceof DelegationError ? e.code : `other: ${(e as Error).message}`;
  }
  return "no error";
};

describe("link format", () => {
  test("format: a signed link has exactly the fields of stet-delegation v1", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    expect(Object.keys(l).sort()).toEqual(["audience", "delegate", "delegator", "depth", "grant", "id", "issued_at", "max_depth", "not_after", "not_before", "root", "sig", "type", "v"]);
    expect(l.type).toBe(LINK_TYPE);
    expect(l.v).toBe(1);
    expect(l.id).toMatch(/^[0-9a-f]{32}$/);
    expect(l.depth).toBe(1);
    expect(l.delegator).toEqual({ agent: w.agent.agent, key_sha256: w.agent.fp });
    expect(l.delegate).toEqual({ agent: w.subs[0]!.agent, key: w.subs[0]!.pub });
    expect(l.audience).toEqual({ executor_key_sha256: w.gateway.fp });
    expect(l.issued_at).toBe("2026-12-23T10:00:00Z");
    expect(l.not_before).toBe("2026-12-23T10:00:00Z");
    expect(l.not_after).toBe("2026-12-23T11:00:00Z");
    expect(linkShapeProblems(l)).toEqual([]);
  });

  test("format: link 2 carries parent_sha256, the hash of link 1 with its signature", () => {
    const w = world();
    const [l1, l2] = chain(w, 2);
    expect(l2!.depth).toBe(2);
    expect(l2!.parent_sha256).toBe(sha(canonical(l1)));
    expect(l2!.parent_sha256).toBe(linkSha(l1!));
    expect(l2!.max_depth).toBe(l1!.max_depth - 1);
  });

  test("signature: the delegator's agent key signs the canonical form of all fields but sig", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    expect(verifySealed(w.agent.pub, l, { allowP256: true })).toBe(true);
    expect(verifySealed(w.gateway.pub, l, { allowP256: true })).toBe(false);
    expect(verifySealed(w.agent.pub, { ...l, max_depth: 1 } as { sig?: unknown }, { allowP256: true })).toBe(false);
  });

  test("hash: the link hash is over canonical JSON, so key order and spaces in the file do not change it", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    const reordered = JSON.stringify(Object.fromEntries(Object.entries(l).reverse()), null, 4);
    expect(linkSha(parseLink(reordered))).toBe(linkSha(l));
    expect(linkSha(l)).toBe(sha(canonical(l)));
  });

  test("signLink refuses a body that is not a well-formed link, and a delegator key that is not the signing key", () => {
    const w = world();
    expect(code(() => link(w, w.agent, w.subs[0]!, undefined, { ttlMs: MAX_WINDOW_MS + 1000 }))).toBe("delegation_window");
    expect(code(() => link(w, w.agent, w.subs[0]!, undefined, { ttlMs: 0 }))).toBe("delegation_window");
    expect(code(() => link(w, w.agent, w.subs[0]!, undefined, { grant: { actions: [] } }))).toBe("delegation_bad_format");
    expect(code(() => link(w, w.agent, w.subs[0]!, undefined, { maxDepth: 3 }))).toBe("delegation_depth");
    expect(code(() => link(w, w.agent, w.subs[0]!, undefined, { delegate: { agent: w.agent.agent, key: w.agent.pub } }))).toBe("delegation_key_reuse");
  });

  test("negative: a key twice in the JSON text is refused at every depth (duplicate keys)", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    const text = JSON.stringify(l);
    expect(parseLink(text).id).toBe(l.id);
    // top level: a second max_depth; nested: a second grant.actions; deeper: a second limit amount
    const top = text.replace('"max_depth":2', '"max_depth":0,"max_depth":2');
    const nested = text.replace('"grant":{', '"grant":{"actions":["refund","search"],');
    const deep = text.replace('"max_per_action":"20.00"', '"max_per_action":"1.00","max_per_action":"20.00"');
    for (const t of [top, nested, deep]) {
      expect(t).not.toBe(text);
      expect(code(() => parseLink(t))).toBe("delegation_bad_format");
      expect(() => parseLink(t)).toThrow(/duplicate key/);
    }
    // The escaped form of a key is the same key.
    expect(() => parseLink(text.replace('"max_depth":2', '"max_\\u0064epth":0,"max_depth":2'))).toThrow(/duplicate key/);
  });

  test("negative: unknown fields are refused at every level", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    const cases: [string, (x: any) => void][] = [
      ["top", (x) => (x.note = "hi")],
      ["root", (x) => (x.root.uri = "https://x")],
      ["delegator", (x) => (x.delegator.key = w.agent.pub)],
      ["delegate", (x) => (x.delegate.name = "sub")],
      ["audience", (x) => (x.audience.url = "https://gw")],
      ["grant", (x) => (x.grant.note = "x")],
      ["grant.limits[0]", (x) => (x.grant.limits[0].max_per_month = "1")],
      ["grant.arg_rules rule", (x) => (x.grant.arg_rules = { refund: { order: { regex: "^A" } } })],
    ];
    for (const [name, change] of cases) {
      const x = clone(l) as any;
      change(x);
      expect([name, linkShapeProblems(x).length > 0]).toEqual([name, true]);
      expect([name, codes(verifyChain(vr(w.root), [x], ctx))]).toEqual([name, ["delegation_bad_format"]]);
    }
  });

  test("negative: fields a link may never set are refused in a grant (on-behalf rights, approvers, tool_map, counterparties, expires)", () => {
    for (const k of ["on_behalf", "on_behalf_actions", "on_behalf_requires_signature", "approvers", "tool_map", "counterparties", "expires", "agent", "signed_by", "v", "type", "delegation"]) {
      const p = grantProblems({ actions: ["refund"], [k]: k === "on_behalf" ? "own_mandate" : "x" });
      expect([k, p.length]).toEqual([k, 1]);
      expect(p[0]).toContain(`unknown field "${k}"`);
    }
  });

  test("negative: the member name __proto__ is refused anywhere in a link", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined, { grant: { actions: ["send_email"], arg_rules: { send_email: { to: { email_domain: ["acme.com"] } } } } });
    const text = JSON.stringify(l).replace('"to":{', '"__proto__":{"any":true},"to":{');
    expect(text).toContain("__proto__");
    expect(() => parseLink(text)).toThrow(/__proto__/);
    expect(code(() => parseLink(text))).toBe("delegation_bad_format");
  });

  test("negative: an amount with 9 or more decimals is refused in limits and in human_approval_over", () => {
    const lim = (amount: string) => grantProblems({ actions: ["refund"], limits: [{ action: "refund", currency: "USD", max_per_action: amount }] });
    expect(lim("50.12345678")).toEqual([]);
    expect(lim("50.123456789").join()).toContain("at most 8 decimals");
    expect(lim("1e3")).toHaveLength(1);
    expect(lim("-1")).toHaveLength(1);
    expect(lim(" 50")).toHaveLength(1);
    expect(grantProblems({ actions: ["refund"], limits: [{ action: "refund", currency: "USD", max_per_day: 50 }] })).toHaveLength(1);
    const hao = (v: unknown) => grantProblems({ actions: ["refund"], human_approval_over: v });
    expect(hao("25.00 USD")).toEqual([]);
    expect(hao("25.123456789 USD")).toHaveLength(1);
    expect(hao("25.00  USD")).toHaveLength(1); // one form only: one space
    expect(hao(" 25.00 USD")).toHaveLength(1);
    expect(hao("25.00 usd")).toHaveLength(1);
    expect(hao("25.00")).toHaveLength(1);
    expect(hao(25)).toHaveLength(1);
  });

  test("negative: a limit or an argument rule for an action the grant does not list is refused", () => {
    expect(grantProblems({ actions: ["search"], limits: [{ action: "refund", currency: "USD", max_per_action: "5" }] }).join()).toContain("is not in actions");
    expect(grantProblems({ actions: ["search"], arg_rules: { refund: { order: { max_length: 4 } } } }).join()).toContain("is not in actions");
    // Two limits for one action, a limit with no maximum, a currency in lower case.
    expect(grantProblems({ actions: ["refund"], limits: [{ action: "refund", currency: "USD", max_per_action: "5" }, { action: "refund", currency: "USD", max_per_day: "9" }] }).join()).toContain("one limit per action");
    expect(grantProblems({ actions: ["refund"], limits: [{ action: "refund", currency: "USD" }] })).toHaveLength(1);
    expect(grantProblems({ actions: ["refund"], limits: [{ action: "refund", currency: "usd", max_per_day: "9" }] })).toHaveLength(1);
  });

  test("negative: actions must be a non-empty list of distinct names without whitespace", () => {
    expect(grantProblems({ actions: [] })).toHaveLength(1);
    expect(grantProblems({})).toHaveLength(1);
    expect(grantProblems({ actions: "refund" })).toHaveLength(1);
    expect(grantProblems({ actions: ["refund", "refund"] }).join()).toContain("twice");
    expect(grantProblems({ actions: ["re fund"] })).toHaveLength(1);
    expect(grantProblems({ actions: ["refund\n"] })).toHaveLength(1);
    expect(grantProblems({ actions: [""] })).toHaveLength(1);
    expect(grantProblems({ actions: ["x".repeat(129)] })).toHaveLength(1);
    expect(grantProblems({ actions: [7] })).toHaveLength(1);
    expect(grantProblems(null)).toHaveLength(1);
    expect(grantProblems([])).toHaveLength(1);
  });

  test("negative: wrong types, missing fields and bad values of a link are refused", () => {
    const w = world();
    const [l1, l2] = chain(w, 2);
    const bad: [string, DelegationLink, (x: any) => void][] = [
      ["type", l1!, (x) => (x.type = "stet-on-behalf-request")],
      ["v", l1!, (x) => (x.v = 2)],
      ["v string", l1!, (x) => (x.v = "1")],
      ["id", l1!, (x) => (x.id = "abc")],
      ["id upper case", l1!, (x) => (x.id = x.id.toUpperCase().replace(/[0-9]/g, "A"))],
      ["no root", l1!, (x) => delete x.root],
      ["root hash", l1!, (x) => (x.root.cert_sha256 = "00")],
      ["depth 0", l1!, (x) => (x.depth = 0)],
      ["depth 4", l1!, (x) => (x.depth = 4)],
      ["depth 1.5", l1!, (x) => (x.depth = 1.5)],
      ["depth string", l1!, (x) => (x.depth = "1")],
      ["parent on link 1", l1!, (x) => (x.parent_sha256 = sha("x"))],
      ["no parent on link 2", l2!, (x) => delete x.parent_sha256],
      ["delegator id", l1!, (x) => (x.delegator.agent = "buyer")],
      ["delegate id upper case", l1!, (x) => (x.delegate.agent = "agent:acme.com/Sub-1")],
      ["delegate key not a PEM", l1!, (x) => (x.delegate.key = "abc")],
      ["audience", l1!, (x) => (x.audience.executor_key_sha256 = "gateway")],
      ["time without Z", l1!, (x) => (x.not_after = "2026-12-23T11:00:00")],
      ["time with offset", l1!, (x) => (x.not_after = "2026-12-23T11:00:00+00:00")],
      ["time that is no date", l1!, (x) => (x.not_after = "2026-02-31T11:00:00Z")],
      ["hour 24", l1!, (x) => (x.not_after = "2026-12-23T24:00:00Z")],
      ["time as number", l1!, (x) => (x.not_before = 1798020000)],
      ["max_depth -1", l1!, (x) => (x.max_depth = -1)],
      ["max_depth 3", l1!, (x) => (x.max_depth = 3)],
      ["max_depth 0.5", l1!, (x) => (x.max_depth = 0.5)],
      ["no max_depth", l1!, (x) => delete x.max_depth],
      ["no grant", l1!, (x) => delete x.grant],
      ["no sig", l1!, (x) => delete x.sig],
      ["sig not 64 bytes", l1!, (x) => (x.sig = "AAAA")],
      ["a list", l1!, () => undefined],
    ];
    for (const [name, l, change] of bad) {
      const x: any = name === "a list" ? [clone(l)] : clone(l);
      change(x);
      expect([name, linkShapeProblems(x).length > 0]).toEqual([name, true]);
    }
    expect(linkShapeProblems("x")).toHaveLength(1);
    expect(linkShapeProblems(null)).toHaveLength(1);
  });

  test("negative: the delegate key must be an Ed25519 or P-256 SPKI PEM in its one normal form, not of small order", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    const withKey = (key: string) => linkShapeProblems({ ...clone(l), delegate: { agent: l.delegate.agent, key } });
    expect(withKey(w.subs[0]!.pub)).toEqual([]);
    expect(withKey(w.subs[1]!.pub)).toEqual([]); // P-256
    expect(withKey(w.subs[0]!.pub.trim())).toHaveLength(1); // not the normal form (no final newline)
    expect(withKey(`\n${w.subs[0]!.pub}`)).toHaveLength(1);
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "pem" }).toString();
    expect(withKey(rsa)).toHaveLength(1);
    // The identity point (small order): a key that verifies forged signatures.
    const small = `-----BEGIN PUBLIC KEY-----\n${Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from("01".padEnd(64, "0"), "hex")]).toString("base64")}\n-----END PUBLIC KEY-----\n`;
    expect(withKey(small)).toHaveLength(1);
  });

  test("limit: a link over 64 KiB is refused (delegation_too_long)", () => {
    const w = world();
    const big = { actions: ["send_email"], arg_rules: { send_email: { to: { one_of: Array.from({ length: 900 }, (_, i) => `${"x".repeat(80)}${i}`) } } } };
    const l = resign(w.agent, link(w, w.agent, w.subs[0]!, undefined), (x) => (x.grant = big));
    expect(Buffer.byteLength(canonical(l))).toBeGreaterThan(MAX_LINK_BYTES);
    expect(codes(verifyChain(vr(w.root), [l], ctx))).toEqual(["delegation_too_long"]);
    expect(code(() => parseLink(JSON.stringify(l)))).toBe("delegation_too_long");
    expect(code(() => link(w, w.agent, w.subs[0]!, undefined, { grant: big }))).toBe("delegation_too_long");
  });
});

describe("chain file", () => {
  const cert = { v: 1, type: "stet-agent-cert", serial: "sac_2026_000123" };

  test("format: a chain file names the root certificate as root_certificate and holds 1 to 3 links", () => {
    const w = world();
    const links = chain(w, 3);
    const c = parseChain(JSON.stringify({ v: 1, type: CHAIN_TYPE, root_certificate: cert, links }));
    expect(c.links.map(linkSha)).toEqual(links.map(linkSha));
    expect(c.root_certificate).toEqual(cert);
    expect(parseChain(JSON.stringify({ v: 1, type: CHAIN_TYPE, root_certificate: cert, disclosures: ["WyJh"], links: [links[0]] })).disclosures).toEqual(["WyJh"]);
  });

  test("negative: a chain file with the member certificate, an unknown member, no link or 4 links is refused", () => {
    const w = world();
    const links = chain(w, 3);
    const file = (o: object) => JSON.stringify({ v: 1, type: CHAIN_TYPE, root_certificate: cert, links, ...o });
    // An older verifier reads any object with `certificate` as a certificate wrapper and would call the parent valid.
    expect(code(() => parseChain(file({ certificate: cert })))).toBe("delegation_bad_format");
    expect(() => parseChain(file({ certificate: cert }))).toThrow(/root_certificate/);
    expect(code(() => parseChain(file({ note: "x" })))).toBe("delegation_bad_format");
    expect(code(() => parseChain(file({ links: [] })))).toBe("delegation_bad_format");
    expect(code(() => parseChain(file({ links: [...links, links[2]] })))).toBe("delegation_too_long");
    expect(code(() => parseChain(file({ type: "stet-agent-cert" })))).toBe("delegation_bad_format");
    expect(code(() => parseChain(file({ v: 2 })))).toBe("delegation_bad_format");
    expect(code(() => parseChain(file({ root_certificate: "x" })))).toBe("delegation_bad_format");
    expect(code(() => parseChain(file({ disclosures: [1] })))).toBe("delegation_bad_format");
    expect(code(() => parseChain("[]"))).toBe("delegation_bad_format");
    expect(code(() => parseChain("{"))).toBe("delegation_bad_format");
    expect(code(() => parseChain(file({}).replace('"v":1,', '"v":1,"v":1,')))).toBe("delegation_bad_format");
    expect(code(() => parseChain(file({ links: [{ ...links[0], extra: 1 }] })))).toBe("delegation_bad_format");
  });

  test("limit: a chain file over 256 KiB is refused before it is parsed", () => {
    const text = `{"v":1,"type":"${CHAIN_TYPE}","root_certificate":{},"links":[],"pad":"${"x".repeat(MAX_CHAIN_BYTES)}"}`;
    expect(code(() => parseChain(text))).toBe("delegation_too_long");
  });
});

describe("policy (the opt-in of the root mandate)", () => {
  test("policy: max_depth 1 to 3 with default 1, max_ttl 30s to 24h, optional actions; unknown fields refused", () => {
    expect(parseDelegationPolicy({ max_ttl: "1h" })).toEqual({ max_depth: 1, max_ttl: "1h" });
    expect(parseDelegationPolicy({ max_depth: 3, max_ttl: "24h", actions: ["refund"] })).toEqual({ max_depth: 3, max_ttl: "24h", actions: ["refund"] });
    for (const bad of [undefined, null, "yes", true, [], {}, { max_depth: 1 }, { max_ttl: "25h" }, { max_ttl: "29s" }, { max_ttl: "1d" }, { max_ttl: " 1h" }, { max_ttl: 3600 }, { max_depth: 0, max_ttl: "1h" }, { max_depth: 4, max_ttl: "1h" }, { max_depth: 1.5, max_ttl: "1h" }, { max_depth: "1", max_ttl: "1h" }, { max_ttl: "1h", actions: [] }, { max_ttl: "1h", actions: ["a", "a"] }, { max_ttl: "1h", actions: ["a b"] }, { max_ttl: "1h", depth: 2 }]) {
      expect([JSON.stringify(bad), code(() => parseDelegationPolicy(bad))]).toEqual([JSON.stringify(bad), "delegation_not_allowed"]);
    }
  });
});

describe("chain verification", () => {
  test("valid: one link", () => {
    const w = world();
    const links = chain(w, 1);
    const r = verifyChain(vr(w.root), links, ctx);
    expect(r.problems).toEqual([]);
    expect(r.valid).toBe(true);
    expect(r.links).toEqual([{ sha256: linkSha(links[0]!), delegate: w.subs[0]!.agent, not_after: "2026-12-23T11:00:00Z", narrowed: true }]);
    expect(r.effective).toEqual(BASE_GRANT);
  });

  test("valid: three links, the second delegate holds a P-256 key and signs link 3", () => {
    const w = world();
    const links = chain(w, 3);
    const r = verifyChain(vr(w.root), links, { now: at(60), executorKeySha256: w.gateway.fp });
    expect(r.problems).toEqual([]);
    expect(r.valid).toBe(true);
    expect(r.links.map((l) => l.delegate)).toEqual(w.subs.map((s) => s.agent));
    expect(r.links.map((l) => l.narrowed)).toEqual([true, false, false]); // links 2 and 3 hand on the same grant
    expect(verifySealed(w.subs[1]!.pub, links[2]!, {})).toBe(false); // P-256 needs allowP256
  });

  test("valid result is the same for links read back from JSON text", () => {
    const w = world();
    const links = chain(w, 2).map((l) => parseLink(JSON.stringify(l, null, 2)));
    expect(verifyChain(vr(w.root), links, ctx).valid).toBe(true);
  });

  test("opt-in: a root without a delegation policy refuses every chain (delegation_not_allowed)", () => {
    const w = world({ policy: null });
    const r = verifyChain(vr(w.root), chain(w, 1), ctx);
    expect(r.valid).toBe(false);
    expect(codes(r)).toEqual(["delegation_not_allowed"]);
    expect(r.effective).toBeUndefined();
  });

  test("opt-in: a malformed policy refuses every chain", () => {
    const w = world();
    (w.root as any).policy = { max_depth: 9, max_ttl: "1h" };
    expect(codes(verifyChain(vr(w.root), chain(w, 1), ctx))).toEqual(["delegation_not_allowed"]);
  });

  test("opt-in: only actions the policy lists may be delegated", () => {
    const w = world({ policy: { max_depth: 1, max_ttl: "1h", actions: ["search"] } });
    const bad = link(w, w.agent, w.subs[0]!, undefined, { maxDepth: 0 });
    expect(codes(verifyChain(vr(w.root), [bad], ctx))).toEqual(["delegation_not_allowed"]);
    const ok = link(w, w.agent, w.subs[0]!, undefined, { maxDepth: 0, grant: { actions: ["search"], human_approval_over: "25.00 USD" } });
    expect(verifyChain(vr(w.root), [ok], ctx).problems).toEqual([]);
  });

  test("opt-in: an action the root marks signed_only cannot be delegated", () => {
    const w = world({ summary: { actions: ["search", "refund"], on_behalf: "deny", on_behalf_actions: { refund: "signed_only" }, approvers: [{ id: "person:jane@acme.com", key: "x" }] } });
    const bad = link(w, w.agent, w.subs[0]!, undefined, { grant: { actions: ["refund"] } });
    expect(codes(verifyChain(vr(w.root), [bad], ctx))).toEqual(["delegation_not_allowed"]);
    const ok = link(w, w.agent, w.subs[0]!, undefined, { grant: { actions: ["search"] } });
    expect(verifyChain(vr(w.root), [ok], ctx).problems).toEqual([]);
  });

  test("audience: the link must name the root's enforcement key (the gateway key when the certificate names one)", () => {
    const w = world();
    expect(audienceOf(w)).toBe(w.gateway.fp);
    const other = party("agent:acme.com/other-gateway");
    const wrong = link(w, w.agent, w.subs[0]!, undefined, { audience: other.fp });
    expect(codes(verifyChain(vr(w.root), [wrong], ctx))).toEqual(["delegation_audience"]);
    // The receipt key is not the audience when a gateway key exists.
    const receipt = link(w, w.agent, w.subs[0]!, undefined, { audience: w.agent.fp });
    expect(codes(verifyChain(vr(w.root), [receipt], ctx))).toEqual(["delegation_audience"]);
  });

  test("audience: without a gateway key the audience is the root's receipt key", () => {
    const w = world({ gateway: false });
    expect(audienceOf(w)).toBe(w.agent.fp);
    expect(verifyChain(vr(w.root), chain(w, 2), ctx).valid).toBe(true);
    const wrong = link(w, w.agent, w.subs[0]!, undefined, { audience: w.gateway.fp });
    expect(codes(verifyChain(vr(w.root), [wrong], ctx))).toEqual(["delegation_audience"]);
  });

  test("audience: an enforcement point refuses a chain that is not for its own key", () => {
    const w = world();
    const links = chain(w, 2);
    expect(verifyChain(vr(w.root), links, { now: at(60), executorKeySha256: w.gateway.fp }).valid).toBe(true);
    const r = verifyChain(vr(w.root), links, { now: at(60), executorKeySha256: party("agent:acme.com/gw2").fp });
    expect(codes(r)).toEqual(["delegation_audience"]);
    expect(codes(verifyChain(vr(w.root), links, { now: at(60), executorKeySha256: "not a hash" }))).toEqual(["delegation_audience"]);
  });

  test("audience: link 2 cannot name another audience than link 1", () => {
    const w = world();
    const l1 = link(w, w.agent, w.subs[0]!, undefined);
    const l2 = link(w, w.subs[0]!, w.subs[1]!, l1, { audience: w.subs[0]!.fp });
    expect(codes(verifyChain(vr(w.root), [l1, l2], ctx))).toEqual(["delegation_audience"]);
  });

  test("expiry: a link is good until not_after and not one millisecond longer (no grace)", () => {
    const w = world();
    const links = chain(w, 1);
    expect(verifyChain(vr(w.root), links, { now: new Date(T0.getTime() + HOUR) }).valid).toBe(true);
    const r = verifyChain(vr(w.root), links, { now: new Date(T0.getTime() + HOUR + 1) });
    expect(codes(r)).toEqual(["delegation_expired"]);
    expect(r.valid).toBe(false);
  });

  test("expiry: an expired parent link ends the links below it", () => {
    const w = world();
    const l1 = link(w, w.agent, w.subs[0]!, undefined, { ttlMs: 600_000 });
    const l2 = link(w, w.subs[0]!, w.subs[1]!, l1, { ttlMs: 300_000 });
    expect(verifyChain(vr(w.root), [l1, l2], { now: at(200) }).valid).toBe(true);
    const r = verifyChain(vr(w.root), [l1, l2], { now: at(700) });
    expect(codes(r)).toEqual(["delegation_expired"]);
    expect(r.problems.map((p) => p.link)).toEqual([1, 2]);
  });

  test("clock: a link is not used before not_before, with 60 seconds of allowed clock difference", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined, { notBefore: at(600) });
    expect(codes(verifyChain(vr(w.root), [l], { now: at(539) }))).toEqual(["delegation_not_yet_valid"]);
    expect(verifyChain(vr(w.root), [l], { now: at(540) }).valid).toBe(true);
  });

  test("clock: verifyChain needs the time of the check", () => {
    const w = world();
    expect(verifyChain(vr(w.root), chain(w, 1), {} as any).valid).toBe(false);
    expect(verifyChain(vr(w.root), chain(w, 1), { now: new Date(NaN) }).valid).toBe(false);
  });

  test("lifetime: a window over 24 hours is refused", () => {
    const w = world();
    const ok = link(w, w.agent, w.subs[0]!, undefined, { ttlMs: MAX_WINDOW_MS });
    expect(verifyChain(vr(w.root), [ok], ctx).valid).toBe(true);
    const long = resign(w.agent, ok, (x) => (x.not_after = "2026-12-24T10:00:01Z"));
    expect(codes(verifyChain(vr(w.root), [long], ctx))).toEqual(["delegation_window"]);
  });

  test("lifetime: a window over the policy's max_ttl is refused", () => {
    const w = world({ policy: { max_depth: 1, max_ttl: "30m" } });
    expect(codes(verifyChain(vr(w.root), [link(w, w.agent, w.subs[0]!, undefined, { maxDepth: 0 })], ctx))).toEqual(["delegation_window"]);
    expect(verifyChain(vr(w.root), [link(w, w.agent, w.subs[0]!, undefined, { maxDepth: 0, ttlMs: 30 * 60_000 })], ctx).valid).toBe(true);
  });

  test("window: not_before must be before not_after, and not before issued_at", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    const empty = resign(w.agent, l, (x) => (x.not_after = x.not_before));
    expect(codes(verifyChain(vr(w.root), [empty], { now: T0 }))).toEqual(["delegation_window"]);
    const backwards = resign(w.agent, l, (x) => (x.not_after = "2026-12-23T09:00:00Z"));
    expect(codes(verifyChain(vr(w.root), [backwards], { now: T0 }))).toContain("delegation_window");
    const backdated = resign(w.agent, l, (x) => (x.not_before = "2026-12-23T09:59:59Z"));
    expect(codes(verifyChain(vr(w.root), [backdated], ctx))).toEqual(["delegation_window"]);
  });

  test("window: a link may not end 1 second after its parent link, or start before it", () => {
    const w = world();
    const l1 = link(w, w.agent, w.subs[0]!, undefined);
    const same = link(w, w.subs[0]!, w.subs[1]!, l1);
    expect(verifyChain(vr(w.root), [l1, same], ctx).valid).toBe(true);
    const late = link(w, w.subs[0]!, w.subs[1]!, l1, { ttlMs: HOUR + 1000 });
    expect(codes(verifyChain(vr(w.root), [l1, late], ctx))).toEqual(["delegation_window"]);
    const l1b = link(w, w.agent, w.subs[0]!, undefined, { notBefore: at(120) });
    const early = link(w, w.subs[0]!, w.subs[1]!, l1b, { notBefore: at(60), ttlMs: 600_000 });
    expect(codes(verifyChain(vr(w.root), [l1b, early], { now: at(130) }))).toEqual(["delegation_window"]);
  });

  test("window: a link must lie inside the root certificate's not_before to expires days", () => {
    const w = world();
    const lastDay = new Date("2027-03-01T23:30:00Z");
    const inside = link(w, w.agent, w.subs[0]!, undefined, { ttlMs: 29 * 60_000 }, lastDay);
    expect(verifyChain(vr(w.root), [inside], { now: lastDay }).valid).toBe(true);
    const past = link(w, w.agent, w.subs[0]!, undefined, { ttlMs: 30 * 60_000 }, lastDay);
    expect(past.not_after).toBe("2027-03-02T00:00:00Z");
    expect(codes(verifyChain(vr(w.root), [past], { now: lastDay }))).toEqual(["delegation_window"]);
    const before = link(w, w.agent, w.subs[0]!, undefined, {}, new Date("2026-11-30T23:30:00Z"));
    expect(codes(verifyChain(vr(w.root), [before], { now: new Date("2026-11-30T23:40:00Z") }))).toEqual(["delegation_window"]);
  });

  test("links: more than 3 links, or none, is refused", () => {
    const w = world();
    const links = chain(w, 3);
    const s4 = party("agent:acme.com/buyer.sub-4");
    const l4 = resign(w.subs[2]!, links[2]!, (x) => {
      x.depth = 3;
      x.parent_sha256 = linkSha(links[2]!);
      x.delegator = { agent: w.subs[2]!.agent, key_sha256: w.subs[2]!.fp };
      x.delegate = { agent: s4.agent, key: s4.pub };
    });
    expect(MAX_LINKS).toBe(3);
    expect(codes(verifyChain(vr(w.root), [...links, l4], ctx))).toEqual(["delegation_too_long"]);
    expect(codes(verifyChain(vr(w.root), [], ctx))).toEqual(["delegation_bad_format"]);
    expect(codes(verifyChain(vr(w.root), "x" as any, ctx))).toEqual(["delegation_bad_format"]);
    expect(codes(verifyChain(vr(w.root), [links[0], null] as any, ctx))).toEqual(["delegation_bad_format"]);
    // A link cannot even be written at depth 4.
    expect(code(() => link(w, w.subs[2]!, s4, links[2]!, { maxDepth: 0 }))).toBe("delegation_depth");
  });

  test("depth: max_depth must be at most the parent's value minus 1", () => {
    const w = world({ policy: { max_depth: 2, max_ttl: "24h" } });
    const l1 = link(w, w.agent, w.subs[0]!, undefined, { maxDepth: 1 });
    const l2 = link(w, w.subs[0]!, w.subs[1]!, l1);
    expect(verifyChain(vr(w.root), [l1, l2], ctx).valid).toBe(true);
    // Equal to the policy's value: one too many.
    const top = link(w, w.agent, w.subs[0]!, undefined, { maxDepth: 2 });
    expect(codes(verifyChain(vr(w.root), [top], ctx))).toEqual(["delegation_depth"]);
    // Equal to the parent link's value.
    const same = resign(w.subs[0]!, l2, (x) => (x.max_depth = 1));
    expect(codes(verifyChain(vr(w.root), [l1, same], ctx))).toEqual(["delegation_depth"]);
  });

  test("depth: with the default depth 1 a delegate cannot delegate again", () => {
    const w = world({ policy: parseDelegationPolicy({ max_ttl: "1h" }) });
    const l1 = link(w, w.agent, w.subs[0]!, undefined, { maxDepth: 0 });
    expect(verifyChain(vr(w.root), [l1], ctx).valid).toBe(true);
    expect(code(() => link(w, w.subs[0]!, w.subs[1]!, l1))).toBe("delegation_depth");
    expect(code(() => link(w, w.subs[0]!, w.subs[1]!, l1, { maxDepth: 0 }))).toBe("delegation_depth");
    const l2 = resign(w.subs[0]!, l1, (x) => {
      x.id = "ab".repeat(16);
      x.depth = 2;
      x.parent_sha256 = linkSha(l1);
      x.delegator = { agent: w.subs[0]!.agent, key_sha256: w.subs[0]!.fp };
      x.delegate = { agent: w.subs[1]!.agent, key: w.subs[1]!.pub };
    });
    expect(codes(verifyChain(vr(w.root), [l1, l2], ctx))).toEqual(["delegation_depth"]);
    expect(codes(verifyChain(vr(w.root), [link(w, w.agent, w.subs[0]!, undefined, { maxDepth: 1 })], ctx))).toEqual(["delegation_depth"]);
  });

  test("signature: a link signed by a key the root certificate does not name is refused", () => {
    const w = world();
    const thief = party(w.agent.agent);
    // The thief copies everything, also the delegator fingerprint of the real key.
    const forged = resign(thief, link(w, w.agent, w.subs[0]!, undefined), () => undefined);
    expect(codes(verifyChain(vr(w.root), [forged], ctx))).toEqual(["delegation_bad_signature"]);
  });

  test("signature: a link signed by the gateway key is refused (the delegator's agent key signs)", () => {
    const w = world();
    const byGateway = resign(w.gateway, link(w, w.agent, w.subs[0]!, undefined), () => undefined);
    expect(codes(verifyChain(vr(w.root), [byGateway], ctx))).toEqual(["delegation_bad_signature"]);
    const named = resign(w.gateway, link(w, w.agent, w.subs[0]!, undefined), (x) => (x.delegator.key_sha256 = w.gateway.fp));
    expect(codes(verifyChain(vr(w.root), [named], ctx))).toEqual(["delegation_broken_chain"]);
  });

  test("signature: link 2 must be signed by the key link 1 names as delegate", () => {
    const w = world();
    const [l1, l2] = chain(w, 2);
    const byRoot = resign(w.agent, l2!, () => undefined);
    expect(codes(verifyChain(vr(w.root), [l1!, byRoot], ctx))).toEqual(["delegation_bad_signature"]);
    const byLeaf = resign(w.subs[1]!, l2!, () => undefined);
    expect(codes(verifyChain(vr(w.root), [l1!, byLeaf], ctx))).toEqual(["delegation_bad_signature"]);
  });

  test("signature: any change after signing breaks the link (a grant widened by hand)", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    for (const change of [(x: any) => (x.grant.limits[0].max_per_action = "50.00"), (x: any) => (x.not_after = "2026-12-23T12:00:00Z"), (x: any) => (x.max_depth = 1), (x: any) => (x.delegate.agent = "agent:acme.com/other"), (x: any) => (x.id = "0".repeat(32))]) {
      const x = clone(l) as any;
      change(x);
      expect(codes(verifyChain(vr(w.root), [x], ctx))).toEqual(["delegation_bad_signature"]);
    }
    const sigFlip = { ...l, sig: (l.sig[0] === "A" ? "B" : "A") + l.sig.slice(1) };
    expect(codes(verifyChain(vr(w.root), [sigFlip], ctx))).toEqual(["delegation_bad_signature"]);
  });

  test("chain: reordered links are refused", () => {
    const w = world();
    const [l1, l2, l3] = chain(w, 3);
    expect(codes(verifyChain(vr(w.root), [l2!, l1!, l3!], ctx))).toEqual(["delegation_broken_chain"]);
    expect(codes(verifyChain(vr(w.root), [l1!, l3!, l2!], ctx))).toEqual(["delegation_broken_chain"]);
  });

  test("chain: a dropped link is refused (first, middle)", () => {
    const w = world();
    const [l1, l2, l3] = chain(w, 3);
    expect(codes(verifyChain(vr(w.root), [l2!, l3!], ctx))).toEqual(["delegation_broken_chain"]);
    expect(codes(verifyChain(vr(w.root), [l1!, l3!], ctx))).toEqual(["delegation_broken_chain"]);
    expect(codes(verifyChain(vr(w.root), [l3!], ctx))).toEqual(["delegation_broken_chain"]);
    // The leaf may be left off: the shorter chain is a valid chain for the delegate above.
    expect(verifyChain(vr(w.root), [l1!, l2!], ctx).valid).toBe(true);
  });

  test("chain: a middle link cannot be dropped by renumbering the leaf (parent hash and signer are bound)", () => {
    const w = world();
    const [l1, , l3] = chain(w, 3);
    const moved = resign(w.subs[1]!, l3!, (x) => {
      x.depth = 2;
      x.parent_sha256 = linkSha(l1!);
    });
    expect(codes(verifyChain(vr(w.root), [l1!, moved], ctx))).toEqual(["delegation_broken_chain"]);
    const asSub1 = resign(w.subs[1]!, l3!, (x) => {
      x.depth = 2;
      x.parent_sha256 = linkSha(l1!);
      x.delegator = { agent: w.subs[0]!.agent, key_sha256: w.subs[0]!.fp };
    });
    expect(codes(verifyChain(vr(w.root), [l1!, asSub1], ctx))).toEqual(["delegation_bad_signature"]);
  });

  test("chain: link 2 with the hash of another link 1 is refused", () => {
    const w = world();
    const l1 = link(w, w.agent, w.subs[0]!, undefined);
    const l1b = link(w, w.agent, w.subs[0]!, undefined, { grant: { actions: ["refund", "search"], limits: BASE_GRANT.limits, human_approval_over: "25.00 USD" } });
    const l2 = link(w, w.subs[0]!, w.subs[1]!, l1b, { grant: { actions: ["search"], human_approval_over: "25.00 USD" } });
    expect(verifyChain(vr(w.root), [l1b, l2], ctx).valid).toBe(true);
    // Same delegator, same delegate, but the narrower link 1: the leaf's grant would be a widening there.
    expect(codes(verifyChain(vr(w.root), [l1, l2], ctx))).toEqual(["delegation_broken_chain"]);
  });

  test("chain: the delegator must be the root agent (link 1) or the delegate of the link before", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    const otherName = resign(w.agent, l, (x) => (x.delegator.agent = "agent:acme.com/seller"));
    expect(codes(verifyChain(vr(w.root), [otherName], ctx))).toEqual(["delegation_broken_chain"]);
    const otherKey = resign(w.agent, l, (x) => (x.delegator.key_sha256 = w.subs[0]!.fp));
    expect(codes(verifyChain(vr(w.root), [otherKey], ctx))).toEqual(["delegation_broken_chain"]);
  });

  test("root binding: a link re-used under another root is refused", () => {
    const w = world();
    const links = chain(w, 2);
    // Another certificate of the same agent, same key, same serial (a renewal has another hash).
    const renewed = { ...w.root, cert_sha256: sha("test certificate B") };
    expect(codes(verifyChain(vr(renewed), links, ctx))).toEqual(["delegation_root_mismatch"]);
    expect(codes(verifyChain(vr({ ...w.root, serial: "sac_2026_000124" }), links, ctx))).toEqual(["delegation_root_mismatch"]);
    expect(codes(verifyChain(vr({ ...w.root, mandate_sha256: sha("test mandate B") }), links, ctx))).toEqual(["delegation_root_mismatch"]);
  });

  test("root binding: link 2 must name the same root as link 1", () => {
    const w = world();
    const [l1, l2] = chain(w, 2);
    const other = resign(w.subs[0]!, l2!, (x) => (x.root.cert_sha256 = sha("test certificate B")));
    const r = verifyChain(vr(w.root), [l1!, other], ctx);
    expect(codes(r)).toEqual(["delegation_root_mismatch"]);
    expect(r.problems[0]!.link).toBe(2);
  });

  test("root: a root view that cannot be used refuses the chain (delegation_root_invalid)", () => {
    const w = world();
    const links = chain(w, 1);
    for (const change of [(r: any) => (r.receipt_key = "x"), (r: any) => (r.gateway_key = r.receipt_key), (r: any) => (r.operator_domain = "other.com"), (r: any) => (r.expires = "2027-02-31"), (r: any) => (r.summary = undefined), (r: any) => (r.summary = { actions: "all" }), (r: any) => (r.cert_sha256 = "x")]) {
      const root = { ...w.root } as any;
      change(root);
      expect(codes(verifyChain(vr(root), links, ctx))).toEqual(["delegation_root_invalid"]);
    }
    expect(codes(verifyChain(null as any, links, ctx))).toEqual(["delegation_root_invalid"]);
  });

  test("keys: a delegate key may appear once (not the root's receipt key, not the gateway key, not an earlier delegate's)", () => {
    const w = world();
    const l1 = link(w, w.agent, w.subs[0]!, undefined);
    const asGateway = resign(w.agent, l1, (x) => (x.delegate.key = w.gateway.pub));
    expect(codes(verifyChain(vr(w.root), [asGateway], ctx))).toEqual(["delegation_key_reuse"]);
    const asRoot = resign(w.agent, l1, (x) => (x.delegate.key = w.agent.pub));
    expect(codes(verifyChain(vr(w.root), [asRoot], ctx))).toEqual(["delegation_key_reuse"]);
    // A cycle: sub-1 delegates to a new name with its own key.
    const cycle = resign(w.subs[0]!, link(w, w.subs[0]!, w.subs[1]!, l1), (x) => (x.delegate.key = w.subs[0]!.pub));
    expect(codes(verifyChain(vr(w.root), [l1, cycle], ctx))).toEqual(["delegation_key_reuse"]);
    const back = link(w, w.subs[0]!, { ...w.subs[1]!, pub: w.agent.pub, fp: w.agent.fp }, l1);
    expect(codes(verifyChain(vr(w.root), [l1, back], ctx))).toEqual(["delegation_key_reuse"]);
  });

  test("keys: a delegate id may appear once (not the root agent's id, not an earlier delegate's)", () => {
    const w = world();
    const l1 = link(w, w.agent, w.subs[0]!, undefined);
    const rootId = resign(w.agent, l1, (x) => (x.delegate.agent = w.agent.agent));
    // An id that is used again is also never "<delegator>.<label>": both reasons come out.
    const both = ["delegation_delegate_id", "delegation_key_reuse"];
    expect(codes(verifyChain(vr(w.root), [rootId], ctx)).sort()).toEqual(both);
    const l2 = link(w, w.subs[0]!, w.subs[1]!, l1);
    const sameId = resign(w.subs[0]!, l2, (x) => (x.delegate.agent = w.subs[0]!.agent));
    expect(codes(verifyChain(vr(w.root), [l1, sameId], ctx)).sort()).toEqual(both);
    const backToRoot = resign(w.subs[0]!, l2, (x) => (x.delegate.agent = w.agent.agent));
    expect(codes(verifyChain(vr(w.root), [l1, backToRoot], ctx)).sort()).toEqual(both);
  });

  test("operator: a delegate id in another domain is refused (delegation_cross_operator)", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    // signLink refuses these ids (the id rule), so the links are sealed by hand.
    const to = (agent: string) => resign(w.agent, l, (x) => (x.delegate.agent = agent));
    expect(codes(verifyChain(vr(w.root), [to("agent:evil.com/buyer.s1")], ctx))).toEqual(["delegation_cross_operator"]);
    expect(codes(verifyChain(vr(w.root), [to("agent:sub.acme.com/buyer.s1")], ctx))).toEqual(["delegation_cross_operator"]); // a subdomain is another domain
    expect(codes(verifyChain(vr(w.root), [to("agent:notacme.com/buyer.s1")], ctx))).toEqual(["delegation_cross_operator"]);
    expect(code(() => link(w, w.agent, party("agent:evil.com/buyer.s1"), undefined))).toBe("delegation_delegate_id");
  });

  test("subset: link 1 may not widen the root mandate (delegation_widened, with the path)", () => {
    const w = world();
    const r = verifyChain(vr(w.root), [link(w, w.agent, w.subs[0]!, undefined, { grant: { ...BASE_GRANT, limits: [{ action: "refund", currency: "USD", max_per_action: "50.01", max_per_day: "40.00" }] } })], ctx);
    expect(codes(r)).toEqual(["delegation_widened"]);
    expect(r.problems[0]!.path).toBe("limits[refund].max_per_action");
    expect(r.problems[0]!.link).toBe(1);
    expect(r.effective).toBeUndefined();
  });

  test("subset: link 2 may not widen link 1, even inside the root mandate", () => {
    const w = world();
    const l1 = link(w, w.agent, w.subs[0]!, undefined);
    const l2 = link(w, w.subs[0]!, w.subs[1]!, l1, { grant: { ...BASE_GRANT, limits: [{ action: "refund", currency: "USD", max_per_action: "30.00", max_per_day: "40.00" }] } });
    const r = verifyChain(vr(w.root), [l1, l2], ctx);
    expect(codes(r)).toEqual(["delegation_widened"]);
    expect(r.problems[0]!.link).toBe(2);
    const more = link(w, w.subs[0]!, w.subs[1]!, l1, { grant: { actions: ["refund", "search"], limits: BASE_GRANT.limits, human_approval_over: "10.00 USD" } });
    expect(codes(verifyChain(vr(w.root), [l1, more], ctx))).toEqual(["delegation_widened"]);
  });

  test("subset: a grant the check cannot decide is refused (delegation_undecidable)", () => {
    const w = world();
    const g = { actions: ["send_email"], human_approval_over: "25.00 USD", arg_rules: { send_email: { to: { url_host: ["acme.com"] }, subject: { max_length: 80, optional: true } } } };
    const r = verifyChain(vr(w.root), [link(w, w.agent, w.subs[0]!, undefined, { grant: g })], ctx);
    expect(codes(r)).toEqual(["delegation_undecidable"]);
    expect(r.problems[0]!.path).toBe("arg_rules.send_email.to.email_domain");
  });

  test("negative: case and unicode variants of an action name are other actions", () => {
    const w = world();
    const variants = ["Refund", "REFUND", "refund\u200b", "re\u0301fund", "r\u0435fund" /* Cyrillic е */, "refund\u00a0".trim() + "\ufeff", "ｒｅｆｕｎｄ" /* fullwidth */];
    for (const a of variants) {
      const p = grantProblems({ actions: [a] });
      const r = p.length ? undefined : verifyChain(vr(w.root), [link(w, w.agent, w.subs[0]!, undefined, { grant: { actions: [a], human_approval_over: "25.00 USD" } })], ctx);
      // Refused as malformed, or as an action the root does not have. Never accepted as "refund".
      expect([a, p.length ? "bad_format" : codes(r!)[0]]).toEqual([a, p.length ? "bad_format" : "delegation_widened"]);
    }
    // NFC and NFD forms of one visible name are two actions: a root with the NFC form does not cover the NFD form.
    const w2 = world({ summary: { actions: ["caf\u00e9"] } });
    expect(verifyChain(vr(w2.root), [link(w2, w2.agent, w2.subs[0]!, undefined, { grant: { actions: ["caf\u00e9"] } })], ctx).valid).toBe(true);
    expect(codes(verifyChain(vr(w2.root), [link(w2, w2.agent, w2.subs[0]!, undefined, { grant: { actions: ["cafe\u0301"] } })], ctx))).toEqual(["delegation_widened"]);
  });

  test("result: every problem names its link, and a failed chain reports no effective grant", () => {
    const w = world();
    const l1 = link(w, w.agent, w.subs[0]!, undefined);
    const l2 = resign(w.subs[0]!, link(w, w.subs[0]!, w.subs[1]!, l1, { audience: w.agent.fp, grant: { actions: ["search"] } }), (x) => (x.delegate.agent = "agent:evil.com/x"));
    const r = verifyChain(vr(w.root), [l1, l2], ctx);
    expect(r.valid).toBe(false);
    expect(codes(r).sort()).toEqual(["delegation_audience", "delegation_cross_operator", "delegation_widened"]);
    expect(r.problems.every((p) => p.link === 2 && p.detail.length > 0)).toBe(true);
    expect(r.effective).toBeUndefined();
  });
});

describe("review findings (independent review of PR 1)", () => {
  test("keys: one P-256 key in another point encoding is refused, so 'a key appears once' cannot be passed with a second PEM form", () => {
    const w = world();
    const p256 = w.subs[1]!;
    const { createPublicKey } = require("node:crypto") as typeof import("node:crypto");
    const der = createPublicKey(p256.pub).export({ type: "spki", format: "der" }) as Buffer;
    expect(der.length).toBe(91);
    expect(der[26]).toBe(0x04);
    // The compressed point of the same key: 02 or 03 (the parity of Y) and X.
    const point = Buffer.concat([Buffer.from([0x02 + (der[90]! & 1)]), der.subarray(27, 59)]);
    const compressed = Buffer.concat([Buffer.from("3039301306072a8648ce3d020106082a8648ce3d030107032200", "hex"), point]);
    const pem = `-----BEGIN PUBLIC KEY-----\n${compressed.toString("base64").replace(/(.{64})/g, "$1\n").trimEnd()}\n-----END PUBLIC KEY-----\n`;
    const l = link(w, w.agent, w.subs[0]!, undefined);
    expect(linkShapeProblems({ ...clone(l), delegate: { agent: l.delegate.agent, key: pem } }).join()).toContain("delegate.key");
    expect(code(() => signLink(p256.priv, { root: l.root, delegatorAgent: p256.agent, delegate: { agent: "agent:acme.com/other", key: pem }, audience: w.gateway.fp, ttlMs: 1000, grant: BASE_GRANT }, T0))).not.toBe("no error");
  });

  test("shape: max_depth -0 and two links with one id are refused", () => {
    const w = world();
    const [l1, l2] = chain(w, 2);
    expect(linkShapeProblems({ ...clone(l2!), max_depth: -0 }).length).toBeGreaterThan(0);
    const sameId = resign(w.subs[0]!, l2!, (x) => (x.id = l1!.id));
    expect(codes(verifyChain(vr(w.root), [l1!, sameId], ctx))).toEqual(["delegation_bad_format"]);
  });

  test("never throws: deep nesting and objects with throwing getters give a problem or a DelegationError, not another error", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    const deep = `${"[".repeat(100000)}${"]".repeat(100000)}`;
    expect(code(() => parseLink(JSON.stringify(l).replace('"grant":{', `"x":${deep},"grant":{`)))).toMatch(/^delegation_/);
    let nested: unknown = 1;
    for (let i = 0; i < 100000; i++) nested = { a: nested };
    expect(linkShapeProblems({ ...l, grant: nested }).length).toBeGreaterThan(0);
    const hostile = { get actions(): string[] { throw new Error("boom"); } };
    expect(grantProblems(hostile)).toHaveLength(1);
    expect(verifyChain(vr(w.root), [{ ...l, grant: hostile }], ctx).valid).toBe(false);
    expect(code(() => link(w, w.agent, w.subs[0]!, undefined, { notBefore: new Date(NaN) }))).toBe("delegation_window");
    expect(code(() => signLink(w.agent.priv, { parent: {} } as any, T0))).toBe("delegation_bad_format");
  });

  test("one reading: a link object that answers two ways is checked and reported as one plain copy", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    for (let flipAt = 1; flipAt < 30; flipAt++) {
      let reads = 0;
      const tricky = { ...l };
      Object.defineProperty(tricky, "grant", { enumerable: true, get: () => (++reads >= flipAt ? { actions: ["refund", "search"] } : l.grant) });
      const r = verifyChain(vr(w.root), [tricky], ctx);
      if (r.valid) expect(r.effective).toEqual(l.grant);
    }
  });
});

describe("verifiedRoot (review X-003)", () => {
  const w = world();
  const cert: any = {
    v: 1,
    type: "stet-agent-cert",
    serial: "sac_2026_000123",
    level: "verified",
    agent: { id: w.agent.agent, receipt_key: w.agent.pub, gateway_key: w.gateway.pub, autonomy: "acts_alone" },
    operator: { name: "Acme", domain: "acme.com" },
    mandate: { summary: { actions: ["refund", "search"], limits: BASE_GRANT.limits, human_approval_over: "25.00 USD" }, sha256: sha("m"), format: "stet-mandate-v1" },
    checks: [],
    auditor: { id: "auditor:stet", license: null },
    issued: "2026-12-01T12:00:00.000Z",
    not_before: "2026-12-01",
    expires: "2027-03-01",
    issuer: { name: "Stet", key_id: "k" },
    sig: "AAAA", // made up: this code never checks it, the certificate check does
  };
  // What verifyCert returns for a certificate that is valid, with the revocation list read and fresh.
  const good: CertCheck = { valid: true, status: "certified", label: "Stet Verified", serial: cert.serial, level: "verified", agent: cert.agent.id, reasons: [], details: [], warnings: [] } as unknown as CertCheck;

  test("root: the view takes the certificate hash, the mandate hash, the keys and the days from the certificate", () => {
    const r = verifiedRoot(cert, good, { max_ttl: "1h" });
    expect(r).toEqual({ serial: cert.serial, cert_sha256: sha(canonical(cert)), mandate_sha256: sha("m"), agent: w.agent.agent, operator_domain: "acme.com", receipt_key: w.agent.pub, gateway_key: w.gateway.pub, not_before: "2026-12-01", expires: "2027-03-01", summary: cert.mandate.summary, policy: { max_depth: 1, max_ttl: "1h" } } as any);
    expect(verifiedRoot(cert, good).policy).toBeUndefined();
    expect(keyFingerprint(r.gateway_key!)).toBe(w.gateway.fp);
  });

  test("root: a certificate with hidden fields, or without a mandate summary, cannot be a root", () => {
    expect(code(() => verifiedRoot({ ...cert, _sd: ["abc"], sd_alg: "sha-256" }, good))).toBe("delegation_parent_hidden");
    expect(code(() => verifiedRoot({ ...cert, mandate: { sha256: sha("m"), format: "other" } }, good))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(null as any, good))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, good, { max_ttl: "99h" }))).toBe("delegation_not_allowed");
  });

  test("root: no root without the result of the certificate check", () => {
    expect(code(() => verifiedRoot(cert, undefined as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, null as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, {} as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, true as any))).toBe("delegation_root_invalid");
  });

  test("root: refused when the certificate check did not say valid", () => {
    expect(code(() => verifiedRoot(cert, { ...good, valid: false, status: "invalid", reasons: ["bad_signature"] } as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, { ...good, valid: false, status: "invalid", reasons: ["revoked"] } as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, { ...good, valid: false, status: "invalid", reasons: ["superseded"] } as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, { ...good, valid: false, status: "invalid", reasons: ["expired"] } as any))).toBe("delegation_root_invalid");
    // every field alone is not enough
    expect(code(() => verifiedRoot(cert, { ...good, valid: false } as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, { ...good, status: "invalid" } as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, { ...good, reasons: ["status_unchecked"] } as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, { ...good, valid: "yes" } as any))).toBe("delegation_root_invalid");
  });

  test("root: a self-declared certificate (made-up signature, the caller's own policy) cannot carry a chain", () => {
    const self = { ...cert, level: "self_declared" };
    // what verifyCert says for a self-declared certificate whose mandate signature holds
    const selfCheck = { ...good, valid: false, status: "self_declared", level: "self_declared", reasons: ["self_declared"] };
    expect(code(() => verifiedRoot(self, selfCheck as any, { max_depth: 3, max_ttl: "24h" }))).toBe("delegation_root_invalid");
    // also when a caller's check result claims valid
    expect(code(() => verifiedRoot(self, { ...good, level: "self_declared" } as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(self, good))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, { ...good, status: "self_declared" } as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot({ ...cert, level: "gold" }, { ...good, level: "gold" } as any))).toBe("delegation_root_invalid");
  });

  test("root: refused when the revocation status was not checked or is stale", () => {
    expect(code(() => verifiedRoot(cert, { ...good, warnings: ["revocation not checked"] } as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, { ...good, warnings: ["status_stale: the revocation list was due for an update at 2026-12-02T12:00:00.000Z; a newer revocation may be missing"] } as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, { ...good, warnings: undefined } as any))).toBe("delegation_root_invalid");
    // another warning does not stop a chain
    expect(verifiedRoot(cert, { ...good, warnings: ["trust roots come from STET_TRUST_ROOTS (test or demo), not from the pinned Stet root"] } as any).serial).toBe(cert.serial);
  });

  test("root: the check result must be for this certificate", () => {
    expect(code(() => verifiedRoot(cert, { ...good, serial: "sac_2026_000999" } as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, { ...good, serial: undefined } as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, { ...good, agent: "agent:acme.com/treasury" } as any))).toBe("delegation_root_invalid");
    expect(code(() => verifiedRoot(cert, { ...good, level: "audited" } as any))).toBe("delegation_root_invalid");
  });

  test("verifyChain takes only a root that verifiedRoot made: a plain object, also a copy of a verified root, is refused", () => {
    const links = chain(w, 1);
    const ok = vr(w.root);
    expect(verifyChain(ok, links, ctx).valid).toBe(true);
    expect(codes(verifyChain(w.root as any, links, ctx))).toEqual(["delegation_root_invalid"]);
    expect(codes(verifyChain({ ...ok } as any, links, ctx))).toEqual(["delegation_root_invalid"]);
    expect(codes(verifyChain(JSON.parse(JSON.stringify(ok)), links, ctx))).toEqual(["delegation_root_invalid"]);
    expect(codes(verifyChain(Object.create(ok), links, ctx))).toEqual(["delegation_root_invalid"]);
    expect(codes(verifyChain(new Proxy(ok, {}) as any, links, ctx))).toEqual(["delegation_root_invalid"]);
    for (const x of [null, undefined, "root", 7, []]) expect(codes(verifyChain(x as any, links, ctx))).toEqual(["delegation_root_invalid"]);
  });

  test("a verified root cannot be changed after it was made", () => {
    const r = verifiedRoot(cert, good, { max_depth: 1, max_ttl: "1h" });
    expect(Object.isFrozen(r) && Object.isFrozen(r.summary) && Object.isFrozen(r.summary.actions) && Object.isFrozen(r.policy)).toBe(true);
    expect(() => ((r as any).policy = { max_depth: 3, max_ttl: "24h" })).toThrow();
    expect(() => (r.summary.actions as string[]).push("wire")).toThrow();
    // and it is a copy: a later change of the certificate object does not reach it
    const c2 = clone(cert);
    const r2 = verifiedRoot(c2, good);
    c2.mandate.summary.actions.push("wire");
    expect(r2.summary.actions).toEqual(["refund", "search"]);
  });

  test("the test-only makers refuse outside test mode", () => {
    const env = { n: process.env.NODE_ENV, s: process.env.STET_TEST };
    try {
      process.env.NODE_ENV = "production";
      delete process.env.STET_TEST;
      expect(code(() => unverifiedRootForTestsOnly(w.root))).toBe("delegation_root_invalid");
      expect(code(() => uncheckedChainForTestsOnly([BASE_GRANT]))).toBe("delegation_bad_format");
    } finally {
      process.env.NODE_ENV = env.n;
      if (env.s !== undefined) process.env.STET_TEST = env.s;
    }
    expect(unverifiedRootForTestsOnly(w.root).serial).toBe(w.root.serial);
  });
});

describe("delegate id (review X-002)", () => {
  const named = (w: ReturnType<typeof world>, signer: any, l: DelegationLink, agent: string) => resign(signer, l, (x) => (x.delegate.agent = agent));

  test("delegate id: link 1 must name <root agent>.<label>; another agent id of the operator is refused", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    expect(l.delegate.agent).toBe("agent:acme.com/buyer.s1");
    expect(verifyChain(vr(w.root), [l], ctx).valid).toBe(true);
    for (const id of ["agent:acme.com/treasury", "agent:acme.com/buyer-s1", "agent:acme.com/buyers", "agent:acme.com/buyer.", "agent:acme.com/buyer..s1", "agent:acme.com/buyer.s1.s2", "agent:acme.com/buyer.-s1", "agent:acme.com/buyer._s1", `agent:acme.com/buyer.${"a".repeat(33)}`, "agent:acme.com/x.buyer.s1", "agent:acme.com/b"]) {
      const bad = named(w, w.agent, l, id);
      expect([id, codes(verifyChain(vr(w.root), [bad], ctx))]).toEqual([id, ["delegation_delegate_id"]]);
      expect([id, code(() => signLink(w.agent.priv, { root: l.root, delegatorAgent: w.agent.agent, delegate: { agent: id, key: w.subs[0]!.pub }, audience: w.gateway.fp, ttlMs: 1000, grant: BASE_GRANT }, T0))]).toEqual([id, "delegation_delegate_id"]);
    }
    // ids that are no agent id at all stop at the shape of the link
    for (const id of ["agent:acme.com/buyer.S1", "agent:acme.com/buyer.s 1", "agent:acme.com/buyer.s1/x", "buyer.s1"]) expect([id, codes(verifyChain(vr(w.root), [named(w, w.agent, l, id)], ctx))]).toEqual([id, ["delegation_bad_format"]]);
    for (const id of ["agent:acme.com/buyer.a", "agent:acme.com/buyer.0", "agent:acme.com/buyer.sub_1-x", `agent:acme.com/buyer.${"a".repeat(32)}`]) expect([id, verifyChain(vr(w.root), [named(w, w.agent, l, id)], ctx).valid]).toEqual([id, true]);
  });

  test("delegate id: the review case buyer -> buyer.s1 -> agent:acme.com/treasury is refused at link 2", () => {
    const w = world();
    const [l1, l2] = chain(w, 2);
    const treasury = named(w, w.subs[0]!, l2!, "agent:acme.com/treasury");
    const r = verifyChain(vr(w.root), [l1!, treasury], ctx);
    expect(r.problems.map((p) => [p.code, p.link])).toEqual([["delegation_delegate_id", 2]]);
    expect(r.valid).toBe(false);
    expect(code(() => link(w, w.subs[0]!, party("agent:acme.com/treasury"), l1))).toBe("delegation_delegate_id");
  });

  test("delegate id: every link adds one label to its own delegator's id, not to the root's", () => {
    const w = world();
    const [l1, l2, l3] = chain(w, 3);
    expect([l1!.delegate.agent, l2!.delegate.agent, l3!.delegate.agent]).toEqual(["agent:acme.com/buyer.s1", "agent:acme.com/buyer.s1.s2", "agent:acme.com/buyer.s1.s2.s3"]);
    expect(verifyChain(vr(w.root), [l1!, l2!, l3!], ctx).valid).toBe(true);
    // a sibling of the delegator, two labels at once, and a name below the root only
    for (const id of ["agent:acme.com/buyer.s9", "agent:acme.com/buyer.s1.s2.x", "agent:acme.com/buyer.s2"]) expect([id, codes(verifyChain(vr(w.root), [l1!, named(w, w.subs[0]!, l2!, id)], ctx))]).toEqual([id, ["delegation_delegate_id"]]);
    for (const id of ["agent:acme.com/buyer.s1.s3", "agent:acme.com/buyer.s1.s2.s3.s4", "agent:acme.com/buyer.s3"]) expect([id, codes(verifyChain(vr(w.root), [l1!, l2!, named(w, w.subs[1]!, l3!, id)], ctx))]).toEqual([id, ["delegation_delegate_id"]]);
  });

  test("delegate id: a name over 64 characters after the slash is refused (the agent id limit)", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    const long = `agent:acme.com/buyer.${"a".repeat(32)}`; // 38 characters
    const l1 = named(w, w.agent, l, long);
    const deep = party(`${long}.${"b".repeat(32)}`); // 71 characters
    const l2 = resign({ ...w.subs[0]!, agent: long }, link(w, w.subs[0]!, w.subs[1]!, l), (x) => {
      x.parent_sha256 = linkSha(l1);
      x.delegator.agent = long;
      x.delegate = { agent: deep.agent, key: deep.pub };
    });
    expect(codes(verifyChain(vr(w.root), [l1, l2], ctx))).toEqual(["delegation_bad_format"]); // the shape check refuses the id itself
  });
});

describe("review round 2 (X-004 to X-007)", () => {
  test("X-004: a root summary with a field this check does not know is undecidable, not dropped", () => {
    const w = world();
    const links = chain(w, 1);
    const r = verifyChain(vr({ ...w.root, summary: { ...w.root.summary, max_calls_per_day: 5 } }), links, ctx);
    expect(r.problems.map((p) => [p.code, p.path])).toEqual([["delegation_undecidable", "parent"]]);
    expect(r.problems[0]!.detail).toContain("max_calls_per_day");
    // every known field is accepted
    const known = { ...w.root.summary, counterparties: ["acme.com"], approvers: ["person:jane@acme.com"], on_behalf: "tenants", on_behalf_actions: ["refund"], on_behalf_requires_signature: true };
    expect(codes(verifyChain(vr({ ...w.root, summary: known }), links, ctx))).not.toContain("delegation_undecidable");
  });

  test("X-005: more than 3 links are refused before the links are read or copied", () => {
    const w = world();
    let reads = 0;
    const trap = () => new Proxy({}, { get: () => (reads++, undefined), ownKeys: () => (reads++, []), has: () => (reads++, false), getOwnPropertyDescriptor: () => (reads++, undefined) });
    const r = verifyChain(vr(w.root), [trap(), trap(), trap(), trap()], ctx);
    expect(codes(r)).toEqual(["delegation_too_long"]);
    expect(reads).toBe(0);
    // toJSON would run in the copy: it never runs
    const loud = Array.from({ length: 4 }, () => ({ toJSON: () => (reads++, {}) }));
    expect(codes(verifyChain(vr(w.root), loud, ctx))).toEqual(["delegation_too_long"]);
    expect(reads).toBe(0);
  });

  test("X-005: links over the chain size limit are refused before they are parsed again", () => {
    const w = world();
    const l = link(w, w.agent, w.subs[0]!, undefined);
    const fat = { ...clone(l), junk: "x".repeat(MAX_CHAIN_BYTES) };
    const r = verifyChain(vr(w.root), [fat], ctx);
    expect(r.problems.map((p) => [p.code, p.link])).toEqual([["delegation_too_long", undefined]]);
    // an array that lies about its length, and one that cannot be written as JSON
    const cyc: any = clone(l);
    cyc.self = cyc;
    expect(codes(verifyChain(vr(w.root), [cyc], ctx))).toEqual(["delegation_bad_format"]);
    const sparse: unknown[] = [];
    sparse.length = 2;
    expect(verifyChain(vr(w.root), sparse, ctx).valid).toBe(false);
  });

  test("X-006: the root's receipt key and gateway key must be in the one normal SPKI form", () => {
    const w = world();
    const p = party("agent:acme.com/buyer", "p256");
    const gw = party("agent:acme.com/gateway", "p256");
    const links = chain(w, 1);
    expect(codes(verifyChain(vr({ ...w.root, receipt_key: compressedP256(p.pub) }), links, ctx))).toEqual(["delegation_root_invalid"]);
    expect(codes(verifyChain(vr({ ...w.root, gateway_key: compressedP256(gw.pub) }), links, ctx))).toEqual(["delegation_root_invalid"]);
    expect(codes(verifyChain(vr({ ...w.root, receipt_key: w.root.receipt_key.trimEnd() }), links, ctx))).toEqual(["delegation_root_invalid"]);
    expect(codes(verifyChain(vr({ ...w.root, gateway_key: `${w.root.gateway_key}\n` }), links, ctx))).toEqual(["delegation_root_invalid"]);
    // the gateway key is the receipt key in another encoding
    expect(codes(verifyChain(vr({ ...w.root, receipt_key: p.pub, gateway_key: compressedP256(p.pub) }), links, ctx))).toEqual(["delegation_root_invalid"]);
    // normal P-256 keys in the root are fine: the chain then fails only because another key signed link 1
    expect(codes(verifyChain(vr({ ...w.root, receipt_key: p.pub, gateway_key: gw.pub }), links, ctx))).toEqual(["delegation_broken_chain"]);
  });

  test("X-007: a valid result carries the grant of every link from the checked copy, and it is frozen", () => {
    const w = world();
    const g2: Grant = { actions: ["refund"], limits: [{ action: "refund", currency: "USD", max_per_action: "10.00", max_per_day: "20.00" }], human_approval_over: "10.00 USD" };
    const links = chain(w, 2, [clone(BASE_GRANT), clone(g2)]);
    const r = verifyChain(vr(w.root), links, ctx);
    expect(r.valid).toBe(true);
    expect(r.grants).toEqual([BASE_GRANT, g2]);
    expect(r.effective).toEqual(g2);
    // a later change of the caller's links does not reach the result
    links[1]!.grant.actions.push("search");
    (links[1]!.grant.limits![0] as any).max_per_action = "50.00";
    expect(r.grants![1]).toEqual(g2);
    expect(Object.isFrozen(r) && Object.isFrozen(r.grants) && Object.isFrozen(r.grants![1]!.limits![0])).toBe(true);
    expect(() => (r.grants as Grant[]).push({ actions: ["search"] })).toThrow();
    expect(() => ((r as any).valid = false)).toThrow();
    const bad = verifyChain(vr(w.root), [links[0]!, links[1]!], ctx); // link 2 was changed after signing
    expect(bad.valid).toBe(false);
    expect(bad.grants).toBeUndefined();
    expect(bad.effective).toBeUndefined();
  });

  test("X-007: decideChain takes only a valid result of verifyChain", () => {
    const w = world();
    const mandate = grantAsMandate(grantFromSummary(w.root.summary));
    const call = { action: "refund", amount: "5.00", currency: "USD" };
    const spent = { root: "0", links: ["0"] };
    const r = verifyChain(vr(w.root), chain(w, 1), ctx);
    expect(decideChain(mandate, r, call, "2026-12-23", spent)).toMatchObject({ decision: "allow", decisions: ["allow", "allow"] });
    // loose grants, a copy of a result, a hand-made result, and an invalid result are all refused
    expect(decideChain(mandate, [BASE_GRANT] as any, call, "2026-12-23", spent)).toMatchObject({ decision: "deny", code: "internal_error" });
    expect(decideChain(mandate, { ...r } as any, call, "2026-12-23", spent)).toMatchObject({ decision: "deny", code: "internal_error" });
    expect(decideChain(mandate, { valid: true, problems: [], links: [], grants: [BASE_GRANT], effective: BASE_GRANT }, call, "2026-12-23", spent)).toMatchObject({ decision: "deny", code: "internal_error" });
    const expired = verifyChain(vr(w.root), chain(w, 1), { now: at(2 * 3600) });
    expect(expired.valid).toBe(false);
    expect(decideChain(mandate, expired, call, "2026-12-23", spent)).toMatchObject({ decision: "deny", code: "internal_error" });
    for (const x of [null, undefined, "x", 1]) expect(decideChain(mandate, x as any, call, "2026-12-23", spent)).toMatchObject({ decision: "deny", code: "internal_error" });
  });
});

describe("signLink input", () => {
  test("signLink writes whole seconds, a random id, and the fingerprint of the signing key", () => {
    const w = world();
    const a = link(w, w.agent, w.subs[0]!, undefined, {}, new Date("2026-12-23T10:00:00.789Z"));
    const b = link(w, w.agent, w.subs[0]!, undefined, {}, new Date("2026-12-23T10:00:00.789Z"));
    expect(a.issued_at).toBe("2026-12-23T10:00:00Z");
    expect(a.id).not.toBe(b.id);
    expect(a.delegator.key_sha256).toBe(w.agent.fp);
    const explicit = signLink(w.agent.priv, { root: a.root, delegatorAgent: w.agent.agent, delegate: a.delegate, audience: w.gateway.fp, ttlMs: 1000, grant: BASE_GRANT, id: "ab".repeat(16) }, T0);
    expect(explicit.id).toBe("ab".repeat(16));
    expect(explicit.max_depth).toBe(0); // default: the delegate cannot delegate
  });
});
