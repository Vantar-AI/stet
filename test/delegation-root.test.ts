// Delegation chain, PR 1, review round 3 (Y-001 to Y-004): the root of a chain comes only from the certificate check
// that verifiedRoot runs itself on the documents it is given. These tests go the whole way a verifier goes, with a
// real test issuer (test/helpers/delegation-issuer.ts): no stand-in root, no stand-in result.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterAll, describe, expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { certSha, verifyCert, type AgentCert } from "../src/agentcert";
import * as D from "../src/delegation";
import { generateEd25519, keyFingerprint, privateKeyFromPem, sealWith } from "../src/keys";
import { ISSUER_MANDATE, ISSUER_NOW, issuerWorld } from "./helpers/delegation-issuer";

const W = issuerWorld();
afterAll(() => W.cleanup());
const POLICY = { max_depth: 3, max_ttl: "24h" };
const NOW = ISSUER_NOW; // 2026-12-23T10:01:00Z; the revocation list was signed at 09:00 and is due 24 hours later
const T0 = new Date("2026-12-23T10:00:00Z");
const plus = (s: number) => new Date(NOW.getTime() + s * 1000);
const opts = (over: Record<string, unknown> = {}) => ({ ...W.docs(), now: NOW, ...over });
const code = (f: () => unknown): string => {
  try {
    f();
  } catch (e) {
    return e instanceof D.DelegationError ? e.code : `other: ${(e as Error).message}`;
  }
  return "no error";
};
const codes = (r: { problems: { code: string }[] }) => [...new Set(r.problems.map((p) => p.code))];
const any = D as any;
const sub = generateEd25519();
const GRANT: D.Grant = { actions: ["refund"], limits: [{ action: "refund", currency: "USD", max_per_action: "20.00", max_per_day: "40.00" }], human_approval_over: "10.00 USD" };
const linkFor = (cert: AgentCert, signer = W.buyer.priv, ttlMs = 3600_000) =>
  D.signLink(signer, { root: { serial: cert.serial, cert_sha256: certSha(cert), mandate_sha256: cert.mandate.sha256 }, delegatorAgent: cert.agent.id, delegate: { agent: `${cert.agent.id}.s1`, key: sub.publicPem }, audience: keyFingerprint(cert.agent.gateway_key ?? cert.agent.receipt_key), ttlMs, maxDepth: 0, grant: GRANT }, T0);
const srcOf = (file: string) =>
  readFileSync(join(import.meta.dir, "..", "src", file), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:"'`])\/\/.*$/gm, "$1"); // comments are not code

describe("Y-002: verifiedRoot runs the certificate check itself", () => {
  test("the real certificate with the real documents gives a root, and a chain on it is valid", () => {
    const root = any.verifiedRoot(W.cert, opts(), POLICY);
    expect(root.serial).toBe(W.cert.serial);
    expect(root.receipt_key).toBe(W.buyer.pub);
    const r = D.verifyChain(root, [linkFor(W.cert)], { now: NOW });
    expect(r.problems).toEqual([]);
    expect(r.valid).toBe(true);
  });

  test("the review case: a changed certificate (same serial, attacker key, other summary, sig AAAA) gives no root", () => {
    const attacker = generateEd25519();
    const changed = JSON.parse(JSON.stringify(W.cert)) as AgentCert;
    changed.agent.receipt_key = attacker.publicPem;
    changed.mandate.summary = { actions: ["wire_money"] };
    (changed as any).sig = "AAAA";
    expect(code(() => any.verifiedRoot(changed, opts(), { max_depth: 3, max_ttl: "24h" }))).toBe("delegation_root_invalid");
    // the attack of the review, with the round 2 call shape: the real check result of the real certificate
    const realCheck = verifyCert(W.cert, { ...W.docs(), domainSerials: [W.cert.serial], on: "2026-12-23", now: NOW });
    expect(realCheck.valid).toBe(true);
    expect(code(() => any.verifiedRoot(changed, realCheck, { max_depth: 3, max_ttl: "24h" }))).toBe("delegation_root_invalid");
    // also with a real signature of the attacker's own key, and with one changed field under the old signature
    const resealed = sealWith(privateKeyFromPem(attacker.privatePem), (({ sig: _s, ...b }) => b)(changed as any)) as AgentCert;
    expect(code(() => any.verifiedRoot(resealed, opts(), POLICY))).toBe("delegation_root_invalid");
    const oneField = { ...JSON.parse(JSON.stringify(W.cert)), expires: "2029-01-01" } as AgentCert;
    expect(code(() => any.verifiedRoot(oneField, opts(), POLICY))).toBe("delegation_root_invalid");
  });

  test("no caller-made result is taken: a hand-written { valid: true } object and a real CertCheck are both refused", () => {
    const hand = { valid: true, status: "certified", serial: W.cert.serial, level: W.cert.level, agent: W.cert.agent.id, reasons: [], details: [], warnings: [] };
    expect(code(() => any.verifiedRoot(W.cert, hand, POLICY))).toBe("delegation_root_invalid");
    const real = verifyCert(W.cert, { ...W.docs(), domainSerials: [W.cert.serial], on: "2026-12-23", now: NOW });
    expect(code(() => any.verifiedRoot(W.cert, real, POLICY))).toBe("delegation_root_invalid");
    expect(code(() => any.verifiedRoot(W.cert, { ...opts(), ...hand }, POLICY))).toBe("no error"); // extra members change nothing
    for (const x of [undefined, null, true, "x", []]) expect(code(() => any.verifiedRoot(W.cert, x, POLICY))).toBe("delegation_root_invalid");
  });

  test("a certificate that the issuer signed but did not log gives no root", () => {
    const unlogged = W.reissued((b) => (b.expires = "2027-02-27"));
    expect(code(() => any.verifiedRoot(unlogged, opts(), POLICY))).toBe("delegation_root_invalid");
  });

  test("another trust root than the issuer's gives no root; a self-declared certificate gives none", () => {
    expect(code(() => any.verifiedRoot(W.cert, opts({ roots: [generateEd25519().publicPem] }), POLICY))).toBe("delegation_root_invalid");
    expect(code(() => any.verifiedRoot(W.cert, opts({ roots: [] }), POLICY))).toBe("delegation_root_invalid");
    expect(code(() => any.verifiedRoot({ ...W.cert, level: "self_declared" }, opts(), POLICY))).toBe("delegation_root_invalid");
  });
});

describe("Y-001: the log and the status must be checked, as positive facts", () => {
  test("without the log, without the revocation list, or without the issuer document: no root", () => {
    expect(code(() => any.verifiedRoot(W.cert, opts({ log: undefined }), POLICY))).toBe("delegation_root_invalid");
    expect(code(() => any.verifiedRoot(W.cert, opts({ revoked: undefined }), POLICY))).toBe("delegation_root_invalid");
    expect(code(() => any.verifiedRoot(W.cert, opts({ issuer: undefined }), POLICY))).toBe("delegation_root_invalid");
    expect(code(() => any.verifiedRoot(W.cert, opts({ log: [] }), POLICY))).toBe("delegation_root_invalid");
    expect(code(() => any.verifiedRoot(W.cert, opts({ log: "not lines" }), POLICY))).toBe("delegation_root_invalid");
  });

  test("a log that does not verify, or that has no entry for this certificate, gives no root", () => {
    const d = W.docs();
    expect(code(() => any.verifiedRoot(W.cert, opts({ log: d.log.slice(0, -1) }), POLICY))).toBe("delegation_root_invalid"); // the issue entry is the last line
    const bent = [...d.log];
    bent[bent.length - 1] = bent[bent.length - 1]!.replace(W.cert.serial, "sac_2026_000009");
    expect(code(() => any.verifiedRoot(W.cert, opts({ log: bent }), POLICY))).toBe("delegation_root_invalid");
  });

  test("a stale status, a missing time of the check, or a time that is no Date gives no root", () => {
    expect(code(() => any.verifiedRoot(W.cert, opts({ now: new Date("2026-12-24T09:00:01Z") }), POLICY))).toBe("delegation_root_invalid"); // 1 second after next_update
    expect(code(() => any.verifiedRoot(W.cert, opts({ now: new Date("2026-12-24T09:00:00Z") }), POLICY))).toBe("no error");
    expect(code(() => any.verifiedRoot(W.cert, opts({ now: undefined }), POLICY))).toBe("delegation_root_invalid");
    expect(code(() => any.verifiedRoot(W.cert, opts({ now: "2026-12-23T10:01:00Z" }), POLICY))).toBe("delegation_root_invalid");
    expect(code(() => any.verifiedRoot(W.cert, opts({ now: new Date(NaN) }), POLICY))).toBe("delegation_root_invalid");
    // a list signed after the time of the check is not a fact about that time
    expect(code(() => any.verifiedRoot(W.cert, opts({ now: new Date("2026-12-23T08:00:00Z") }), POLICY))).toBe("delegation_root_invalid");
    const d = W.docs();
    const { next_update: _n, ...noNext } = d.revoked as any;
    expect(code(() => any.verifiedRoot(W.cert, opts({ revoked: noNext }), POLICY))).toBe("delegation_root_invalid"); // the signature no longer holds, and no freshness fact
  });

  test("the code decides from facts, not from warning strings", () => {
    const src = srcOf("delegation.ts");
    expect(src.includes(".warnings")).toBe(false);
    expect(src.includes("revocation not checked")).toBe(false);
    expect(src.includes("status_stale")).toBe(false);
  });

  test("a revoked certificate gives no root (kept last: it changes the test issuer's state)", () => {
    const before = W.docs();
    W.revoke("2026-12-23T10:00:30.000Z");
    expect(code(() => any.verifiedRoot(W.cert, opts(), POLICY))).toBe("delegation_root_invalid");
    // the old list with the new log: the log's revoke entry counts
    expect(code(() => any.verifiedRoot(W.cert, opts({ revoked: before.revoked }), POLICY))).toBe("delegation_root_invalid");
    // the old list and the old log still verify: a verifier that holds old documents cannot know. The time bound is checked_at.
    expect(code(() => any.verifiedRoot(W.cert, { ...before, now: NOW }, POLICY))).toBe("no error");
  });
});

describe("Y-003: the root and the result hold a time, and the result is bound to the mandate", () => {
  const W2 = issuerWorld();
  afterAll(() => W2.cleanup());
  const o2 = () => ({ ...W2.docs(), now: NOW });
  const root = () => any.verifiedRoot(W2.cert, o2(), POLICY);
  const link = () =>
    D.signLink(W2.buyer.priv, { root: { serial: W2.cert.serial, cert_sha256: certSha(W2.cert), mandate_sha256: W2.cert.mandate.sha256 }, delegatorAgent: W2.cert.agent.id, delegate: { agent: `${W2.cert.agent.id}.s1`, key: sub.publicPem }, audience: keyFingerprint(W2.cert.agent.gateway_key!), ttlMs: 3600_000, maxDepth: 0, grant: GRANT }, T0);
  const call = { action: "refund", amount: "5.00", currency: "USD" };
  const spent = { root: "0", links: ["0"] };

  test("the root holds checked_at, the time of the certificate check", () => {
    expect(root().checked_at).toBe("2026-12-23T10:01:00.000Z");
  });

  test("verifyChain refuses a root check older than 300 s, and one from the future", () => {
    const l = [link()];
    expect(D.verifyChain(root(), l, { now: plus(300) }).valid).toBe(true);
    expect(codes(D.verifyChain(root(), l, { now: plus(301) }))).toEqual(["delegation_root_invalid"]);
    expect(codes(D.verifyChain(root(), l, { now: plus(86400 * 365) }))).toEqual(["delegation_root_invalid"]);
    expect(D.verifyChain(root(), l, { now: plus(-60) }).valid).toBe(true); // the clock difference that links get
    expect(codes(D.verifyChain(root(), l, { now: plus(-61) }))).toEqual(["delegation_root_invalid"]);
  });

  test("a caller may lower the maximum age, never raise it", () => {
    const l = [link()];
    const at = (s: number, max: unknown) => D.verifyChain(root(), l, { now: plus(s), maxRootAgeS: max } as any);
    expect(at(60, 60).valid).toBe(true);
    expect(codes(at(61, 60))).toEqual(["delegation_root_invalid"]);
    expect(at(300, 9999).valid).toBe(true);
    expect(codes(at(301, 9999))).toEqual(["delegation_root_invalid"]);
    for (const bad of [0, -1, NaN, Infinity, "300", null, 1.5]) expect([String(bad), at(1, bad).valid]).toEqual([String(bad), false]);
  });

  test("a valid result holds valid_until (the lowest not_after), root_fresh_until and the mandate hash", () => {
    const r = D.verifyChain(root(), [link()], { now: NOW }) as any;
    expect(r.valid).toBe(true);
    expect(r.valid_until).toBe("2026-12-23T11:00:00Z");
    expect(r.root_fresh_until).toBe("2026-12-23T10:06:00.000Z");
    expect(r.mandate_sha256).toBe(W2.cert.mandate.sha256);
    expect(D.verifyChain(root(), [link()], { now: plus(10), maxRootAgeS: 60 } as any)).toMatchObject({ root_fresh_until: "2026-12-23T10:02:00.000Z" });
    const bad = D.verifyChain(root(), [link()], { now: plus(301) }) as any;
    expect([bad.valid_until, bad.root_fresh_until, bad.mandate_sha256]).toEqual([undefined, undefined, undefined]);
  });

  test("decideChain needs the time of the call, and refuses a result after valid_until or after the root is stale", () => {
    const mandate = any.rootMandate(W2.mandateBytes);
    const r = D.verifyChain(root(), [link()], { now: NOW });
    expect(any.decideChain(mandate, r, call, NOW, spent)).toMatchObject({ decision: "allow", decisions: ["allow", "allow"] });
    expect(any.decideChain(mandate, r, call, plus(300), spent)).toMatchObject({ decision: "allow" });
    expect(any.decideChain(mandate, r, call, plus(301), spent)).toMatchObject({ decision: "deny", code: "delegation_expired" }); // the root check is too old
    expect(any.decideChain(mandate, r, call, new Date("2027-12-23T10:00:00Z"), spent)).toMatchObject({ decision: "deny", code: "delegation_expired" });
    // no time, or the day string of round 2: deny
    for (const t of [undefined, "2026-12-23", new Date(NaN), 0, null]) expect([String(t), any.decideChain(mandate, r, call, t, spent).decision]).toEqual([String(t), "deny"]);
    // a link that ends before the root check is stale: valid_until binds
    const short = D.signLink(W2.buyer.priv, { root: { serial: W2.cert.serial, cert_sha256: certSha(W2.cert), mandate_sha256: W2.cert.mandate.sha256 }, delegatorAgent: W2.cert.agent.id, delegate: { agent: `${W2.cert.agent.id}.s1`, key: sub.publicPem }, audience: keyFingerprint(W2.cert.agent.gateway_key!), ttlMs: 120_000, maxDepth: 0, grant: GRANT }, T0);
    const rs = D.verifyChain(root(), [short], { now: NOW }) as any;
    expect(rs.valid_until).toBe("2026-12-23T10:02:00Z");
    expect(any.decideChain(mandate, rs, call, plus(60), spent)).toMatchObject({ decision: "allow" });
    expect(any.decideChain(mandate, rs, call, plus(61), spent)).toMatchObject({ decision: "deny", code: "delegation_expired" });
  });

  test("decideChain refuses another mandate than the one the chain hangs on", () => {
    const r = D.verifyChain(root(), [link()], { now: NOW });
    const mandate = any.rootMandate(W2.mandateBytes);
    expect(any.decideChain(mandate, r, call, NOW, spent)).toMatchObject({ decision: "allow" });
    // a wider mandate file: other bytes, another hash
    const wide = any.rootMandate(Buffer.from(JSON.stringify({ ...ISSUER_MANDATE, limits: [{ action: "refund", max_per_action: "9999.00", max_per_day: "9999.00", currency: "USD" }] })));
    expect(any.decideChain(wide, r, call, NOW, spent)).toMatchObject({ decision: "deny", code: "internal_error" });
    // a mandate object that rootMandate did not make: a look-alike, a copy, a plain object
    expect(any.decideChain({ ...mandate }, r, call, NOW, spent)).toMatchObject({ decision: "deny", code: "internal_error" });
    expect(any.decideChain({ actions: ["refund", "anything"] }, r, call, NOW, spent)).toMatchObject({ decision: "deny", code: "internal_error" });
    // one changed byte of the file is another mandate
    expect(any.decideChain(any.rootMandate(Buffer.concat([W2.mandateBytes, Buffer.from("\n")])), r, call, NOW, spent)).toMatchObject({ decision: "deny", code: "internal_error" });
    expect(code(() => any.rootMandate(Buffer.from("{ not a mandate")))).not.toBe("no error");
  });
});

describe("round 4: Z-001 the mandate the caller holds is not the one that decides, Z-002 a lower time limit", () => {
  const W3 = issuerWorld();
  afterAll(() => W3.cleanup());
  const root = () => any.verifiedRoot(W3.cert, { ...W3.docs(), now: NOW }, POLICY);
  const mk = (over: Record<string, unknown> = {}, at = T0) =>
    D.signLink(W3.buyer.priv, { root: { serial: W3.cert.serial, cert_sha256: certSha(W3.cert), mandate_sha256: W3.cert.mandate.sha256 }, delegatorAgent: W3.cert.agent.id, delegate: { agent: `${W3.cert.agent.id}.s1`, key: sub.publicPem }, audience: keyFingerprint(W3.cert.agent.gateway_key!), ttlMs: 3600_000, maxDepth: 0, grant: GRANT, ...over } as any, at);
  const spent = { root: "0", links: ["0"] };

  test("Z-001: a caller that changes the mandate object after rootMandate does not change the decision", () => {
    // the link is as wide as it may be; the root's limit of 50.00 per action is what denies 60.00
    const wideLink = mk({ grant: { actions: ["refund"], limits: [{ action: "refund", currency: "USD", max_per_action: "50.00", max_per_day: "100.00" }], human_approval_over: "25.00 USD" } });
    const r = D.verifyChain(root(), [wideLink], { now: NOW });
    expect(r.valid).toBe(true);
    const big = { action: "refund", amount: "60.00", currency: "USD" };
    const m = any.rootMandate(W3.mandateBytes);
    expect(any.decideChain(m, r, big, NOW, spent)).toMatchObject({ decision: "deny", decisions: ["deny", "deny"] });
    // the review case: empty the limits and add an action, through every door the object has
    const tryIt = (f: () => void) => {
      try {
        f();
      } catch {
        /* a frozen part throws: fine */
      }
    };
    tryIt(() => (m.limits.length = 0));
    tryIt(() => m.limits.splice(0));
    tryIt(() => (m.limits[0].max_per_action = "9999.00"));
    tryIt(() => m.actions.push("wire_money"));
    tryIt(() => (m.human_approval_over = "9999.00 USD"));
    tryIt(() => m.arg_rules?.clear?.());
    tryIt(() => (m.expires = "2099-01-01"));
    const after = any.decideChain(m, r, big, NOW, spent);
    expect(after.decisions[0]).toBe("deny"); // the root layer still denies 60.00
    expect(after.decision).toBe("deny");
    expect(any.decideChain(m, r, { action: "wire_money" }, NOW, spent).decisions[0]).toBe("deny");
    // and a fresh rootMandate of the same bytes is not touched by the changes above
    expect(any.decideChain(any.rootMandate(W3.mandateBytes), r, big, NOW, spent).decisions[0]).toBe("deny");
    // an argument rule removed from the caller's object still holds
    const mail = D.verifyChain(any.verifiedRoot(W3.cert, { ...W3.docs(), now: NOW }, POLICY), [mk({ grant: { actions: ["send_email"], human_approval_over: "25.00 USD", arg_rules: { send_email: { to: { email_domain: ["acme.example", "*.acme.example"] } } } } })], { now: NOW });
    expect(mail.valid).toBe(true);
    const m2 = any.rootMandate(W3.mandateBytes);
    tryIt(() => m2.arg_rules.delete("send_email"));
    tryIt(() => delete m2.arg_rules_raw.send_email);
    expect(any.decideChain(m2, mail, { action: "send_email", args: { to: "x@evil.example" } }, NOW, spent).decisions[0]).toBe("deny");
  });

  test("Z-002: the result holds the time of the chain check and the highest not_before", () => {
    const r = D.verifyChain(root(), [mk()], { now: NOW }) as any;
    expect(r.checked_at).toBe("2026-12-23T10:01:00.000Z");
    expect(r.valid_from).toBe("2026-12-23T10:00:00Z");
    const bad = D.verifyChain(root(), [mk()], { now: plus(4000) }) as any;
    expect([bad.checked_at, bad.valid_from]).toEqual([undefined, undefined]);
  });

  test("Z-002: decideChain refuses a time of the call before the chain check (60 s of clock difference)", () => {
    const m = any.rootMandate(W3.mandateBytes);
    const r = D.verifyChain(root(), [mk()], { now: NOW });
    const call = { action: "refund", amount: "5.00", currency: "USD" };
    expect(any.decideChain(m, r, call, NOW, spent)).toMatchObject({ decision: "allow" });
    expect(any.decideChain(m, r, call, plus(-60), spent)).toMatchObject({ decision: "allow" });
    expect(any.decideChain(m, r, call, plus(-61), spent)).toMatchObject({ decision: "deny", code: "delegation_not_yet_valid" });
    // the review cases: 1990 (it would also pass the mandate's expires and move the day of the daily sum)
    expect(any.decideChain(m, r, call, new Date("1990-01-01T00:00:00Z"), spent)).toMatchObject({ decision: "deny", code: "delegation_not_yet_valid" });
    expect(any.decideChain(m, r, call, new Date("2026-12-22T23:59:59Z"), { root: "100", links: ["40"] })).toMatchObject({ decision: "deny", code: "delegation_not_yet_valid" });
    expect(any.decideChain(m, r, call, new Date(0), spent)).toMatchObject({ decision: "deny", code: "delegation_not_yet_valid" });
  });

  test("Z-002: decideChain refuses a time of the call before the highest not_before of the links", () => {
    const m = any.rootMandate(W3.mandateBytes);
    // the link starts at 10:02:30; the chain check at 10:01:35 passes (60 s before not_before are allowed)
    const later = mk({ notBefore: new Date("2026-12-23T10:02:30Z") });
    const checkAt = new Date("2026-12-23T10:01:35Z");
    const r = D.verifyChain(any.verifiedRoot(W3.cert, { ...W3.docs(), now: checkAt }, POLICY), [later], { now: checkAt }) as any;
    expect(r.valid).toBe(true);
    expect(r.valid_from).toBe("2026-12-23T10:02:30Z");
    const call = { action: "refund", amount: "5.00", currency: "USD" };
    // 10:01:00 is inside 60 s of the chain check, and 90 s before not_before: refused
    expect(any.decideChain(m, r, call, new Date("2026-12-23T10:01:00Z"), spent)).toMatchObject({ decision: "deny", code: "delegation_not_yet_valid" });
    expect(any.decideChain(m, r, call, new Date("2026-12-23T10:01:29Z"), spent)).toMatchObject({ decision: "deny", code: "delegation_not_yet_valid" });
    expect(any.decideChain(m, r, call, new Date("2026-12-23T10:01:30Z"), spent)).toMatchObject({ decision: "allow" });
  });
});

describe("Y-004: no test door in the shipped code", () => {
  const names = Object.keys(D);

  test("src/delegation.ts exports no maker for an unchecked root or result", () => {
    expect(names.filter((n) => /test|unverified|unchecked|internal|brand/i.test(n))).toEqual([]);
    expect(any.unverifiedRootForTestsOnly).toBeUndefined();
    expect(any.uncheckedChainForTestsOnly).toBeUndefined();
  });

  test("src/delegation.ts reads no environment variable and no test mode", () => {
    const src = srcOf("delegation.ts");
    expect(src.includes("process.env")).toBe(false);
    expect(src.includes("testMode")).toBe(false);
    expect(src.includes("Bun.env")).toBe(false);
    expect(src.includes("import.meta.env")).toBe(false);
  });

  test("with STET_TEST=1 and NODE_ENV=test set (a folder's .env can do that) no export makes a root from a plain view", () => {
    const keep = { t: process.env.STET_TEST, n: process.env.NODE_ENV };
    process.env.STET_TEST = "1";
    process.env.NODE_ENV = "test";
    try {
      const view = { serial: W.cert.serial, cert_sha256: certSha(W.cert), mandate_sha256: W.cert.mandate.sha256, agent: W.cert.agent.id, operator_domain: "acme.example", receipt_key: W.buyer.pub, not_before: "2026-12-01", expires: "2027-03-01", checked_at: NOW.toISOString(), summary: { actions: ["refund"] }, policy: POLICY };
      const l = [linkFor(W.cert)];
      for (const n of names) {
        const f = any[n];
        if (typeof f !== "function" || n === "verifyChain") continue;
        let out: unknown;
        try {
          out = f(view);
        } catch {
          continue;
        }
        if (out && typeof out === "object") expect([n, D.verifyChain(out as any, l, { now: NOW }).valid]).toEqual([n, false]);
      }
      expect(D.verifyChain(view as any, l, { now: NOW }).valid).toBe(false);
    } finally {
      keep.t === undefined ? delete process.env.STET_TEST : (process.env.STET_TEST = keep.t);
      process.env.NODE_ENV = keep.n;
    }
  });

  test("the internal brand module is imported by src/delegation.ts only, and the package does not ship src", () => {
    const dir = join(import.meta.dir, "..", "src");
    const users = readdirSync(dir).filter((f) => f.endsWith(".ts") && srcOf(f).includes("delegation-internal") && f !== "delegation-internal.ts");
    expect(users).toEqual(["delegation.ts"]);
    const scripts = readdirSync(join(import.meta.dir, "..", "scripts")).filter((f) => readFileSync(join(import.meta.dir, "..", "scripts", f), "utf8").includes("delegation-internal"));
    expect(scripts).toEqual([]);
    const pkg = JSON.parse(readFileSync(join(import.meta.dir, "..", "package.json"), "utf8")) as { files: string[]; exports?: unknown; main?: unknown };
    expect(pkg.files.some((f) => f === "src" || f.startsWith("src/") || f === "test" || f.startsWith("test/"))).toBe(false);
    expect([pkg.exports, pkg.main]).toEqual([undefined, undefined]);
  });
});

describe("0.24: amount_actions and approval_binds stay with the root", () => {
  const W4 = issuerWorld({ actions: ["search", "refund", "send_email", "tip"], amount_actions: ["tip"], approvers: [{ id: "person:jane@acme.example", key: sub.publicPem }], approval_binds: ["tool"] });
  afterAll(() => W4.cleanup());
  test("a chain under such a root is decidable, and a delegate cannot leave the amount out", () => {
    const root = any.verifiedRoot(W4.cert, { ...W4.docs(), now: NOW }, POLICY);
    const tip = D.signLink(W4.buyer.priv, { root: { serial: W4.cert.serial, cert_sha256: certSha(W4.cert), mandate_sha256: W4.cert.mandate.sha256 }, delegatorAgent: W4.cert.agent.id, delegate: { agent: `${W4.cert.agent.id}.s1`, key: sub.publicPem }, audience: keyFingerprint(W4.cert.agent.gateway_key!), ttlMs: 3600_000, maxDepth: 0, grant: { actions: ["tip"], human_approval_over: "10.00 USD" } }, T0);
    const r = D.verifyChain(root, [tip], { now: NOW });
    expect(r).toMatchObject({ valid: true });
    const m = any.rootMandate(W4.mandateBytes);
    const spent = { root: "0", links: ["0"] };
    expect(any.decideChain(m, r, { action: "tip" }, NOW, spent)).toMatchObject({ decision: "deny", code: "mandate_deny", layer: "root" });
    expect(any.decideChain(m, r, { action: "tip", amount: "5.00", currency: "USD" }, NOW, spent)).toMatchObject({ decision: "allow" });
  });
});
