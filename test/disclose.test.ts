import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certShapeProblems, guessWarnings, selfDeclare, serialOfRequest, type AgentCert } from "../src/agentcert";
import { verifyTarget } from "../src/agentverify";
import { verifyDeal } from "../src/deal";
import { canonical, sha } from "../src/keys";
import { applyDisclosures, hideFields, present, type Presentation } from "../src/disclose";
import { acceptDeal, offerDeal } from "./helpers/deals";

let dirs: string[] = [];
beforeEach(() => {
  process.env.STET_TODAY = "2026-12-01";
  delete process.env.STET_MANDATE;
});
afterEach(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
  dirs = [];
});

function agent(id: string, domain: string, limit: string, hide: string[] = []) {
  const dir = mkdtempSync(join(tmpdir(), "stet-sd-"));
  dirs.push(dir);
  const mandate = join(dir, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: id, actions: ["place_order", "issue_refund"], limits: [{ action: "place_order", max_per_action: limit, currency: "USD" }, { action: "issue_refund", max_per_action: "50.00", currency: "USD" }], signed_by: `person:ops@${domain}` }));
  const req = buildRequest(dir, { id, operator: `${domain} Inc.`, domain, mandateFile: mandate, responsible: `person:jane@${domain}`, purpose: "orders parts" });
  let disclosures: string[] = [];
  const cert = selfDeclare(dir, req, { hide, onDisclosures: (d) => (disclosures = d) });
  const file = (name: string, v: unknown) => {
    const f = join(dir, name);
    writeFileSync(f, JSON.stringify(v));
    return f;
  };
  return { dir, req, cert, disclosures, file };
}

const HIDE = ["mandate.summary.limits.place_order", "operator.responsible_person", "agent.purpose"];

test("hidden fields leave the certificate; the signature covers the digests; the report says how many are hidden", async () => {
  const a = agent("agent:acme.example/buyer", "acme.example", "500.00", HIDE);
  expect(a.disclosures).toHaveLength(3);
  expect((a.cert as unknown as { _sd: string[] })._sd).toHaveLength(3);
  expect(a.cert.operator.responsible_person).toBeUndefined();
  expect(a.cert.agent.purpose).toBeUndefined();
  expect(a.cert.mandate.summary!.limits!.map((l) => l.action)).toEqual(["issue_refund"]);
  expect(JSON.stringify(a.cert)).not.toContain("jane@");
  expect(certShapeProblems(a.cert)).toEqual([]);
  const r = (await verifyTarget(a.file("cert.json", a.cert), { offline: true })).results[0]!;
  expect(r.status).toBe("self_declared");
  expect(r.disclosed).toEqual({ revealed: [], hidden: 3 });
  expect(r.warnings.join(" ")).toContain("3 fields are hidden");
});

test("a presentation reveals only the chosen fields", async () => {
  const a = agent("agent:acme.example/buyer", "acme.example", "500.00", HIDE);
  const p = present(a.cert, a.disclosures, ["mandate.summary.limits.place_order"]);
  expect(p.disclosures).toHaveLength(1);
  expect(JSON.stringify(p)).not.toContain("jane@");
  const r = (await verifyTarget(a.file("p.json", p), { offline: true })).results[0]!;
  expect(r.status).toBe("self_declared");
  expect(r.mandate?.limits?.find((l) => l.action === "place_order")?.max_per_action).toBe("500.00");
  expect(r.disclosed).toEqual({ revealed: ["mandate.summary.limits.place_order"], hidden: 2 });
  expect(() => present(a.cert, a.disclosures, ["operator.legal_name"])).toThrow(/no disclosure/);
});

test("a changed value or a disclosure from another certificate is caught", async () => {
  const a = agent("agent:acme.example/buyer", "acme.example", "500.00", HIDE);
  const b = agent("agent:acme.example/other", "acme.example", "900.00", HIDE);
  const d = a.disclosures.find((x) => Buffer.from(x, "base64url").toString().includes("place_order"))!;
  const [salt, path, value] = JSON.parse(Buffer.from(d, "base64url").toString());
  const forged = Buffer.from(JSON.stringify([salt, path, { ...value, max_per_action: "99999.00" }])).toString("base64url");
  const bad: Presentation = { v: 1, type: "stet-agent-presentation", certificate: a.cert, disclosures: [forged] };
  const r = (await verifyTarget(a.file("bad.json", bad), { offline: true })).results[0]!;
  expect(r.reasons).toContain("bad_disclosure");
  expect(r.status).toBe("invalid");
  expect(applyDisclosures(a.cert, [b.disclosures[0]!]).problems[0]).toMatch(/not in the certificate's _sd/);
  expect(applyDisclosures(a.cert, [d, d]).problems[0]).toMatch(/twice/);
});

test("accountability fields can never be hidden", () => {
  for (const p of ["serial", "operator.legal_name", "operator.domain", "agent.receipt_key", "mandate.sha256", "expires"]) {
    expect(() => hideFields({ serial: "x", operator: { legal_name: "a", domain: "b" }, agent: { receipt_key: "k" }, mandate: { sha256: "s" }, expires: "e" }, [p])).toThrow(/cannot be hidden/);
  }
  expect(() => hideFields({ mandate: { summary: { actions: [], limits: [] } } }, ["mandate.summary.limits.place_order"])).toThrow(/no limit for place_order/);
});

test("a deal with a hidden limit: without the limit only a warning, with a presentation the limit is enforced", () => {
  const buyer = agent("agent:acme.example/buyer", "acme.example", "500.00", ["mandate.summary.limits.place_order"]);
  const seller = agent("agent:supplier.example/sales", "supplier.example", "10000.00");
  const deal = acceptDeal(seller.dir, seller.cert, offerDeal(buyer.dir, buyer.cert, { action: "place_order", amount: "600.00", currency: "USD" }));
  const hidden = verifyDeal(deal, { certs: [buyer.cert, seller.cert] });
  expect(hidden.reasons).toEqual(["limit_hidden"]);
  const shown = verifyDeal(deal, { certs: [present(buyer.cert, buyer.disclosures, ["mandate.summary.limits.place_order"]), seller.cert] });
  expect(shown.reasons).toEqual(["over_mandate"]);
});

test("hidden actions must be presented for a deal", () => {
  const buyer = agent("agent:acme.example/buyer", "acme.example", "500.00", ["mandate.summary.actions"]);
  const seller = agent("agent:supplier.example/sales", "supplier.example", "10000.00");
  const deal = acceptDeal(seller.dir, seller.cert, offerDeal(buyer.dir, buyer.cert, { action: "place_order", amount: "10.00", currency: "USD" }));
  expect(verifyDeal(deal, { certs: [buyer.cert, seller.cert] }).reasons).toEqual(["action_not_in_mandate"]);
  expect(verifyDeal(deal, { certs: [present(buyer.cert, buyer.disclosures, ["mandate.summary.actions"]), seller.cert] }).status).toBe("valid");
  const _c: AgentCert = buyer.cert;
  expect(_c.serial).toMatch(/^self_/);
});

test("review F2/F3: a bad disclosure fails the deal; a disclosure with non-base64url characters is refused", () => {
  const buyer = agent("agent:acme.example/buyer", "acme.example", "500.00", ["mandate.summary.limits.place_order"]);
  const seller = agent("agent:supplier.example/sales", "supplier.example", "10000.00");
  const deal = acceptDeal(seller.dir, seller.cert, offerDeal(buyer.dir, buyer.cert, { action: "place_order", amount: "10.00", currency: "USD" }));
  const d = buyer.disclosures[0]!;
  // Same low bytes, different characters: the old ascii digest matched this.
  const twisted = String.fromCharCode(d.charCodeAt(0) + 256) + d.slice(1);
  const p: Presentation = { v: 1, type: "stet-agent-presentation", certificate: buyer.cert, disclosures: [twisted] };
  expect(verifyDeal(deal, { certs: [p, seller.cert] }).reasons).toContain("bad_disclosure");
  expect(applyDisclosures(buyer.cert, [twisted]).problems[0]).toMatch(/base64url/);
  expect(verifyDeal(deal, { certs: [present(buyer.cert, buyer.disclosures, ["mandate.summary.limits.place_order"]), seller.cert] }).status).toBe("valid");
});

test("the serial of a self-declared certificate is random, and a certificate with an older serial still verifies", async () => {
  const a = agent("agent:acme.example/buyer", "acme.example", "500.00", HIDE);
  const { sig: _s, ...body } = a.req;
  const old = `self_${sha(canonical(body)).slice(0, 16)}`;
  const serials = [1, 2, 3].map(() => selfDeclare(a.dir, a.req, { hide: HIDE, onDisclosures: () => {} }).serial);
  expect(new Set([a.cert.serial, ...serials, old]).size).toBe(5);
  for (const s of serials) expect(s).toMatch(/^self_[0-9a-f]{16}$/);
  const before = selfDeclare(a.dir, a.req, { hide: HIDE, onDisclosures: () => {}, serial: old });
  expect((await verifyTarget(a.file("old.json", before), { offline: true })).results[0]!.status).toBe("self_declared");
});

test("the owner learns which certificate has a serial from the request", () => {
  const a = agent("agent:acme.example/buyer", "acme.example", "500.00", HIDE);
  const { sig: _s, ...body } = a.req;
  const old = `self_${sha(canonical(body)).slice(0, 16)}`;
  const before = selfDeclare(a.dir, a.req, { hide: HIDE, onDisclosures: () => {}, serial: old });
  expect(serialOfRequest(before, a.req)).toBe("yes");
  expect(serialOfRequest(a.cert, a.req)).toBe("no");
  expect(serialOfRequest(before, { ...a.req, created: "2027-01-01T00:00:00Z" })).toBe("unknown"); // the request was made again
  expect(serialOfRequest(before, undefined)).toBe("unknown");
  expect(serialOfRequest(selfDeclare(a.dir, a.req, { serial: old }), a.req)).toBe("no"); // it hides nothing
});

test("a hidden field that another hash in the certificate can confirm gives a warning", () => {
  const doc = (more: object) => Buffer.from(JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.example/x", actions: ["a"], ...more }));
  const cert = (hidden: Partial<{ build: object; signed_by: string }>) => ({ agent: { build: hidden.build }, mandate: { signed_by: hidden.signed_by } }) as never;
  const limit = ["mandate.summary.limits.place_order"];
  expect(guessWarnings(limit, cert({}), doc({})).join()).toContain("mandate");
  expect(guessWarnings(limit, cert({}), doc({ comment: "only for orders" })).join()).toContain("mandate");
  expect(guessWarnings(limit, cert({}), doc({ comment: "7f3c9a1e5b2d4f6081a2b3c4d5e6f708" }))).toEqual([]);
  expect(guessWarnings(["agent.runtime"], cert({ build: {} }), doc({})).join()).toContain("build");
  expect(guessWarnings(["agent.runtime"], cert({}), doc({}))).toEqual([]);
  expect(guessWarnings(["operator.responsible_person"], cert({ signed_by: "person:jane@acme.example" }), doc({})).join()).toContain("signed_by");
  expect(guessWarnings(["operator.contact"], cert({ signed_by: "person:jane@acme.example" }), doc({}))).toEqual([]);
});
