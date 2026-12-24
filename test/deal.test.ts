import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certSha, certShapeProblems, selfDeclare, type AgentCert, type CertCheck } from "../src/agentcert";
import { hideFields, present } from "../src/disclose";
import { acceptCancel, cancelDeal, compareDecimal, dealBundle, dealSha, termsProblems, verifyDeal, type Deal, type DealTerms } from "../src/deal";
import { sealWith } from "../src/keys";
import { folderPrivateKey, readReceipts, verifyReceipts } from "../src/receipts";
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

/** An agent folder with its own key and a self-declared certificate whose mandate allows place_order / sell up to a limit. */
function agent(id: string, domain: string, actions: string[], limit: string) {
  const dir = mkdtempSync(join(tmpdir(), "stet-deal-"));
  dirs.push(dir);
  const mandate = join(dir, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: id, actions, limits: actions.map((a) => ({ action: a, max_per_action: limit, currency: "USD" })), signed_by: `person:ops@${domain}` }));
  const req = buildRequest(dir, { id, operator: `${domain} Inc.`, domain, mandateFile: mandate });
  return { dir, cert: selfDeclare(dir, req) };
}

const TERMS: DealTerms = { action: "place_order", amount: "480.00", currency: "USD", items: [{ ref: "sku-118", qty: 40, unit: "12.00" }], payment: { provider: "stripe", ref: "pi_test_118" } };

function pair(terms: DealTerms = TERMS) {
  const buyer = agent("agent:acme.example/buyer", "acme.example", ["place_order"], "500.00");
  const seller = agent("agent:supplier.example/sales", "supplier.example", ["place_order"], "10000.00");
  const offer = offerDeal(buyer.dir, buyer.cert, terms);
  const deal = acceptDeal(seller.dir, seller.cert, offer);
  return { buyer, seller, deal, certs: [buyer.cert, seller.cert] as AgentCert[] };
}

const ok = (serial: string): CertCheck => ({ valid: true, status: "certified", label: "x", serial, reasons: [], details: [], warnings: [] });

test("decimals compare exactly; terms are checked", () => {
  expect(compareDecimal("480.00", "500")).toBe(-1);
  expect(compareDecimal("500.001", "500.00")).toBe(1);
  expect(compareDecimal("0.1", "0.10")).toBe(0);
  expect(termsProblems({ action: "Place Order", amount: "1e3", currency: "usd" })).toHaveLength(3);
  expect(termsProblems({ ...TERMS, cancel: { mode: "window", hours: 0 } })[0]).toMatch(/hours/);
  expect(termsProblems(TERMS)).toEqual([]);
});

test("two agents sign the same terms; the deal verifies and sits in both receipt chains", () => {
  const { buyer, seller, deal, certs } = pair();
  expect(deal.parties.map((p) => p.role)).toEqual(["buyer", "seller"]);
  expect(deal.terms.cancel).toEqual({ mode: "mutual" });
  const v = verifyDeal(deal, { certs });
  expect(v.status).toBe("valid");
  expect(v.reasons).toEqual([]);
  expect(v.warnings.some((w) => w.includes("not checked"))).toBe(true);
  for (const a of [buyer, seller]) {
    const r = readReceipts(a.dir).map((x) => x.receipt).filter((x) => x.kind === "deal");
    expect(r).toHaveLength(1);
    expect(r[0]!.deal_sha256).toBe(dealSha(deal));
    expect(verifyReceipts(a.dir).ok).toBe(true);
  }
  expect(dealBundle(deal, [...certs]).certificates).toHaveLength(2);
});

test("a changed amount, a missing party, a wrong certificate or a foreign key fail", () => {
  const { deal, certs, buyer } = pair();
  const tampered: Deal = { ...deal, terms: { ...deal.terms, amount: "48.00" } };
  expect(verifyDeal(tampered, { certs }).reasons).toContain("bad_sig");
  expect(verifyDeal({ ...deal, parties: deal.parties.slice(0, 1) }, { certs }).reasons).toEqual(["missing_party"]);
  expect(verifyDeal(deal, { certs: [certs[0]!] }).reasons).toContain("cert_mismatch");
  // A folder whose key is not the certificate's receipt_key cannot sign for it.
  const other = agent("agent:evil.example/x", "evil.example", ["place_order"], "500.00");
  expect(() => offerDeal(other.dir, buyer.cert, TERMS)).toThrow(/receipt_key/);
  expect(() => acceptDeal(buyer.dir, buyer.cert, offerDeal(buyer.dir, buyer.cert, TERMS))).toThrow(/own offer/);
});

test("both signed, but over one agent's limit or outside its actions: invalid", () => {
  const over = pair({ ...TERMS, amount: "600.00" });
  const v = verifyDeal(over.deal, { certs: over.certs });
  expect(v.status).toBe("invalid");
  expect(v.reasons).toEqual(["over_mandate"]);
  expect(v.details[0]).toContain("agent:acme.example/buyer");
  const wrong = pair({ ...TERMS, action: "issue_refund" });
  expect(verifyDeal(wrong.deal, { certs: wrong.certs }).reasons).toContain("action_not_in_mandate");
  const eur = pair({ ...TERMS, currency: "EUR" });
  expect(verifyDeal(eur.deal, { certs: eur.certs }).reasons).toContain("currency_mismatch");
});

test("a certificate revoked after the deal: the deal stands with a warning; revoked before: invalid", () => {
  const { deal, certs } = pair();
  const [b, s] = certs;
  const revokedAt = (at: string, reason = "operator_request"): CertCheck => ({ ...ok(b!.serial), valid: false, status: "invalid", label: null, reasons: ["revoked"], details: [`revoked: ${reason} at ${at}`] });
  const after = verifyDeal(deal, { certs, certChecks: { [certSha(b!)]: revokedAt("2099-01-01T00:00:00Z"), [certSha(s!)]: ok(s!.serial) } });
  expect(after.status).toBe("valid");
  expect(after.warnings.join(" ")).toContain("after the deal");
  // Since 0.24: not when the key was reported stolen, and not for a reason that this version does not know.
  for (const reason of ["key_compromise", "something_new"]) expect(verifyDeal(deal, { certs, certChecks: { [certSha(b!)]: revokedAt("2099-01-01T00:00:00Z", reason) } }).status).toBe("disputed");
  const before = verifyDeal(deal, { certs, certChecks: { [certSha(b!)]: revokedAt("2020-01-01T00:00:00Z"), [certSha(s!)]: ok(s!.serial) } });
  expect(before.reasons).toEqual(["cert_not_valid_at_deal"]);
  const expired = verifyDeal(deal, { certs, certChecks: { [certSha(b!)]: { ...revokedAt("x"), reasons: ["expired"], details: [] }, [certSha(s!)]: ok(s!.serial) } });
  expect(expired.reasons).toEqual(["cert_not_valid_at_deal"]);
});

test("mutual cancel: one side alone = disputed, both = cancelled; the deal itself never changes", () => {
  const { buyer, seller, deal, certs } = pair();
  const c = cancelDeal(buyer.dir, buyer.cert, deal, "ordered by mistake");
  const one = verifyDeal(deal, { certs, records: [c] });
  expect(one.status).toBe("disputed");
  expect(one.cancel).toMatchObject({ by: "agent:acme.example/buyer", reason: "ordered by mistake" });
  expect(() => acceptCancel(buyer.dir, buyer.cert, deal, c)).toThrow(/other party/);
  const a = acceptCancel(seller.dir, seller.cert, deal, c);
  const both = verifyDeal(deal, { certs, records: [c, a] });
  expect(both.status).toBe("cancelled");
  expect(both.cancel?.accepted_by).toBe("agent:supplier.example/sales");
  expect(readReceipts(buyer.dir).filter((x) => x.receipt.tool === "deal_cancel")).toHaveLength(1);
  expect(readReceipts(seller.dir).filter((x) => x.receipt.tool === "deal_accept_cancel")).toHaveLength(1);
});

test("window cancel: inside the window one side is enough, after it the deal is disputed", () => {
  const { buyer, deal, certs } = pair({ ...TERMS, cancel: { mode: "window", hours: 24 } });
  const c = cancelDeal(buyer.dir, buyer.cert, deal, "changed plans");
  expect(verifyDeal(deal, { certs, records: [c] })).toMatchObject({ status: "cancelled", cancel: { within_window: true } });
  // A cancel 2 days later, re-signed so the signature is valid: outside the window.
  const late = cancelDeal(buyer.dir, buyer.cert, deal, "too late");
  const lateTs = new Date(Date.parse(deal.parties[1]!.ts) + 48 * 3_600_000).toISOString();
  const { sig: _old, ...body } = { ...late, ts: lateTs };
  const { signWith } = require("../src/keys") as typeof import("../src/keys");
  const { folderPrivateKey } = require("../src/receipts") as typeof import("../src/receipts");
  const resigned = { ...body, sig: signWith(folderPrivateKey(buyer.dir), body) };
  expect(verifyDeal(deal, { certs, records: [resigned] })).toMatchObject({ status: "disputed", cancel: { within_window: false } });
});

test("cancel records for another deal, or signed by a stranger, are rejected", () => {
  const { buyer, deal, certs } = pair();
  const second = pair();
  const foreign = cancelDeal(second.buyer.dir, second.buyer.cert, second.deal, "x");
  expect(verifyDeal(deal, { certs, records: [foreign] }).reasons).toEqual(["bad_cancel"]);
  const forged = { ...cancelDeal(buyer.dir, buyer.cert, deal, "x"), reason: "edited later" };
  expect(verifyDeal(deal, { certs, records: [forged] }).reasons).toEqual(["bad_cancel"]);
  const stranger = agent("agent:evil.example/x", "evil.example", ["place_order"], "1.00");
  expect(() => cancelDeal(stranger.dir, stranger.cert, deal, "x")).toThrow(/only a party/);
});

test("review F1: an edited copy of a real certificate (higher limit) cannot carry a deal", () => {
  const buyer = agent("agent:acme.example/buyer", "acme.example", ["place_order"], "500.00");
  const seller = agent("agent:supplier.example/sales", "supplier.example", ["place_order"], "10000.00");
  // Same serial and key, limit raised to 99999, not re-signed by anyone.
  const fake = JSON.parse(JSON.stringify(buyer.cert)) as AgentCert;
  fake.mandate.summary!.limits![0]!.max_per_action = "99999.00";
  const deal = acceptDeal(seller.dir, seller.cert, offerDeal(buyer.dir, fake, { ...TERMS, amount: "600.00" }));
  const v = verifyDeal(deal, { certs: [fake, seller.cert] });
  expect(v.status).toBe("invalid");
  expect(v.reasons).toContain("cert_not_valid_at_deal");
  expect(v.details.join(" ")).toContain("bad_signature");
});

test("review F4: party role and time are signed; editing them breaks the signature", () => {
  const { deal, certs } = pair();
  const backdated: Deal = { ...deal, parties: [{ ...deal.parties[0]!, ts: "2026-01-01T00:00:00.000Z" }, deal.parties[1]!] };
  expect(verifyDeal(backdated, { certs }).reasons).toContain("bad_sig");
  const swapped: Deal = { ...deal, parties: [{ ...deal.parties[0]!, role: "seller" }, { ...deal.parties[1]!, role: "buyer" }] };
  expect(verifyDeal(swapped, { certs }).reasons).toContain("bad_sig");
});

test("review F5: broken input gives bad_format, never a crash", () => {
  const { deal, certs } = pair();
  const bad = [
    { ...deal, parties: [null, null] },
    { ...deal, terms: { ...deal.terms, cancel: null } },
    { ...deal, parties: [{ ...deal.parties[0]!, cert_sha256: undefined }, deal.parties[1]] },
  ] as unknown as Deal[];
  for (const d of bad) expect(verifyDeal(d, { certs }).reasons).toContain("bad_format");
  expect(verifyDeal(deal, { certs, records: [null as never] }).reasons).toEqual(["bad_format"]);
});

test("review F6: a limit that is not a plain decimal is bad_format; compareDecimal refuses junk", () => {
  for (const junk of ["0x1F4", " 500", "1.2.3", "5e2", "abc", ""]) expect(() => compareDecimal("1", junk)).toThrow(/decimal/);
  expect(compareDecimal("0500", "500")).toBe(0);
  // Since 0.24 the strict mandate parser refuses such a limit when the request is built (stet agent init) ...
  expect(() => agent("agent:acme.example/buyer", "acme.example", ["place_order"], "0x1F4")).toThrow(/limits\[0\]\.max_per_action must be a decimal string/);
  // ... and a certificate from other software that carries one is still bad_format for a deal.
  const buyer = agent("agent:acme.example/buyer", "acme.example", ["place_order"], "500.00");
  const seller = agent("agent:supplier.example/sales", "supplier.example", ["place_order"], "10000.00");
  const { sig: _sig, ...body } = structuredClone(buyer.cert);
  body.mandate.summary!.limits![0]!.max_per_action = "0x1F4";
  const junk = sealWith(folderPrivateKey(buyer.dir), body) as AgentCert; // signed with the agent's own key, like selfDeclare
  const deal = acceptDeal(seller.dir, seller.cert, offerDeal(buyer.dir, junk, TERMS));
  expect(verifyDeal(deal, { certs: [junk, seller.cert] }).reasons).toContain("bad_format");
});

test("PR 88 review: the deal's own limit check refuses a junk limit that the certificate shape check cannot see (a hidden limit, shown in a presentation)", () => {
  const buyer = agent("agent:acme.example/buyer", "acme.example", ["place_order"], "500.00");
  const seller = agent("agent:supplier.example/sales", "supplier.example", ["place_order"], "10000.00");
  const make = (limit: string) => {
    const { sig: _sig, ...body } = structuredClone(buyer.cert);
    body.mandate.summary!.limits![0]!.max_per_action = limit;
    const h = hideFields(body as never, ["mandate.summary.limits.place_order"]);
    const cert = sealWith(folderPrivateKey(buyer.dir), h.body) as unknown as AgentCert;
    return { cert, shown: present(cert, h.disclosures, ["mandate.summary.limits.place_order"]) };
  };
  const junk = make("0x1F4");
  expect(certShapeProblems(junk.cert)).toEqual([]); // the limit is a digest in the certificate: only deal.ts can check it
  const deal = acceptDeal(seller.dir, seller.cert, offerDeal(buyer.dir, junk.cert, TERMS));
  const r = verifyDeal(deal, { certs: [junk.shown, seller.cert] });
  expect(r.reasons).toEqual(["bad_format"]);
  expect(r.details.join("; ")).toContain('its limit for place_order is not a decimal amount ("0x1F4")');
  // The same path with a good limit: under it the deal is fine, over it over_mandate.
  const low = make("100.00");
  const deal2 = acceptDeal(seller.dir, seller.cert, offerDeal(buyer.dir, low.cert, TERMS));
  expect(verifyDeal(deal2, { certs: [low.shown, seller.cert] }).reasons).toEqual(["over_mandate"]);
  const fine = make("500.00");
  const deal3 = acceptDeal(seller.dir, seller.cert, offerDeal(buyer.dir, fine.cert, TERMS));
  expect(verifyDeal(deal3, { certs: [fine.shown, seller.cert] }).reasons).toEqual([]);
});

test("review F7: both parties sign a cancel = cancelled", () => {
  const { buyer, seller, deal, certs } = pair();
  const a = cancelDeal(buyer.dir, buyer.cert, deal, "mistake");
  const b = cancelDeal(seller.dir, seller.cert, deal, "agreed");
  expect(verifyDeal(deal, { certs, records: [a, b] }).status).toBe("cancelled");
});
