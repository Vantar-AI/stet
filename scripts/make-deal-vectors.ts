// Writes test/vectors/deal (DEALS.md, v2 since 0.24). Every key comes from a public text and every time and id is fixed,
// so each run gives the same bytes: these keys are for tests only, anybody can make them. `--out <dir>` writes elsewhere.
// manifest.json says for each deal which certificates and cancel records go with it, and what must come out.
import { createPrivateKey, createPublicKey } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certSha, selfDeclare, type AgentCert, type AgentRequest } from "../src/agentcert";
import { makeApproval, type Approval } from "../src/approval";
import { DEAL_TOOLS, dealBody, dealSha, draftOf, signedBody, type Deal, type DealCancel, type DealParty } from "../src/deal";
import { canonical, keyFingerprint, publicPemOf, sealWith, sha, signWith } from "../src/keys";

const at = process.argv.indexOf("--out");
const out = at > 0 ? process.argv[at + 1]! : join(import.meta.dir, "..", "test", "vectors", "deal");
const tmp = mkdtempSync(join(tmpdir(), "stet-deal-vec-"));
process.env.STET_STATE_DIR = join(tmp, "stet-state"); // pins of the test folders, not the user's
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
const save = (name: string, v: unknown) => writeFileSync(join(out, name), JSON.stringify(v, null, 2) + "\n");

const testKey = (name: string) => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(sha(`stet deal test vector: ${name}`), "hex")]), format: "der", type: "pkcs8" });
const person = testKey("person");
const BOSS = "person:jane@buyer.example";

/** A real serial is random. Here it must be the same in each run. */
const fixedSerial = ({ sig: _s, ...body }: AgentRequest) => `self_${sha(canonical(body)).slice(0, 16)}`;

function agent(n: string, mandate: object, days?: number) {
  const [root, key, domain] = [join(tmp, n), testKey(n), `${n}.example`];
  mkdirSync(join(root, ".stet", "keys"), { recursive: true, mode: 0o700 });
  writeFileSync(join(root, ".stet", "keys", "private.pem"), key.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  writeFileSync(join(root, ".stet", "keys", "public.pem"), createPublicKey(key).export({ type: "spki", format: "pem" }));
  const id = `agent:${domain}/bot`;
  const mandateFile = join(root, "mandate.json");
  writeFileSync(mandateFile, JSON.stringify({ v: 1, type: "stet-mandate", agent: id, actions: ["place_order"], limits: [{ action: "place_order", max_per_action: "1000.00", max_per_day: "2000.00", currency: "USD" }], ...mandate, signed_by: `person:jane@${domain}` }));
  const req = buildRequest(root, { id, operator: `${n} (test)`, domain, mandateFile }, "2026-12-01T08:00:00.000Z");
  return { key, id, cert: selfDeclare(root, req, { serial: fixedSerial(req), issued: "2026-12-01T08:00:00.000Z", ...(days ? { days } : {}) }) };
}
type Agent = ReturnType<typeof agent>;
const buyer = agent("buyer", { human_approval_over: "250.00 USD", approvers: [{ id: BOSS, key: publicPemOf(person) }] });
const seller = agent("seller", {});
const other = agent("other", {});
const short = agent("short", {}, 4); // its certificate is good until 2026-12-05
for (const [n, a] of Object.entries({ buyer, seller, other, short })) save(`${n}.cert.json`, a.cert);

const party = (a: Agent, role: string, ts: string, approval?: Approval): DealParty => ({ role, agent: a.id, cert: a.cert.serial, cert_sha256: certSha(a.cert), mandate_sha256: a.cert.mandate.sha256, ts, ...(approval ? { approval } : {}), sig: "" });
/** `deal` with one more party, signed. */
const add = (deal: Deal, by: Agent, p: DealParty): Deal => {
  const parties = [...deal.parties, p];
  parties[parties.length - 1] = { ...p, sig: signWith(by.key, signedBody({ ...deal, parties }, parties.length - 1)) };
  return { ...deal, parties };
};
const approve = (draft: object, nonce: string, tool: string = DEAL_TOOLS[0]): Approval => {
  const { sig: _s, ...a } = makeApproval(person, { agent: buyer.id, action: "place_order", amount: "480.00", currency: "USD", argsSha256: sha(canonical(draft)), by: BOSS, tool, executorKeySha256: keyFingerprint(buyer.cert.agent.receipt_key), ttl: "15m" }, new Date("2026-12-05T10:00:00.000Z"));
  return sealWith(person, { ...a, nonce }) as Approval;
};
const [T1, T2] = ["2026-12-05T10:05:00.000Z", "2026-12-05T11:00:00.000Z"];
const terms = { action: "place_order", amount: "480.00", currency: "USD", items: [{ ref: "sku-118", qty: 40, unit: "12.00" }], payment: { provider: "invoice", ref: "INV-118" }, cancel: { mode: "mutual" as const } };
const empty: Deal = { v: 2, type: "stet-deal", id: "deal_20261205_a1b2c3d4e5f6", terms, to: { agent: seller.id, cert_sha256: certSha(seller.cert) }, parties: [] };
const draftFor = (d: Deal, role: string) => draftOf(d, 0, { role, agent: buyer.id, cert_sha256: certSha(buyer.cert) });

const draft = draftFor(empty, "buyer");
const offer = add(empty, buyer, party(buyer, "buyer", T1, approve(draft, "00".repeat(16))));
const deal = add(offer, seller, party(seller, "seller", T2));
save("draft.json", draft);
save("offer.json", offer);

const record = (a: Agent, x: Pick<DealCancel, "type" | "deal_sha256" | "ts"> & Partial<DealCancel>): DealCancel => sealWith(a.key, { v: 1 as const, agent: a.id, ...x }) as DealCancel;
const cancel = record(buyer, { type: "stet-deal-cancel", deal_sha256: dealSha(deal), reason: "ordered by mistake", ts: "2026-12-06T09:00:00.000Z" });
const accept = record(seller, { type: "stet-deal-accept-cancel", deal_sha256: dealSha(deal), cancel_sha256: sha(canonical(cancel)), ts: "2026-12-06T10:00:00.000Z" });
save("cancel.json", cancel);
save("accept-cancel.json", accept);

const cases: object[] = [];
const put = (file: string, d: Deal, status: string, reasons: string[], note: string, x: { certs?: string[]; records?: string[] } = {}) => {
  save(file, d);
  cases.push({ file, certs: x.certs ?? ["buyer.cert.json", "seller.cert.json"], records: x.records ?? [], status, reasons, note });
};
put("deal.json", deal, "valid", [], "both sides signed; the buyer's mandate asks a person above 250.00 USD, and the approval is in its party");
cases.push({ file: "deal.json", certs: ["buyer.cert.json", "seller.cert.json"], records: ["cancel.json"], status: "disputed", reasons: [], note: "mutual cancel policy, and only one side asked" });
cases.push({ file: "deal.json", certs: ["buyer.cert.json", "seller.cert.json"], records: ["cancel.json", "accept-cancel.json"], status: "cancelled", reasons: [], note: "both sides agreed to the cancel" });
const all = ["buyer.cert.json", "seller.cert.json", "other.cert.json"];
put("wrong-party.json", add(offer, other, party(other, "seller", T2)), "invalid", ["wrong_party"], "another agent signed the offer that is for the seller", { certs: all });
const forOther = add({ ...empty, to: { agent: other.id, cert_sha256: certSha(other.cert) } }, buyer, party(buyer, "buyer", T1, approve(draftFor({ ...empty, to: { agent: other.id, cert_sha256: certSha(other.cert) } }, "buyer"), "01".repeat(16))));
put("to-changed.json", { ...add(forOther, other, party(other, "seller", T2)), to: offer.to }, "invalid", ["wrong_party"], "a deal with another agent, and `to` edited to the seller after both signed", { certs: all });
put("signature-of-another-offer.json", { ...offer, parties: [offer.parties[0]!, { ...deal.parties[1]!, sig: add(add(empty, buyer, party(buyer, "buyer", "2026-12-05T10:06:00.000Z", offer.parties[0]!.approval)), seller, party(seller, "seller", T2)).parties[1]!.sig }] }, "invalid", ["bad_sig"], "the seller signed the same terms in another offer of the same buyer: its signature covers the hash of that offer");
put("terms-changed.json", { ...deal, terms: { ...terms, amount: "490.00" } }, "invalid", ["bad_sig", "approval_missing"], "the amount was edited after both signed");
put("v1-relabelled.json", { ...deal, v: 1 }, "invalid", ["bad_format"], "a v2 deal shown as v1");
put("to-missing.json", (({ to: _t, ...d }) => d)(deal) as Deal, "invalid", ["bad_format"], "a v2 deal without `to`");
put("unsigned-field.json", { ...deal, comment: "paid" } as Deal, "invalid", ["bad_format"], "a field that no signature covers");
put("offer-alone.json", offer, "invalid", ["missing_party"], "only the offer");
put("approval-missing.json", add(add(empty, buyer, party(buyer, "buyer", T1)), seller, party(seller, "seller", T2)), "invalid", ["approval_missing"], "over the buyer's threshold without an approval");
put("approval-for-another-role.json", add(add(empty, buyer, party(buyer, "buyer", T1, approve(draftFor(empty, "seller"), "02".repeat(16)))), seller, party(seller, "seller", T2)), "invalid", ["approval_missing"], "the person approved that this agent sells, not that it buys");
put("approval-for-another-tool.json", add(add(empty, buyer, party(buyer, "buyer", T1, approve(draft, "03".repeat(16), DEAL_TOOLS[1]))), seller, party(seller, "seller", T2)), "invalid", ["approval_missing"], "the approval is for accepting an offer, not for making one");
put("approval-expired.json", add(add(empty, buyer, party(buyer, "buyer", "2026-12-05T10:30:00.000Z", offer.parties[0]!.approval)), seller, party(seller, "seller", T2)), "invalid", ["approval_missing"], "signed after the approval ended");
put("accepted-before-offer.json", add(offer, seller, party(seller, "seller", "2026-12-05T09:00:00.000Z")), "invalid", ["bad_time"], "the acceptance is dated an hour before the offer");
const big: Deal = { ...empty, id: "deal_20261205_0f0e0d0c0b0a", terms: { ...terms, amount: "1000.01" }, to: { agent: other.id, cert_sha256: certSha(other.cert) } };
put("over-limit.json", add(add(big, seller, party(seller, "seller", T1)), other, party(other, "buyer", T2)), "invalid", ["over_mandate"], "over the limit per action of both sides", { certs: ["seller.cert.json", "other.cert.json"] });
const v1: Deal = { v: 1, type: "stet-deal", id: "deal_20261205_111111111111", terms: { ...terms, amount: "100.00" }, parties: [] };
put("v1-deal.json", add(add(v1, buyer, party(buyer, "buyer", T1)), seller, party(seller, "seller", T2)), "valid", [], "the v1 format stays as it is; `counterparty` is in not_checked");

const late = (d: Deal) => add(add({ ...d, id: "deal_20261205_222222222222" }, short, party(short, "buyer", T1)), seller, party(seller, "seller", "2026-12-06T09:00:00.000Z"));
const both = ["short.cert.json", "seller.cert.json"];
put("certificate-expired-before-acceptance.json", late(empty), "invalid", ["cert_not_valid_at_deal"], "the buyer's certificate was good on the day of the offer and expired before the seller accepted", { certs: both });
put("v1-certificate-expired-before-acceptance.json", late(v1), "valid", [], "the same in v1: `certificate_dates` is in not_checked", { certs: both });

save("manifest.json", {
  note: "Test keys only: each key is sha256 of a public text (scripts/make-deal-vectors.ts). Certificates are self-declared, so no issuer is needed.",
  hashes: { draft_sha256: sha(canonical(draft)), deal_sha256: dealSha(deal), deal_body_sha256: sha(canonical(dealBody(deal))), first_signed_sha256: sha(canonical(signedBody(deal, 0))), second_signed_sha256: sha(canonical(signedBody(deal, 1))), cancel_sha256: sha(canonical(cancel)) },
  cases,
});
rmSync(tmp, { recursive: true, force: true });
console.log(`wrote ${out}`);
