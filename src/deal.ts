// Signed deals between two agents (DEALS.md). Both agents sign the same terms with their receipt
// keys. A deal is never deleted or revoked: a party that wants out signs a cancel record. Stet does
// not move money; the deal, its cancel records and both certificates are the evidence.
import { randomBytes } from "node:crypto";
import { decide, summaryAsMandate, type MandateDoc } from "./act";
import { certShapeProblems, verifyCert, type AgentCert, type CertCheck, type MandateSummary } from "./agentcert";
import type { AgentVerifyOptions } from "./agentverify";
import { approvalProblems, type Approval } from "./approval";
import { AMOUNT_RE } from "./bounds";
import type { DealPass } from "./dealgate";
import { applyDisclosures, isPresentation, unwrapCertificate, type Presentation } from "./disclose";
import { KEY_STILL_GOOD, type IssuerDoc } from "./issuer";
import { trustRoots } from "./trust";
import { canonical, keyFingerprint, samePublicKey, sha, signWith, verifyWith } from "./keys";
import { folderPrivateKey, publicKeyPem, writeReceipt } from "./receipts";

export type CancelPolicy = { mode: "mutual" } | { mode: "window"; hours: number };

export interface DealTerms {
  action: string; // the mandate action, e.g. place_order
  amount: string; // decimal string, e.g. "480.00"
  currency: string;
  items?: { ref: string; qty?: number; unit?: string }[];
  facts?: { origin?: string; file: string; sha256: string }[]; // the facts the price came from
  payment?: { provider: string; ref: string }; // e.g. stripe / pi_…, or invoice / INV-118
  cancel?: CancelPolicy; // default { mode: "mutual" }
  note?: string;
}

export interface DealParty {
  role: string; // buyer, seller, …
  agent: string;
  cert: string; // certificate serial (self_… for a self-declared certificate)
  cert_sha256: string;
  mandate_sha256: string;
  ts: string; // when this party signed (claimed by the party)
  approval?: Approval; // v2 only: the person's signed yes, when the party's mandate asks for one
  sig: string; // Ed25519 over canonical signedBody: the deal body plus this party's own fields (DEALS.md)
}

/** v2 (since 0.24): who the offer is for. The name alone is not enough: anyone can self-declare a certificate with it. */
export interface DealTo {
  agent: string;
  cert_sha256: string;
}

export interface Deal {
  v: 1 | 2;
  type: "stet-deal";
  id: string;
  terms: DealTerms;
  to?: DealTo; // v2 only, and there always
  parties: DealParty[];
}

export interface DealCancel {
  v: 1;
  type: "stet-deal-cancel" | "stet-deal-accept-cancel";
  deal_sha256: string;
  agent: string;
  reason?: string;
  cancel_sha256?: string; // accept-cancel: the cancel record it answers
  ts: string;
  sig: string;
}

export type DealStatus = "valid" | "cancelled" | "disputed" | "invalid";
export type DealReason =
  | "bad_format"
  | "bad_sig"
  | "missing_party"
  | "cert_mismatch"
  | "mandate_mismatch"
  | "action_not_in_mandate"
  | "over_mandate"
  | "currency_mismatch"
  | "cert_not_valid_at_deal"
  | "issuer_not_given"
  | "bad_cancel"
  | "wrong_party"
  | "bad_disclosure"
  | "limit_hidden"
  | "approval_missing"
  | "bad_time";

/** What a deal file cannot show, or what nobody gave to the check (DEALS.md, Not checked). */
export type NotChecked = "counterparty" | "certificate_status" | "approval" | "no_limit" | "counterparties_text" | "arg_rules" | "cancel_time" | "deal_time" | "certificate_dates" | "unsigned_field" | "offer" | "own_certificate_status" | "mandate_end" | "limit_hidden" | "daily_sum";
export type OpenPoint = { code: NotChecked; detail: string };

/** Always true, so no point of the list: no flag and no file changes it. */
export const NEVER_SHOWN = "A deal file cannot show a daily total, the real time, or a cancel that nobody gave you.";

export interface DealCheck {
  status: DealStatus;
  deal_sha256: string;
  reasons: DealReason[];
  details: string[];
  warnings: string[];
  /** Since 0.24: what this check could not see, as codes and words. Each point is also in `warnings`. */
  not_checked: OpenPoint[];
  /** Since 0.24: what the deal is about, so nobody relies on "valid" for another one. */
  terms?: Pick<DealTerms, "action" | "amount" | "currency" | "payment">;
  parties: { role: string; agent: string; cert: string; level?: string; operator?: string }[];
  cancel?: { by: string; ts: string; reason?: string; accepted_by?: string; within_window?: boolean };
}

/** The id offerDeal makes. The other party chooses the id of an offer and it names files here (stet deal), so nothing else is accepted. */
const DEAL_ID_RE = /^deal_\d{8}_[0-9a-f]{12}$/;
export function checkDealId(id: unknown): void {
  if (typeof id !== "string" || !DEAL_ID_RE.test(id)) throw new Error("bad deal id: it must look like deal_20261205_a1b2c3d4e5f6");
}

/** Said with each v1 offer: a new one should name the other side. */
export const V1_OFFER = "this offer (v1) does not name who it is for, so any agent can accept it";

const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
export const isUtcTime = (v: unknown): v is string => typeof v === "string" && ISO_UTC.test(v) && !Number.isNaN(Date.parse(v));
/** So much may the clocks of two machines differ. */
export const SKEW_MS = 5 * 60_000;

const nowIso = () => new Date().toISOString();

/** What both parties agree to; since v2 with the party that the offer is for. */
export const dealBody = (d: Omit<Deal, "parties">) => ({ v: d.v, type: d.type, id: d.id, terms: d.terms, ...(d.v === 2 ? { to: d.to } : {}) });

const fieldsOf = (p: Omit<DealParty, "sig">) => ({ role: p.role, agent: p.agent, cert: p.cert, cert_sha256: p.cert_sha256, mandate_sha256: p.mandate_sha256, ts: p.ts, ...(p.approval !== undefined ? { approval: p.approval } : {}) });

/**
 * The hash that names a deal: in receipts, in cancel records, for a bundle. v1: the terms only, so two offers of the
 * same terms and id share it. v2: exactly what the first party signed, with the certificates of both sides and the time
 * of the offer, so a record of one offer says nothing about another one.
 */
export const dealSha = (d: Deal): string => sha(canonical(d.v === 2 ? { ...dealBody(d), party: fieldsOf(d.parties[0]!) } : dealBody(d)));

/** What party `i` signs: the deal body and its own fields, and in v2 the second party also the hash of the offer. */
export const signedBody = (d: Deal, i: number): object => ({ ...dealBody(d), ...(d.v === 2 && i > 0 ? { deal_sha256: dealSha(d) } : {}), party: fieldsOf(d.parties[i]!) });

/**
 * What a person approves, and what the act receipt of a signature hashes (args_sha256): all that party `i` is about to
 * sign except the time and the approval itself. With its role, so a yes to a sale is no yes to a purchase.
 */
export const draftOf = (d: Omit<Deal, "parties"> & { parties: DealParty[] }, i: number, me: Pick<DealParty, "role" | "agent" | "cert_sha256">) => ({
  v: 1,
  type: "stet-deal-draft",
  deal: dealBody(d),
  ...(i > 0 ? { first_party: fieldsOf(d.parties[0]!) } : {}),
  party: { role: me.role, agent: me.agent, cert_sha256: me.cert_sha256 },
});

/** The terms as the arguments of a call, for the mandate's arg_rules: the default cancel policy is not a choice. */
export function dealArgs(t: DealTerms): { args: Record<string, unknown>; allowedArgs: string[] } {
  const { cancel, ...rest } = t;
  return { args: { ...rest, ...(cancel && cancel.mode !== "mutual" ? { cancel } : {}) }, allowedArgs: ["action", "amount", "currency"] };
}

/** The tool names in the act receipts of deals, and in the approvals for them. */
export const DEAL_TOOLS = ["stet_deal_offer", "stet_deal_accept"] as const;

/** Compare two non-negative decimal strings exactly (no floating point). */
export function compareDecimal(a: string, b: string): number {
  if (!AMOUNT_RE.test(a) || !AMOUNT_RE.test(b)) throw new Error(`not a decimal amount: ${AMOUNT_RE.test(a) ? b : a}`);
  const [ai, af = ""] = a.split(".");
  const [bi, bf = ""] = b.split(".");
  const n = Math.max(af.length, bf.length);
  const x = BigInt((ai ?? "0") + af.padEnd(n, "0"));
  const y = BigInt((bi ?? "0") + bf.padEnd(n, "0"));
  return x === y ? 0 : x < y ? -1 : 1;
}

export function termsProblems(t: unknown): string[] {
  const p: string[] = [];
  if (!t || typeof t !== "object") return ["terms must be an object"];
  const x = t as DealTerms;
  if (typeof x.action !== "string" || !/^[a-z][a-z0-9_]{0,63}$/.test(x.action)) p.push("terms.action must be a mandate action like place_order");
  if (typeof x.amount !== "string" || !AMOUNT_RE.test(x.amount)) p.push('terms.amount must be a decimal string like "480.00"');
  if (typeof x.currency !== "string" || !/^[A-Z]{3}$/.test(x.currency)) p.push("terms.currency must be a 3-letter code like USD");
  if (x.cancel !== undefined) {
    const c = x.cancel as CancelPolicy;
    if (!c || typeof c !== "object") p.push('terms.cancel must be {"mode":"mutual"} or {"mode":"window","hours":N}');
    else if (c.mode === "window") {
      if (!Number.isInteger(c.hours) || c.hours < 1 || c.hours > 24 * 90) p.push("terms.cancel.hours must be a whole number from 1 to 2160");
    } else if (c.mode !== "mutual") p.push('terms.cancel.mode must be "mutual" or "window"');
  }
  if (x.payment !== undefined && (typeof x.payment?.provider !== "string" || typeof x.payment?.ref !== "string" || !x.payment.ref)) p.push("terms.payment needs provider and ref");
  for (const f of x.facts ?? []) if (typeof f?.file !== "string" || !/^[0-9a-f]{64}$/.test(String(f?.sha256))) p.push("terms.facts entries need file and a sha256");
  return p;
}

/** The deal with one more party, signed with this folder's key. */
function sign(root: string, pass: DealPass, deal: Deal): Deal {
  const { cert, role } = pass;
  const i = deal.parties.length;
  if (!samePublicKey(publicKeyPem(root), cert.agent.receipt_key)) {
    throw new Error("this folder's key is not the receipt_key of the certificate: sign deals from the agent's own folder");
  }
  const p: Omit<DealParty, "sig"> = {
    role,
    agent: cert.agent.id,
    cert: cert.serial,
    cert_sha256: sha(canonical(cert)),
    mandate_sha256: cert.mandate.sha256,
    ts: nowIso(),
    ...(deal.v === 2 && pass.approval ? { approval: pass.approval } : {}),
  };
  if (sha(canonical(draftOf(deal, i, p))) !== pass.draft_sha256) throw new Error("this deal is not the one that was checked against the mandate: nothing was signed");
  const sig = signWith(folderPrivateKey(root), signedBody({ ...deal, parties: [...deal.parties, { ...p, sig: "" }] }, i));
  const signed = { ...deal, parties: [...deal.parties, { ...p, sig }] };
  pass.signed(signed); // the rules of verifyDeal and the receipts first: without them no signature leaves this function
  return signed;
}

const isStr = (v: unknown): v is string => typeof v === "string" && v.length > 0;
const partyProblem = (p: unknown): string | undefined => {
  if (!p || typeof p !== "object") return "a party is not an object";
  const x = p as Record<string, unknown>;
  for (const k of ["role", "agent", "cert", "cert_sha256", "mandate_sha256", "ts", "sig"]) if (!isStr(x[k])) return `a party has no ${k}`;
  if (!isUtcTime(x.ts)) return "a party ts is not a UTC time like 2026-12-01T10:00:00Z";
  return undefined;
};
const unknownIn = (o: object, known: string[]) => Object.keys(o).filter((k) => !known.includes(k)).map((k) => JSON.stringify(k).slice(0, 80));
/** v1 deals from before 0.24 with a field that nobody signed keep their status: a point (unsigned_field). */
const strayFields = (d: Deal) => [...unknownIn(d, ["v", "type", "id", "terms", "parties"]), ...d.parties.flatMap((p) => unknownIn(p, ["role", "agent", "cert", "cert_sha256", "mandate_sha256", "ts", "sig"]))];
/** Fields that no signature covers are refused (since 0.24): in v2 all of them, in v1 those that would look like v2. */
function unsigned(d: Deal): string[] {
  if (d.v !== 2) return [...(d.to === undefined ? [] : ["to"]), ...(d.parties.some((p) => p?.approval !== undefined) ? ["approval"] : [])].map((k) => `a v1 deal has no field ${k}: nobody signed it`);
  const extra = (o: object, known: string[], at: string) => Object.keys(o).filter((k) => !known.includes(k)).map((k) => `unknown field ${at}${JSON.stringify(k)}: nobody signed it`);
  const to: Partial<DealTo> | undefined = d.to;
  const bad = !to || typeof to !== "object" || !isStr(to.agent) || typeof to.cert_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(to.cert_sha256);
  return [
    ...extra(d, ["v", "type", "id", "terms", "to", "parties"], ""),
    ...(bad ? ["to must name the agent and cert_sha256 of the party that the offer is for"] : extra(to, ["agent", "cert_sha256"], "to.")),
    ...d.parties.flatMap((p) => (p && typeof p === "object" ? extra(p, ["role", "agent", "cert", "cert_sha256", "mandate_sha256", "ts", "approval", "sig"], "in a party: ") : [])),
  ];
}
const recordProblem = (r: unknown): string | undefined => {
  if (!r || typeof r !== "object") return "a record is not an object";
  const x = r as Record<string, unknown>;
  if (x.type !== "stet-deal-cancel" && x.type !== "stet-deal-accept-cancel") return "a record is not a cancel or accept-cancel";
  for (const k of ["deal_sha256", "agent", "ts", "sig"]) if (!isStr(x[k])) return `a ${x.type} record has no ${k}`;
  if (!isUtcTime(x.ts)) return `a ${x.type} record ts is not a UTC time like 2026-12-01T10:00:00Z`;
  return undefined;
};

/** The certificate as issued: also from a presentation, and (since 0.28) from the file that the registry serves for an agent. */
export const issuedOf = (c: AgentCert | Presentation): AgentCert => unwrapCertificate(c);

/** First party: the offer, not signed yet. `to`: the certificate of the agent it is for (v2). Without it: v1, for anyone. */
export function draftOffer(cert: AgentCert, terms: DealTerms, to?: AgentCert | Presentation): Deal {
  const p = termsProblems(terms);
  if (p.length) throw new Error(p.join("; "));
  let named: DealTo | undefined;
  if (to !== undefined) {
    const c = issuedOf(to);
    const bad = certShapeProblems(c);
    if (bad.length) throw new Error(`--to is not an agent certificate: ${bad.slice(0, 3).join("; ")}`);
    if (c.agent.id === cert.agent.id) throw new Error("--to is the agent's own certificate: give the one of the agent that the offer is for");
    named = { agent: c.agent.id, cert_sha256: sha(canonical(c)) };
  }
  const t: DealTerms = { ...terms, cancel: terms.cancel ?? { mode: "mutual" } };
  const id = `deal_${nowIso().slice(0, 10).replace(/-/g, "")}_${randomBytes(6).toString("hex")}`;
  return { v: named ? 2 : 1, type: "stet-deal", id, terms: t, ...(named ? { to: named } : {}), parties: [] };
}

/** First party: sign the draft. `pass` comes from the gate (dealgate.ts), which checked this very draft. */
export function offerDeal(root: string, draft: Deal, pass: DealPass): Deal {
  if (draft.parties.length) throw new Error("not a draft: it has a signature already");
  return sign(root, pass, { ...dealBody(draft), parties: [] });
}

/**
 * Second party, before anything else: is this an offer that `cert` can accept in `role`? An offer names the first
 * party's certificate but does not hold it: with that certificate in `certs`, the first party's signature must be good
 * too. The certificate itself (issuer, dates, mandate) is checked by verifyDeal with `offer`.
 */
export function checkOffer(cert: AgentCert, offer: Deal, role: string, certs: (AgentCert | Presentation)[] = []): void {
  if (offer?.type !== "stet-deal" || (offer.v !== 1 && offer.v !== 2) || !Array.isArray(offer.parties) || offer.parties.length !== 1) throw new Error("not a one-party stet-deal offer");
  checkDealId(offer.id);
  const p = termsProblems(offer.terms);
  if (p.length) throw new Error(p.join("; "));
  const first = offer.parties[0]!;
  const bad = partyProblem(first) ?? unsigned(offer)[0];
  if (bad) throw new Error(`not a stet-deal offer: ${bad}`);
  if (first.agent === cert.agent.id) throw new Error("an agent cannot accept its own offer");
  if (first.role === role) throw new Error(`the other party has the role ${role} already: pass --role with this agent's own role`);
  if (offer.v === 2) {
    if (offer.to!.agent !== cert.agent.id) throw new Error(`this offer is for ${offer.to!.agent}, not for ${cert.agent.id}: it cannot be accepted here`);
    if (offer.to!.cert_sha256 !== sha(canonical(cert))) throw new Error(`this offer is for ${cert.agent.id} with another certificate (sha256 ${offer.to!.cert_sha256.slice(0, 12)}…): use that one with --cert, or ask for a new offer to this one`);
    if (!certs.length) throw new Error("a v2 offer is accepted only with the certificate of the party that made it: pass it with --certs");
  }
  if (certs.length) {
    const theirs = certs.map(issuedOf).find((c) => c?.serial === first.cert && sha(canonical(c)) === first.cert_sha256);
    if (!theirs) throw new Error("this is not the certificate named in the offer (serial and sha256): the offer's signature cannot be checked");
    if (!verifyWith(theirs.agent.receipt_key, signedBody(offer, 0), first.sig, { allowP256: true })) throw new Error(`the signature of ${first.agent} does not match the offer: do not accept it, ask for the offer again`);
  }
}

/** Second party: add its own signature over the same offer. `pass` comes from the gate (dealgate.ts). */
export function acceptDeal(root: string, offer: Deal, pass: DealPass, certs: (AgentCert | Presentation)[] = []): Deal {
  checkOffer(pass.cert, offer, pass.role, certs);
  // Only the fields of a deal: other top-level fields are not signed, so they are not taken over.
  return sign(root, pass, { ...dealBody(offer), parties: [offer.parties[0]!] });
}

function signRecord(root: string, cert: AgentCert, body: Omit<DealCancel, "sig">): DealCancel {
  if (!samePublicKey(publicKeyPem(root), cert.agent.receipt_key)) throw new Error("this folder's key is not the receipt_key of the certificate");
  return { ...body, sig: signWith(folderPrivateKey(root), body) };
}

/** A party wants out. The deal stays; this record says who asked, when and why. */
export function cancelDeal(root: string, cert: AgentCert, deal: Deal, reason: string, receipts = true): DealCancel {
  checkDealId(deal.id);
  if (!deal.parties?.some((p) => p.agent === cert.agent.id)) throw new Error("only a party to the deal can cancel it");
  const rec = signRecord(root, cert, { v: 1, type: "stet-deal-cancel", deal_sha256: dealSha(deal), agent: cert.agent.id, reason, ts: nowIso() });
  if (receipts) writeReceipt(root, { kind: "deal", agent: cert.agent.id, tool: "deal_cancel", facts: [], deal_sha256: rec.deal_sha256 });
  return rec;
}

/** The other party agrees to the cancel. */
export function acceptCancel(root: string, cert: AgentCert, deal: Deal, cancel: DealCancel, receipts = true): DealCancel {
  checkDealId(deal.id);
  if (cancel.deal_sha256 !== dealSha(deal)) throw new Error("the cancel record is for another deal");
  if (cancel.agent === cert.agent.id) throw new Error("the other party must accept the cancel");
  if (!deal.parties?.some((p) => p.agent === cert.agent.id)) throw new Error("only a party to the deal can accept a cancel");
  const rec = signRecord(root, cert, { v: 1, type: "stet-deal-accept-cancel", deal_sha256: cancel.deal_sha256, agent: cert.agent.id, cancel_sha256: sha(canonical(cancel)), ts: nowIso() });
  if (receipts) writeReceipt(root, { kind: "deal", agent: cert.agent.id, tool: "deal_accept_cancel", facts: [], deal_sha256: rec.deal_sha256 });
  return rec;
}

/** The revocation in a certificate check: its time and reason, when the list names them. */
function revocationIn(check: CertCheck): { at: number; iso: string; reason: string } | undefined {
  for (const d of check.details) {
    const m = /^revoked: (\w+) at (\d{4}-\d{2}-\d{2}T[^\s;]+)/.exec(d);
    if (m && !Number.isNaN(Date.parse(m[2]!))) return { at: Date.parse(m[2]!), iso: m[2]!, reason: m[1]! };
  }
  return undefined;
}

/**
 * What an online check that is not valid means for a deal that both sides had signed at `complete`: `fatal` (the
 * certificate did not hold then), `dispute` (the key was reported stolen later, so the times prove nothing) or `note`.
 */
function laterThanDeal(check: CertCheck, complete: number, completeIso: string): { fatal?: string; dispute?: string; note?: string } {
  const other = check.reasons.filter((r) => r !== "revoked" && r !== "superseded");
  const fatal = { fatal: `${check.reasons.join(", ")}${check.details.length ? `: ${check.details.join("; ")}` : ""}` };
  if (other.length) return fatal;
  const notes: string[] = [];
  if (check.reasons.includes("superseded")) {
    const m = /^superseded: renewed as (\S+).* on (\d{4}-\d{2}-\d{2}): /m.exec(check.details.join("\n"));
    if (!m || m[2]! < completeIso.slice(0, 10)) return fatal;
    notes.push(`renewed as ${m[1]} on ${m[2]}, after the deal`);
  }
  if (check.reasons.includes("revoked")) {
    const r = revocationIn(check);
    if (!r || !(r.at > complete)) return fatal;
    if (!KEY_STILL_GOOD.has(r.reason)) return { dispute: `its certificate was revoked at ${r.iso} (${r.reason}). The deal is dated before that (${completeIso}), but nobody outside the deal saw it before the revocation: who has the key can write any time` };
    notes.push(`revoked at ${r.iso} (${r.reason}), after the deal (${completeIso})`);
  }
  return { note: `certificate ${notes.join("; ")}; the deal stands` };
}

export interface VerifyDealOptions {
  // The certificates of both parties (from the bundle or the registry). A certificate with hidden
  // fields can come as a presentation that reveals the mandate fields the deal needs.
  certs: (AgentCert | Presentation)[];
  // Result of verifying each certificate on the deal date (checkDealCerts), by the hash of the
  // certificate (since 0.24; a serial can stand on two certificates).
  // Without it only the signatures and mandates are checked, and a warning says so.
  certChecks?: Record<string, CertCheck>;
  issuer?: IssuerDoc; // since 0.24: the issuer's document, for certificates without a check in certChecks (no network)
  records?: DealCancel[]; // cancel and accept-cancel records
  cancelReceived?: string; // since 0.24: when the checker got the cancel, by its own clock (UTC): the only time that no party wrote
  roots?: string[]; // trust roots for the certificate signatures (default: the pinned Stet root)
  now?: number; // for the times in the future (tests)
  offer?: true; // since 0.24: a deal that only the first party signed (stet deal accept checks it so before it signs)
  mandates?: Record<string, MandateSummary>; // since 0.24: by certificate hash, what a side knows of its own mandate and its certificate hides
}

/** Each certificate as issued (for hashes and signatures) and as a view with revealed fields (for mandates). */
type Resolved = { issued: AgentCert; view: AgentCert; hidden: number; problems: string[] };
function resolveCerts(list: (AgentCert | Presentation)[], mandates: Record<string, MandateSummary> = {}): Resolved[] {
  return list.flatMap((x) => {
    const issued = isPresentation(x) ? x.certificate : x;
    if (!issued || typeof issued !== "object") return [];
    if (!Array.isArray((issued as unknown as { _sd?: unknown })._sd)) return [{ issued, view: issued, hidden: 0, problems: [] }];
    const known = mandates[sha(canonical(issued))];
    if (known) return [{ issued, view: { ...issued, mandate: { ...issued.mandate, summary: known } }, hidden: 0, problems: [] }];
    const a = applyDisclosures(issued, isPresentation(x) && Array.isArray(x.disclosures) ? x.disclosures : []);
    return [{ issued, view: a.view, hidden: a.hidden, problems: a.problems }];
  });
}

/**
 * The status of each party's certificate on the deal date, by certificate hash (stet deal verify --online). The very
 * certificate that the party signed with is checked, not the one that has its serial in the registry or in the bundle.
 */
export async function checkDealCerts(deal: Deal, certs: (AgentCert | Presentation)[], o: AgentVerifyOptions = {}, offer = false): Promise<Record<string, CertCheck>> {
  const { verifyDocument } = await import("./agentverify");
  const out: Record<string, CertCheck> = {};
  if (formProblems(deal, [], offer).length) return out; // verifyDeal names them; no request for a list of parties that is no deal
  const all = resolveCerts(certs);
  const reads = o.reads ?? new Map();
  for (const p of deal.parties) {
    const cert = all.find((c) => c.issued.serial === p.cert && sha(canonical(c.issued)) === p.cert_sha256)?.issued;
    if (!cert) continue;
    if (cert.level === "self_declared") out[p.cert_sha256] = { valid: false, status: "self_declared", label: null, reasons: ["self_declared"], details: [], warnings: [] };
    else {
      const r = (await verifyDocument(cert, { ...o, reads, on: p.ts.slice(0, 10) })).results[0];
      if (r) out[p.cert_sha256] = r;
    }
  }
  return out;
}

/** What is wrong with the form of a deal and its records, before anything in it is looked up. */
function formProblems(deal: Deal, records: DealCancel[] = [], offer = false): [DealReason, string][] {
  if (deal?.type !== "stet-deal" || (deal.v !== 1 && deal.v !== 2) || typeof deal.id !== "string" || !Array.isArray(deal.parties)) return [["bad_format", "not a stet-deal v1 or v2"]];
  const bad = [...(DEAL_ID_RE.test(deal.id) ? [] : ["the deal id must look like deal_20261205_a1b2c3d4e5f6"]), ...termsProblems(deal.terms), ...unsigned(deal), ...deal.parties.map(partyProblem), ...records.map(recordProblem)].filter((x) => x !== undefined);
  if (bad.length) return bad.map((x) => ["bad_format", x]);
  const out: [DealReason, string][] = [];
  if (deal.parties.length !== (offer ? 1 : 2)) out.push(["missing_party", `${deal.parties.length} of 2 parties signed`]);
  if (new Set(deal.parties.map((p) => p.agent)).size !== deal.parties.length) out.push(["bad_format", "the same agent signed twice"]);
  else if (deal.v === 2 && new Set(deal.parties.map((p) => p.role)).size !== deal.parties.length) out.push(["bad_format", `both parties have the role ${deal.parties[0]!.role}`]);
  return out;
}

export function verifyDeal(deal: Deal, o: VerifyDealOptions): DealCheck {
  const reasons: DealReason[] = [];
  const details: string[] = [];
  const warnings: string[] = [];
  const not_checked: DealCheck["not_checked"] = [];
  const add = (r: DealReason, d: string) => {
    if (!reasons.includes(r)) reasons.push(r);
    details.push(`${r}: ${d}`);
  };
  const open = (code: NotChecked, detail: string) => {
    not_checked.push({ code, detail });
    warnings.push(detail);
  };
  const form = formProblems(deal, o.records, o.offer);
  // A v2 deal has no hash without a good first party: "" then, as for a file that is no deal.
  const hash = !deal?.terms || (deal.v === 2 && (!deal.parties?.length || form.some(([r]) => r === "bad_format"))) ? "" : dealSha(deal);
  const out = (): DealCheck => ({
    status: reasons.length ? "invalid" : status,
    deal_sha256: hash,
    reasons,
    details,
    warnings,
    not_checked,
    ...(form.some(([r]) => r === "bad_format") ? {} : { terms: { action: deal.terms.action, amount: deal.terms.amount, currency: deal.terms.currency, ...(deal.terms.payment ? { payment: deal.terms.payment } : {}) } }),
    parties: (Array.isArray(deal?.parties) ? deal.parties : []).filter((p) => p && typeof p === "object").map((p) => {
      const c = findCert(p)?.issued;
      return { role: p.role, agent: p.agent, cert: p.cert, level: c?.level, operator: c?.operator.legal_name };
    }),
    ...(cancelInfo ? { cancel: cancelInfo } : {}),
  });
  let status: DealStatus = "valid";
  let cancelInfo: DealCheck["cancel"];
  const resolved = resolveCerts(Array.isArray(o.certs) ? o.certs : [], o.mandates);
  const findCert = (p: DealParty) => resolved.find((c) => c.issued.serial === p.cert && sha(canonical(c.issued)) === p.cert_sha256);

  for (const [r, why] of form) add(r, why);
  if (reasons.length) return out();

  const t = deal.terms;
  if (deal.v === 1) open("counterparty", `v1 deal: each side signed the terms, not who the other side is${o.offer ? "" : ". Ask both if they made this deal with each other"}`);
  if (deal.v === 2 && deal.parties[1] && (deal.parties[1]!.agent !== deal.to!.agent || deal.parties[1]!.cert_sha256 !== deal.to!.cert_sha256)) {
    add("wrong_party", `the offer is for ${deal.to!.agent} (certificate ${deal.to!.cert_sha256.slice(0, 12)}…), and ${deal.parties[1]!.agent} (${deal.parties[1]!.cert_sha256.slice(0, 12)}…) signed it`);
    return out();
  }
  const [first, second] = deal.parties;
  const now = o.now ?? Date.now();
  const times = [
    ...(second && Date.parse(second.ts) < Date.parse(first!.ts) - SKEW_MS ? [`${second.agent} accepted at ${second.ts}, before the offer was signed (${first!.ts})`] : []),
    ...deal.parties.filter((p) => Date.parse(p.ts) > now + SKEW_MS).map((p) => `${p.agent}: its signature has a time in the future (${p.ts})`),
  ];
  for (const x of times) deal.v === 2 ? add("bad_time", x) : open("deal_time", `${x}. The clock of a side was wrong, or the time is not true`);
  const stray = deal.v === 1 ? strayFields(deal) : [];
  if (stray.length) open("unsigned_field", `nobody signed the field${stray.length === 1 ? "" : "s"} ${stray.slice(0, 5).join(", ")}${stray.length > 5 ? ` and ${stray.length - 5} more` : ""} of this v1 deal: do not rely on ${stray.length === 1 ? "it" : "them"}`);
  // The deal is complete at the later of both times.
  const last = deal.parties.reduce((a, b) => (Date.parse(b.ts) > Date.parse(a.ts) ? b : a));
  let dispute: string | undefined;
  /** Does the party's mandate ask a person for this deal, and did one say yes? Its arg_rules too, on the terms. */
  const approvalOf = (p: DealParty, i: number, sum: MandateSummary, hidden: number) => {
    let d: ReturnType<typeof decide>;
    let m: MandateDoc;
    try {
      m = summaryAsMandate(sum);
      // Without the maximums and the money rules, which are compared above. approval_over (since 0.28) stays.
      const over = m.limits?.filter((l) => l.action === t.action && l.currency === t.currency && l.approval_over !== undefined).map(({ action, currency, approval_over }) => ({ action, currency, approval_over }));
      if (m.limits?.some((l) => l.action === t.action && l.currency === t.currency && l.approval_sum_by)) open("daily_sum", `${p.agent}: its mandate adds up deals of one day (approval_sum_by). A deal file cannot show the others`);
      if (m.limits?.some((l) => l.action === t.action && l.currency === t.currency && l.once_by)) open("daily_sum", `${p.agent}: its mandate allows one deal for the same ${m.limits.find((l) => l.action === t.action && l.currency === t.currency)!.once_by!.join(" and ")} (once_by). A deal file cannot show the others`);
      d = decide({ ...m, limits: over?.length ? over : undefined, amount_actions: undefined }, { action: t.action, amount: t.amount, currency: t.currency, ...dealArgs(t) }, p.ts.slice(0, 10));
    } catch (e) {
      return add("bad_format", `${p.agent}: its mandate cannot be read: ${(e as Error).message}`);
    }
    if (d.decision === "deny") {
      // A v1 deal from before 0.24 was signed without this check: a point, not a new verdict.
      if (deal.v === 2) add("over_mandate", `${p.agent}: ${d.why}`);
      else open("arg_rules", `${p.agent}: its mandate does not allow these terms today: ${d.why}`);
    } else if (d.decision === "ask") {
      if (deal.v === 1) open("approval", `${p.agent}: ${d.why}. A v1 deal does not hold the approval: ask ${p.agent} for it`);
      else if (!m.approvers?.length) open("approval", `${p.agent}: ${d.why}. Its mandate names no approvers, so nobody can check that one did`);
      else {
        const key = findCert(p)!.issued.agent.receipt_key;
        const exp = { agent: p.agent, action: t.action, amount: t.amount, currency: t.currency, args_sha256: sha(canonical(draftOf(deal, i, p))), at: p.ts, tool: DEAL_TOOLS[i], executor_key_sha256: keyFingerprint(key), binds: m.approval_binds, require_args: true };
        const bad = p.approval === undefined ? ["no approval in the deal"] : approvalProblems(p.approval, exp, m.approvers);
        if (bad.length) add("approval_missing", `${p.agent}: ${d.why}: ${bad.join("; ")}`);
      }
    } else if (hidden && sum.human_approval_over === undefined) open("approval", `${p.agent}: ${hidden} hidden field${hidden === 1 ? "" : "s"}: one of them can be the amount from which a person must approve`);
  };
  for (const [i, p] of deal.parties.entries()) {
    const found = findCert(p);
    const cert = found?.issued;
    if (!found || !cert) {
      add("cert_mismatch", `${p.agent}: no certificate ${p.cert} with sha256 ${p.cert_sha256.slice(0, 12)}…`);
      continue;
    }
    if (cert.agent.id !== p.agent) add("cert_mismatch", `${p.agent}: certificate ${p.cert} is for ${cert.agent.id}`);
    // The certificate copy itself must be genuine: signed by a trusted issuer (or, self-declared, by its own key), valid
    // on the deal date. The online check looked at this very certificate (by its hash), with the issuer's document.
    const check = o.certChecks?.[p.cert_sha256];
    const self = cert.level === "self_declared";
    if (self || !check || check.status === "self_declared") {
      const own = verifyCert(cert, { roots: o.roots ?? trustRoots().roots, on: p.ts.slice(0, 10), issuer: self ? undefined : o.issuer });
      // Without the issuer's document no key is known, so its signature says nothing yet: not the same as a wrong one.
      const unknown = !self && !o.issuer ? ["bad_signature", "untrusted_issuer"] : [];
      const fatal = own.reasons.filter((r) => ["bad_format", "bad_signature", "untrusted_issuer", "not_yet_valid", "expired"].includes(r) && !unknown.includes(r));
      if (fatal.length) add("cert_not_valid_at_deal", `${p.agent}: certificate ${p.cert}: ${own.details.filter((d) => fatal.some((f) => d.startsWith(f))).join("; ")}`);
      else if (unknown.length) add("issuer_not_given", `${p.agent}: certificate ${p.cert} is from an issuer, and its signature cannot be checked without the issuer's document: add --online (asks the registry) or --issuer <stet-issuer.json> (no network)`);
    }
    // Its dates on the day of the offer and on the day when the deal was complete (the later signature), not only on its own day.
    const [day, end] = [p.ts.slice(0, 10), last.ts.slice(0, 10)];
    if (cert.not_before <= day && day <= cert.expires) {
      const offered = new Date(Date.parse(deal.parties[0]!.ts) + SKEW_MS).toISOString().slice(0, 10); // two clocks at midnight
      const why = end > cert.expires ? `good until ${cert.expires}, and the deal was complete on ${end}` : offered < cert.not_before ? `good from ${cert.not_before}, and the offer is of ${deal.parties[0]!.ts.slice(0, 10)}` : undefined;
      if (why && deal.v === 2) add("cert_not_valid_at_deal", `${p.agent}: certificate ${p.cert} was ${why}`);
      else if (why) open("certificate_dates", `${p.agent}: certificate ${p.cert} was ${why}`);
    }
    if (!verifyWith(cert.agent.receipt_key, signedBody(deal, i), p.sig, { allowP256: true })) add("bad_sig", `${p.agent}: signature does not match the terms, its party fields and its receipt_key`);
    if (p.mandate_sha256 !== cert.mandate.sha256) add("mandate_mismatch", `${p.agent}: mandate hash is not the certificate's`);
    // A changed or foreign disclosure is an attempt to show a mandate that was never signed.
    for (const why of found.problems) add("bad_disclosure", `${p.agent}: ${why}`);

    // The mandate in the certificate must allow this action and amount.
    const sum = found.view.mandate.summary;
    if (!sum) open("no_limit", `${p.agent}: the certificate has no mandate summary; the limit was not checked`);
    else if (!Array.isArray(sum.actions)) add("action_not_in_mandate", `${p.agent}: its mandate actions are hidden; present mandate.summary.actions`);
    else {
      const named = sum.actions.includes(t.action);
      if (!named) add("action_not_in_mandate", `${p.agent}: ${t.action} is not in its mandate (${sum.actions.join(", ")})`);
      // Every limit for the action must hold (since 0.24; a certificate from before 0.24 may carry two, the first
      // one must not win). One deal over the limit of a whole day is over it whatever else happened that day.
      const lims = sum.limits?.filter((l) => l.action === t.action) ?? [];
      const caps = lims.filter((l) => l.currency === t.currency).flatMap((l) => [[l.max_per_action, `per ${t.action}`, l.currency], [l.max_per_day, "per day", l.currency]] as const).filter(([max]) => max !== undefined);
      const other = lims.length && !lims.some((l) => l.currency === t.currency) ? lims.map((l) => l.currency).join(" and ") : undefined;
      if (other && found.hidden > 0) add("limit_hidden", `${p.agent}: its visible limit is in ${other}, the deal in ${t.currency}, and ${found.hidden} field(s) are hidden; present every mandate.summary.limits.${t.action}`);
      else if (other) add("currency_mismatch", `${p.agent}: limit is in ${other}, the deal in ${t.currency}`);
      for (const [max, per, currency] of caps) {
        if (typeof max !== "string" || !AMOUNT_RE.test(max)) add("bad_format", `${p.agent}: its limit for ${t.action} is not a decimal amount (${JSON.stringify(max)})`);
        else if (currency === t.currency && compareDecimal(t.amount, max) > 0) add("over_mandate", `${p.agent}: ${t.amount} ${t.currency} is over its limit of ${max} ${per}`);
      }
      if (!caps.length && !other && named && found.hidden > 0) {
        // The limit may be one of the hidden fields. Fail closed until it is shown.
        add("limit_hidden", `${p.agent}: no visible limit for ${t.action} and ${found.hidden} hidden field(s); present mandate.summary.limits.${t.action} (or every hidden field if there is no limit)`);
      } else if (!caps.length && !other && named) open("no_limit", `${p.agent}: no limit per action for ${t.action} in its mandate`);
      if (named) approvalOf(p, i, sum, found.hidden);
      if (sum.counterparties !== undefined && sum.counterparties !== "any") open("counterparties_text", `${p.agent}: its mandate says about other parties: ${JSON.stringify(sum.counterparties)}. That is text for a person, not checked here`);
    }

    // The certificate on the deal date. A revocation after the deal does not undo it, unless the key was stolen.
    if (!check && !self) open("certificate_status", o.offer ? `${p.agent}: nobody asked if its certificate was revoked or renewed. A deal that is signed after that does not hold: add --online` : `${p.agent}: certificate status on the deal date not checked (run with --online)`);
    else if (!check || check.status === "self_declared") open("certificate_status", `${p.agent}: self-declared certificate, not checked by Stet`);
    else if (!check.valid) {
      const l = laterThanDeal(check, Date.parse(last.ts), last.ts);
      if (l.fatal) add("cert_not_valid_at_deal", `${p.agent}: ${l.fatal}`);
      else if (l.dispute) dispute ??= `disputed: ${p.agent}: ${l.dispute}`;
      else warnings.push(`${p.agent}: ${l.note}`);
    }
  }
  if (reasons.length) return out();

  // Cancel records: never delete the deal; decide the status.
  const keyOf = (agent: string) => ((p) => p && findCert(p)?.issued.agent.receipt_key)(deal.parties.find((p) => p.agent === agent));
  const goodRecord = (r: DealCancel) => {
    const { sig, ...rest } = r;
    const key = keyOf(r.agent);
    return r.deal_sha256 === hash && !!key && verifyWith(key, rest, sig, { allowP256: true });
  };
  const recs = o.records ?? [];
  for (const r of recs) if (!goodRecord(r)) add("bad_cancel", `${r.type} by ${r.agent}: wrong deal, not a party, or bad signature`);
  if (reasons.length) return out();
  const complete = Date.parse(last.ts);
  const cancels = recs.filter((r) => r.type === "stet-deal-cancel").sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts));
  const early = (r: DealCancel) => Date.parse(r.ts) < complete - SKEW_MS;
  /** The other party agrees by accepting this very cancel, or by a cancel of its own. The order of the records says nothing. */
  const consent = (c: DealCancel) => recs.find((r) => r.agent !== c.agent && (r.type === "stet-deal-cancel" ? !(deal.v === 1 && early(r)) : r.cancel_sha256 === sha(canonical(c))));
  // v1: the hash is the one of the terms, so a record from before the deal may be of an earlier deal with the same id. In
  // v2 the hash is the one of this offer: who both agreed to cancel it stay with that, also when one signs it once more.
  const counted = cancels.filter((c) => !(deal.v === 1 && early(c)));
  const policy = t.cancel ?? { mode: "mutual" };
  const inWindow = (ts: string) => policy.mode === "window" && Date.parse(ts) - complete <= policy.hours * 3_600_000;
  const windowed = (c: DealCancel) => !early(c) && inWindow(c.ts);
  const agreed = counted.find(consent);
  const cancel = agreed ?? cancels.find(windowed) ?? counted[0] ?? cancels[0];
  if (cancel) {
    const accept = agreed && consent(agreed);
    const within = policy.mode === "window" ? windowed(cancel) : undefined;
    cancelInfo = { by: cancel.agent, ts: cancel.ts, reason: cancel.reason, ...(accept ? { accepted_by: accept.agent } : {}), ...(within !== undefined ? { within_window: within } : {}) };
    status = accept ? "cancelled" : "disputed";
    if (!accept && early(cancel)) details.push(`disputed: the cancel is dated before the deal (${cancel.ts}, the deal ${last.ts})`);
    else if (!accept && policy.mode === "mutual") details.push("disputed: the terms need both parties to cancel, and the other party did not accept");
    else if (!accept && policy.mode === "window") {
      const got = o.cancelReceived;
      const ownClock = `inside the window by the clock of ${cancel.agent} only: give the time when you received the cancel (--cancel-received)`;
      if (!within) details.push(`disputed: cancel at ${cancel.ts} is after the ${policy.hours} h window from ${last.ts}, and the other party did not accept it`);
      else if (got !== undefined) {
        const bad = !isUtcTime(got) ? "is not a UTC time" : Date.parse(got) < Date.parse(cancel.ts) - SKEW_MS ? `is before the cancel (${cancel.ts})` : !inWindow(got) ? `is after the ${policy.hours} h window from ${last.ts}` : undefined;
        if (bad) details.push(`disputed: the time when you received the cancel (${got}) ${bad}, and the other party did not accept it`);
        else status = "cancelled";
      } else {
        // v1 deals keep their status from before 0.24.
        open("cancel_time", ownClock);
        if (deal.v === 1) status = "cancelled";
        else details.push(`disputed: ${ownClock}`);
      }
    }
    warnings.push("cancel and deal times are claimed by the agents; a public log will timestamp them later");
  }
  const orphan = recs.find((r) => r.type === "stet-deal-accept-cancel" && !cancels.some((c) => c.agent !== r.agent && r.cancel_sha256 === sha(canonical(c))));
  if (orphan && status !== "cancelled") {
    status = "disputed";
    details.push(`disputed: ${orphan.agent} agreed to a cancel (sha256 ${String(orphan.cancel_sha256).slice(0, 12)}…) that is not here: ask both parties for it`);
  }
  // Last: the one who has the key can also sign a consent to a cancel.
  if (dispute) {
    status = "disputed";
    details.push(dispute);
  }
  return out();
}

/** Everything an insurer or a payment provider needs, in one file. */
export function dealBundle(deal: Deal, certs: (AgentCert | Presentation)[], records: DealCancel[] = []) {
  checkDealId(deal.id);
  const used = certs.filter((c) => deal.parties.some((p) => p.cert === issuedOf(c).serial && p.cert_sha256 === sha(canonical(issuedOf(c)))));
  return { v: 1 as const, type: "stet-deal-bundle" as const, deal, records, certificates: used, deal_sha256: dealSha(deal) };
}
