// Signed deals between two agents (DEALS.md). Both agents sign the same terms with their receipt
// keys. A deal is never deleted or revoked: a party that wants out signs a cancel record. Stet does
// not move money; the deal, its cancel records and both certificates are the evidence.
import { randomBytes } from "node:crypto";
import { verifyCert, type AgentCert, type CertCheck } from "./agentcert";
import { applyDisclosures, isPresentation, type Presentation } from "./disclose";
import { trustRoots } from "./trust";
import { canonical, samePublicKey, sha, signWith, verifyWith } from "./keys";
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
  sig: string; // Ed25519 over canonical partyBody: {v, type, id, terms} plus this party's own fields (DEALS.md)
}

export interface Deal {
  v: 1;
  type: "stet-deal";
  id: string;
  terms: DealTerms;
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
  | "bad_cancel"
  | "bad_disclosure"
  | "limit_hidden";

export interface DealCheck {
  status: DealStatus;
  deal_sha256: string;
  reasons: DealReason[];
  details: string[];
  warnings: string[];
  parties: { role: string; agent: string; cert: string; level?: string; operator?: string }[];
  cancel?: { by: string; ts: string; reason?: string; accepted_by?: string; within_window?: boolean };
}

const AMOUNT_RE = /^\d+(?:\.\d{1,8})?$/;
const nowIso = () => new Date().toISOString();

/** The signed body: everything both parties agree to. Its hash names the deal. */
export const dealBody = (d: Pick<Deal, "v" | "type" | "id" | "terms">) => ({ v: d.v, type: d.type, id: d.id, terms: d.terms });
export const dealSha = (d: Pick<Deal, "v" | "type" | "id" | "terms">) => sha(canonical(dealBody(d)));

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

/** What one party signs: the shared deal body plus its own role, certificate and time, so none of them can be edited later. */
export const partyBody = (body: object, p: Omit<DealParty, "sig">) => ({ ...body, party: { role: p.role, agent: p.agent, cert: p.cert, cert_sha256: p.cert_sha256, mandate_sha256: p.mandate_sha256, ts: p.ts } });

function party(root: string, cert: AgentCert, role: string, body: object): DealParty {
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
  };
  return { ...p, sig: signWith(folderPrivateKey(root), partyBody(body, p)) };
}

const isStr = (v: unknown): v is string => typeof v === "string" && v.length > 0;
const partyProblem = (p: unknown): string | undefined => {
  if (!p || typeof p !== "object") return "a party is not an object";
  const x = p as Record<string, unknown>;
  for (const k of ["role", "agent", "cert", "cert_sha256", "mandate_sha256", "ts", "sig"]) if (!isStr(x[k])) return `a party has no ${k}`;
  if (Number.isNaN(Date.parse(x.ts as string))) return "a party ts is not a date";
  return undefined;
};
const recordProblem = (r: unknown): string | undefined => {
  if (!r || typeof r !== "object") return "a record is not an object";
  const x = r as Record<string, unknown>;
  if (x.type !== "stet-deal-cancel" && x.type !== "stet-deal-accept-cancel") return "a record is not a cancel or accept-cancel";
  for (const k of ["deal_sha256", "agent", "ts", "sig"]) if (!isStr(x[k])) return `a ${x.type} record has no ${k}`;
  if (Number.isNaN(Date.parse(x.ts as string))) return `a ${x.type} record ts is not a date`;
  return undefined;
};

/** First party: write and sign the offer. */
export function offerDeal(root: string, cert: AgentCert, terms: DealTerms, role = "buyer", receipts = true): Deal {
  const p = termsProblems(terms);
  if (p.length) throw new Error(p.join("; "));
  const t: DealTerms = { ...terms, cancel: terms.cancel ?? { mode: "mutual" } };
  const base = { v: 1 as const, type: "stet-deal" as const, id: `deal_${nowIso().slice(0, 10).replace(/-/g, "")}_${randomBytes(6).toString("hex")}`, terms: t };
  const deal: Deal = { ...base, parties: [party(root, cert, role, dealBody(base))] };
  if (receipts) writeReceipt(root, { kind: "deal", agent: cert.agent.id, tool: "deal_offer", facts: [], deal_sha256: dealSha(deal) });
  return deal;
}

/** Second party: check the offer, then add its own signature over the same terms. */
export function acceptDeal(root: string, cert: AgentCert, offer: Deal, role = "seller", receipts = true): Deal {
  if (offer?.type !== "stet-deal" || offer.v !== 1 || !Array.isArray(offer.parties) || offer.parties.length !== 1) throw new Error("not a one-party stet-deal offer");
  const p = termsProblems(offer.terms);
  if (p.length) throw new Error(p.join("; "));
  if (offer.parties[0]!.agent === cert.agent.id) throw new Error("an agent cannot accept its own offer");
  const deal: Deal = { ...offer, parties: [...offer.parties, party(root, cert, role, dealBody(offer))] };
  if (receipts) writeReceipt(root, { kind: "deal", agent: cert.agent.id, tool: "deal_accept", facts: [], deal_sha256: dealSha(deal) });
  return deal;
}

function signRecord(root: string, cert: AgentCert, body: Omit<DealCancel, "sig">): DealCancel {
  if (!samePublicKey(publicKeyPem(root), cert.agent.receipt_key)) throw new Error("this folder's key is not the receipt_key of the certificate");
  return { ...body, sig: signWith(folderPrivateKey(root), body) };
}

/** A party wants out. The deal stays; this record says who asked, when and why. */
export function cancelDeal(root: string, cert: AgentCert, deal: Deal, reason: string, receipts = true): DealCancel {
  if (!deal.parties?.some((p) => p.agent === cert.agent.id)) throw new Error("only a party to the deal can cancel it");
  const rec = signRecord(root, cert, { v: 1, type: "stet-deal-cancel", deal_sha256: dealSha(deal), agent: cert.agent.id, reason, ts: nowIso() });
  if (receipts) writeReceipt(root, { kind: "deal", agent: cert.agent.id, tool: "deal_cancel", facts: [], deal_sha256: rec.deal_sha256 });
  return rec;
}

/** The other party agrees to the cancel. */
export function acceptCancel(root: string, cert: AgentCert, deal: Deal, cancel: DealCancel, receipts = true): DealCancel {
  if (cancel.deal_sha256 !== dealSha(deal)) throw new Error("the cancel record is for another deal");
  if (cancel.agent === cert.agent.id) throw new Error("the other party must accept the cancel");
  if (!deal.parties?.some((p) => p.agent === cert.agent.id)) throw new Error("only a party to the deal can accept a cancel");
  const rec = signRecord(root, cert, { v: 1, type: "stet-deal-accept-cancel", deal_sha256: cancel.deal_sha256, agent: cert.agent.id, cancel_sha256: sha(canonical(cancel)), ts: nowIso() });
  if (receipts) writeReceipt(root, { kind: "deal", agent: cert.agent.id, tool: "deal_accept_cancel", facts: [], deal_sha256: rec.deal_sha256 });
  return rec;
}

/** When a certificate check says "revoked", the revocation time if the detail names one. */
function revokedAt(check: CertCheck): string | undefined {
  for (const d of check.details) {
    const m = /^revoked: .* at (\d{4}-\d{2}-\d{2}T[^\s]+)/.exec(d);
    if (m) return m[1];
  }
  return undefined;
}

export interface VerifyDealOptions {
  // The certificates of both parties (from the bundle or the registry). A certificate with hidden
  // fields can come as a presentation that reveals the mandate fields the deal needs.
  certs: (AgentCert | Presentation)[];
  // Result of verifying each certificate on the deal date (stet agent verify with --on), by serial.
  // Without it only the signatures and mandates are checked, and a warning says so.
  certChecks?: Record<string, CertCheck>;
  records?: DealCancel[]; // cancel and accept-cancel records
  roots?: string[]; // trust roots for the certificate signatures (default: the pinned Stet root)
}

/** Each certificate as issued (for hashes and signatures) and as a view with revealed fields (for mandates). */
type Resolved = { issued: AgentCert; view: AgentCert; hidden: number; problems: string[] };
function resolveCerts(list: (AgentCert | Presentation)[]): Resolved[] {
  return list.flatMap((x) => {
    const issued = isPresentation(x) ? x.certificate : x;
    if (!issued || typeof issued !== "object") return [];
    if (!Array.isArray((issued as unknown as { _sd?: unknown })._sd)) return [{ issued, view: issued, hidden: 0, problems: [] }];
    const a = applyDisclosures(issued, isPresentation(x) && Array.isArray(x.disclosures) ? x.disclosures : []);
    return [{ issued, view: a.view, hidden: a.hidden, problems: a.problems }];
  });
}

export function verifyDeal(deal: Deal, o: VerifyDealOptions): DealCheck {
  const reasons: DealReason[] = [];
  const details: string[] = [];
  const warnings: string[] = [];
  const add = (r: DealReason, d: string) => {
    if (!reasons.includes(r)) reasons.push(r);
    details.push(`${r}: ${d}`);
  };
  const hash = deal && typeof deal === "object" && deal.terms ? dealSha(deal) : "";
  const out = (): DealCheck => ({
    status: reasons.length ? "invalid" : status,
    deal_sha256: hash,
    reasons,
    details,
    warnings,
    parties: (Array.isArray(deal?.parties) ? deal.parties : []).filter((p) => p && typeof p === "object").map((p) => {
      const c = findCert(p)?.issued;
      return { role: p.role, agent: p.agent, cert: p.cert, level: c?.level, operator: c?.operator.legal_name };
    }),
    ...(cancelInfo ? { cancel: cancelInfo } : {}),
  });
  let status: DealStatus = "valid";
  let cancelInfo: DealCheck["cancel"];
  const resolved = resolveCerts(Array.isArray(o.certs) ? o.certs : []);
  const findCert = (p: DealParty) => resolved.find((c) => c.issued.serial === p.cert && sha(canonical(c.issued)) === p.cert_sha256);

  if (deal?.type !== "stet-deal" || deal.v !== 1 || typeof deal.id !== "string" || !Array.isArray(deal.parties)) {
    add("bad_format", "not a stet-deal v1");
    return out();
  }
  for (const p of termsProblems(deal.terms)) add("bad_format", p);
  for (const p of deal.parties) {
    const why = partyProblem(p);
    if (why) add("bad_format", why);
  }
  for (const r of o.records ?? []) {
    const why = recordProblem(r);
    if (why) add("bad_format", why);
  }
  if (reasons.length) return out();
  if (deal.parties.length !== 2) add("missing_party", `${deal.parties.length} of 2 parties signed`);
  if (new Set(deal.parties.map((p) => p.agent)).size !== deal.parties.length) add("bad_format", "the same agent signed twice");
  if (reasons.length) return out();

  const body = dealBody(deal);
  const t = deal.terms;
  for (const p of deal.parties) {
    const found = findCert(p);
    const cert = found?.issued;
    if (!found || !cert) {
      add("cert_mismatch", `${p.agent}: no certificate ${p.cert} with sha256 ${p.cert_sha256.slice(0, 12)}…`);
      continue;
    }
    if (cert.agent.id !== p.agent) add("cert_mismatch", `${p.agent}: certificate ${p.cert} is for ${cert.agent.id}`);
    // The certificate copy itself must be genuine: signed by a trusted issuer (or, self-declared, by its own key), valid on the deal date.
    const own = verifyCert(cert, { roots: o.roots ?? trustRoots().roots, on: p.ts.slice(0, 10) });
    const fatal = own.reasons.filter((r) => ["bad_format", "bad_signature", "untrusted_issuer", "not_yet_valid", "expired"].includes(r));
    if (fatal.length) add("cert_not_valid_at_deal", `${p.agent}: certificate ${p.cert}: ${own.details.filter((d) => fatal.some((f) => d.startsWith(f))).join("; ")}`);
    const { sig: _s, ...pFields } = p;
    if (!verifyWith(cert.agent.receipt_key, partyBody(body, pFields), p.sig, { allowP256: true })) add("bad_sig", `${p.agent}: signature does not match the terms, its party fields and its receipt_key`);
    if (p.mandate_sha256 !== cert.mandate.sha256) add("mandate_mismatch", `${p.agent}: mandate hash is not the certificate's`);
    // A changed or foreign disclosure is an attempt to show a mandate that was never signed.
    for (const why of found.problems) add("bad_disclosure", `${p.agent}: ${why}`);

    // The mandate in the certificate must allow this action and amount.
    const sum = found.view.mandate.summary;
    if (!sum) warnings.push(`${p.agent}: the certificate has no mandate summary; the limit was not checked`);
    else if (!Array.isArray(sum.actions)) add("action_not_in_mandate", `${p.agent}: its mandate actions are hidden; present mandate.summary.actions`);
    else {
      if (!sum.actions.includes(t.action)) add("action_not_in_mandate", `${p.agent}: ${t.action} is not in its mandate (${sum.actions.join(", ")})`);
      // Every limit for the action must hold (since 0.24; a certificate from before 0.24 may carry two, the first
      // one must not win).
      const lims = sum.limits?.filter((l) => l.action === t.action && l.max_per_action !== undefined) ?? [];
      for (const lim of lims) {
        if (typeof lim.max_per_action !== "string" || !AMOUNT_RE.test(lim.max_per_action)) add("bad_format", `${p.agent}: its limit for ${t.action} is not a decimal amount (${JSON.stringify(lim.max_per_action)})`);
        else if (lim.currency !== t.currency) add("currency_mismatch", `${p.agent}: limit is in ${lim.currency}, the deal in ${t.currency}`);
        else if (compareDecimal(t.amount, lim.max_per_action) > 0) add("over_mandate", `${p.agent}: ${t.amount} ${t.currency} is over its limit of ${lim.max_per_action} per ${t.action}`);
      }
      if (!lims.length && sum.actions.includes(t.action) && found.hidden > 0) {
        // The limit may be one of the hidden fields. Fail closed until it is shown.
        add("limit_hidden", `${p.agent}: no visible limit for ${t.action} and ${found.hidden} hidden field(s); present mandate.summary.limits.${t.action} (or every hidden field if there is no limit)`);
      } else if (!lims.length && sum.actions.includes(t.action)) warnings.push(`${p.agent}: no limit per action for ${t.action} in its mandate`);
    }

    // The certificate on the deal date. A revocation after the deal does not undo it.
    const check = o.certChecks?.[p.cert];
    if (!check) warnings.push(`${p.agent}: certificate status on the deal date not checked (run with --online or pass the registry files)`);
    else if (check.status === "self_declared") warnings.push(`${p.agent}: self-declared certificate, not checked by Stet`);
    else if (!check.valid) {
      const at = revokedAt(check);
      const other = check.reasons.filter((r) => r !== "revoked");
      if (check.reasons.includes("revoked") && at && at > p.ts && other.length === 0) warnings.push(`${p.agent}: certificate revoked at ${at}, after the deal (${p.ts}); the deal stands`);
      else add("cert_not_valid_at_deal", `${p.agent}: ${check.reasons.join(", ")}`);
    }
  }
  if (reasons.length) return out();

  // Cancel records: never delete the deal; decide the status.
  const dealTs = deal.parties.map((p) => p.ts).sort().at(-1)!;
  const keyOf = (agent: string) => resolved.find((c) => c.issued.agent.id === agent && deal.parties.some((p) => p.agent === agent && p.cert === c.issued.serial))?.issued.agent.receipt_key;
  const goodRecord = (r: DealCancel) => {
    const { sig, ...rest } = r;
    const key = keyOf(r.agent);
    return r.deal_sha256 === hash && !!key && verifyWith(key, rest, sig, { allowP256: true });
  };
  const recs = o.records ?? [];
  for (const r of recs) if (!goodRecord(r)) add("bad_cancel", `${r.type} by ${r.agent}: wrong deal, not a party, or bad signature`);
  if (reasons.length) return out();
  const cancel = recs.filter((r) => r.type === "stet-deal-cancel").sort((a, b) => a.ts.localeCompare(b.ts))[0];
  if (cancel) {
    const cancelSha = sha(canonical(cancel));
    // The other party agrees by accepting this cancel, or by signing a cancel of its own.
    const accept = recs.find((r) => r.agent !== cancel.agent && ((r.type === "stet-deal-accept-cancel" && r.cancel_sha256 === cancelSha) || r.type === "stet-deal-cancel"));
    const policy = t.cancel ?? { mode: "mutual" };
    const within = policy.mode === "window" ? Date.parse(cancel.ts) - Date.parse(dealTs) <= policy.hours * 3_600_000 : undefined;
    cancelInfo = { by: cancel.agent, ts: cancel.ts, reason: cancel.reason, ...(accept ? { accepted_by: accept.agent } : {}), ...(within !== undefined ? { within_window: within } : {}) };
    status = accept || within ? "cancelled" : "disputed";
    if (policy.mode === "window" && !within && !accept) details.push(`disputed: cancel at ${cancel.ts} is after the ${policy.hours} h window from ${dealTs}, and the other party did not accept it`);
    if (policy.mode === "mutual" && !accept) details.push("disputed: the terms need both parties to cancel, and the other party did not accept");
    warnings.push("cancel and deal times are claimed by the agents; a public log will timestamp them later");
  }
  return out();
}

/** Everything an insurer or a payment provider needs, in one file. */
export function dealBundle(deal: Deal, certs: (AgentCert | Presentation)[], records: DealCancel[] = []) {
  const issued = (c: AgentCert | Presentation) => (isPresentation(c) ? c.certificate : c);
  const used = certs.filter((c) => deal.parties.some((p) => p.cert === issued(c).serial && p.cert_sha256 === sha(canonical(issued(c)))));
  return { v: 1 as const, type: "stet-deal-bundle" as const, deal, records, certificates: used, deal_sha256: dealSha(deal) };
}
