// The gate before each signature in a deal (DEALS.md, "Before Stet signs"), since 0.24. A signed deal is an action of
// the agent like any other: what stet act check would refuse is not signed. The CLI and the MCP tools both call
// makeOffer, acceptOffer and agreeToCancel here; offerDeal and acceptDeal (deal.ts) need the pass that only this file
// makes, so a new way to sign that forgets the gate does not compile.
// SECURITY CODE: the checks here decide whether the agent's key signs.
import { existsSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { checkAction, checkApproval, decideToday, loadMandateBytes, recordAction, reserveNonce, approvalNonces, reserveSpend, summaryAsMandate, type MandateDoc } from "./act";
import { mandateFileSummary, verifyCert, type AgentCert, type CertCheck, type MandateSummary } from "./agentcert";
import type { AgentVerifyOptions } from "./agentverify";
import type { Approval } from "./approval";
import { policyProblem } from "./anchor";
import { loadConfig, stetDir } from "./config";
import { acceptCancel, acceptDeal, checkDealCerts, checkDealId, checkOffer, dealArgs, dealBody, dealSha, draftOf, draftOffer, DEAL_TOOLS, issuedOf, offerDeal, signedBody, SKEW_MS, termsProblems, verifyDeal, type Deal, type DealCancel, type DealTerms, type DealCheck, type OpenPoint } from "./deal";
import type { Presentation } from "./disclose";
import { withStateLock, type IssuerDoc } from "./issuer";
import { canonical, keyFingerprint, samePublicKey, sha, verifyWith } from "./keys";
import { certArg, killSwitch, STATUS_TOTAL_MS, stopState, UNKNOWN_STATUS, type CertStatusOptions } from "./killswitch";
import { publicKeyPem, readReceipts, writeReceipt } from "./receipts";
import { refuseLinks, writeInside, writeNew } from "./safefs";
import { command, failure, joined, message, said, say, shellArg, type Shown, warn } from "./show";
import { today } from "./spec";
import { parseStrictJson } from "./strict-json";
import { releaseReservation } from "./spend";
import { trustRoots } from "./trust";

declare const checkedHere: unique symbol;
/** One signature that may be made: this certificate, this role, this very draft. Good once. */
export interface DealPass {
  readonly [checkedHere]: true;
  readonly cert: AgentCert;
  readonly role: string;
  readonly draft_sha256: string;
  readonly approval?: Approval;
  /** Checks the finished deal as stet deal verify does, then writes both receipts. When it throws, the signature must not leave. */
  signed(deal: Deal): void;
}

/** What the caller knows about its own side. */
export interface OwnSide {
  root: string;
  cert: AgentCert;
  certFile?: string; // its file: a certificate from an issuer is checked for its status
  certDefault?: true; // the folder's own one, not --cert: a status that nobody can tell is then said and does not refuse
  mandateFile?: string; // --mandate; else STET_MANDATE when that file exists, else the summary in the certificate
  approval?: unknown; // a stet-approval for the draft
  approvedBy?: string; // person:<email>, by name only: the CLI, and only when the mandate names no approvers
  status?: CertStatusOptions;
}

/** Nothing was signed, and why. */
export interface NotSigned {
  decision: "ask" | "deny";
  why: string;
  action: string;
  kill_switch?: true;
  /** ask: what a person must approve, as a file and by its hash, and the command for it. */
  draft?: string;
  draft_doc?: ReturnType<typeof draftOf>;
  draft_sha256?: string;
  approve_command?: string;
  approval_problems?: string[];
  /** What this side could not check about itself. */
  not_checked?: OpenPoint[];
}
export const isNotSigned = (x: object): x is NotSigned => "decision" in x;

type Refuse = Omit<NotSigned, "action">;
const deny = (why: string | Shown, more: Partial<Refuse> = {}): Refuse => ({ decision: "deny", ...said("why", why), ...more });

/** A file at a name of this folder: a folder, a device or a pipe there gets a plain message, and is never read. A link to a file is fine. */
function readFileAt(file: string): Buffer {
  if (!statSync(file).isFile()) throw new Error(`${file} is not a regular file (a folder, a device or a pipe): look at it and move it away`);
  return readFileSync(file);
}

/** The agent's own certificate when no other is named: the issued one, else the self-declared one. */
export function ownCertificate(root: string): Pick<OwnSide, "cert" | "certFile" | "certDefault"> | undefined {
  for (const f of ["certificate.json", "self-declared.json"]) {
    const certFile = join(stetDir(root), "agent", f);
    if (existsSync(certFile)) return { cert: readOwnCert(certFile, readFileAt), certFile, certDefault: true };
  }
  return undefined;
}

/** An own certificate as it stands in a file, with the name of the file in each message. */
export function readOwnCert(file: string, read: (f: string) => Buffer = readFileSync): AgentCert {
  const text = read(file).toString("utf8");
  if (!text.trim()) throw new Error(`${file} is empty: put the certificate of this agent there`);
  let doc: unknown;
  try {
    doc = parseStrictJson(text);
  } catch (e) {
    throw new Error(`${file} cannot be read: ${(e as Error).message}`);
  }
  return ownCertOf(doc, file);
}

/** Only the shape that the gate needs before verifyCert looks at the rest. */
function ownCertOf(doc: unknown, file: string): AgentCert {
  const c = doc as AgentCert | null;
  if (typeof c?.serial !== "string" || typeof c.agent?.id !== "string" || typeof c.agent.receipt_key !== "string" || typeof c.mandate?.sha256 !== "string") throw new Error(`${file} is not an agent certificate: put the certificate of this agent there`);
  return c;
}

/** --mandate, else STET_MANDATE, else the folder's own copy when it is the one of the certificate. */
function mandateFile(o: OwnSide): string | undefined {
  const named = o.mandateFile ?? (process.env.STET_MANDATE?.trim() || undefined);
  if (named !== undefined) return named;
  const copy = join(stetDir(o.root), "agent", "mandate.json");
  return existsSync(copy) && sha(readFileAt(copy)) === o.cert.mandate.sha256 ? copy : undefined;
}

/** The mandate that decides: the signed file, or what the certificate says about it. A string: why there is none. */
function mandateFor(o: OwnSide): { doc: MandateDoc; path: string; file?: ReturnType<typeof loadMandateBytes> } | string | Shown {
  const file = mandateFile(o);
  const of = o.cert.mandate;
  if (file !== undefined) {
    if (o.mandateFile === undefined && existsSync(resolve(file))) readFileAt(resolve(file));
    else if (o.mandateFile === undefined) return `STET_MANDATE names ${file}, and there is no such file: set it to the mandate file, pass --mandate <file>, or unset it`;
    const m = loadMandateBytes(file);
    if (sha(m.bytes) !== of.sha256) return `${o.mandateFile === undefined ? "STET_MANDATE" : "--mandate"} is not the certificate's mandate (sha256 differs): after a change of the mandate, get the certificate issued (or self-declare) again`;
    if (m.agent !== undefined && m.agent !== o.cert.agent.id) return `the mandate is for ${m.agent}, the certificate for ${o.cert.agent.id}`;
    return { doc: m.doc, path: file, file: m };
  }
  const sum = of.summary;
  if ((o.cert as unknown as { _sd?: unknown[] })._sd?.length) return "the certificate hides fields, and one of them can be a limit: pass the mandate itself with --mandate <file>, or set STET_MANDATE";
  if (!sum) return `the certificate does not say what its mandate allows (format ${String(of.format)}): a mandate that Stet cannot read allows no deal`;
  // The rules about mandate signatures need the file.
  const changed = policyProblem(o.root);
  if (changed) return changed;
  if (process.env.STET_REQUIRE_MANDATE_SIGNATURE === "1" || loadConfig(o.root).mandate.require_signature) return "mandate_unsigned: this folder needs a signed mandate (mandate.require_signature): pass the mandate with --mandate <file>, or set STET_MANDATE";
  return { doc: summaryAsMandate(sum), path: "the certificate's mandate summary" };
}

/** Own certificate: this folder's key, and good today as far as it can say so itself. */
function ownCertProblem(root: string, cert: AgentCert): string | undefined {
  if (!samePublicKey(publicKeyPem(root), cert.agent.receipt_key)) return "this folder's key is not the receipt_key of the certificate: sign deals from the agent's own folder";
  const v = verifyCert(cert, { roots: trustRoots().roots, on: today() });
  const self = cert.level === "self_declared";
  const bad = v.reasons.filter((r) => ["bad_format", "not_yet_valid", "expired", ...(self ? ["bad_signature"] : [])].includes(r));
  return bad.length ? `this agent's own certificate ${cert.serial} is not good today: ${v.details.filter((d) => bad.some((r) => d.startsWith(r))).join("; ")}` : undefined;
}

/** STOP and the status of the own certificate. Apart from the rest, because the registry can take seconds. */
async function ownStatus(o: OwnSide): Promise<{ refuse?: Refuse; open: OpenPoint[] }> {
  const { root, cert } = o;
  const open: OpenPoint[] = [];
  const refuse = (why: string | Shown, kill_switch?: true) => ({ refuse: deny(why, kill_switch ? { kill_switch } : {}), open });
  const stop = await killSwitch(root);
  if (stop.halt !== undefined) return refuse(message(stop.halt, stop), true);
  const env = process.env.STET_CERT?.trim() || undefined;
  // A self-declared certificate has no status. STET_CERT is the switch of stet act check, so it counts for that one too.
  const mine = o.certFile !== undefined && cert.level !== "self_declared" ? certArg(o.certFile) : undefined;
  const options = { ...o.status, until: performance.now() + STATUS_TOTAL_MS }; // both certificates together
  for (const ref of new Set([...(mine ? [mine] : []), ...(env ? [certArg(env)] : [])])) {
    const ks = await killSwitch(root, { ref, options });
    const unknown = o.certDefault && ref === mine && !(env && certArg(env) === mine) && ks.halt !== undefined && !!ks.cert?.reasons.length && ks.cert.reasons.every((r) => UNKNOWN_STATUS.includes(r));
    if (ks.cert?.operator_hint) warn(say`stet: ${message(ks.cert.operator_hint, ks.cert)}`);
    if (unknown) open.push({ code: "own_certificate_status", detail: `this agent's own certificate ${cert.serial}: nobody could tell if it was revoked: ${ks.halt}` });
    else if (ks.halt !== undefined) return refuse(ks.halt, true);
    else if (ks.cert?.serial !== undefined && ks.cert.serial !== cert.serial) return refuse(`STET_CERT is ${ks.cert.serial}, and the deal would be signed with ${cert.serial}`);
  }
  if (cert.level !== "self_declared" && !mine) open.push({ code: "own_certificate_status", detail: `this agent's own certificate ${cert.serial}: its status was not checked` });
  return { open };
}

/** What stet deal verify says about the finished deal. `mandate`: the own one, when the own certificate hides a part of it. */
type Rules = (deal: Deal, mandate: MandateSummary | undefined) => DealCheck;

/**
 * The rules of verifyDeal for a deal with this side's signature (v2). This side is not asked about its own certificate
 * again: ownStatus did it, and what it could not tell is a point of its own.
 */
function rulesFor(o: OwnSide, w: { certs?: (AgentCert | Presentation)[]; certChecks?: Record<string, CertCheck>; issuer?: IssuerDoc; offer?: true }): Rules {
  const mine = sha(canonical(o.cert));
  const good: CertCheck = { valid: true, status: "certified", label: null, reasons: [], details: [], warnings: [] };
  const certChecks = { ...w.certChecks, ...(o.cert.level === "self_declared" ? {} : { [mine]: good }) };
  return (deal, mandate) => verifyDeal(deal, { certs: [...(w.certs ?? []), o.cert], certChecks, issuer: w.issuer, offer: w.offer, ...(mandate ? { mandates: { [mine]: mandate } } : {}) });
}
const notValid = (why: string[]) => say`${command("stet deal verify")} would refuse the finished deal, so it is not signed: ${joined(why, "; ")}`;

/**
 * The dates of the certificate, the mandate with today's sum, a person's yes, the reservation of the amount: in this
 * order, after ownStatus. The first one that does not hold ends it, and nothing is signed. `open` gets what was not checked.
 * `rules` (v2): a deal that stet deal verify would refuse gets no signature. The other party writes the time of an offer,
 * so it could else take the signature and say later that the deal does not hold.
 */
function gate(o: OwnSide, deal: Deal, i: 0 | 1, role: string, open: OpenPoint[], rules?: Rules): { pass: DealPass } | Refuse {
  const { root, cert } = o;
  const t = deal.terms;
  const tool = DEAL_TOOLS[i];
  const started_at = new Date().toISOString();
  const bad = ownCertProblem(root, cert);
  if (bad) return deny(bad);
  const m = mandateFor(o);
  if (typeof m === "string" || !("doc" in m)) return deny(m);
  if (!m.file) open.push({ code: "mandate_end", detail: "the certificate does not say when the mandate of this agent ends, so that was not checked: pass --mandate <file>, or set STET_MANDATE" });
  // Since 0.30: a deal has two certificates of its own, and its terms name no other agent for such a rule.
  if ([...(m.doc.arg_rules?.get(t.action)?.values() ?? [])].some((r) => r.certified_agent)) return deny(`the mandate needs a certified agent in an argument of ${t.action} (certified_agent), and the terms of a deal have no such field: use another action for deals`);
  // Since 0.32: nobody reads a payee list for the terms of a deal, and its receipt would not name one.
  if (m.doc.history?.some((r) => r.action === t.action)) return deny(`the mandate has a history rule for ${t.action}, and Stet does not check one for a deal: use another action for deals`);
  if ([...(m.doc.arg_rules?.get(t.action)?.values() ?? [])].some((r) => r.payee_list)) return deny(`the mandate has a payee list for an argument of ${t.action} (payee_list), and Stet does not check one for a deal: use another action for deals`);
  const input = { action: t.action, amount: t.amount, currency: t.currency };
  const call = { ...input, ...dealArgs(t) };
  const d = m.file ? checkAction(root, call, m.file) : decideToday(root, m.doc, call);
  const terms = m.doc.limits?.find((l) => l.action === t.action && l.currency === t.currency);
  const none = [...(terms?.approval_sum_by ?? []), ...(terms?.once_by ?? [])].find((n) => !Object.hasOwn(call.args, n));
  if (none !== undefined) return deny(`the mandate compares ${t.action} by the argument ${JSON.stringify(none)} (approval_sum_by or once_by), and the terms of a deal have no such field: use another action for deals`);
  if (d.decision === "deny") return deny(message(d.why, d));

  const me = { role, agent: cert.agent.id, cert_sha256: sha(canonical(cert)) };
  const draft = draftOf(deal, i, me);
  const draft_sha256 = sha(canonical(draft));
  const hides = (cert as unknown as { _sd?: unknown[] })._sd?.length;
  const known = hides && m.file ? mandateFileSummary(m.file.bytes) : undefined;
  if (rules) {
    // Before a person is asked and an amount is held: only the signature and the approval are still missing.
    const v = rules({ ...dealBody(deal), parties: [...deal.parties, { ...me, cert: cert.serial, mandate_sha256: cert.mandate.sha256, ts: started_at, sig: "-" }] }, known);
    const why = v.details.filter((x) => ![`bad_sig: ${me.agent}: `, `approval_missing: ${me.agent}: `].some((s) => x.startsWith(s)));
    if (why.length) return deny(notValid(why));
    if (known) {
      const show = command(`stet agent present --reveal ${shellArg(`mandate.summary.limits.${t.action}`) ?? "mandate.summary.limits.<action>"}`);
      open.push({ code: "limit_hidden", ...said("detail", say`the certificate of this agent hides fields: others see that the deal is inside its mandate only when it shows them (${show})`) });
    }
  }
  let approval: Approval | undefined;
  let approvedBy: string | undefined;
  if (d.decision === "ask") {
    const ask = (why: string, more: Partial<Refuse> = {}): Refuse => ({ decision: "ask", why, draft_sha256, ...more });
    if (!m.doc.approvers?.length) {
      if (o.approvedBy === undefined) return ask(`${d.why}. The mandate names no approvers, so a signed approval cannot be checked: a person who approves runs this command in a terminal with --approved-by person:<email>`);
      if (!/^person:.+/.test(o.approvedBy)) return deny("--approved-by must be person:<email>");
      approvedBy = o.approvedBy;
    } else {
      const problems = o.approval === undefined ? [] : checkApproval(root, o.approval, { agent: me.agent, ...input, tool, executor_key_sha256: keyFingerprint(publicKeyPem(root)), args_sha256: draft_sha256, at: started_at, require_args: true, signed_after: d.signed_after }, m);
      if (o.approval === undefined || problems.length) return ask(d.why, problems.length ? { approval_problems: problems } : {});
      approval = o.approval as Approval;
    }
  }
  if (approval) approvalNonces(root); // throws when its place cannot be used: before anything is reserved
  const held = reserveSpend(root, [{ m: m.doc }], { agent: me.agent, ...input, started_at, by: "deal", decision: d.decision, signed_after: d.signed_after, sum_keys: d.sum_keys });
  if (held.why !== undefined) return deny(held.why);
  const release = () => held.id !== undefined && releaseReservation(root, held.id);
  try {
    // The status can take seconds: the stop once more, as the gateway does.
    const late = stopState(root);
    if (late) return release(), deny(message(late.why, late), { kill_switch: true });
    if (approval && !reserveNonce(root, approval.nonce, { agent: me.agent, action: t.action, args_sha256: draft_sha256 })) return release(), { decision: "ask", why: d.why, draft_sha256, approval_problems: ["this approval is reserved by another call already (same nonce): ask the person again"] };
  } catch (e) {
    release();
    throw e;
  }
  let used = false;
  const pass: Omit<DealPass, typeof checkedHere> = {
    cert,
    role,
    draft_sha256,
    ...(approval ? { approval } : {}),
    signed(finished) {
      if (used) throw new Error("one check allows one signature");
      used = true;
      const v = rules?.(finished, known);
      if (v && v.status !== "valid") {
        release();
        throw failure(notValid(v.details));
      }
      // The points that stet deal verify will name about this side. About the other one the caller has them.
      open.push(...(v?.not_checked ?? []).filter((x) => x.detail.startsWith(`${me.agent}: `)));
      const before = readReceipts(root).length;
      try {
        recordAction(root, { ...input, agent: me.agent, tool, argsSha256: draft_sha256, outcome: "ok", decision: d.decision, startedAt: started_at, approval, approvedBy, argsChecked: d.args_checked, argsRulesSha256: d.args_rules_sha256, sumKeys: d.sum_keys, mandateFile: m, reservation: held.id });
      } catch (e) {
        if (readReceipts(root).length === before) release();
        throw new Error(`nothing was signed: ${(e as Error).message}`);
      }
      writeReceipt(root, { kind: "deal", agent: me.agent, tool: i ? "deal_accept" : "deal_offer", facts: [], deal_sha256: dealSha(finished) });
    },
  };
  return { pass: pass as DealPass };
}

const dealsDir = (root: string) => join(stetDir(root), "deals");
const fileFor = (root: string, id: string, suffix: string) => join(dealsDir(root), `${id}${suffix}`);
const same = (a: unknown, b: unknown) => canonical(a ?? null) === canonical(b ?? null);

/**
 * Refused: say it, and for an ask leave the draft for the person, with the command that approves it. The other party
 * chooses the id of an offer, so the hash of the draft is in each file name and in the command: another offer with the
 * same id is another file, and a file that was changed is not approved.
 */
function notSigned(o: OwnSide, r: Refuse, deal: Deal, i: 0 | 1, role: string, open: OpenPoint[]): NotSigned {
  const { root, cert } = o;
  const t = deal.terms;
  if (r.decision !== "ask") return { ...r, action: t.action };
  // The exact bytes that the approval hashes: stet act approve --args-file <draft> needs no other tool.
  const doc = draftOf(deal, i, { role, agent: cert.agent.id, cert_sha256: sha(canonical(cert)) });
  const text = canonical(doc);
  const hash = sha(text);
  const file = fileFor(root, deal.id, `.${hash.slice(0, 32)}${i ? ".accept-draft.json" : ".draft.json"}`);
  refuseLinks(root, file);
  if (!existsSync(file)) writeInside(root, file, text);
  else if (sha(readFileAt(file)) !== hash) throw new Error(`${file} was changed: it is not the draft of this deal. Move it away and run the command again`);
  const mandate = mandateFile(o);
  const out = fileFor(root, deal.id, `.${hash.slice(0, 32)}.approval.json`);
  const beside = [cert.agent.id, t.action, resolve(file), resolve(out), ...(mandate ? [resolve(mandate)] : [])];
  const arg = (v: string) => shellArg(v, beside) ?? "<a value that is not safe to paste>";
  const command = ["stet act approve", `--agent ${arg(cert.agent.id)}`, `--action ${arg(t.action)}`, `--amount ${arg(t.amount)} --currency ${arg(t.currency)}`, `--args-file ${arg(resolve(file))}`, `--args-sha256 ${hash}`, `--tool ${DEAL_TOOLS[i]}`, `--executor-key ${keyFingerprint(cert.agent.receipt_key)}`, "--by person:<you> --key <your person.pem>", ...(mandate ? [`--mandate ${arg(resolve(mandate))}`] : []), `--out ${arg(resolve(out))}`].join(" ");
  const named = cert.mandate.summary?.approvers?.length || mandate;
  return { ...r, action: t.action, draft: file, draft_doc: doc, ...(named ? { approve_command: command } : {}), ...(open.length ? { not_checked: open } : {}) };
}

/** Saved after the signature: a file that cannot be written must not lose it, so the caller shows the document then. */
function keep(root: string, file: string, doc: object): string | undefined {
  try {
    writeNew(root, file, JSON.stringify(doc, null, 2) + "\n");
    return undefined;
  } catch (e) {
    return `signed, but not saved (${(e as Error).message}): keep the document of this answer`;
  }
}

export interface Signed {
  deal: Deal;
  file: string;
  /** This offer was signed here before: the same document again, and no new signature. */
  already_signed?: true;
  warning?: string;
  /** What could not be checked before the signature: about this side, and (accept) about the other party. */
  not_checked?: OpenPoint[];
}

/** One at a time in this folder, from "signed before?" up to the saved deal: two at once must not both sign. */
const locked = <T>(root: string, fn: () => T): T => withStateLock(dealsDir(root), fn, { what: "deals folder" });
/** Is party `i` of a saved deal a signature of this very certificate? */
const isMine = (d: Deal, i: 0 | 1, cert: AgentCert) => d.parties[i]?.cert_sha256 === sha(canonical(cert)) && verifyWith(cert.agent.receipt_key, signedBody(d, i), d.parties[i]!.sig, { allowP256: true });

/** The signature that this folder made for a draft, by its act receipt. */
const signedBefore = (root: string, draftSha256: string, tool: string) => readReceipts(root).find(({ receipt: r }) => r.kind === "act" && r.tool === tool && r.args_sha256 === draftSha256 && r.outcome === "ok")?.receipt;

/** Take a draft that makeOffer left for a person: the same id, terms and other side, for this certificate only. */
function fromDraft(x: unknown, cert: AgentCert): { deal: Deal; role: string } {
  const d = x as Partial<ReturnType<typeof draftOf>> | null;
  const b = d?.deal as Omit<Deal, "parties"> | undefined;
  if (d?.type !== "stet-deal-draft" || d.v !== 1 || d.first_party !== undefined || !b || typeof b !== "object" || typeof d.party?.role !== "string" || !d.party.role) throw new Error("--draft is not a draft of an offer (.stet/deals/<id>.<hash>.draft.json)");
  checkDealId(b.id);
  const bad = termsProblems(b.terms);
  if (bad.length) throw new Error(`--draft: ${bad.join("; ")}`);
  const deal = { ...dealBody(b), parties: [] } as Deal;
  // The rest must be exactly what draftOf makes, else the approval is for something that is not shown here.
  if ((b.v !== 1 && b.v !== 2) || !same(d, draftOf(deal, 0, { role: d.party.role, agent: cert.agent.id, cert_sha256: sha(canonical(cert)) }))) throw new Error("--draft was made for another certificate, or was changed: make a new offer");
  return { deal, role: d.party.role };
}

/** First party: check, sign and save an offer (stet deal offer, stet_deal_offer). */
export async function makeOffer(o: OwnSide, w: { terms: DealTerms; role?: string; to?: AgentCert | Presentation } | { draft: unknown }): Promise<Signed | NotSigned> {
  const { deal: draft, role } = "draft" in w ? fromDraft(w.draft, o.cert) : { deal: draftOffer(o.cert, w.terms, w.to), role: w.role ?? "buyer" };
  // The certificate that it names must be good on the day of the offer: else nobody can ever accept it.
  const to = "draft" in w || w.to === undefined ? undefined : issuedOf(w.to);
  if (to && (today() < to.not_before || today() > to.expires)) throw new Error(`--to: the certificate ${to.serial} is good from ${to.not_before} to ${to.expires}, not today, so no deal with it would hold: ask ${to.agent.id} for the one of today`);
  const file = fileFor(o.root, draft.id, ".offer.json");
  refuseLinks(o.root, file); // before anything is signed
  const doc = draftOf(draft, 0, { role, agent: o.cert.agent.id, cert_sha256: sha(canonical(o.cert)) });
  const s = await ownStatus(o);
  return locked(o.root, () => {
    // The id is in the draft, and a caller can write one: an id stands for one offer.
    if (existsSync(file)) {
      const saved = readSaved(file);
      if (saved?.parties.length === 1 && isMine(saved, 0, o.cert) && same(draftOf({ ...saved, parties: [] }, 0, saved.parties[0]!), doc)) return { deal: saved, file, already_signed: true };
      throw new Error(`${file} holds another offer with the same id, or cannot be read: it is not replaced. Make a new offer`);
    }
    const was = signedBefore(o.root, sha(canonical(doc)), DEAL_TOOLS[0]);
    if (was) throw new Error(`this draft was signed already (receipt ${was.id}), and ${file} is not there: make a new offer`);
    const g = s.refuse ?? gate(o, draft, 0, role, s.open, draft.v === 2 ? rulesFor(o, { offer: true }) : undefined);
    if (!("pass" in g)) return notSigned(o, g, draft, 0, role, s.open);
    const deal = offerDeal(o.root, draft, g.pass);
    const warning = keep(o.root, file, deal);
    return { deal, file, ...(warning ? { warning } : {}), ...(s.open.length ? { not_checked: s.open } : {}) };
  });
}

function readSaved(file: string): Deal | undefined {
  try {
    const d = parseStrictJson(readFileSync(file, "utf8")) as Deal;
    return d?.type === "stet-deal" && Array.isArray(d.parties) && d.parties.length > 0 && d.terms ? d : undefined;
  } catch {
    return undefined;
  }
}

export interface AcceptInput {
  offer: Deal;
  role?: string;
  certs?: (AgentCert | Presentation)[]; // the first party's certificate
  issuer?: IssuerDoc; // the issuer's document, when that certificate is from an issuer
  online?: AgentVerifyOptions; // ask the registry about it
}

/**
 * Second party (stet deal accept, stet_deal_accept): the first party is checked as stet deal verify does it, then this
 * agent's own side by the gate. An offer that was accepted here before gives the saved deal back.
 */
export async function acceptOffer(o: OwnSide, w: AcceptInput): Promise<Signed | NotSigned> {
  const { root } = o;
  const offer = w.offer;
  const certs = w.certs ?? [];
  const role = w.role ?? "seller";
  checkDealId(offer?.id); // the other party chose it, and it names a file here
  const file = fileFor(root, offer.id, ".json");
  refuseLinks(root, file);
  /** Signed here before? The saved deal then; an error when the id stands for something else. */
  const before = (under: "lock" | "no lock"): Signed | undefined => {
    let mine: Deal | undefined;
    if (existsSync(file)) {
      const saved = readSaved(file);
      // Without the lock, an accept of an older Stet can be in the middle of writing it.
      if (!saved && under === "no lock") return void checkOffer(o.cert, offer, role, certs);
      if (!saved || dealSha(saved) !== safeSha(offer)) throw new Error(`${file} holds another deal with the same id, or cannot be read: check it and move it away`);
      if (!same(saved.parties[0], offer.parties?.[0])) throw failure(say`${file} holds this deal with another signature of a party: it is not replaced. Check both with ${command("stet deal verify")}, or move it away`);
      if (!isMine(saved, 1, o.cert)) throw new Error(`${file} holds this deal with the signature of another certificate: it is not replaced`);
      mine = saved;
    }
    checkOffer(o.cert, offer, role, certs);
    if (mine) return { deal: mine, file, already_signed: true };
    if (under === "no lock") return undefined; // another accept can be between its receipt and its file now
    // v1: another offer with the same id and terms has the same hash, and old records about the first deal hold for it too.
    const was = readReceipts(root).find(({ receipt: r }) => r.kind === "deal" && r.tool === "deal_accept" && r.deal_sha256 === dealSha(offer))?.receipt;
    if (was) throw new Error(`this offer was accepted here already (receipt ${was.id}), and ${file} is not there: put the signed deal back, or ask for a new offer. A second signature is not made`);
    return undefined;
  };
  const done = before("no lock");
  if (done) return done;
  const { open: about, certChecks } = await checkFirstParty(offer, w);
  const s = await ownStatus(o);
  return locked(root, () => {
    const meanwhile = before("lock");
    if (meanwhile) return meanwhile;
    const g = s.refuse ?? gate(o, offer, 1, role, s.open, offer.v === 2 ? rulesFor(o, { certs, certChecks, issuer: w.issuer }) : undefined);
    if (!("pass" in g)) return notSigned(o, g, offer, 1, role, [...s.open, ...about]);
    const deal = acceptDeal(root, offer, g.pass, certs);
    const warning = keep(root, file, deal);
    const open = [...s.open, ...about];
    return { deal, file, ...(warning ? { warning } : {}), ...(open.length ? { not_checked: open } : {}) };
  });
}

/**
 * The other side of an offer, before this agent signs. The deal is complete only now, so its certificate must be good
 * on the day of the offer, which its maker wrote, and today too. Throws, or says what it could not check.
 */
async function checkFirstParty(offer: Deal, w: AcceptInput): Promise<{ open: OpenPoint[]; certChecks?: Record<string, CertCheck> }> {
  const first = offer.parties[0]!;
  if (Date.parse(first.ts) > Date.now() + SKEW_MS) throw new Error(`the offer has a time in the future (${first.ts}), so it is not signed: is a clock wrong?`);
  const certs = w.certs ?? [];
  if (!certs.length) return { open: [{ code: "offer", detail: `the certificate of ${first.agent} was not given, so nothing about it was checked: its signature, its mandate, and if the certificate is expired or revoked. Add --certs <their certificate>, and --online` }] };
  const reads = w.online?.reads ?? new Map();
  const certChecks = w.online ? await checkDealCerts(offer, certs, { ...w.online, reads }, true) : undefined;
  const v = verifyDeal({ ...dealBody(offer), parties: offer.parties }, { certs, certChecks, issuer: w.issuer, offer: true });
  if (v.status !== "valid") throw new Error(`the offer does not hold, so it is not signed: ${v.details.join("; ")}`);
  const cert = certs.map(issuedOf).find((c) => sha(canonical(c)) === first.cert_sha256)!;
  const no = (why: string[]) => new Error(`the certificate of ${first.agent} is not good today, so the offer is not signed: ${why.join("; ")}`);
  const own = verifyCert(cert, { roots: trustRoots().roots, on: today(), issuer: w.issuer });
  const dates = own.details.filter((d) => /^(expired|not_yet_valid)\b/.test(d));
  if (dates.length) throw no(dates);
  if (w.online) {
    const now = (await checkDealCerts({ ...offer, parties: [{ ...first, ts: `${today()}T00:00:00Z` }] }, certs, { ...w.online, reads }, true))[first.cert_sha256];
    if (now && now.status !== "self_declared" && !now.valid) throw no([now.reasons.join(", "), ...now.details]);
  }
  return { open: v.not_checked, certChecks };
}

/** An offer of any shape: a hash, or nothing that equals one. */
function safeSha(d: Deal): string {
  try {
    return dealSha(d);
  } catch {
    return "";
  }
}

/** To agree to a cancel gives up a right, so a stopped agent does not do it. To ask for one stays possible. */
export function agreeToCancel(root: string, cert: AgentCert, deal: Deal, cancel: DealCancel): DealCancel | NotSigned {
  const stop = stopState(root);
  if (stop) return { decision: "deny", why: stop.why, action: "accept-cancel", kill_switch: true };
  return acceptCancel(root, cert, deal, cancel);
}
