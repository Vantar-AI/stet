// Trust pages (PAGES.md): what a company sends to a page server, who may send it, and what a page shows. SECURITY CODE.
// Three rules:
// - a request counts only when the domain of the company names the agent AND the key that signed the request.
// - nothing here is a stored verdict: the state is found again each time, with the checks of `stet agent verify`.
// - `stet page publish` shows what becomes public with agentPage, the same function that makes the page.
// This file runs in the browser too: no files, no network.
import { historyProblems, historyText, type HistoryRule } from "./historyrules";
import { answerSheet, SOURCE_LABEL, type Answer, type Finding, type Source } from "./answers";
import { answersProblems, checkAnswers, MAX_ANSWER_DOCS, type AnswersDoc } from "./answersdoc";
import { AGENT_ID_RE, certCheckFacts, certSha, certShapeProblems, LEVEL_LABEL, openWarnings, supersededSerials, verifyCert, type AgentCert, type CertCheck, type Level } from "./agentcert";
import { applyDisclosures } from "./disclose";
import { addEvidence, emptyResolved, EVIDENCE_DOMAIN_RE, MAX_EVIDENCE_ENTRIES, issuerDomain, keysDocProblems, operatorControlled, registrableDomain, statementSha, type EvidenceKeys, type Resolved } from "./evidence";
import { STALE_GRACE_MS, testerAccredited, verifyLog, verifyRevocations, type IssuerDoc, type RevocationList } from "./issuer";
import { saysPlainly, saysWord } from "./lookalike";
import { DEFAULT_REGISTRY } from "./trust";
import { directoryHasKey } from "./wba";
import { canonical, keyFingerprint, publicKeyAlg, publicPemOf, sha, sealWith, verifySealed, type SigningKey } from "./keys";

export const PAGE_ACTIONS = ["publish", "withdraw", "search", "share", "unshare", "links"] as const;
export { oneReading } from "./issuer";
export type PageAction = (typeof PAGE_ACTIONS)[number];
/** What a company can show in addition. `files` offers the signed files themselves, so it includes the other three. */
export const SHOW = ["people", "limits", "notes", "files"] as const;
export type Show = (typeof SHOW)[number];

export const MAX_PAGE_REQUEST = 512 * 1024;
export const MAX_SEALED = 256 * 1024; // characters of base64url
export const MAX_SHARE_DAYS = 90;
export const MAX_REQUEST_AGE_MS = 10 * 60_000;
export const MAX_REQUEST_AHEAD_MS = 5 * 60_000;
/** "Current" needs a reading of the domain (and of the other files on the web) that is not older than this. */
export const FRESH_MS = 3 * 3_600_000;
/** A domain that cannot be read keeps its names and answers this long, without "Current". After that only the state stays. */
export const DOMAIN_GRACE_MS = 7 * 86_400_000;

export interface PublishBody {
  certificate: AgentCert;
  answers: AnswersDoc[];
  show: Show[];
  hide?: "contact"[]; // the contact address is on the page unless the company says no
}
export interface ShareBody {
  id: string;
  until: string; // YYYY-MM-DD, last day
  sealed: string;
  proof_sha256: string; // the sha256 of what shareProof makes from the key: without the key nobody gets the sealed text
}
export interface PageRequest {
  v: 1;
  type: "stet-page-request";
  site: string; // the server that this request is for
  agent: string;
  do: PageAction;
  issued: string; // ISO time with milliseconds: also the order of the requests of one agent
  key: string; // SPKI PEM of the receipt key
  body: PublishBody | ShareBody | { id: string } | { on: boolean } | Record<string, never>;
  sig: string;
}

const obj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const ID_RE = /^[A-Za-z0-9_-]{22}$/;
const B64U = /^[A-Za-z0-9_-]+$/;
const day = (v: unknown): v is string => typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(`${v}T00:00:00Z`)) && new Date(`${v}T00:00:00Z`).toISOString().slice(0, 10) === v;
const ISO_MS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
/** An ISO time in UTC of a day that exists. Date.parse alone also reads "25 Dec 2026 (some words)", and a page shows the text. */
const utc = (v: unknown): v is string => typeof v === "string" && /^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?Z$/.test(v) && day(v.slice(0, 10));
/** Only for pages: `stet agent verify` reads a certificate with another form of time as before. */
const timeProblems = (cert: AgentCert): string[] => {
  const s = cert.mandate.signature;
  return [...(utc(cert.issued) ? [] : ["issued must be an ISO time in UTC"]), ...(s === undefined || utc(s.signed_at) ? [] : ["mandate.signature.signed_at must be an ISO time in UTC"])];
};
const extra = (x: Record<string, unknown>, keys: string[], at: string) => Object.keys(x).filter((k) => !keys.includes(k)).map((k) => `unknown field ${at}${k}`);

/** The address of a page server: an https origin, nothing after it. A local server for tests may use http. */
export function siteProblem(v: unknown): string | undefined {
  if (typeof v !== "string") return "must be a text";
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    return "is not an address like https://pages.example";
  }
  const local = u.hostname === "localhost" || u.hostname === "127.0.0.1";
  if (u.protocol !== "https:" && !(local && u.protocol === "http:")) return "must start with https://";
  return u.origin === v ? undefined : "must be only https:// and the host name";
}

const OURS = ["stet", "vantar"] as const;
const LEVELS = ["verified", "audited", "certified"] as const;
/** Together with our name, these say that we checked something, or that the company is ours. */
const CLAIM = [...LEVELS, "by", "from", "checked", "approved", "tested", "trusted", "official", "partner", "accredited", "group"] as const;
const MAX_LIST = 200; // entries of each list in a mandate
const isOurs = (domain: unknown) => registrableDomain(String(domain)) === registrableDomain(new URL(DEFAULT_REGISTRY).hostname);
/**
 * The texts that a company writes itself are short, one line, and do not look like a word of Stet (lookalike.ts). A Stet
 * certificate may carry such a word in the legal name: there Stet checked it. And Stet may name itself on its own domain.
 */
export function textProblems(cert: AgentCert): string[] {
  const p: string[] = [];
  const text = (field: string, v: unknown, max: number, not: readonly string[] = []) => {
    if (typeof v !== "string") return;
    if (v.length > max) p.push(`${field} is longer than ${max} characters`);
    if (/[\p{Cc}\p{Zl}\p{Zp}]/u.test(v)) p.push(`${field} must be one line`);
    if (v.length <= max && not.length && saysWord(v, not)) p.push(`${field} must not say ${not.includes("verified") ? "Stet, Vantar, Verified, Audited or Certified" : "Stet or Vantar"}: the page says that itself when it holds`);
  };
  const ours = isOurs(cert.operator.domain) ? [] : OURS;
  const self = cert.level === "self_declared" ? ours : [];
  text("agent.name", cert.agent.name, 80, [...ours, ...LEVELS]);
  text("agent.purpose", cert.agent.purpose, 500, self);
  text("agent.runtime.model", cert.agent.runtime?.model, 200, self);
  text("agent.runtime.host", cert.agent.runtime?.host, 200, self);
  const legal = cert.operator.legal_name;
  text("operator.legal_name", legal, 200, saysPlainly(legal, self) && !saysWord(legal, CLAIM) ? [] : self); // "Stet Oy" stays, with a warning
  for (const k of ["jurisdiction", "registration_id"] as const) text(`operator.${k}`, cert.operator[k], 200, self);
  const contact = cert.operator.contact;
  text("operator.contact", contact, 200, /\s/.test(String(contact)) ? self : []); // an address may have our name in it
  const m = cert.mandate.summary;
  const list = <T>(field: string, v: readonly T[] | undefined, each: (x: T) => void) => {
    if (!v) return;
    if (v.length > MAX_LIST) p.push(`mandate.summary.${field} has more than ${MAX_LIST} entries`);
    else v.forEach(each);
  };
  list("actions", m?.actions, (a) => text("mandate.summary.actions", a, 100));
  list("amount_actions", m?.amount_actions, (a) => text("mandate.summary.amount_actions", a, 100));
  list("limits", m?.limits, (l) => {
    text("mandate.summary.limits.action", l.action, 100);
    for (const k of ["max_per_action", "max_per_day", "currency", "approval_over"] as const) text(`mandate.summary.limits.${k}`, l[k], 40);
    for (const f of ["approval_sum_by", "once_by"] as const) for (const k of l[f] ?? []) text(`mandate.summary.limits.${f}`, k, 100);
  });
  list("approvers", m?.approvers, (a) => text("mandate.summary.approvers.id", a.id, 300));
  list("history", m?.history as { action?: unknown; first_time_by?: unknown[] }[] | undefined, (h) => {
    text("mandate.summary.history.action", h.action, 100);
    for (const k of h.first_time_by ?? []) text("mandate.summary.history.first_time_by", k, 100);
  });
  list("arg_rules", Object.keys(m?.arg_rules ?? {}), (k) => text("mandate.summary.arg_rules", k, 100));
  text("mandate.summary.human_approval_over", m?.human_approval_over, 60);
  return p;
}

/** Many honest companies have such a word in their name, so it is not refused. The page says what it does not mean. */
function nameWarning(name: string, domain: string): string | undefined {
  const big = (w: string) => `${w[0]!.toUpperCase()}${w.slice(1)}`;
  const w = saysWord(name, LEVELS);
  if (w) return `The word ${big(w)} is a part of this name. It does not say that somebody checked the company`;
  const our = isOurs(domain) ? undefined : saysPlainly(name, OURS);
  return our && `This name says ${big(our)}, or looks like it. The company is not Vantar Group LLC, which runs Stet`;
}

export function pageRequestProblems(v: unknown): string[] {
  if (!obj(v)) return ["not a JSON object"];
  const p = extra(v, ["v", "type", "site", "agent", "do", "issued", "key", "body", "sig"], "");
  if (v.v !== 1 || v.type !== "stet-page-request") p.push("not a stet-page-request v1");
  const site = siteProblem(v.site);
  if (site) p.push(`site ${site}`);
  if (typeof v.agent !== "string" || !AGENT_ID_RE.test(v.agent) || !EVIDENCE_DOMAIN_RE.test(domainOf(v.agent))) p.push("agent must be agent:<domain>/<name>");
  if (!PAGE_ACTIONS.includes(v.do as PageAction)) p.push(`do must be one of ${PAGE_ACTIONS.join(", ")}`);
  if (typeof v.issued !== "string" || !ISO_MS.test(v.issued) || Number.isNaN(Date.parse(v.issued))) p.push("issued must be an ISO time in UTC with milliseconds");
  if (typeof v.key !== "string" || v.key.length > 1000 || !publicKeyAlg(v.key)) p.push("key must be an Ed25519 or P-256 public key");
  if (typeof v.sig !== "string" || v.sig.length > 200) p.push("missing sig");
  if (!obj(v.body)) return [...p, "body must be an object"];
  const b = v.body;
  if (v.do === "publish") {
    p.push(...extra(b, ["certificate", "answers", "show", "hide"], "body."));
    const c = certShapeProblems(b.certificate);
    if (c.length) p.push(...c.slice(0, 5).map((x) => `certificate: ${x}`));
    else {
      const cert = b.certificate as AgentCert;
      if (cert.agent.id !== v.agent) p.push("the certificate is for another agent");
      if (cert.operator.domain !== domainOf(String(v.agent))) p.push("the certificate names another domain");
      p.push(...[...timeProblems(cert), ...textProblems(cert)].map((x) => `certificate: ${x}`));
      if (cert.level === "self_declared" && !/^self_[0-9a-f]{16}$/.test(cert.serial)) p.push("certificate: bad serial");
    }
    if (!Array.isArray(b.answers) || b.answers.length > MAX_ANSWER_DOCS) p.push(`answers must be a list of at most ${MAX_ANSWER_DOCS} signed files`);
    else b.answers.forEach((a, i) => answersProblems(a).slice(0, 3).forEach((x) => p.push(`answers[${i}]: ${x}`)));
    if (!Array.isArray(b.show) || new Set(b.show).size !== b.show.length || !b.show.every((s) => SHOW.includes(s as Show))) p.push(`show must be a list of ${SHOW.join(", ")}`);
    else if (b.show.includes("files") && b.show.length !== SHOW.length) p.push("show: files includes people, limits and notes, so name them all");
    if (b.hide !== undefined && !(Array.isArray(b.hide) && b.hide.length === 1 && b.hide[0] === "contact")) p.push('hide can only be ["contact"]');
    else if (b.hide && Array.isArray(b.show) && b.show.includes("files")) p.push("hide: the contact address is in the files, so a page with files cannot hide it");
  } else if (v.do === "share") {
    p.push(...extra(b, ["id", "until", "sealed", "proof_sha256"], "body."));
    if (typeof b.proof_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(b.proof_sha256)) p.push("body.proof_sha256 must be a sha256 hex digest");
    if (typeof b.id !== "string" || !ID_RE.test(b.id)) p.push("body.id must be 16 random bytes in base64url");
    if (!day(b.until)) p.push("body.until must be YYYY-MM-DD");
    if (typeof b.sealed !== "string" || !B64U.test(b.sealed) || b.sealed.length > MAX_SEALED) p.push(`body.sealed must be base64url of at most ${MAX_SEALED} characters`);
  } else if (v.do === "unshare") {
    p.push(...extra(b, ["id"], "body."));
    if (typeof b.id !== "string" || !ID_RE.test(b.id)) p.push("body.id must be the id of a link");
  } else if (v.do === "search") {
    p.push(...extra(b, ["on"], "body."));
    if (typeof b.on !== "boolean") p.push("body.on must be true or false");
  } else p.push(...extra(b, [], "body."));
  return p;
}

export const domainOf = (agent: string): string => AGENT_ID_RE.exec(agent)?.[1] ?? "";
export const nameOf = (agent: string): string => AGENT_ID_RE.exec(agent)?.[2] ?? "";
export const newId = (): string => b64u(crypto.getRandomValues(new Uint8Array(16)));

export function signPageRequest(key: SigningKey, r: { site: string; agent: string; do: PageAction; body: PageRequest["body"]; now?: Date }): PageRequest {
  const body = { v: 1 as const, type: "stet-page-request" as const, site: r.site, agent: r.agent, do: r.do, issued: (r.now ?? new Date()).toISOString(), key: publicPemOf(key), body: r.body };
  const doc = sealWith(key, JSON.parse(JSON.stringify(body)) as typeof body) as PageRequest;
  const p = pageRequestProblems(doc);
  if (p.length) throw new Error(p.join("; "));
  return doc;
}

export type PageRefusal = "bad_request" | "bad_signature" | "wrong_site" | "wrong_time" | "not_authorized" | "older_request" | "older_certificate" | "bad_certificate" | "cannot_check" | "not_found" | "too_many" | "hidden" | "closed";

/** Shape, signature, server and time. Needs no network: a server calls this before it reads the domain. */
export function checkPageRequest(v: unknown, o: { site: string; now: Date }): { ok: true; request: PageRequest } | { ok: false; code: PageRefusal; why: string } {
  const p = pageRequestProblems(v);
  if (p.length) return { ok: false, code: "bad_request", why: p.slice(0, 5).join("; ") };
  const r = v as PageRequest;
  if (!verifySealed(r.key, r, { allowP256: true })) return { ok: false, code: "bad_signature", why: "the signature does not match the key in the request" };
  if (r.site !== o.site) return { ok: false, code: "wrong_site", why: `the request is for ${r.site}, not for ${o.site}` };
  const age = o.now.getTime() - Date.parse(r.issued);
  if (age > MAX_REQUEST_AGE_MS || age < -MAX_REQUEST_AHEAD_MS) return { ok: false, code: "wrong_time", why: "the request must be at most 10 minutes old: check the clock of the computer that signed it" };
  if (r.do === "publish") {
    // A date that is still to come would stand over every newer certificate of the company.
    const ahead = (x: string | undefined) => x !== undefined && !(Date.parse(x) <= o.now.getTime() + MAX_REQUEST_AHEAD_MS);
    const b = r.body as PublishBody;
    if (ahead(b.certificate.issued) || ahead(b.certificate.mandate.signature?.signed_at)) return { ok: false, code: "bad_certificate", why: "the certificate is dated in the future: check the clock of the computer that made it, and make a new one" };
    if (b.answers.some((a) => ahead(a.issued))) return { ok: false, code: "bad_certificate", why: "a file of signed answers is dated in the future: check the clock of the computer that signed it" };
  }
  if (r.do === "share") {
    const until = (r.body as ShareBody).until;
    const today = o.now.toISOString().slice(0, 10);
    if (until < today || Date.parse(until) > o.now.getTime() + MAX_SHARE_DAYS * 86_400_000) return { ok: false, code: "bad_request", why: `a link ends today at the earliest and in ${MAX_SHARE_DAYS} days at the latest` };
  }
  return { ok: true, request: r };
}

// ---------- the domain ----------

export interface NamedAgent {
  id: string;
  serial?: string; // since 0.29 only needed for a certificate of Stet: a self-declared one is renewed without a change here
  key_sha256?: string; // since 0.27: the receipt key that may send requests to a page server for this agent
}

/** The agents that a domain names in /.well-known/stet-agent.json. Other fields are left out. Throws when it is not that file. */
export function agentsOfDomain(v: unknown, domain: string): NamedAgent[] {
  if (!obj(v) || v.type !== "stet-agent-list" || !Array.isArray(v.agents)) throw new Error("not a stet-agent-list");
  if (v.domain !== domain) throw new Error(`the file is for another domain than ${domain}`);
  return v.agents
    .slice(0, 1000)
    .filter((a): a is Record<string, unknown> => obj(a) && typeof a.id === "string" && a.id.length < 400 && (typeof a.serial === "string" ? a.serial.length < 100 : a.serial === undefined && typeof a.key_sha256 === "string") && domainOf(a.id) === domain)
    .map((a) => ({ id: a.id as string, ...(typeof a.serial === "string" ? { serial: a.serial } : {}), ...(typeof a.key_sha256 === "string" && /^[0-9a-f]{64}$/.test(a.key_sha256) ? { key_sha256: a.key_sha256 } : {}) }));
}

/** May this key send requests for this agent? A serial alone is not enough: anybody can copy it from a page. */
export function domainAllows(agents: NamedAgent[], r: PageRequest): string | undefined {
  const mine = agents.filter((a) => a.id === r.agent);
  if (!mine.length) return `${domainOf(r.agent)} does not name ${r.agent}`;
  const fp = keyFingerprint(r.key);
  const byKey = mine.filter((a) => a.key_sha256 === fp);
  if (!byKey.length) return `${domainOf(r.agent)} names ${r.agent}, but not with the key of this request (key_sha256 ${fp})`;
  if (r.do !== "publish") return undefined;
  const c = (r.body as PublishBody).certificate;
  if (!samePem(c.agent.receipt_key, r.key)) return "the certificate names another receipt key than the key of this request";
  const free = c.level === "self_declared"; // its key signed it, so the key of the entry says enough. A certificate of Stet needs its serial there
  if (byKey.some((a) => a.serial === c.serial || (free && a.serial === undefined))) return undefined;
  const serials = byKey.flatMap((a) => a.serial ?? []);
  return `${domainOf(r.agent)} names ${serials.length ? `the serial ${serials.join(", ")}` : "no serial"}, the certificate is ${c.serial}: change the file on the domain first`;
}
const samePem = (a: string, b: string) => {
  try {
    return keyFingerprint(a) === keyFingerprint(b);
  } catch {
    return false;
  }
};

// ---------- what a page shows ----------

export interface RegistryDocs {
  issuer: IssuerDoc;
  revoked: RevocationList;
  log: string[];
}
/** All that a check needs. Plain data, so a server can send it to the browser of a reader. */
export interface PageContext {
  now: string; // ISO time
  roots: string[];
  test?: boolean; // the roots are not the pinned ones
  registry?: RegistryDocs; // absent: it could not be read
  registry_read?: string; // when somebody read it: absent means now
  domain?: { agents: NamedAgent[]; read: string }; // the last reading that worked
  statements?: Record<string, unknown>; // of testers, by sha256
  keys?: Record<string, unknown>; // key files, by domain
  wba?: Record<string, unknown>; // directories of Web Bot Auth keys, by domain
}

export type PageState = "current" | "not_yet_valid" | "expired" | "revoked" | "replaced" | "unknown" | "not_named" | "invalid";
export const STATE_LABEL: Record<PageState, string> = {
  current: "Current",
  not_yet_valid: "Not valid yet",
  expired: "Expired",
  revoked: "Revoked",
  replaced: "Replaced by a newer certificate",
  unknown: "Cannot be checked at this time",
  not_named: "No longer named by the domain",
  invalid: "Not valid",
};

export interface PageFinding {
  answer: Answer;
  source?: Source;
  who?: string;
  on?: string;
  why: string;
}
export interface Signature {
  what: "certificate" | "mandate" | "answers" | "test";
  by: string;
  on?: string;
  until?: string;
  counts: boolean;
  note: string;
}
export interface AgentPage {
  type: "stet-agent-page";
  v: 1;
  agent: string;
  domain: string;
  serial: string;
  cert_sha256: string;
  level: Level;
  label: string; // the level in words: never more than what holds now
  state: PageState;
  state_label: string;
  state_note?: string;
  issued: string;
  not_before: string;
  expires: string;
  on: string; // the time of this check
  domain_read?: string;
  named: boolean; // the domain names this agent with this key, in the last reading
  short?: true; // the short form in a long list: no answers and no signatures here. The page of the agent has them
  /** Absent when the domain does not name the agent any more: then a page shows only the lines above. */
  details?: {
    name?: string;
    purpose?: string;
    company: { name: string; by: "stet" | "company"; warning?: string; on?: string; jurisdiction?: string; registration_id?: string };
    contact?: string;
    model?: string; // as the company declares it
    host?: string;
    actions: string[];
    limits?: { action: string; per_action?: string; per_day?: string; currency: string }[];
    history?: { action: string; rule: string }[]; // since 0.32: rules about earlier calls, in words; shown with the limits
    approval_over?: string;
    people?: { responsible?: string; mandate_signed_by?: string; approvers: string[] };
    hidden_fields: number; // hidden in the certificate itself
    held: Exclude<Show, "files">[]; // in the files, and the company does not show it here
    signatures: Signature[];
    answers: { no: number; id: string; question: string; answer: Answer; findings: PageFinding[] }[];
    counts: Record<Answer, number>;
    notes: string[];
    files?: { certificate: AgentCert; answers: AnswersDoc[]; disclosures?: string[] };
  };
}

export interface Published {
  certificate: AgentCert;
  answers: AnswersDoc[];
  show: Show[];
  hide?: "contact"[];
  disclosures?: string[]; // only in a private link
}

const onDay = (c: PageContext) => c.now.slice(0, 10);

/** Is the domain still behind this agent? The key counts, not only the name: a new owner of a domain has other keys. */
export function namedBy(agents: NamedAgent[], cert: AgentCert): boolean {
  const fp = keyFingerprint(cert.agent.receipt_key);
  return agents.some((a) => a.id === cert.agent.id && a.key_sha256 === fp);
}
function named(cert: AgentCert, c: PageContext): "yes" | "no" | "unknown" {
  if (!c.domain || Date.parse(c.now) - Date.parse(c.domain.read) > DOMAIN_GRACE_MS) return "unknown";
  return namedBy(c.domain.agents, cert) ? "yes" : "no";
}

/** The files of testers. What the certificate needs and nobody could read is "missing" here, as in an online check: never "not asked". */
function resolvedOf(c: PageContext, cert: AgentCert): Resolved {
  const r = emptyResolved();
  r.online = cert.level !== "self_declared";
  for (const [h, s] of Object.entries(c.statements ?? {})) if (statementHash(s) === h) r.statements.set(h, s);
  for (const [d, k] of Object.entries(c.keys ?? {})) {
    if (keysDocProblems(k).length || (k as EvidenceKeys).domain !== d) r.keysInvalid.set(d, "not a valid keys document");
    else {
      r.keys.set(d, k as EvidenceKeys);
      r.keysSource.set(d, "online");
    }
  }
  for (const e of cert.evidence ?? []) {
    if (!r.statements.has(e.sha256)) r.missing.set(e.sha256, "the domain of the company does not serve it, or it could not be read");
    const d = issuerDomain(e.issuer) ?? "";
    if (!r.keys.has(d) && !r.keysInvalid.has(d)) r.keysErrors.set(d, `the keys of ${d} could not be read`);
  }
  return r;
}
const statementHash = (s: unknown) => {
  try {
    return statementSha(s);
  } catch {
    return undefined;
  }
};

/** The check of one certificate, as `stet agent verify` makes it, with files that somebody already read. */
export function checkForPage(p: Pick<Published, "certificate" | "disclosures">, c: PageContext): { check: CertCheck; state: PageState; note?: string; named: boolean } {
  const cert = p.certificate;
  const sd = (cert as unknown as { _sd?: unknown[] })._sd;
  const d = applyDisclosures(cert, p.disclosures ?? []);
  const isNamed = named(cert, c);
  const self = cert.level === "self_declared";
  const check = verifyCert(cert, {
    roots: c.roots,
    rootsSource: c.test ? "override" : "pinned",
    ...(self ? {} : c.registry),
    now: new Date(c.now),
    on: onDay(c),
    staleGraceMs: STALE_GRACE_MS,
    ...(isNamed === "yes" ? { domainSerials: c.domain!.agents.flatMap((a) => a.serial ?? []) } : {}),
    mandate: { summary: d.view.mandate?.summary, hidden: d.problems.length ? (sd?.length ?? 0) : d.hidden },
  });
  if (!self && c.registry && !check.reasons.some((r) => r === "bad_format" || r === "bad_signature" || r === "untrusted_issuer")) {
    const log = verifyLog(c.registry.log, c.registry.issuer, c.roots, undefined, c.registry.revoked);
    addEvidence(check, cert, resolvedOf(c, cert), onDay(c), (dom, kind) => testerAccredited(c.registry!.issuer, c.roots, dom, kind, onDay(c), log.ok ? log.entries : undefined));
  }
  // The key that signs web requests must be in the directory of the company (`stet agent verify` asks it too).
  const wba = self ? undefined : cert.agent?.web_bot_auth;
  const directory = wba && c.wba?.[cert.operator.domain];
  if (wba && directory !== undefined && !directoryHasKey(directory, wba.keyid)) check.reasons.push("wba_key_missing");
  if (d.problems.length) check.reasons.push("bad_disclosure");
  if (d.problems.length || check.reasons.includes("wba_key_missing")) Object.assign(check, { valid: false, status: "invalid", label: null });
  check.mandate = d.view.mandate?.summary;
  const facts = certCheckFacts(check);
  if (facts && !d.problems.length) facts.opened = d.view;
  const has = (...r: string[]) => check.reasons.some((x) => r.includes(x));
  const s = (state: PageState, note?: string) => ({ check, state, named: isNamed === "yes", ...(note ? { note } : {}) });
  if (has("bad_format", "bad_disclosure")) return s("invalid", "The certificate or a field that it reveals was changed.");
  if (!self && !c.registry) return s("unknown", "The registry of Stet could not be read, so nobody knows if the certificate was revoked.");
  if (has("revoked")) return s("revoked", "Do not rely on this certificate.");
  if (has("bad_signature", "untrusted_issuer")) return s("invalid", "The signature of the certificate does not hold.");
  if (has("superseded")) return s("replaced");
  if (has("expired")) return s("expired");
  if (has("not_yet_valid")) return s("not_yet_valid");
  // The age of the reading, not of the list: the registry signs its list again every 12 hours.
  if (!self && oldRegistry(c)) return s("unknown", `The registry of Stet could not be read since ${c.registry_read!.slice(0, 16).replace("T", " ")} UTC, so a new revocation can be missing.`);
  if (has("status_stale", "bad_revocation_list", "status_unchecked")) return s("unknown", "The revocation list of the registry is too old or does not fit, so a revocation can be missing.");
  if (!(check.valid || check.status === "self_declared")) {
    if (check.reasons.every((r) => r === "evidence_missing")) return s("unknown", NO_TEST);
    return s("invalid", has("domain_mismatch") ? "The domain of the company names another certificate." : has("wba_key_missing") ? "The domain of the company does not list the key that the certificate names for web requests." : check.reasons.some((r) => r.startsWith("evidence_")) ? "The statement of the tester does not hold any more, and the level needs it." : "A check of the certificate failed.");
  }
  if (isNamed === "no") return s("not_named", "The file on the domain of the company does not name this agent with this key any more.");
  if (isNamed === "unknown") return s("unknown", c.domain ? "The file on the domain of the company could not be read for more than 7 days." : "The file on the domain of the company could not be read.");
  if (Date.parse(c.now) - Date.parse(c.domain!.read) > FRESH_MS) return s("unknown", `The file on the domain of the company could not be read since ${c.domain!.read.slice(0, 16).replace("T", " ")} UTC.`);
  if (wba && directory === undefined) return s("unknown", "The domain of the company names a key for web requests, and the list of these keys could not be read.");
  // The last word is the rule of `stet agent verify --strict`: a page never says more than that command.
  const open = self ? [] : openWarnings(check);
  if (open.length) return s("unknown", open.some((w) => w.startsWith("status_stale")) ? "The revocation list of the registry is late, so a new revocation can be missing." : open.some((w) => w.startsWith("evidence")) ? NO_TEST : "A part of the check could not run.");
  return s("current");
}
const oldRegistry = (c: PageContext) => c.registry_read !== undefined && !(Date.parse(c.now) - Date.parse(c.registry_read) <= FRESH_MS);
const NO_TEST = "The statement of the tester or the keys of the tester could not be read, and the level needs them.";

/** Texts of answers.ts that carry a name or an amount, without them. By question, answer and who says it. */
const WITHOUT: Record<string, { needs: Exclude<Show, "files">; text: (f: Finding) => string }> = {
  person_responsible: { needs: "people", text: (f) => (f.answer !== "yes" ? "the certificate names no person" : f.source === "stet" ? "Stet checked the responsible person. The company does not show the name here" : "the company names a person. The name is not shown here") },
  mandate_signed: { needs: "people", text: (f) => (f.source === "stet" ? (f.answer === "yes" ? "the responsible person signed it, and Stet confirmed the key" : "nobody signed the mandate with a key that Stet confirmed") : f.answer === "yes" ? "signed with a key that the company gives as the key of the responsible person" : "nobody signed the mandate: the person in it is only a name") },
  amounts_limited: { needs: "limits", text: (f) => (f.answer === "yes" ? "a limit per action and per day for each action that moves money. The amounts are not shown here" : "not every action that moves money has a limit per action and per day") },
  person_approves: { needs: "limits", text: (f) => (f.answer === "yes" ? "a named person signs above an amount or by a rule. The amount is not shown here" : f.answer === "no" ? "no named key of a person, or no call that ever waits for a person" : "the mandate does not say it clearly for each action that moves money") },
  approver_separate: { needs: "people", text: (f) => (f.answer === "no" ? "the mandate names no separate person who approves" : "the mandate names other people with other keys. Records cannot show where an approver keeps the key") },
};
// Two questions can carry both a name and an amount: their text stays only when both are shown.
const BOTH = new Set(["person_approves"]);
const OPEN_TEXT = /^(?:the company hides \d+ fields? of the certificate|the certificate has no mandate|the mandate names no amount)/;

function publicFinding(id: string, f: Finding, show: ReadonlySet<Show>, signedNote: boolean): PageFinding {
  const w = WITHOUT[id];
  let why = f.why.en;
  if (signedNote) why = show.has("notes") ? why : "signed. The reason is not shown here";
  else if (w && !OPEN_TEXT.test(why) && !(show.has(w.needs) && (!BOTH.has(id) || (show.has("people") && show.has("limits"))))) why = w.text(f);
  return { answer: f.answer, ...(f.source ? { source: f.source } : {}), ...(f.who ? { who: signerName(f.who, show) } : {}), ...(f.on ? { on: f.on } : {}), why };
}
const signerName = (who: string, show: ReadonlySet<Show>) => (who.startsWith("person:") ? (show.has("people") ? who.slice(7) : "the person who signed the mandate") : who.startsWith("org:") ? who.slice(4) : who === "stet" ? "Stet" : who);

/**
 * Everything that a page shows about one agent, and nothing else. `share`: a private link shows also what has ended.
 * `short`: the same state, without the work for the answers.
 */
export function agentPage(p: Published, c: PageContext, o: { share?: boolean; short?: boolean } = {}): AgentPage {
  const cert = p.certificate;
  const { check, state, note, named } = checkForPage(p, c);
  const self = cert.level === "self_declared";
  const show = new Set<Show>(p.show);
  const facts = certCheckFacts(check);
  const holds = !!facts?.signature_verified && (self || facts.issuer_trusted) && state !== "revoked" && state !== "invalid" && state !== "unknown";
  const out: AgentPage = {
    type: "stet-agent-page",
    v: 1,
    agent: cert.agent.id,
    domain: cert.operator.domain,
    serial: cert.serial,
    cert_sha256: certSha(cert),
    level: cert.level,
    label: self ? LEVEL_LABEL.self_declared : state === "current" ? LEVEL_LABEL[cert.level] : `${LEVEL_LABEL[cert.level]}. ${STATE_LABEL[state]}`,
    state,
    state_label: STATE_LABEL[state],
    ...(note ? { state_note: note } : {}),
    issued: cert.issued,
    not_before: cert.not_before,
    expires: cert.expires,
    on: c.now,
    ...(c.domain ? { domain_read: c.domain.read } : {}),
    named,
    ...(o.short ? { short: true as const } : {}),
  };
  // Whoever has the domain today may be another company: without its word, no names and no answers.
  if (!o.share && (!named || state === "invalid")) return out;

  const d = applyDisclosures(cert, p.disclosures ?? []);
  const view = d.view;
  const m = view.mandate.summary;
  const keys = resolvedOf(c, cert).keys;
  const docs = (o.short ? [] : p.answers).map((a) => ({ a, r: checkAnswers(a, { cert: check, on: onDay(c), now: new Date(c.now), keys }) }));
  const sheet = o.short ? { rows: [], counts: { yes: 0, no: 0, not_checked: 0, does_not_apply: 0 }, notes: [] } : answerSheet({ on: onDay(c), cert: check, signed: docs.flatMap((x) => x.r.findings) });
  const own = new Set(docs.flatMap((x) => x.r.findings.map((f) => f.finding.why)));
  const limits = m?.limits?.map((l) => ({ action: l.action, ...(l.max_per_action ? { per_action: l.max_per_action } : {}), ...(l.max_per_day ? { per_day: l.max_per_day } : {}), ...(l.approval_over ? { approval_over: l.approval_over } : {}), ...(l.approval_sum_by ? { approval_sum_by: l.approval_sum_by } : {}), ...(l.once_by ? { once_by: l.once_by } : {}), currency: l.currency }));
  const history = m?.history !== undefined && !historyProblems(m.history, "history").length ? (m.history as HistoryRule[]).map((r) => ({ action: r.action, rule: historyText(r) })) : undefined;
  const approvers = (m?.approvers ?? []).map((a) => a.id.replace(/^person:/, ""));
  const people = { ...(view.operator.responsible_person ? { responsible: view.operator.responsible_person.replace(/^person:/, "") } : {}), ...(view.mandate.signed_by ? { mandate_signed_by: view.mandate.signed_by.replace(/^person:/, "") } : {}), approvers };
  const held: Exclude<Show, "files">[] = [];
  if (!show.has("people") && (people.responsible || people.mandate_signed_by || approvers.length || p.answers.some((a) => a.signer.startsWith("person:")))) held.push("people");
  if (!show.has("limits") && (limits?.length || history?.length || m?.human_approval_over)) held.push("limits");
  if (!show.has("notes") && p.answers.some((a) => a.answers.some((x) => x.note))) held.push("notes");

  const signatures: Signature[] = [
    self
      ? { what: "certificate", by: "the company itself", on: cert.issued.slice(0, 10), until: cert.expires, counts: holds, note: "signed with the key of the agent. Stet did not check it" }
      : { what: "certificate", by: facts?.issuer_trusted ? "Stet" : "nobody who can be checked now", on: cert.issued.slice(0, 10), until: cert.expires, counts: holds && state === "current", note: state === "current" ? "Stet checked what the level needs, on the day of the certificate" : STATE_LABEL[state] },
  ];
  const ms = check.mandate_signature;
  const signer = show.has("people") && people.mandate_signed_by ? people.mandate_signed_by : "the responsible person";
  signatures.push(
    ms
      ? { what: "mandate", by: signer, on: ms.signed_at.slice(0, 10), counts: true, note: ms.key_confirmed ? "Stet confirmed the key of this person" : "the company says whose key it is. Nobody checked that" }
      : { what: "mandate", by: "nobody", counts: false, note: cert.mandate.signature ? "a signature is there and does not count now" : "the person in it is only a name" },
  );
  for (const { a, r } of docs)
    signatures.push({
      what: "answers",
      by: signerName(a.signer, show),
      on: a.issued.slice(0, 10),
      until: a.expires,
      counts: !r.problem,
      note: r.problem ? (/ended on/.test(r.problem) ? "ended, so it does not count" : /were not read/.test(r.problem) ? (self ? "does not count: a page asks no other company about a certificate that Stet did not check" : "the keys of the signer could not be read, so it does not count") : "does not count: the signature or the certificate does not fit") : `${a.answers.length} ${a.answers.length === 1 ? "answer" : "answers"}`,
    });
  for (const e of check.evidence ?? [])
    signatures.push({ what: "test", by: issuerDomain(e.issuer) ?? "unknown", ...(e.issued ? { on: e.issued.slice(0, 10) } : {}), until: e.expires, counts: e.status === "pass", note: `${e.kind}, ${e.self_issued ? "by the company itself" : e.accredited ? "by a tester that Stet accredits" : "by a company that Stet does not accredit"}${e.status === "pass" ? "" : e.status === "unchecked" ? ". The statement was not read" : `. Does not count: ${e.status.replace("_", " ")}`}` });

  // The answers of ANSWERS.md are about a certificate that holds. "Names no person" would be wrong about one that ended.
  const over = state !== "current" && state !== "replaced";
  const why = state === "unknown" ? "the certificate cannot be checked at this time, so it answers nothing now" : "the certificate does not hold now, so it answers nothing";
  const warning = !self && holds ? undefined : nameWarning(cert.operator.legal_name, cert.operator.domain);
  out.details = {
    ...(cert.agent.name ? { name: cert.agent.name } : {}),
    ...(view.agent.purpose ? { purpose: view.agent.purpose.replace(/^declared: /, "") } : {}),
    company: {
      name: cert.operator.legal_name,
      by: !self && holds ? "stet" : "company",
      ...(warning ? { warning } : {}),
      ...(!self && holds ? { on: cert.issued.slice(0, 10) } : {}),
      ...(cert.operator.jurisdiction ? { jurisdiction: cert.operator.jurisdiction } : {}),
      ...(view.operator.registration_id ? { registration_id: view.operator.registration_id } : {}),
    },
    ...(view.operator.contact && !p.hide?.includes("contact") ? { contact: view.operator.contact } : {}),
    ...(view.agent.runtime?.model ? { model: view.agent.runtime.model.replace(/^declared: /, "") } : {}),
    ...(view.agent.runtime?.host ? { host: view.agent.runtime.host.replace(/^declared: /, "") } : {}),
    actions: Array.isArray(m?.actions) ? m.actions : [],
    ...(show.has("limits") && limits?.length ? { limits } : {}),
    ...(show.has("limits") && history?.length ? { history } : {}),
    ...(show.has("limits") && m?.human_approval_over ? { approval_over: m.human_approval_over } : {}),
    ...(show.has("people") ? { people } : {}),
    hidden_fields: d.hidden,
    held,
    signatures: o.short ? [] : signatures,
    answers: sheet.rows.map((r) => ({
      no: r.no,
      id: r.id,
      question: r.question.en,
      ...(over
        ? { answer: "not_checked" as const, findings: [{ answer: "not_checked" as const, why }] }
        : { answer: r.answer, findings: r.findings.map((f) => publicFinding(r.id, f, show, own.has(f.why))) }),
    })),
    counts: sheet.counts,
    notes: sheet.notes.map((n) => n.en),
    ...(show.has("files") && !o.short ? { files: { certificate: cert, answers: p.answers, ...(p.disclosures?.length ? { disclosures: p.disclosures } : {}) } } : {}),
  };
  out.details.counts = { yes: 0, no: 0, not_checked: 0, does_not_apply: 0 };
  for (const r of out.details.answers) out.details.counts[r.answer]++;
  return out;
}

export const sourceText = (s: Source): string => SOURCE_LABEL[s].en;

const MAX_SIGNER_DOMAINS = 3; // the company names them, so it could choose what a server asks
/** What a server must read so that a tester or another company counts. Nothing for a certificate that nobody trusts. */
export function outsideNeeds(p: Published, c: PageContext): { statements: { sha256: string; domain: string }[]; keys: string[]; wba?: string } {
  const self = p.certificate.level === "self_declared";
  const { check } = checkForPage(p, c);
  const f = certCheckFacts(check);
  // Anybody can make a self-declared certificate, and name any address in it: a server asks none of them.
  if (self || !f?.signature_verified || !f.issuer_trusted) return { statements: [], keys: [] };
  const own = p.certificate.operator.domain;
  const list = (p.certificate.evidence ?? []).slice(0, MAX_EVIDENCE_ENTRIES);
  const orgs = [...new Set(p.answers.map((a) => a.signer).filter((s) => s.startsWith("org:")).map((s) => s.slice(4)))].slice(0, MAX_SIGNER_DOMAINS);
  return { statements: list.map((e) => ({ sha256: e.sha256, domain: own })), keys: [...new Set([...list.map((e) => issuerDomain(e.issuer) ?? ""), ...orgs])].filter((d) => EVIDENCE_DOMAIN_RE.test(d) && !operatorControlled(d, own)), ...(p.certificate.agent.web_bot_auth ? { wba: own } : {}) };
}

// ---------- the certificates before this one ----------

/** What stays of a certificate that was replaced or withdrawn: no name, no amount, no answer. */
export interface EarlierCert {
  agent: string;
  serial: string;
  level: Level;
  issued: string;
  expires: string;
  key_id: string;
  ended: string; // ISO time: when it left the page
  how: "replaced" | "withdrawn" | "registry"; // registry: Stet has it, and the company did not put it here
}
export interface EarlierLine extends EarlierCert {
  state: PageState | "ended";
  text: string;
}
export const earlierOf = (cert: AgentCert, ended: string, how: EarlierCert["how"]): EarlierCert => ({ agent: cert.agent.id, serial: cert.serial, level: cert.level, issued: cert.issued, expires: cert.expires, key_id: cert.issuer.key_id, ended, how });

/** The state of an earlier certificate, from the registry as it is now. A revocation after the withdrawal shows too. */
export function earlierLine(e: EarlierCert, c: PageContext): EarlierLine {
  const day = e.ended.slice(0, 10);
  const left = e.how === "replaced" ? `The company replaced it on ${day}.` : e.how === "withdrawn" ? `The company took it off this page on ${day}.` : "The company did not put it on this page.";
  const line = (state: EarlierLine["state"], text: string): EarlierLine => ({ ...e, state, text: `${text} ${left}`.trim() });
  if (e.level !== "self_declared") {
    const r = c.registry;
    const log = r && verifyLog(r.log, r.issuer, c.roots, undefined, r.revoked);
    const listed = r && verifyRevocations(r.revoked, r.issuer, c.roots, log?.stops).ok ? r.revoked.entries.find((x) => x.serial === e.serial) : undefined;
    const logged = log?.ok ? log.entries.find((x) => x.event === "revoke" && x.serial === e.serial) : undefined;
    if (listed) return line("revoked", `Revoked by Stet on ${listed.revoked_at.slice(0, 10)}.`);
    if (logged) return line("revoked", `Revoked by Stet on ${logged.ts.slice(0, 10)}.`);
    if (r && log?.stops?.has(e.key_id)) return line("revoked", "Revoked with the key that signed it.");
    if (!r || !log?.ok || oldRegistry(c)) return line(onDay(c) > e.expires ? "expired" : "unknown", onDay(c) > e.expires ? `Ended on ${e.expires}.` : "Cannot be checked at this time.");
    if (supersededSerials(log.entries, r.issuer, () => e.key_id).has(e.serial)) return line("replaced", "Replaced by a newer certificate of Stet.");
  }
  return onDay(c) > e.expires ? line("expired", `Ended on ${e.expires}.`) : line("ended", "");
}

export interface CompanyPage {
  type: "stet-company-page";
  v: 1;
  domain: string;
  punycode: boolean; // letters of other alphabets are in the name: the reader sees xn--
  names: { name: string; by: "stet" | "company"; warning?: string }[];
  contact?: string;
  agents: AgentPage[];
  named: string[]; // of these agents: the ones that the domain names now, with their key
  earlier: EarlierLine[];
  earlier_more?: number; // lines that are not in this list. A server says how many: it never cuts in silence
  domain_read?: string;
  on: string;
  test?: boolean;
}

export function companyPage(domain: string, agents: AgentPage[], earlier: EarlierCert[], c: PageContext, more = 0): CompanyPage {
  const names = new Map<string, CompanyPage["names"][number]>();
  for (const a of agents) {
    const x = a.details?.company;
    if (x && names.get(x.name)?.by !== "stet") names.set(x.name, { name: x.name, by: x.by, ...(x.warning ? { warning: x.warning } : {}) });
  }
  const contact = agents.map((a) => a.details?.contact).find((x) => x !== undefined);
  return {
    type: "stet-company-page",
    v: 1,
    domain,
    punycode: domain.split(".").some((l) => l.startsWith("xn--")),
    names: [...names.values()],
    ...(contact ? { contact } : {}),
    agents: [...agents].sort((a, b) => (a.agent < b.agent ? -1 : 1)),
    named: agents.filter((a) => a.named).map((a) => a.agent).sort(),
    earlier: earlier.map((e) => earlierLine(e, c)).sort((a, b) => (a.ended < b.ended ? 1 : -1)),
    ...(more ? { earlier_more: more } : {}),
    ...(c.domain ? { domain_read: c.domain.read } : {}),
    on: c.now,
    ...(c.test ? { test: true } : {}),
  };
}

// ---------- private links ----------

export interface Shared {
  v: 1;
  type: "stet-page-share";
  for: string; // the receiver, as the company wrote it: only inside the sealed text
  agent: string;
  until: string;
  made: string;
  certificate: AgentCert;
  disclosures: string[];
  answers: AnswersDoc[];
}

export function sharedProblems(v: unknown): string[] {
  if (!obj(v)) return ["not a JSON object"];
  const p = extra(v, ["v", "type", "for", "agent", "until", "made", "certificate", "disclosures", "answers"], "");
  if (v.v !== 1 || v.type !== "stet-page-share") p.push("not a stet-page-share v1");
  if (typeof v.for !== "string" || !v.for.trim() || v.for.length > 200) p.push("for must be 1 to 200 characters");
  if (!day(v.until)) p.push("until must be YYYY-MM-DD");
  if (!utc(v.made)) p.push("made must be an ISO time in UTC");
  const c = certShapeProblems(v.certificate);
  p.push(...c.slice(0, 5));
  if (!c.length && (v.certificate as AgentCert).agent.id !== v.agent) p.push("the certificate is for another agent");
  if (!c.length) p.push(...timeProblems(v.certificate as AgentCert), ...textProblems(v.certificate as AgentCert));
  if (!Array.isArray(v.disclosures) || v.disclosures.length > 50 || !v.disclosures.every((d) => typeof d === "string" && B64U.test(d))) p.push("disclosures must be a list");
  if (!Array.isArray(v.answers) || v.answers.length > MAX_ANSWER_DOCS) p.push("answers must be a list");
  else v.answers.forEach((a) => p.push(...answersProblems(a).slice(0, 2)));
  return p;
}

const b64u = (b: Uint8Array): string => {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
};
const unb64u = (s: string): Uint8Array<ArrayBuffer> => {
  const t = atob(s.replaceAll("-", "+").replaceAll("_", "/"));
  const out = new Uint8Array(t.length);
  for (let i = 0; i < t.length; i++) out[i] = t.charCodeAt(i);
  return out;
};
/** What the sealed text is bound to: a server that changes the agent or the end date breaks it. */
const bound = (o: { site: string; id: string; agent: string; until: string }) => new TextEncoder().encode(canonical({ type: "stet-page-share", site: o.site, id: o.id, agent: o.agent, until: o.until }));
const aes = (raw: Uint8Array<ArrayBuffer>, use: "encrypt" | "decrypt") => crypto.subtle.importKey("raw", raw, "AES-GCM", false, [use]);

/** Seals with a new random key (AES-256-GCM). The key goes only into the link, after the #, which no browser sends. */
export async function sealShare(s: Shared, o: { site: string; id: string }): Promise<{ sealed: string; key: string; proof_sha256: string }> {
  const p = sharedProblems(s);
  if (p.length) throw new Error(p.join("; "));
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const box = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: bound({ ...o, agent: s.agent, until: s.until }) }, await aes(raw, "encrypt"), new TextEncoder().encode(JSON.stringify(s))));
  const all = new Uint8Array(iv.length + box.length);
  all.set(iv);
  all.set(box, iv.length);
  const sealed = b64u(all);
  if (sealed.length > MAX_SEALED) throw new Error("the files are too large for a link");
  const key = b64u(raw);
  return { sealed, key, proof_sha256: sha(await shareProof(key, o.id)) };
}
/**
 * What a reader sends to get the sealed text: made from the key, and nobody can go back from it to the key. So an id
 * alone (from a log, or from a message where the part after the # is cut off) gives nothing and counts as no opening.
 */
export async function shareProof(key: string, id: string): Promise<string> {
  if (!/^[A-Za-z0-9_-]{43}$/.test(key)) throw new Error(BROKEN_LINK);
  const mac = await crypto.subtle.importKey("raw", unb64u(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64u(new Uint8Array(await crypto.subtle.sign("HMAC", mac, new TextEncoder().encode(`stet-page-open ${id}`))));
}
export const proofFits = async (proof: string, proof_sha256: string): Promise<boolean> => /^[A-Za-z0-9_-]{43}$/.test(proof) && sha(proof) === proof_sha256;

export const BROKEN_LINK = "The link is not complete, or somebody changed it.";
export async function openShare(sealed: string, key: string, o: { site: string; id: string; agent: string; until: string }): Promise<Shared> {
  if (!/^[A-Za-z0-9_-]{43}$/.test(key) || !B64U.test(sealed)) throw new Error(BROKEN_LINK);
  let text: string;
  try {
    const all = unb64u(sealed);
    text = new TextDecoder("utf-8", { fatal: true }).decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: all.slice(0, 12), additionalData: bound(o) }, await aes(unb64u(key), "decrypt"), all.slice(12)));
  } catch {
    throw new Error(BROKEN_LINK);
  }
  const s = JSON.parse(text) as Shared;
  const p = sharedProblems(s);
  if (p.length || s.agent !== o.agent || s.until !== o.until) throw new Error(`The link holds something that is not a certificate: ${p[0] ?? "another agent"}`);
  return s;
}
/** <site>/s/<id>#<key> */
export function parseShareLink(link: string): { site: string; id: string; key: string } {
  const m = /^(https?:\/\/[^/?#]+)\/s\/([A-Za-z0-9_-]{22})#([A-Za-z0-9_-]{43})$/.exec(link.trim());
  if (!m || siteProblem(m[1])) throw new Error(BROKEN_LINK);
  return { site: m[1]!, id: m[2]!, key: m[3]! };
}

/** A private link shows all that is in it: the company chose it for this reader. */
export const sharedPage = (s: Shared, c: PageContext): AgentPage => agentPage({ certificate: s.certificate, answers: s.answers, disclosures: s.disclosures, show: [...SHOW] }, c, { share: true });

export const requestSha = (r: PageRequest): string => sha(canonical(r));
