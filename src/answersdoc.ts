// Signed answers (ANSWERS.md, Signed answers): what no record can show, a person or an auditor says and signs.
// SECURITY CODE. A "stet-answers" file stands beside the certificate and names it by hash, so the certificate
// format does not change and older verifiers go on. Who may sign, and what it counts as:
//   person:<email>  the person who signed the mandate, with that key        -> company
//   stet            an issuing key of Stet, trusted under the pinned roots  -> stet
//   org:<domain>    any other company, with a key that its domain publishes -> independent when the READER names the
//                   domain, else other. Never a domain of the company, never a domain of Stet itself.
import type { Answer, Finding } from "./answers";
import { certCheckFacts, certSha, type CertCheck } from "./agentcert";
import { EVIDENCE_DOMAIN_RE, keysDocProblems, operatorControlled, registrableDomain, type EvidenceKeys } from "./evidence";
import { signedByTrusted } from "./issuer";
import { canonical, keyFingerprint, publicPemOf, sha, signWith, verifyWith, type SigningKey } from "./keys";
import { QUESTION_IDS, questionById, questionsRef } from "./questions";
import { addDays } from "./spec";
import { DEFAULT_REGISTRY } from "./trust";

export const DOMAIN_RE = EVIDENCE_DOMAIN_RE;
export const MAX_ANSWER_DAYS = 90;
export const MAX_NOTE = 500;
export const MAX_ANSWER_DOCS = 10;

export interface SignedAnswer {
  id: string;
  answer: Exclude<Answer, "not_checked">;
  on: string; // YYYY-MM-DD: the day it was checked
  note?: string; // one or two sentences for people
  proof?: string[]; // sha256 of documents that stay with the signer
}
export interface AnswersDoc {
  v: 1;
  type: "stet-answers";
  subject: { agent: string; cert_sha256: string };
  questions: { version: string; sha256: string };
  signer: string; // person:<email>, stet, or org:<domain>
  key_id?: string; // only for stet
  answers: SignedAnswer[];
  issued: string; // ISO time in UTC
  expires: string; // YYYY-MM-DD, last valid day
  key_sha256: string;
  sig: string;
}

const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const day = (v: unknown): v is string => typeof v === "string" && DAY_RE.test(v) && !Number.isNaN(Date.parse(`${v}T00:00:00Z`)) && new Date(`${v}T00:00:00Z`).toISOString().slice(0, 10) === v;
const HEX = /^[0-9a-f]{64}$/;
const obj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const STET_DOMAIN = registrableDomain(new URL(DEFAULT_REGISTRY).hostname);

export function answersProblems(v: unknown): string[] {
  if (!obj(v)) return ["not a JSON object"];
  const p: string[] = [];
  const only = (x: Record<string, unknown>, keys: string[], at: string) => Object.keys(x).forEach((k) => keys.includes(k) || p.push(`unknown field ${at}${k}`));
  only(v, ["v", "type", "subject", "questions", "signer", "key_id", "answers", "issued", "expires", "key_sha256", "sig"], "");
  if (v.v !== 1 || v.type !== "stet-answers") p.push("not a stet-answers v1");
  if (!obj(v.subject)) p.push("subject must be { agent, cert_sha256 }");
  else {
    only(v.subject, ["agent", "cert_sha256"], "subject.");
    if (typeof v.subject.agent !== "string") p.push("subject.agent must be agent:<domain>/<name>");
    if (typeof v.subject.cert_sha256 !== "string" || !HEX.test(v.subject.cert_sha256)) p.push("subject.cert_sha256 must be a sha256 hex digest");
  }
  if (!obj(v.questions) || typeof v.questions.version !== "string" || typeof v.questions.sha256 !== "string") p.push("questions must be { version, sha256 }");
  else only(v.questions, ["version", "sha256"], "questions.");
  const s = v.signer;
  if (typeof s !== "string" || !(s === "stet" || /^person:[^\s@]{1,100}@[^\s@]{1,150}$/.test(s) || (s.startsWith("org:") && DOMAIN_RE.test(s.slice(4))))) p.push("signer must be person:<email>, stet or org:<domain>");
  if ((s === "stet") !== (typeof v.key_id === "string" && v.key_id !== "")) p.push("key_id goes with the signer stet, and only with it");
  if (typeof v.issued !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/.test(v.issued) || Number.isNaN(Date.parse(v.issued))) p.push("issued must be an ISO time in UTC");
  if (!day(v.expires)) p.push("expires must be YYYY-MM-DD");
  if (typeof v.key_sha256 !== "string" || !HEX.test(v.key_sha256)) p.push("key_sha256 must be a sha256 hex digest");
  if (typeof v.sig !== "string") p.push("missing sig");
  const issued = typeof v.issued === "string" ? v.issued.slice(0, 10) : "";
  if (!Array.isArray(v.answers) || !v.answers.length || v.answers.length > QUESTION_IDS.length) p.push("answers must be a list with at least one answer");
  else {
    v.answers.forEach((a, i) => {
      if (!obj(a)) return void p.push(`answers[${i}] must be an object`);
      only(a, ["id", "answer", "on", "note", "proof"], `answers[${i}].`);
      if (typeof a.id !== "string" || !QUESTION_IDS.includes(a.id)) p.push(`answers[${i}].id: no question ${JSON.stringify(a.id)}`);
      if (!["yes", "no", "does_not_apply"].includes(a.answer as string)) p.push(`answers[${i}].answer must be yes, no or does_not_apply`);
      // The company would only need to say it to get rid of a question.
      if (a.answer === "does_not_apply" && typeof s === "string" && s.startsWith("person:")) p.push(`answers[${i}]: only Stet or another company can say that a question does not apply`);
      if (!day(a.on)) p.push(`answers[${i}].on must be the day of the check, YYYY-MM-DD`);
      else if (issued && (a.on > issued || a.on < addDays(issued, -366))) p.push(`answers[${i}].on must be before the signature, and not more than one year`);
      if (a.note !== undefined && (typeof a.note !== "string" || !a.note.trim() || a.note.length > MAX_NOTE)) p.push(`answers[${i}].note must be 1 to ${MAX_NOTE} characters`);
      if (a.proof !== undefined && (!Array.isArray(a.proof) || !a.proof.length || a.proof.length > 10 || !a.proof.every((h) => typeof h === "string" && HEX.test(h)))) p.push(`answers[${i}].proof must be 1 to 10 sha256 hex digests`);
    });
    const ids = v.answers.map((a) => (obj(a) ? a.id : undefined));
    if (new Set(ids).size !== ids.length) p.push("a question is answered twice");
  }
  if (!p.length) {
    if ((v.expires as string) < issued) p.push("expires is before issued");
    else if ((v.expires as string) > addDays(issued, MAX_ANSWER_DAYS)) p.push(`answers are valid for at most ${MAX_ANSWER_DAYS} days`);
  }
  return p;
}

/** Everything but the signature: the caller shows it to the person who signs, and signs exactly this. */
export function draftAnswers(i: { cert: CertCheck; signer: string; keyId?: string; publicPem: string; answers: SignedAnswer[]; expires?: string; now: Date }): Omit<AnswersDoc, "sig"> {
  const f = certCheckFacts(i.cert);
  if (!f) throw new Error("the certificate could not be read");
  const issued = i.now.toISOString();
  const last = addDays(issued.slice(0, 10), MAX_ANSWER_DAYS);
  const end = f.cert.expires < last ? f.cert.expires : last;
  const body = JSON.parse(
    JSON.stringify({ v: 1, type: "stet-answers", subject: { agent: f.cert.agent.id, cert_sha256: certSha(f.cert) }, questions: questionsRef(), signer: i.signer, key_id: i.keyId, answers: i.answers, issued, expires: i.expires ?? end, key_sha256: keyFingerprint(i.publicPem) }),
  ) as Omit<AnswersDoc, "sig">;
  const p = answersProblems({ ...body, sig: "" });
  for (const a of body.answers ?? []) {
    const max = questionById(a.id)?.max_age_days;
    if (a.answer === "yes" && max !== undefined && day(a.on) && a.on < addDays(issued.slice(0, 10), -max)) p.push(`${a.id}: the check of ${a.on} is more than ${max} days ago, so it is no yes to this question`);
  }
  if (body.expires > f.cert.expires) p.push(`the certificate ends on ${f.cert.expires}: answers cannot live longer`);
  if (p.length) throw new Error(p.join("; "));
  return body;
}
export function signAnswers(key: SigningKey, body: Omit<AnswersDoc, "sig">): AnswersDoc {
  if (keyFingerprint(publicPemOf(key)) !== body.key_sha256) throw new Error("this is another key than the one the answers name");
  return { ...body, sig: signWith(key, body) };
}
export const answersSha = (d: AnswersDoc) => sha(canonical(d));

export interface AnswersContext {
  cert: CertCheck; // the certificate alone, checked without receipts
  on: string;
  now?: Date;
  keys?: Map<string, EvidenceKeys>; // what each org domain publishes
  keysErrors?: Map<string, string>;
  auditors?: string[]; // domains that the reader trusts as independent
}

/** The answers of one file, as findings. `problem` says why the file does not count; then it gives no answer at all. */
export function checkAnswers(v: unknown, c: AnswersContext): { problem?: string; signer?: string; findings: { id: string; finding: Finding }[] } {
  const none = (problem: string, signer?: string) => ({ problem, signer, findings: [] });
  const shape = answersProblems(v);
  if (shape.length) return none(shape[0]!);
  const d = v as unknown as AnswersDoc;
  const f = certCheckFacts(c.cert);
  if (!f || !f.signature_verified || !(c.cert.valid || c.cert.status === "self_declared") || (!f.self_declared && !f.issuer_trusted)) return none("the certificate does not count, so its answers do not either", d.signer);
  if (d.subject.agent !== f.cert.agent.id || d.subject.cert_sha256 !== certSha(f.cert)) return none("the answers are about another certificate", d.signer);
  const q = questionsRef();
  if (d.questions.version !== q.version || d.questions.sha256 !== q.sha256) return none("the answers are for another list of questions", d.signer);
  if (Date.parse(d.issued) > (c.now ?? new Date()).getTime() + 5 * 60_000 || d.issued.slice(0, 10) > c.on) return none("signed in the future", d.signer);
  if (c.on > d.expires || d.expires > f.cert.expires) return none(`the answers ended on ${d.expires < f.cert.expires ? d.expires : f.cert.expires}`, d.signer);
  const { sig, ...body } = d;
  let source: Finding["source"];
  if (d.signer === "stet") {
    // Only an issuing key. A status key signs lists, and a licensed auditor signs with the key of their own domain.
    const why = signedByTrusted(d, d.key_id!, f.issuer, f.roots, { roles: ["issuing"], on: d.issued.slice(0, 10), stops: f.stops });
    if (why) return none(why, d.signer);
    source = "stet";
  } else if (d.signer.startsWith("person:")) {
    // The key that signed the mandate: a person holds it, and the agent does not.
    const m = f.cert.mandate;
    const key = c.cert.mandate_signature && m.signed_by === d.signer ? m.signature?.key : undefined;
    if (!key) return none(`${d.signer} did not sign the mandate in this certificate`, d.signer);
    if (keyFingerprint(key) !== d.key_sha256 || !verifyWith(key, body, sig)) return none(`not signed with the key of ${d.signer}`, d.signer);
    source = "company";
  } else {
    const domain = d.signer.slice(4);
    if (operatorControlled(domain, f.cert.operator.domain)) return none(`${domain} is a domain of the company itself: the person who signed the mandate signs its answers`, d.signer);
    if (registrableDomain(domain) === STET_DOMAIN) return none("Stet cannot be an independent auditor of its own certificates", d.signer);
    const doc = c.keys?.get(domain);
    if (!doc) return none(`the keys of ${domain} were not read${c.keysErrors?.get(domain) ? `: ${c.keysErrors.get(domain)}` : ""}`, d.signer);
    if (keysDocProblems(doc).length || doc.domain !== domain) return none(`the keys document of ${domain} is not valid`, d.signer);
    const k = doc.keys.find((x) => x.key_sha256 === d.key_sha256);
    if (!k || d.issued.slice(0, 10) > k.not_after || d.expires > k.not_after) return none(`${domain} does not publish this key for these days`, d.signer);
    if (!verifyWith(k.public_key, body, sig)) return none(`bad signature of ${domain}`, d.signer);
    source = c.auditors?.includes(domain) ? "independent" : "other";
  }
  return {
    signer: d.signer,
    findings: d.answers.map((a) => ({ id: a.id, finding: { answer: a.answer, source, who: d.signer, on: a.on, why: a.note ? { en: a.note, de: a.note } : { en: "signed, without a reason", de: "unterschrieben, ohne Begründung" }, ...(a.proof ? { proof: a.proof } : {}) } })),
  };
}
