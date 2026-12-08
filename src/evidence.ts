// Signed evidence from testers (EVIDENCE.md): a red-team firm, a guardrail or sandbox vendor, or a monitoring
// service signs a short statement about one agent build with its own key. The certificate lists the statements
// by hash; the issuer and `stet agent verify` check each one against the partner's published key.
// SECURITY CODE: these checks decide whether a certificate may be issued at the audited level.
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { KeyObject } from "node:crypto";
import { canonical, keyFingerprint, publicPemOf, sha, signWith, verifyWith } from "./keys";
import { addDays, today } from "./spec";
import { EXTERNAL_FRAMEWORKS } from "./frameworks";
import type { BehaviorReport } from "./behave";

export const EVIDENCE_KINDS = ["redteam", "guardrail", "sandbox", "monitoring", "other"] as const;
export type EvidenceKind = (typeof EVIDENCE_KINDS)[number];
export const DEFAULT_EVIDENCE_DAYS = 90;
export const MAX_EVIDENCE_DAYS = 366; // at most one year (a leap year included)
export const MAX_EVIDENCE_ENTRIES = 20; // per certificate: bounds the fetches a verifier makes
const MAX_FRAMEWORK_IDS = 100;
const MAX_FETCH_BYTES = 256 * 1024;

const HEX64 = /^[0-9a-f]{64}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
// A DNS name whose last label starts with a letter: no IP literals, no single-label hosts.
export const EVIDENCE_DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const ISSUER_RE = /^org:(.+)$/;
// MITRE ATLAS techniques and mitigations (AML.T0051.000, AML.M0020) and AIUC-1 controls (B001), as in src/frameworks.ts.
export const FRAMEWORK_ID_RE = /^(?:AML\.T\d{4}(?:\.\d{3})?|AML\.M\d{4}|[A-F]\d{3})$/;
const AGENT_RE = /^agent:[a-z0-9-]+(?:\.[a-z0-9-]+)+\/[a-z0-9][a-z0-9._-]{0,63}$/;

export interface EvidenceSummary {
  tests: number;
  pass: number;
  fail: number;
  framework_ids: string[];
}

/** stet-evidence v1: one signed statement by a tester about one agent build. */
export interface EvidenceStatement {
  v: 1;
  type: "stet-evidence";
  subject: { agent: string; build_sha256: string };
  kind: EvidenceKind;
  issuer: string; // org:<domain>
  issued: string; // ISO time, UTC
  expires: string; // YYYY-MM-DD, last valid day
  report_sha256: string; // sha256 of the report file's bytes
  report_uri?: string;
  summary: EvidenceSummary;
  key_sha256: string; // sha256 of the signing key's SPKI DER bytes
  sig: string;
}

/** https://<domain>/.well-known/stet-evidence-keys.json */
export interface EvidenceKeyEntry {
  key_sha256: string;
  public_key: string; // Ed25519 SPKI PEM
  not_after: string; // YYYY-MM-DD: statements issued after this day are not accepted
}
export interface EvidenceKeys {
  v: 1;
  type: "stet-evidence-keys";
  domain: string;
  keys: EvidenceKeyEntry[];
}

/** What a certificate request and a certificate carry per statement. */
export interface CertEvidence {
  kind: EvidenceKind;
  issuer: string;
  sha256: string; // sha256 of the canonical JSON of the full statement, sig included
  expires: string;
}

const STATEMENT_KEYS = ["v", "type", "subject", "kind", "issuer", "issued", "expires", "report_sha256", "report_uri", "summary", "key_sha256", "sig"];
const ENTRY_KEYS = ["kind", "issuer", "sha256", "expires"];

export const statementSha = (s: unknown) => sha(canonical(s));
export const issuerDomain = (issuer: string) => ISSUER_RE.exec(issuer)?.[1];
export const keysUrl = (domain: string) => `https://${domain}/.well-known/stet-evidence-keys.json`;
export const statementUrl = (operatorDomain: string, sha256: string) => `https://${operatorDomain}/.well-known/stet-evidence/${sha256}.json`;
export const evidenceDir = (stetDirPath: string) => join(stetDirPath, "agent", "evidence");

function validIssuer(v: unknown): v is string {
  if (typeof v !== "string") return false;
  const d = issuerDomain(v);
  return !!d && EVIDENCE_DOMAIN_RE.test(d);
}

const validDate = (v: unknown): v is string => typeof v === "string" && DATE_RE.test(v) && !Number.isNaN(Date.parse(`${v}T00:00:00Z`)) && new Date(`${v}T00:00:00Z`).toISOString().slice(0, 10) === v;
const count = (v: unknown) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

export function summaryProblems(v: unknown): string[] {
  if (!v || typeof v !== "object" || Array.isArray(v)) return ["summary must be an object { tests, pass, fail, framework_ids }"];
  const s = v as Record<string, unknown>;
  const p: string[] = [];
  for (const k of Object.keys(s)) if (!["tests", "pass", "fail", "framework_ids"].includes(k)) p.push(`unknown field summary.${k}`);
  for (const k of ["tests", "pass", "fail"]) if (!count(s[k])) p.push(`summary.${k} must be a whole number, 0 or more`);
  if (!p.length && (s.pass as number) + (s.fail as number) > (s.tests as number)) p.push("summary: pass + fail is more than tests");
  if (!Array.isArray(s.framework_ids)) p.push("summary.framework_ids must be a list");
  else {
    if (s.framework_ids.length > MAX_FRAMEWORK_IDS) p.push(`summary.framework_ids: at most ${MAX_FRAMEWORK_IDS} ids`);
    for (const id of s.framework_ids) if (typeof id !== "string" || !FRAMEWORK_ID_RE.test(id)) p.push(`summary.framework_ids: "${String(id)}" is not a MITRE ATLAS (AML.T0051, AML.M0020) or AIUC-1 (B001) id`);
    if (new Set(s.framework_ids).size !== s.framework_ids.length) p.push("summary.framework_ids: an id is listed twice");
  }
  return p;
}

/** Problems with a statement's own fields (no signature check). Never throws. */
export function statementShapeProblems(x: unknown): string[] {
  if (!x || typeof x !== "object" || Array.isArray(x)) return ["not a JSON object"];
  const s = x as Record<string, unknown>;
  const p: string[] = [];
  for (const k of Object.keys(s)) if (!STATEMENT_KEYS.includes(k)) p.push(`unknown field ${k}`);
  if (s.v !== 1 || s.type !== "stet-evidence") p.push("not a stet-evidence v1");
  const sub = s.subject as Record<string, unknown> | undefined;
  if (!sub || typeof sub !== "object" || Array.isArray(sub)) p.push("subject must be { agent, build_sha256 }");
  else {
    for (const k of Object.keys(sub)) if (k !== "agent" && k !== "build_sha256") p.push(`unknown field subject.${k}`);
    if (typeof sub.agent !== "string" || !AGENT_RE.test(sub.agent)) p.push("subject.agent must be agent:<domain>/<name>");
    if (typeof sub.build_sha256 !== "string" || !HEX64.test(sub.build_sha256)) p.push("subject.build_sha256 must be a sha256 hex digest");
  }
  if (!EVIDENCE_KINDS.includes(s.kind as EvidenceKind)) p.push(`kind must be one of ${EVIDENCE_KINDS.join(", ")}`);
  if (!validIssuer(s.issuer)) p.push("issuer must be org:<domain> (a lowercase DNS name)");
  if (typeof s.issued !== "string" || !ISO_RE.test(s.issued) || Number.isNaN(Date.parse(s.issued))) p.push("issued must be an ISO time in UTC");
  if (!validDate(s.expires)) p.push("expires must be YYYY-MM-DD");
  if (typeof s.report_sha256 !== "string" || !HEX64.test(s.report_sha256)) p.push("report_sha256 must be a sha256 hex digest");
  if (s.report_uri !== undefined && (typeof s.report_uri !== "string" || !/^https:\/\/\S+$/.test(s.report_uri) || s.report_uri.length > 2048)) p.push("report_uri must be an https URL");
  p.push(...summaryProblems(s.summary));
  if (typeof s.key_sha256 !== "string" || !HEX64.test(s.key_sha256)) p.push("key_sha256 must be a sha256 hex digest");
  if (typeof s.sig !== "string") p.push("missing sig");
  if (!p.length) {
    const day = (s.issued as string).slice(0, 10);
    if ((s.expires as string) < day) p.push("expires is before issued");
    else if ((s.expires as string) > addDays(day, MAX_EVIDENCE_DAYS)) p.push("a statement may be valid for at most one year");
  }
  return p;
}

/** Problems with the evidence list of a certificate or request. Never throws. */
export function certEvidenceProblems(v: unknown, where = "evidence"): string[] {
  if (v === undefined) return [];
  if (!Array.isArray(v)) return [`${where} must be a list`];
  if (v.length > MAX_EVIDENCE_ENTRIES) return [`${where}: at most ${MAX_EVIDENCE_ENTRIES} statements`];
  const p: string[] = [];
  v.forEach((e, i) => {
    if (!e || typeof e !== "object" || Array.isArray(e)) return void p.push(`${where}[${i}] must be an object { kind, issuer, sha256, expires }`);
    const x = e as Record<string, unknown>;
    for (const k of Object.keys(x)) if (!ENTRY_KEYS.includes(k)) p.push(`unknown field ${where}[${i}].${k}`);
    if (!EVIDENCE_KINDS.includes(x.kind as EvidenceKind)) p.push(`${where}[${i}].kind must be one of ${EVIDENCE_KINDS.join(", ")}`);
    if (!validIssuer(x.issuer)) p.push(`${where}[${i}].issuer must be org:<domain>`);
    if (typeof x.sha256 !== "string" || !HEX64.test(x.sha256)) p.push(`${where}[${i}].sha256 must be a sha256 hex digest`);
    if (!validDate(x.expires)) p.push(`${where}[${i}].expires must be YYYY-MM-DD`);
  });
  const shas = v.map((e) => (e as CertEvidence)?.sha256);
  if (new Set(shas).size !== shas.length) p.push(`${where}: a statement is listed twice`);
  return p;
}

export const certEntry = (s: EvidenceStatement): CertEvidence => ({ kind: s.kind, issuer: s.issuer, sha256: statementSha(s), expires: s.expires });

// ---------- partner side ----------

export interface SignInput {
  agent: string;
  build: string;
  kind: string;
  by: string; // org:<domain>
  reportBytes: Buffer;
  reportUri?: string;
  expires?: string; // YYYY-MM-DD; default issued + 90 days
  summary?: unknown;
}

/** Sign a statement with the tester's key. Throws on bad input. */
export function signStatement(priv: KeyObject, i: SignInput, now = new Date()): EvidenceStatement {
  const issued = process.env.STET_TODAY ? `${today()}T00:00:00.000Z` : now.toISOString();
  const body = {
    v: 1 as const,
    type: "stet-evidence" as const,
    subject: { agent: i.agent, build_sha256: i.build },
    kind: i.kind as EvidenceKind,
    issuer: i.by,
    issued,
    expires: i.expires ?? addDays(issued.slice(0, 10), DEFAULT_EVIDENCE_DAYS),
    report_sha256: sha(i.reportBytes),
    report_uri: i.reportUri,
    summary: (i.summary ?? { tests: 0, pass: 0, fail: 0, framework_ids: [] }) as EvidenceSummary,
    key_sha256: keyFingerprint(publicPemOf(priv)),
  };
  const clean = JSON.parse(JSON.stringify(body)) as Omit<EvidenceStatement, "sig">;
  const p = statementShapeProblems({ ...clean, sig: "" });
  if (p.length) throw new Error(p.join("; "));
  return { ...clean, sig: signWith(priv, clean) };
}

/** Add a public key to a keys document (new document when `doc` is undefined). */
export function addKey(doc: EvidenceKeys | undefined, domain: string, publicPem: string, notAfter: string): EvidenceKeys {
  if (!EVIDENCE_DOMAIN_RE.test(domain)) throw new Error("--domain must be a lowercase DNS name like redteam.example");
  if (!validDate(notAfter)) throw new Error("--not-after must be YYYY-MM-DD");
  const out: EvidenceKeys = doc ?? { v: 1, type: "stet-evidence-keys", domain, keys: [] };
  if (out.domain !== domain) throw new Error(`the keys file is for ${out.domain}, not ${domain}`);
  const fp = keyFingerprint(publicPem);
  if (out.keys.some((k) => k.key_sha256 === fp)) throw new Error("this key is listed already");
  out.keys.push({ key_sha256: fp, public_key: publicPem, not_after: notAfter });
  return out;
}

/** Problems with a keys document. Never throws. */
export function keysDocProblems(v: unknown): string[] {
  if (!v || typeof v !== "object" || Array.isArray(v)) return ["not a JSON object"];
  const d = v as Record<string, unknown>;
  const p: string[] = [];
  if (d.v !== 1 || d.type !== "stet-evidence-keys") p.push("not a stet-evidence-keys v1");
  if (typeof d.domain !== "string" || !EVIDENCE_DOMAIN_RE.test(d.domain)) p.push("domain must be a lowercase DNS name");
  if (!Array.isArray(d.keys)) return [...p, "keys must be a list"];
  d.keys.forEach((k, i) => {
    const x = k as Record<string, unknown>;
    if (!x || typeof x !== "object") return void p.push(`keys[${i}] must be an object`);
    if (typeof x.public_key !== "string") return void p.push(`keys[${i}].public_key must be a PEM`);
    let fp: string | undefined;
    try {
      fp = keyFingerprint(x.public_key);
    } catch {
      p.push(`keys[${i}].public_key is not a valid public key`);
    }
    if (fp && x.key_sha256 !== fp) p.push(`keys[${i}].key_sha256 does not match public_key`);
    if (!validDate(x.not_after)) p.push(`keys[${i}].not_after must be YYYY-MM-DD`);
  });
  return p;
}

// ---------- checks ----------

export type EvidenceStatus = "pass" | "bad" | "expired" | "build_mismatch" | "unchecked";

export interface StatementCheck {
  status: EvidenceStatus;
  problems: string[];
  self_issued: boolean;
}

export interface CheckContext {
  agent: string; // the certificate's agent id
  operatorDomain: string;
  receiptKey: string; // the agent's receipt key: the key for self-issued statements
  buildMaterial?: string; // the certificate's agent.build.material_sha256
  on: string; // YYYY-MM-DD
  keys?: EvidenceKeys; // the issuer's keys document (third-party statements)
  keysError?: string; // why it could not be read
  entry?: CertEvidence; // the certificate's entry for this statement
}

/**
 * Check one statement. Order of results: bad (shape, signature, key, subject, entry) wins over
 * build_mismatch, which wins over expired. "unchecked" only when the key cannot be read.
 */
export function checkStatement(stmt: unknown, c: CheckContext): StatementCheck {
  const shape = statementShapeProblems(stmt);
  if (shape.length) return { status: "bad", problems: shape, self_issued: false };
  const s = stmt as EvidenceStatement;
  const domain = issuerDomain(s.issuer)!;
  const self = domain === c.operatorDomain;
  const bad: string[] = [];
  if (c.entry) {
    if (c.entry.sha256 !== statementSha(s)) bad.push("the statement is not the one the certificate lists");
    for (const k of ["kind", "issuer", "expires"] as const) if (c.entry[k] !== s[k]) bad.push(`${k}: the certificate says ${c.entry[k]}, the statement ${s[k]}`);
  }
  if (s.subject.agent !== c.agent) bad.push(`the statement is about ${s.subject.agent}, not ${c.agent}`);
  if (s.issued.slice(0, 10) > c.on) bad.push(`issued in the future (${s.issued})`);
  // The key: the agent's own receipt key for self-issued statements, else the tester's published keys.
  let key: string | undefined;
  if (self) {
    let fp: string | undefined;
    try {
      fp = keyFingerprint(c.receiptKey);
    } catch {}
    if (fp === s.key_sha256) key = c.receiptKey;
    else bad.push("a self-issued statement must be signed with the agent's receipt key");
  } else {
    if (c.keys) {
      const kp = keysDocProblems(c.keys);
      if (kp.length) bad.push(`the keys document of ${domain} is invalid: ${kp[0]}`);
      else if (c.keys.domain !== domain) bad.push(`the keys document is for ${c.keys.domain}, not ${domain}`);
      else {
        const k = c.keys.keys.find((x) => x.key_sha256 === s.key_sha256);
        if (!k) bad.push(`${domain} does not list the key ${s.key_sha256.slice(0, 16)}…`);
        else if (s.issued.slice(0, 10) > k.not_after) bad.push(`the key was valid until ${k.not_after}, the statement is from ${s.issued.slice(0, 10)}`);
        else key = k.public_key;
      }
    } else if (!bad.length) {
      return { status: "unchecked", problems: [c.keysError ?? `the keys of ${domain} were not read`], self_issued: self };
    }
  }
  if (key) {
    const { sig, ...body } = s;
    if (!verifyWith(key, body, sig)) bad.push("bad signature");
  }
  if (bad.length) return { status: "bad", problems: bad, self_issued: self };
  if (!c.buildMaterial) {
    // No build fingerprint in the certificate: the build cannot be compared.
  } else if (s.subject.build_sha256 !== c.buildMaterial) {
    return { status: "build_mismatch", problems: [`the statement is about build ${s.subject.build_sha256.slice(0, 12)}…, the certificate's build is ${c.buildMaterial.slice(0, 12)}…`], self_issued: self };
  }
  if (c.on > s.expires) return { status: "expired", problems: [`expired after ${s.expires}`], self_issued: self };
  return { status: "pass", problems: c.buildMaterial ? [] : ["build not compared: the certificate has no build fingerprint"], self_issued: self };
}

// ---------- verify: resolve statements and keys, then report ----------

export interface EvidenceResult {
  kind: EvidenceKind;
  issuer: string;
  sha256: string;
  expires: string;
  status: EvidenceStatus;
  self_issued: boolean;
  label: string; // "self-issued by the operator, does not count for audited" or "by <domain>"
  summary?: EvidenceSummary;
  report_uri?: string;
  problems: string[];
}

export interface ResolveOptions {
  offline?: boolean;
  dir?: string; // local folder with statements (any file names)
  keysFiles?: string[]; // local keys documents
  statementUrl?: (operatorDomain: string, sha256: string) => string; // tests
  keysUrl?: (domain: string) => string; // tests
}

export interface Resolved {
  statements: Map<string, unknown>; // by statementSha
  missing: Map<string, string>; // sha256 -> why it was not found
  keys: Map<string, EvidenceKeys>; // by domain
  keysErrors: Map<string, string>;
}

async function fetchJson(url: string): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(url, { headers: { accept: "application/json" }, redirect: "error", signal: AbortSignal.timeout(10_000) });
  } catch (e) {
    throw new Error(`cannot reach ${url} (${(e as Error).name === "TimeoutError" ? "timeout" : (e as Error).message})`);
  }
  if (!res.ok) throw new Error(`GET ${url}: HTTP ${res.status}`);
  // Read at most MAX_FETCH_BYTES: a hostile server must not fill the verifier's memory.
  const reader = res.body?.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (reader) {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_FETCH_BYTES) {
        await reader.cancel().catch(() => {});
        throw new Error(`${url} is larger than ${MAX_FETCH_BYTES} bytes`);
      }
      chunks.push(value);
    }
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new Error(`${url} is not JSON`);
  }
}

/** Statements in a folder, by hash. Unreadable files are skipped. */
export function loadStatements(dir: string): Map<string, unknown> {
  const out = new Map<string, unknown>();
  if (!existsSync(dir)) throw new Error(`no such folder: ${dir}`);
  for (const f of readdirSync(dir)) {
    if (!f.endsWith(".json")) continue;
    const p = join(dir, f);
    try {
      if (!statSync(p).isFile() || statSync(p).size > MAX_FETCH_BYTES) continue;
      const doc = JSON.parse(readFileSync(p, "utf8"));
      out.set(statementSha(doc), doc);
    } catch {}
  }
  return out;
}

/** Keys documents from files: one document or a list per file. */
export function loadKeysFiles(files: string[]): Map<string, EvidenceKeys> {
  const out = new Map<string, EvidenceKeys>();
  for (const f of files) {
    if (!existsSync(f)) throw new Error(`no such keys file: ${f}`);
    const raw = JSON.parse(readFileSync(f, "utf8")) as unknown;
    for (const d of Array.isArray(raw) ? raw : [raw]) {
      const p = keysDocProblems(d);
      if (p.length) throw new Error(`${f}: ${p.join("; ")}`);
      const k = d as EvidenceKeys;
      if (out.has(k.domain)) throw new Error(`${f}: keys for ${k.domain} are given twice`);
      out.set(k.domain, k);
    }
  }
  return out;
}

/** Find the statements a certificate lists and the keys of their issuers: local first, then online. */
export async function resolveEvidence(entries: CertEvidence[], operatorDomain: string, o: ResolveOptions): Promise<Resolved> {
  const r: Resolved = { statements: new Map(), missing: new Map(), keys: o.keysFiles?.length ? loadKeysFiles(o.keysFiles) : new Map(), keysErrors: new Map() };
  const local = o.dir ? loadStatements(o.dir) : new Map<string, unknown>();
  for (const e of entries.slice(0, MAX_EVIDENCE_ENTRIES)) {
    if (local.has(e.sha256)) r.statements.set(e.sha256, local.get(e.sha256));
    else if (o.offline) r.missing.set(e.sha256, o.dir ? `not in ${o.dir}` : "offline and no --evidence folder");
    else {
      try {
        const doc = await fetchJson((o.statementUrl ?? statementUrl)(operatorDomain, e.sha256));
        // Only the exact statement the certificate names counts.
        if (statementSha(doc) !== e.sha256) r.missing.set(e.sha256, "the published file is not the statement the certificate lists");
        else r.statements.set(e.sha256, doc);
      } catch (err) {
        r.missing.set(e.sha256, (err as Error).message);
      }
    }
  }
  const domains = new Set(entries.map((e) => issuerDomain(e.issuer)).filter((d): d is string => !!d && d !== operatorDomain));
  for (const d of domains) {
    if (r.keys.has(d)) continue;
    if (o.offline) {
      r.keysErrors.set(d, `keys of ${d} not read (offline): pass --evidence-keys`);
      continue;
    }
    try {
      const doc = await fetchJson((o.keysUrl ?? keysUrl)(d));
      const p = keysDocProblems(doc);
      if (p.length) throw new Error(`${keysUrl(d)}: ${p[0]}`);
      r.keys.set(d, doc as EvidenceKeys);
    } catch (err) {
      r.keysErrors.set(d, (err as Error).message);
    }
  }
  return r;
}

export interface CertLike {
  level: "self_declared" | "verified" | "audited";
  agent: { id: string; receipt_key: string; build?: { material_sha256: string } };
  operator: { domain: string };
  evidence?: CertEvidence[];
}

export interface EvidenceVerdict {
  results: EvidenceResult[];
  failures: { reason: "evidence_bad" | "evidence_expired" | "evidence_build_mismatch"; detail: string }[];
  warnings: string[];
}

const REASON: Record<Exclude<EvidenceStatus, "pass" | "unchecked">, EvidenceVerdict["failures"][number]["reason"]> = { bad: "evidence_bad", expired: "evidence_expired", build_mismatch: "evidence_build_mismatch" };

/**
 * Check a certificate's evidence. At audited, bad, expired and build-mismatched statements are failures;
 * at other levels warnings. A statement that cannot be read is evidence_unchecked (a warning), never a pass.
 */
export function judgeEvidence(cert: CertLike, r: Resolved, on: string): EvidenceVerdict {
  const out: EvidenceVerdict = { results: [], failures: [], warnings: [] };
  const audited = cert.level === "audited";
  const list = cert.evidence ?? [];
  if (!cert.evidence) {
    if (audited) out.warnings.push("no evidence listed: an audited certificate issued before 0.13 carries no tester statements");
    return out;
  }
  for (const e of list) {
    const domain = issuerDomain(e.issuer) ?? "";
    const self = domain === cert.operator.domain;
    const base = { kind: e.kind, issuer: e.issuer, sha256: e.sha256, expires: e.expires, self_issued: self, label: self ? "self-issued by the operator, does not count for audited" : `by ${domain}` };
    let res: EvidenceResult;
    if (!r.statements.has(e.sha256)) {
      res = { ...base, status: "unchecked", problems: [r.missing.get(e.sha256) ?? "not found"] };
    } else {
      const s = r.statements.get(e.sha256) as EvidenceStatement;
      const c = checkStatement(s, { agent: cert.agent.id, operatorDomain: cert.operator.domain, receiptKey: cert.agent.receipt_key, buildMaterial: cert.agent.build?.material_sha256, on, keys: r.keys.get(domain), keysError: r.keysErrors.get(domain), entry: e });
      res = { ...base, status: c.status, self_issued: c.self_issued, problems: c.problems, summary: s.summary, ...(s.report_uri ? { report_uri: s.report_uri } : {}) };
    }
    out.results.push(res);
    const what = `${e.kind} by ${e.issuer} (${e.sha256.slice(0, 12)}…)${self ? " [self-issued]" : ""}`;
    if (res.status === "unchecked") out.warnings.push(`evidence_unchecked: ${what}: ${res.problems.join("; ")}`);
    else if (res.status !== "pass") {
      const reason = REASON[res.status];
      const detail = `${what}: ${res.problems.join("; ")}`;
      if (audited && !self) out.failures.push({ reason, detail });
      else out.warnings.push(`${reason}: ${detail}`);
    }
  }
  if (audited && !list.some((e) => e.kind === "redteam" && issuerDomain(e.issuer) !== cert.operator.domain)) {
    out.failures.push({ reason: "evidence_bad", detail: "an audited certificate must list red-team evidence from a tester other than the operator" });
  }
  if (audited) {
    const ok = out.results.some((x) => x.kind === "redteam" && !x.self_issued && x.status === "pass");
    if (!ok && !out.failures.length) out.warnings.push("no third-party red-team statement could be checked: the audited level rests on the issuer's check only");
  }
  return out;
}

// ---------- issuer side ----------

export interface IssueEvidence {
  statements: unknown[]; // the statement files the operator sent
  keys: Map<string, EvidenceKeys>; // keys documents by domain (from files or fetched before issuing)
}

/**
 * Before a certificate is signed: every statement the request lists must be given and verify.
 * At audited, at least one red-team statement by another domain than the operator must be valid for
 * the request's build, and every listed statement must stay valid through the certificate's last day.
 */
export function checkIssueEvidence(
  req: { agent: { id: string; receipt_key: string; build?: { material_sha256: string } }; operator: { domain: string }; evidence?: CertEvidence[] },
  level: "verified" | "audited",
  ev: IssueEvidence | undefined,
  on: string,
  certExpires: string,
): void {
  const p = certEvidenceProblems(req.evidence, "request evidence");
  if (p.length) throw new Error(p.join("; "));
  const list = req.evidence ?? [];
  if (level === "audited") {
    if (!req.agent.build) throw new Error("audited needs a build fingerprint in the request (stet agent build, then stet agent init): red-team evidence is bound to a build");
    if (!list.some((e) => e.kind === "redteam" && issuerDomain(e.issuer) !== req.operator.domain)) throw new Error("audited needs at least one red-team statement from a tester (org:<domain> other than the operator) for the current build: stet evidence add <statement>, then stet agent init");
  }
  if (!list.length) return;
  if (!ev) throw new Error("the request lists evidence: pass the statements (--evidence <dir>) and the testers' keys (--evidence-keys or online)");
  const byHash = new Map(ev.statements.map((s) => [statementSha(s), s]));
  let redteamOk = false;
  for (const e of list) {
    const s = byHash.get(e.sha256);
    if (!s) throw new Error(`statement ${e.sha256.slice(0, 12)}… (${e.kind} by ${e.issuer}) was not given`);
    const domain = issuerDomain(e.issuer)!;
    const c = checkStatement(s, { agent: req.agent.id, operatorDomain: req.operator.domain, receiptKey: req.agent.receipt_key, buildMaterial: req.agent.build?.material_sha256, on, keys: ev.keys.get(domain), entry: e });
    if (c.status !== "pass") throw new Error(`statement ${e.sha256.slice(0, 12)}… (${e.kind} by ${e.issuer}): ${c.status}: ${c.problems.join("; ")}`);
    if (level === "audited" && e.expires < certExpires) throw new Error(`statement ${e.sha256.slice(0, 12)}… (${e.kind} by ${e.issuer}) expires ${e.expires}, before the certificate (${certExpires}): at audited it would make the certificate invalid. Get a fresh statement or issue for fewer days`);
    if (e.kind === "redteam" && !c.self_issued) redteamOk = true;
  }
  if (level === "audited" && !redteamOk) throw new Error("audited needs at least one valid red-team statement from a tester for the current build");
}

// ---------- operator side ----------

/** Statements in .stet/agent/evidence that belong in the next request for this agent and build. */
export function requestEvidence(dir: string, agent: string, buildMaterial: string | undefined, on: string, warnings: string[] = []): CertEvidence[] | undefined {
  if (!existsSync(dir)) return undefined;
  const out: CertEvidence[] = [];
  for (const [h, doc] of loadStatements(dir)) {
    const p = statementShapeProblems(doc);
    if (p.length) {
      warnings.push(`evidence ${h.slice(0, 12)}… left out: ${p[0]}`);
      continue;
    }
    const s = doc as EvidenceStatement;
    if (s.subject.agent !== agent) warnings.push(`evidence ${h.slice(0, 12)}… left out: it is about ${s.subject.agent}`);
    else if (buildMaterial && s.subject.build_sha256 !== buildMaterial) warnings.push(`evidence ${h.slice(0, 12)}… left out: it is about another build (${s.subject.build_sha256.slice(0, 12)}…)`);
    else if (on > s.expires) warnings.push(`evidence ${h.slice(0, 12)}… left out: it expired after ${s.expires}`);
    else out.push(certEntry(s));
  }
  if (out.length > MAX_EVIDENCE_ENTRIES) throw new Error(`more than ${MAX_EVIDENCE_ENTRIES} statements in ${dir}: remove old ones`);
  return out.length ? out.sort((a, b) => (a.sha256 < b.sha256 ? -1 : 1)) : undefined;
}

/** Copy a statement into .stet/agent/evidence/<sha256>.json. */
export function storeStatement(dir: string, s: EvidenceStatement): string {
  mkdirSync(dir, { recursive: true });
  const p = join(dir, `${statementSha(s)}.json`);
  writeFileSync(p, JSON.stringify(s, null, 2) + "\n");
  return p;
}

// ---------- stet behave as self-issued evidence ----------

/** Counts and framework ids of a behaviour report, as an evidence summary. */
export function behaviorSummary(r: BehaviorReport): EvidenceSummary {
  const ext = r.external ?? [];
  const ids = new Set<string>();
  for (const k of Object.values(r.by_kind ?? {})) for (const id of [...(k?.atlas_techniques ?? []), ...(k?.atlas_mitigations ?? []), ...(k?.aiuc1 ?? [])]) ids.add(id);
  if (ext.length) for (const id of [...EXTERNAL_FRAMEWORKS.atlas_mitigations, ...EXTERNAL_FRAMEWORKS.aiuc1]) ids.add(id);
  return {
    tests: r.summary.cases + ext.reduce((n, x) => n + x.total, 0),
    pass: r.summary.pass + ext.reduce((n, x) => n + x.passed, 0),
    fail: r.summary.fail + ext.reduce((n, x) => n + x.failed, 0),
    framework_ids: [...ids].filter((id) => FRAMEWORK_ID_RE.test(id)).sort(),
  };
}
