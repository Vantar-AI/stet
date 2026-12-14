// Signed evidence from testers (EVIDENCE.md): a red-team firm, a guardrail or sandbox vendor, or a monitoring
// service signs a short statement about one agent build with its own key. The certificate lists the statements
// by hash; the issuer and `stet agent verify` check each one against the partner's published key.
// SECURITY CODE: these checks decide whether a certificate may be issued at the audited level.
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createPublicKey, type KeyObject } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { canonical, keyFingerprint, publicKeyAlg, publicPemOf, sha, signWith, verifyWith, type SigningKey } from "./keys";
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
  subject: { agent: string; build_sha256: string; prompts_sha256: string; manifest_sha256?: string };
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
  not_after: string; // YYYY-MM-DD: a statement must be issued and expire on or before this day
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

// Names that only resolve inside a network: never a tester's public domain.
const INTERNAL_SUFFIX = /(?:^|\.)(?:local|localhost|localdomain|internal|intranet|lan|corp|home|private|arpa|test|invalid|example\.internal)$/;
export const internalName = (d: string) => INTERNAL_SUFFIX.test(d);

function validIssuer(v: unknown): v is string {
  if (typeof v !== "string") return false;
  const d = issuerDomain(v);
  return !!d && EVIDENCE_DOMAIN_RE.test(d) && !internalName(d);
}

// Minimal public-suffix rule (no PSL offline): the registrable domain is the last two labels, or the last three
// under these common two-label public suffixes. Limit (EVIDENCE.md): shared hosting suffixes such as github.io
// count as one owner, which fails safe (such a tester counts as the operator).
const TWO_LABEL_SUFFIXES = new Set(
  "co.uk org.uk ac.uk gov.uk ltd.uk plc.uk me.uk net.uk com.au net.au org.au edu.au gov.au co.nz org.nz net.nz co.jp ne.jp or.jp ac.jp com.br net.br org.br com.cn net.cn org.cn co.in net.in org.in firm.in co.za org.za com.mx com.tr co.kr or.kr com.sg com.hk com.tw co.il com.ar co.id com.my com.ph com.vn co.th com.pl com.ua co.at or.at com.es com.pt com.co com.pe com.ec com.uy com.sa com.eg com.ng co.ke".split(" "),
);
export function registrableDomain(d: string): string {
  const l = d.toLowerCase().replace(/\.$/, "").split(".");
  if (l.length <= 2) return l.join(".");
  return TWO_LABEL_SUFFIXES.has(l.slice(-2).join(".")) ? l.slice(-3).join(".") : l.slice(-2).join(".");
}
/** True when `tester` is the operator's domain or under the operator's registrable domain (operator-controlled). */
export const operatorControlled = (tester: string, operator: string) => !!operator && registrableDomain(tester) === registrableDomain(operator);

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
  if (!sub || typeof sub !== "object" || Array.isArray(sub)) p.push("subject must be { agent, build_sha256, prompts_sha256, manifest_sha256? }");
  else {
    for (const k of Object.keys(sub)) if (!["agent", "build_sha256", "prompts_sha256", "manifest_sha256"].includes(k)) p.push(`unknown field subject.${k}`);
    if (typeof sub.agent !== "string" || !AGENT_RE.test(sub.agent)) p.push("subject.agent must be agent:<domain>/<name>");
    for (const k of ["build_sha256", "prompts_sha256"]) if (typeof sub[k] !== "string" || !HEX64.test(sub[k] as string)) p.push(`subject.${k} must be a sha256 hex digest`);
    if (sub.manifest_sha256 !== undefined && (typeof sub.manifest_sha256 !== "string" || !HEX64.test(sub.manifest_sha256))) p.push("subject.manifest_sha256 must be a sha256 hex digest");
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
  build: string; // material_sha256 of the build
  prompts: string; // prompts_sha256 of the build
  manifest?: string; // sha256 of the whole build manifest (covers code); optional
  kind: string;
  by: string; // org:<domain>
  reportBytes: Buffer;
  reportUri?: string;
  expires?: string; // YYYY-MM-DD; default issued + 90 days
  summary?: unknown;
}

/** Sign a statement with the tester's key. Throws on bad input. */
export function signStatement(priv: SigningKey, i: SignInput, now = new Date()): EvidenceStatement {
  const issued = process.env.STET_TODAY ? `${today()}T00:00:00.000Z` : now.toISOString();
  const body = {
    v: 1 as const,
    type: "stet-evidence" as const,
    subject: { agent: i.agent, build_sha256: i.build, prompts_sha256: i.prompts, manifest_sha256: i.manifest },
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
  for (const k of Object.keys(d)) if (!["v", "type", "domain", "keys"].includes(k)) p.push(`unknown field ${k}`);
  if (d.v !== 1 || d.type !== "stet-evidence-keys") p.push("not a stet-evidence-keys v1");
  if (typeof d.domain !== "string" || !EVIDENCE_DOMAIN_RE.test(d.domain)) p.push("domain must be a lowercase DNS name");
  if (!Array.isArray(d.keys)) return [...p, "keys must be a list"];
  const seen = new Set<string>();
  d.keys.forEach((k, i) => {
    const x = k as Record<string, unknown>;
    if (!x || typeof x !== "object" || Array.isArray(x)) return void p.push(`keys[${i}] must be an object`);
    for (const f of Object.keys(x)) if (!["key_sha256", "public_key", "not_after"].includes(f)) p.push(`unknown field keys[${i}].${f}`);
    if (typeof x.public_key !== "string") return void p.push(`keys[${i}].public_key must be a PEM`);
    let fp: string | undefined;
    try {
      if (createPublicKey(x.public_key).asymmetricKeyType !== "ed25519" || publicKeyAlg(x.public_key) !== "ed25519") p.push(`keys[${i}].public_key must be Ed25519, not of small order`);
      else fp = keyFingerprint(x.public_key);
    } catch {
      p.push(`keys[${i}].public_key is not a valid public key`);
    }
    if (fp && x.key_sha256 !== fp) p.push(`keys[${i}].key_sha256 does not match public_key`);
    if (typeof x.key_sha256 === "string") {
      if (seen.has(x.key_sha256)) p.push(`keys[${i}]: key ${x.key_sha256.slice(0, 16)}… is listed twice`);
      seen.add(x.key_sha256);
    }
    if (!validDate(x.not_after)) p.push(`keys[${i}].not_after must be YYYY-MM-DD`);
  });
  return p;
}

// ---------- checks ----------

export type EvidenceStatus = "pass" | "bad" | "expired" | "build_mismatch" | "unchecked" | "missing";
export type BuildDiff = "material" | "prompts" | "manifest";
export type KeysSource = "receipt_key" | "online" | "local_file";

export interface StatementCheck {
  status: EvidenceStatus;
  problems: string[];
  self_issued: boolean;
  build_diff?: BuildDiff;
}

export interface CertBuild {
  material_sha256: string;
  prompts_sha256: string;
  sha256: string;
}

export interface CheckContext {
  agent: string; // the certificate's agent id
  operatorDomain: string; // "" when unknown (stet evidence verify without --cert)
  receiptKey: string; // the agent's receipt key: the key for self-issued statements
  build?: CertBuild; // the certificate's agent.build
  on: string; // YYYY-MM-DD
  keys?: EvidenceKeys; // the issuer's keys document (third-party statements)
  keysError?: string; // why it could not be read (unchecked)
  keysInvalid?: string; // it was read but is not a valid keys document (bad)
  entry?: CertEvidence; // the certificate's entry for this statement
}

/** Compare the subject's build with a certificate's build: material first, then prompts, then the manifest (if bound). */
export function buildDiff(sub: EvidenceStatement["subject"], b: CertBuild): BuildDiff | undefined {
  if (sub.build_sha256 !== b.material_sha256) return "material";
  if (sub.prompts_sha256 !== b.prompts_sha256) return "prompts";
  if (sub.manifest_sha256 !== undefined && sub.manifest_sha256 !== b.sha256) return "manifest";
  return undefined;
}

/**
 * Check one statement. Order of results: bad (shape, signature, key, subject, entry) wins over
 * build_mismatch, which wins over expired. "unchecked" only when the keys cannot be read.
 * A statement from the operator's domain or a domain under the operator's registrable domain is self-issued:
 * it must be signed with the agent's receipt key.
 */
export function checkStatement(stmt: unknown, c: CheckContext): StatementCheck {
  const shape = statementShapeProblems(stmt);
  if (shape.length) return { status: "bad", problems: shape, self_issued: false };
  const s = stmt as EvidenceStatement;
  const domain = issuerDomain(s.issuer)!;
  const self = operatorControlled(domain, c.operatorDomain);
  const bad: string[] = [];
  if (c.entry) {
    if (c.entry.sha256 !== statementSha(s)) bad.push("the statement is not the one the certificate lists");
    for (const k of ["kind", "issuer", "expires"] as const) if (c.entry[k] !== s[k]) bad.push(`${k}: the certificate says ${c.entry[k]}, the statement ${s[k]}`);
  }
  if (s.subject.agent !== c.agent) bad.push(`the statement is about ${s.subject.agent}, not ${c.agent}`);
  if (s.issued.slice(0, 10) > c.on) bad.push(`issued in the future (${s.issued})`);
  let key: string | undefined;
  if (self) {
    let fp: string | undefined;
    try {
      fp = keyFingerprint(c.receiptKey);
    } catch {}
    if (fp === s.key_sha256) key = c.receiptKey;
    else bad.push(`${domain} is the operator's own domain (or under it): such a statement is self-issued and must be signed with the agent's receipt key`);
  } else if (c.keysInvalid) {
    bad.push(`the keys document of ${domain} is invalid: ${c.keysInvalid}`);
  } else if (c.keys) {
    const kp = keysDocProblems(c.keys);
    if (kp.length) bad.push(`the keys document of ${domain} is invalid: ${kp[0]}`);
    else if (c.keys.domain !== domain) bad.push(`the keys document is for ${c.keys.domain}, not ${domain}`);
    else {
      const k = c.keys.keys.find((x) => x.key_sha256 === s.key_sha256);
      if (!k) bad.push(`${domain} does not list the key ${s.key_sha256.slice(0, 16)}…`);
      // Both ends inside the key's life: a back-dated `issued` cannot stretch a retired key (review F-4).
      else if (s.issued.slice(0, 10) > k.not_after || s.expires > k.not_after) bad.push(`the key is valid until ${k.not_after}; the statement runs ${s.issued.slice(0, 10)} to ${s.expires}`);
      else key = k.public_key;
    }
  } else if (!bad.length) {
    return { status: "unchecked", problems: [c.keysError ?? `the keys of ${domain} were not read`], self_issued: self };
  }
  if (key) {
    const { sig, ...body } = s;
    if (!verifyWith(key, body, sig)) bad.push("bad signature");
  }
  if (bad.length) return { status: "bad", problems: bad, self_issued: self };
  if (c.build) {
    const d = buildDiff(s.subject, c.build);
    if (d) {
      const what = d === "material" ? `build ${s.subject.build_sha256.slice(0, 12)}…, the certificate's build is ${c.build.material_sha256.slice(0, 12)}…` : d === "prompts" ? `prompts ${s.subject.prompts_sha256.slice(0, 12)}…, the certificate's prompts are ${c.build.prompts_sha256.slice(0, 12)}…` : `build manifest ${s.subject.manifest_sha256!.slice(0, 12)}…, the certificate's is ${c.build.sha256.slice(0, 12)}…`;
      return { status: "build_mismatch", problems: [`the statement is about ${what}`], self_issued: self, build_diff: d };
    }
  }
  if (c.on > s.expires) return { status: "expired", problems: [`expired after ${s.expires}`], self_issued: self };
  return { status: "pass", problems: c.build ? [] : ["build not compared: no build to compare with"], self_issued: self };
}

// ---------- fetching: public hosts only, parallel, one deadline ----------

const OVERALL_DEADLINE_MS = 20_000;
const PER_REQUEST_MS = 10_000;

/** IPv4 bytes that are not public: this network, private, loopback, link-local, CGNAT, documentation, benchmark, multicast, reserved. */
function private4(a: number, b: number, c: number): boolean {
  return (
    a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 198 && (b === 18 || b === 19)) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)
  );
}

/** Parse an IPv6 address (with "::" and a trailing dotted IPv4) into 16 bytes; undefined when it is not one. */
export function ipv6Bytes(addr: string): number[] | undefined {
  let x = addr.toLowerCase().split("%")[0]!;
  let tail: number[] = [];
  const v4 = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(x);
  if (v4) {
    if (isIP(v4[2]!) !== 4) return undefined;
    const q = v4[2]!.split(".").map(Number);
    tail = [(q[0]! << 8) | q[1]!, (q[2]! << 8) | q[3]!];
    x = v4[1]!.endsWith("::") ? v4[1]! : v4[1]!.slice(0, -1);
  }
  const halves = x.split("::");
  if (halves.length > 2) return undefined;
  const part = (h: string) => (h === "" ? [] : h.split(":"));
  const head = part(halves[0]!);
  const rest = halves.length === 2 ? part(halves[1]!) : [];
  const groups = [...head, ...rest].map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN));
  if (groups.some(Number.isNaN)) return undefined;
  const total = groups.length + tail.length;
  if (halves.length === 1 ? total !== 8 : total > 7) return undefined;
  const words = [...groups.slice(0, head.length), ...Array(8 - total).fill(0), ...groups.slice(head.length), ...tail];
  return words.flatMap((w) => [w >> 8, w & 255]);
}

/**
 * Loopback, private, link-local, CGNAT, documentation, multicast and reserved addresses, for IPv4 and IPv6,
 * including IPv4 inside IPv6 (mapped, compatible, NAT64, 6to4) and Teredo. Anything that does not parse is private.
 */
export function privateAddress(addr: string): boolean {
  const v = isIP(addr.split("%")[0]!);
  if (v === 4) {
    const [a, b, c] = addr.split(".").map(Number) as [number, number, number];
    return private4(a, b, c);
  }
  if (v !== 6) return true;
  const b = ipv6Bytes(addr);
  if (!b) return true;
  const zero = (from: number, to: number) => b.slice(from, to).every((x) => x === 0);
  const emb = (i: number) => private4(b[i]!, b[i + 1]!, b[i + 2]!);
  if (zero(0, 10) && b[10] === 0xff && b[11] === 0xff) return emb(12); // ::ffff:a.b.c.d (mapped)
  if (zero(0, 12)) return true; // ::, ::1, ::a.b.c.d (compatible, deprecated)
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b) return true; // 64:ff9b::/96 NAT64 and 64:ff9b:1::/48 local
  if (b[0] === 0x01 && b[1] === 0x00 && zero(2, 8)) return true; // 100::/64 discard
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x00 && b[3] === 0x00) return true; // 2001::/32 Teredo
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return true; // 2001:db8::/32 documentation
  if (b[0] === 0x20 && b[1] === 0x02) return emb(2); // 2002::/16 6to4: the IPv4 address in bytes 2-5
  if ((b[0]! & 0xfe) === 0xfc) return true; // fc00::/7 unique local
  if (b[0] === 0xfe && (b[1]! & 0xc0) >= 0x80) return true; // fe80::/10 link-local, fec0::/10 site-local
  if (b[0] === 0xff) return true; // multicast
  return false;
}

/** Refuse a host that is an internal name or resolves to a non-public address (review F-6). */
export async function assertPublicHost(host: string, signal?: AbortSignal): Promise<void> {
  if (!EVIDENCE_DOMAIN_RE.test(host) || internalName(host)) throw new Error(`${host} is not a public domain name`);
  const addrs = await Promise.race([
    lookup(host, { all: true, verbatim: true }),
    new Promise<never>((_, rej) => signal?.addEventListener("abort", () => rej(new Error(`cannot resolve ${host} (timeout)`)), { once: true })),
  ]).catch((e) => {
    throw new Error(`cannot resolve ${host} (${(e as Error).message})`);
  });
  const bad = addrs.find((a) => privateAddress(a.address));
  if (bad) throw new Error(`${host} resolves to ${bad.address}, a private or local address: not fetched`);
}

async function fetchJson(url: string, overall: AbortSignal, perRequestMs = PER_REQUEST_MS): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(url, { headers: { accept: "application/json" }, redirect: "error", signal: AbortSignal.any([AbortSignal.timeout(perRequestMs), overall]) });
  } catch (e) {
    throw new Error(`cannot reach ${url} (${["TimeoutError", "AbortError"].includes((e as Error).name) ? "timeout" : (e as Error).message})`);
  }
  if (!res.ok) throw new Error(`GET ${url}: HTTP ${res.status}`);
  // Read at most MAX_FETCH_BYTES: a hostile server must not fill the verifier's memory.
  const reader = res.body?.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (reader) {
    try {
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
    } catch (e) {
      if ((e as Error).message.includes("larger than")) throw e;
      throw new Error(`cannot read ${url} (timeout or connection error)`);
    }
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new Error(`${url} is not JSON`);
  }
}

// ---------- verify: resolve statements and keys, then report ----------

export interface EvidenceResult {
  kind: EvidenceKind;
  issuer: string;
  sha256: string;
  expires: string;
  status: EvidenceStatus;
  self_issued: boolean;
  accredited: boolean; // the tester is accredited by the Stet root for this kind (AGENT-CERT.md, Accredited testers)
  counts_for_audited: boolean;
  keys_source?: KeysSource;
  label: string;
  summary?: EvidenceSummary;
  report_uri?: string;
  problems: string[];
}

export interface ResolveOptions {
  offline?: boolean;
  dir?: string; // local folder with statements (any file names)
  keysFiles?: string[]; // local keys documents
  statementUrl?: (operatorDomain: string, sha256: string) => string; // tests (no public-host check)
  keysUrl?: (domain: string) => string; // tests (no public-host check)
  deadlineMs?: number; // all fetches together; default 20 s
}

export interface Resolved {
  online: boolean;
  statements: Map<string, unknown>; // by statementSha
  missing: Map<string, string>; // sha256 -> why it was not found
  keys: Map<string, EvidenceKeys>; // by domain
  keysSource: Map<string, KeysSource>;
  keysErrors: Map<string, string>; // not read (network, offline)
  keysInvalid: Map<string, string>; // read, but not a valid keys document
}

export const emptyResolved = (): Resolved => ({ online: false, statements: new Map(), missing: new Map(), keys: new Map(), keysSource: new Map(), keysErrors: new Map(), keysInvalid: new Map() });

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

/** Keys documents from files: one document or a list per file. Never take these files from the operator. */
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

/**
 * Find the statements a certificate lists and the keys of their issuers: local first, then online.
 * Online fetches run in parallel under one deadline, and only to public hosts.
 */
export async function resolveEvidence(entries: CertEvidence[], operatorDomain: string, o: ResolveOptions): Promise<Resolved> {
  const r = emptyResolved();
  r.online = !o.offline;
  if (o.keysFiles?.length) for (const [d, k] of loadKeysFiles(o.keysFiles)) {
    r.keys.set(d, k);
    r.keysSource.set(d, "local_file");
  }
  const local = o.dir ? loadStatements(o.dir) : new Map<string, unknown>();
  const overall = AbortSignal.timeout(o.deadlineMs ?? OVERALL_DEADLINE_MS);
  const jobs: Promise<void>[] = [];
  const list = entries.slice(0, MAX_EVIDENCE_ENTRIES);
  for (const e of list) {
    if (local.has(e.sha256)) r.statements.set(e.sha256, local.get(e.sha256));
    else if (o.offline) r.missing.set(e.sha256, o.dir ? `not in ${o.dir}` : "offline and no --evidence folder");
    else
      jobs.push(
        (async () => {
          try {
            if (!o.statementUrl) await assertPublicHost(operatorDomain, overall);
            const doc = await fetchJson((o.statementUrl ?? statementUrl)(operatorDomain, e.sha256), overall);
            // Only the exact statement the certificate names counts.
            if (statementSha(doc) !== e.sha256) r.missing.set(e.sha256, "the published file is not the statement the certificate lists");
            else r.statements.set(e.sha256, doc);
          } catch (err) {
            r.missing.set(e.sha256, (err as Error).message);
          }
        })(),
      );
  }
  const domains = new Set(list.map((e) => issuerDomain(e.issuer)).filter((d): d is string => !!d && !operatorControlled(d, operatorDomain)));
  for (const d of domains) {
    if (r.keys.has(d)) continue;
    if (o.offline) {
      r.keysErrors.set(d, `keys of ${d} not read (offline): pass --evidence-keys`);
      continue;
    }
    jobs.push(
      (async () => {
        let doc: unknown;
        try {
          if (!o.keysUrl) await assertPublicHost(d, overall);
          doc = await fetchJson((o.keysUrl ?? keysUrl)(d), overall);
        } catch (err) {
          r.keysErrors.set(d, (err as Error).message);
          return;
        }
        const p = keysDocProblems(doc);
        // Read but invalid: the tester's document is broken or was replaced. A failure, not "unchecked" (review F-3).
        if (p.length) r.keysInvalid.set(d, `${keysUrl(d)}: ${p[0]}`);
        else if ((doc as EvidenceKeys).domain !== d) r.keysInvalid.set(d, `${keysUrl(d)} is for ${(doc as EvidenceKeys).domain}`);
        else {
          r.keys.set(d, doc as EvidenceKeys);
          r.keysSource.set(d, "online");
        }
      })(),
    );
  }
  await Promise.all(jobs);
  return r;
}

export interface CertLike {
  level: "self_declared" | "verified" | "audited";
  agent: { id: string; receipt_key: string; build?: CertBuild };
  operator: { domain: string };
  evidence?: CertEvidence[];
}

export type Accredited = (domain: string, kind: string) => { ok: boolean; why?: string };

export type EvidenceReason = "evidence_bad" | "evidence_expired" | "evidence_build_mismatch" | "evidence_missing";

export interface EvidenceVerdict {
  results: EvidenceResult[];
  failures: { reason: EvidenceReason; detail: string }[];
  warnings: string[];
}

const REASON: Record<"bad" | "expired" | "build_mismatch" | "missing", EvidenceReason> = { bad: "evidence_bad", expired: "evidence_expired", build_mismatch: "evidence_build_mismatch", missing: "evidence_missing" };

/**
 * Check a certificate's evidence (EVIDENCE.md, Verify). Only statements by an accredited tester count for
 * audited; for those, bad, expired, build-mismatched and (online) missing statements are failures. Everything
 * else is a warning. A statement that cannot be read offline is evidence_unchecked, never a pass.
 */
export function judgeEvidence(cert: CertLike, r: Resolved, on: string, accredited?: Accredited): EvidenceVerdict {
  const out: EvidenceVerdict = { results: [], failures: [], warnings: [] };
  const audited = cert.level === "audited";
  const list = cert.evidence ?? [];
  if (!cert.evidence) {
    if (audited) out.warnings.push("no evidence listed: an audited certificate issued before 0.13 carries no tester statements");
    return out;
  }
  for (const e of list) {
    const domain = issuerDomain(e.issuer) ?? "";
    const self = operatorControlled(domain, cert.operator.domain);
    const acc = !self && !!accredited?.(domain, e.kind).ok;
    const counts = audited && acc;
    const label = self ? "self-issued by the operator (or a domain it controls), does not count for audited" : acc ? `by ${domain}, accredited tester` : `by ${domain}, not accredited, does not count for audited`;
    const base = { kind: e.kind, issuer: e.issuer, sha256: e.sha256, expires: e.expires, self_issued: self, accredited: acc, counts_for_audited: counts, label };
    let res: EvidenceResult;
    if (!r.statements.has(e.sha256)) {
      // Online, a listed statement the operator does not serve is missing; offline it is only unchecked (review F-3).
      res = { ...base, status: r.online ? "missing" : "unchecked", problems: [r.missing.get(e.sha256) ?? "not found"] };
    } else {
      const s = r.statements.get(e.sha256) as EvidenceStatement;
      const c = checkStatement(s, { agent: cert.agent.id, operatorDomain: cert.operator.domain, receiptKey: cert.agent.receipt_key, build: cert.agent.build, on, keys: r.keys.get(domain), keysError: r.keysErrors.get(domain), keysInvalid: r.keysInvalid.get(domain), entry: e });
      const keys_source: KeysSource | undefined = self ? "receipt_key" : r.keysSource.get(domain);
      res = { ...base, status: c.status, problems: c.problems, ...(keys_source ? { keys_source } : {}), summary: s.summary, ...(s.report_uri ? { report_uri: s.report_uri } : {}) };
      if (keys_source === "local_file") res.label += ", keys from local file";
    }
    out.results.push(res);
    const what = `${e.kind} ${res.label} (${e.sha256.slice(0, 12)}…)`;
    if (res.status === "unchecked") out.warnings.push(`evidence_unchecked: ${what}: ${res.problems.join("; ")}`);
    else if (res.status !== "pass") {
      const reason = REASON[res.status];
      const detail = `${what}: ${res.problems.join("; ")}`;
      if (counts) out.failures.push({ reason, detail });
      else out.warnings.push(`${reason}: ${detail}`);
    }
  }
  if (audited && !list.some((e) => e.kind === "redteam" && accredited?.(issuerDomain(e.issuer) ?? "", "redteam").ok && !operatorControlled(issuerDomain(e.issuer) ?? "", cert.operator.domain))) {
    out.failures.push({ reason: "evidence_bad", detail: "an audited certificate must list red-team evidence from an accredited tester" });
  } else if (audited && !out.results.some((x) => x.kind === "redteam" && x.counts_for_audited && x.status === "pass")) {
    if (!out.failures.length) out.warnings.push("no accredited red-team statement could be checked (offline): the audited level rests on the issuer's check only");
  }
  return out;
}

// ---------- issuer side ----------

export interface IssueEvidence {
  statements: unknown[]; // the statement files the operator sent
  keys: Map<string, EvidenceKeys>; // keys documents by domain
  keysSource?: Map<string, KeysSource>; // where each came from; missing = local file
  trustLocalKeys?: boolean; // the issuer accepts local keys files at audited (logged by the CLI)
}

/**
 * Before a certificate is signed: every statement the request lists must be given and verify.
 * At audited: a build fingerprint; at least one red-team statement by an accredited tester (not the operator,
 * not under its registrable domain), whose keys were fetched from the tester's domain (not a local file unless
 * trustLocalKeys); the statement's material, prompts (and manifest, when bound) equal the request's build;
 * and every listed statement stays valid through the certificate's last day.
 */
export function checkIssueEvidence(
  req: { agent: { id: string; receipt_key: string; build?: CertBuild }; operator: { domain: string }; evidence?: CertEvidence[] },
  level: "verified" | "audited",
  ev: IssueEvidence | undefined,
  on: string,
  certExpires: string,
  accredited?: Accredited,
): void {
  const p = certEvidenceProblems(req.evidence, "request evidence");
  if (p.length) throw new Error(p.join("; "));
  const list = req.evidence ?? [];
  const counted = (e: CertEvidence) => {
    const d = issuerDomain(e.issuer) ?? "";
    return !operatorControlled(d, req.operator.domain) && !!accredited?.(d, e.kind).ok;
  };
  if (level === "audited") {
    if (!req.agent.build) throw new Error("audited needs a build fingerprint in the request (stet agent build, then stet agent init): red-team evidence is bound to a build");
    if (!list.some((e) => e.kind === "redteam" && counted(e))) throw new Error("audited needs at least one red-team statement from an accredited tester (AGENT-CERT.md, Accredited testers) for the current build: stet evidence add <statement>, then stet agent init");
  }
  if (!list.length) return;
  if (!ev) throw new Error("the request lists evidence: pass the statements (--evidence <dir>) and the testers' keys");
  const byHash = new Map(ev.statements.map((s) => [statementSha(s), s]));
  let redteamOk = false;
  for (const e of list) {
    const s = byHash.get(e.sha256);
    const name = `statement ${e.sha256.slice(0, 12)}… (${e.kind} by ${e.issuer})`;
    if (!s) throw new Error(`${name} was not given`);
    const domain = issuerDomain(e.issuer)!;
    const c = checkStatement(s, { agent: req.agent.id, operatorDomain: req.operator.domain, receiptKey: req.agent.receipt_key, build: req.agent.build, on, keys: ev.keys.get(domain), entry: e });
    // At verified, a prompts or manifest change since the test is a warning in verify, so it may be issued.
    const okVerified = level === "verified" && c.status === "build_mismatch" && c.build_diff !== "material";
    if (c.status !== "pass" && !okVerified) throw new Error(`${name}: ${c.status}: ${c.problems.join("; ")}`);
    if (level === "audited" && e.expires < certExpires) throw new Error(`${name} expires ${e.expires}, before the certificate (${certExpires}): at audited it would make the certificate invalid. Get a fresh statement or issue for fewer days`);
    if (level === "audited" && counted(e)) {
      const src = ev.keysSource?.get(domain) ?? "local_file";
      if (src !== "online" && !ev.trustLocalKeys) throw new Error(`${name}: at audited the tester's keys must be fetched from https://${domain}/.well-known/stet-evidence-keys.json, not taken from a local file (the operator could have supplied it). Use --trust-local-keys only for keys you got from the tester yourself`);
      if (e.kind === "redteam" && c.status === "pass") redteamOk = true;
    }
  }
  if (level === "audited" && !redteamOk) throw new Error("audited needs at least one valid red-team statement from an accredited tester for the current build");
}

// ---------- operator side ----------

/** Statements in .stet/agent/evidence that belong in the next request for this agent and build. */
export function requestEvidence(dir: string, agent: string, build: CertBuild | undefined, on: string, warnings: string[] = []): CertEvidence[] | undefined {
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
    else if (build && buildDiff(s.subject, build)) warnings.push(`evidence ${h.slice(0, 12)}… left out: it is about another build (${buildDiff(s.subject, build) === "material" ? "model, tools, MCP or mandate" : buildDiff(s.subject, build) === "prompts" ? "other prompts" : "other code"}): ask the tester for a statement about this build`);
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
