import { createHash } from "node:crypto";
// Certificate format for a fact file. See SPEC.md.

export type Status = "checked" | "unconfirmed" | "pending_sign";
export type Risk = "low" | "high";

export interface Certificate {
  status: Status;
  source?: string;
  checked_by?: string; // "agent:<id>" | "person:<id>"
  checked_on?: string; // YYYY-MM-DD
  expires?: string; // YYYY-MM-DD
  risk: Risk;
  owner?: string;
  subject?: string;
  value?: string;
  superseded_by?: string;
  note?: string;
  public?: boolean; // opt in to `stet publish`
  content_sha256?: string; // sha256 of the fact text when it was checked; any later edit invalidates the certificate
  source_sha256?: string; // sha256 of the source text when it was checked (stet sources)
  source_quote?: string; // text that must still appear in the source (stet sources)
  signature?: string; // Ed25519 by the person in checked_by, over people.ts signedPayload (stet sign --key)
  meta_sha256?: string; // sha256 of the fact's title and jsonld when it was checked (meta.ts); not part of validity
  meta_signature?: string; // by the same person, over meta_sha256 and signature
}

export const STATUSES: Status[] = ["checked", "unconfirmed", "pending_sign"];
export const RISKS: Risk[] = ["low", "high"];

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/** Test mode: `bun test` (NODE_ENV=test) or STET_TEST=1. Only then do STET_TODAY and STET_TRUST_ROOTS count. */
export const testMode = () => process.env.NODE_ENV === "test" || process.env.STET_TEST === "1";

export function today(): string {
  const env = process.env.STET_TODAY;
  if (env && DATE_RE.test(env) && testMode()) return env;
  return new Date().toISOString().slice(0, 10); // UTC: the same day for every machine
}

export function addDays(date: string, days: number): string {
  const d = new Date(`${date}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

export function daysBetween(from: string, to: string): number {
  return Math.round((Date.parse(`${to}T00:00:00Z`) - Date.parse(`${from}T00:00:00Z`)) / 86_400_000);
}

function asDate(v: unknown): string | undefined {
  if (v instanceof Date) return v.toISOString().slice(0, 10);
  if (typeof v === "string" && DATE_RE.test(v.trim())) {
    const d = v.trim();
    // A real calendar day only: 2026-99-99 or 2026-02-30 is not a date.
    const t = Date.parse(`${d}T00:00:00Z`);
    return Number.isFinite(t) && new Date(t).toISOString().slice(0, 10) === d ? d : undefined;
  }
  return undefined;
}

function asStr(v: unknown): string | undefined {
  if (v === undefined || v === null) return undefined;
  const s = String(v).trim();
  return s === "" ? undefined : s;
}

export interface ParseResult {
  cert?: Certificate;
  errors: string[];
}

/** Parse the raw `stet:` frontmatter value. Returns errors for invalid fields. */
export function parseCertificate(raw: unknown): ParseResult {
  const errors: string[] = [];
  if (raw === undefined || raw === null) return { errors };
  if (typeof raw !== "object" || Array.isArray(raw)) {
    return { errors: ["`stet` must be a mapping"] };
  }
  const r = raw as Record<string, unknown>;
  const status = asStr(r.status) as Status | undefined;
  const risk = (asStr(r.risk) ?? "low") as Risk;
  if (!status || !STATUSES.includes(status)) errors.push(`status must be one of ${STATUSES.join("|")}`);
  if (!RISKS.includes(risk)) errors.push(`risk must be one of ${RISKS.join("|")}`);
  for (const k of ["checked_on", "expires"] as const) {
    if (r[k] !== undefined && !asDate(r[k])) errors.push(`${k} must be a YYYY-MM-DD date`);
  }
  if (r.public !== undefined && typeof r.public !== "boolean") errors.push("public must be true or false");
  for (const k of ["content_sha256", "source_sha256", "meta_sha256"] as const) {
    if (r[k] !== undefined && !/^[0-9a-f]{64}$/.test(String(r[k]))) errors.push(`${k} must be a sha256 hex string`);
  }
  for (const k of ["signature", "meta_signature"] as const) {
    if (r[k] !== undefined && !/^[A-Za-z0-9+/]{86}==$/.test(String(r[k]))) errors.push(`${k} must be a base64 Ed25519 signature`);
  }
  const checked_by = asStr(r.checked_by);
  if (checked_by && !/^(agent|person):.+/.test(checked_by)) {
    errors.push("checked_by must start with agent: or person:");
  }
  if (errors.length) return { errors };
  return {
    errors,
    cert: {
      status: status!,
      risk,
      source: asStr(r.source),
      checked_by,
      checked_on: asDate(r.checked_on),
      expires: asDate(r.expires),
      owner: asStr(r.owner),
      subject: asStr(r.subject),
      value: asStr(r.value),
      superseded_by: asStr(r.superseded_by),
      note: asStr(r.note),
      public: r.public === true ? true : undefined,
      content_sha256: asStr(r.content_sha256),
      source_sha256: asStr(r.source_sha256),
      source_quote: asStr(r.source_quote),
      signature: asStr(r.signature),
      meta_sha256: asStr(r.meta_sha256),
      meta_signature: asStr(r.meta_signature),
    },
  };
}

/** Hash of a fact's text, the same everywhere: line endings normalized, outer whitespace trimmed. */
export function contentHash(body: string): string {
  return createHash("sha256").update(body.replace(/\r\n/g, "\n").trim()).digest("hex");
}

export type Validity =
  | { valid: true }
  | { valid: false; reason: "no_cert" | "expired" | "no_source" | "unconfirmed" | "needs_sign" | "superseded" | "no_expiry" };

/** A fact is valid when it is checked, sourced, not expired, and (if high risk) signed by a person. */
export function validity(cert: Certificate | undefined, on: string = today()): Validity {
  if (!cert) return { valid: false, reason: "no_cert" };
  if (cert.superseded_by) return { valid: false, reason: "superseded" };
  if (cert.status === "unconfirmed") return { valid: false, reason: "unconfirmed" };
  if (!cert.source) return { valid: false, reason: "no_source" };
  if (!cert.expires) return { valid: false, reason: "no_expiry" };
  if (cert.expires < on) return { valid: false, reason: "expired" };
  if (cert.risk === "high" && (cert.status === "pending_sign" || !cert.checked_by?.startsWith("person:"))) {
    return { valid: false, reason: "needs_sign" };
  }
  if (cert.status !== "checked") return { valid: false, reason: "unconfirmed" };
  return { valid: true };
}
