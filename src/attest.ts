import { readFileSync, writeFileSync } from "node:fs";
import { parseDocument } from "yaml";
import { loadConfig } from "./config";
import { splitFrontmatter } from "./scan";
import { addDays, contentHash, parseCertificate, today, type Certificate, type Risk } from "./spec";

export type AttestResult = "confirmed" | "changed" | "refuted";

export interface AttestInput {
  by: string; // agent:<id> or person:<id>
  result: AttestResult;
  evidence: string;
  source?: string;
  risk?: Risk;
  owner?: string;
  subject?: string;
  value?: string;
  source_sha256?: string; // from sourceFingerprint(); replaces any old fingerprint
  source_quote?: string;
}

export class StetError extends Error {
  constructor(message: string, public code: string) {
    super(message);
  }
}

/** Rewrite only the `stet:` block of a file's frontmatter. Other keys and the body stay as they are. */
export function writeCertificate(abs: string, update: (old: Certificate | undefined) => Record<string, unknown>): Certificate {
  const text = readFileSync(abs, "utf8");
  const { yaml, body } = splitFrontmatter(text);
  const doc = parseDocument(yaml ?? "");
  if (doc.errors.length) throw new StetError(`frontmatter is not valid YAML: ${doc.errors[0]!.message}`, "BAD_FRONTMATTER");
  const oldRaw = doc.get("stet");
  const old = oldRaw ? parseCertificate((doc.toJS() as Record<string, unknown>).stet).cert : undefined;
  const next = update(old);
  next.content_sha256 = contentHash(body); // the certificate covers exactly this text
  for (const k of Object.keys(next)) if (next[k] === undefined) delete next[k];
  const { cert, errors } = parseCertificate(next);
  if (!cert) throw new StetError(`invalid certificate: ${errors.join("; ")}`, "BAD_CERT");
  doc.set("stet", next);
  const fm = doc.toString({ lineWidth: 0 }).replace(/\n+$/, ""); // lineWidth 0: never re-wrap other keys
  writeFileSync(abs, `---\n${fm}\n---\n${body}`); // body exactly as it was, blank lines included
  return cert;
}

export function attest(root: string, abs: string, input: AttestInput): Certificate {
  if (!/^(agent|person):.+/.test(input.by)) throw new StetError("--by must be agent:<id> or person:<id>", "BAD_ARGS");
  if (!input.evidence?.trim()) throw new StetError("--evidence is required: say what you checked", "BAD_ARGS");
  const cfg = loadConfig(root);
  const on = today();
  return writeCertificate(abs, (old) => {
    const risk = input.risk ?? old?.risk ?? "low";
    const source = input.source ?? old?.source;
    if (input.result !== "refuted" && !source) throw new StetError("no source on file: pass --source <url-or-path>", "NO_SOURCE");
    const base = {
      ...(old ?? {}),
      risk,
      source,
      owner: input.owner ?? old?.owner,
      subject: input.subject ?? old?.subject,
      value: input.value ?? old?.value,
      source_sha256: input.source_sha256,
      source_quote: input.source_quote,
    };
    if (input.result === "refuted") {
      return { ...base, status: "unconfirmed", checked_by: input.by, checked_on: on, note: `refuted: ${input.evidence}` };
    }
    const isPerson = input.by.startsWith("person:");
    const status = risk === "high" && !isPerson ? "pending_sign" : "checked";
    return {
      ...base,
      status,
      checked_by: input.by,
      checked_on: on,
      expires: addDays(on, risk === "high" ? cfg.ttl_days.high : cfg.ttl_days.low),
      note: `${input.result}: ${input.evidence}`,
    };
  });
}

export function sign(root: string, abs: string, by: string, note?: string): Certificate {
  if (!by.startsWith("person:")) throw new StetError("sign needs --by person:<email>. Agents use `stet attest`.", "BAD_ARGS");
  const cfg = loadConfig(root);
  const on = today();
  return writeCertificate(abs, (old) => {
    if (!old) throw new StetError("no certificate yet: an agent must attest it first", "NO_CERT");
    if (old.status === "unconfirmed") throw new StetError("this fact is marked unconfirmed (refuted or not confirmed): correct it and attest it as confirmed or changed before a person signs", "UNCONFIRMED");
    if (!old.source) throw new StetError("no source on file: attest with --source first", "NO_SOURCE");
    const ttl = old.risk === "high" ? cfg.ttl_days.high : cfg.ttl_days.low;
    return { ...old, status: "checked", checked_by: by, checked_on: on, expires: addDays(on, ttl), note: note ? `signed: ${note}` : old.note };
  });
}
