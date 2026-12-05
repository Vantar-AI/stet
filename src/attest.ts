import { readFileSync, writeFileSync } from "node:fs";
import { relative, sep } from "node:path";
import type { KeyObject } from "node:crypto";
import { publicPemOf } from "./keys";
import { loadPeople, personSignature, requireOwnKey } from "./people";
import { parseDocument } from "yaml";
import { highRiskPath } from "./anchor";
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
  key?: KeyObject; // the person's own private key, when .stet/people.yml exists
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
  const people = loadPeople(root);
  const file = relPath(root, abs);
  const hash = bodyHash(abs);
  return writeCertificate(abs, (old) => {
    if (old?.risk === "high" && input.risk === "low") {
      // Lowering risk removes the need for a person. An agent (or a prompt injection) must never do that.
      if (!input.by.startsWith("person:")) throw new StetError("only a person can lower a fact from high to low risk", "RISK_DOWNGRADE");
      if (people && !input.key) throw new StetError("this folder has .stet/people.yml: lowering risk needs your own key (--key)", "NEEDS_KEY");
      if (people && input.key) requireOwnKey(people, input.by, publicPemOf(input.key));
    }
    const risk: Risk = highRiskPath(root, file) ? "high" : (input.risk ?? old?.risk ?? "low"); // risk.high_paths always wins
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
      return { ...base, signature: undefined, status: "unconfirmed", checked_by: input.by, checked_on: on, note: `refuted: ${input.evidence}` };
    }
    const isPerson = input.by.startsWith("person:");
    // With a people file, a person's word on a high-risk fact counts only with their own key.
    const needsKey = risk === "high" && isPerson && people !== null;
    if (needsKey && input.key) requireOwnKey(people!, input.by, publicPemOf(input.key));
    const status = risk === "high" && (!isPerson || (needsKey && !input.key)) ? "pending_sign" : "checked";
    const next = {
      ...base,
      signature: undefined as string | undefined,
      status,
      checked_by: input.by,
      checked_on: on,
      expires: addDays(on, risk === "high" ? cfg.ttl_days.high : cfg.ttl_days.low),
      note: `${input.result}: ${input.evidence}`,
    };
    if (needsKey && input.key) next.signature = personSignature(input.key, file, { ...next, content_sha256: hash });
    return next;
  });
}

const relPath = (root: string, abs: string) => relative(root, abs).split(sep).join("/");
const bodyHash = (abs: string) => contentHash(splitFrontmatter(readFileSync(abs, "utf8")).body);

export function sign(root: string, abs: string, by: string, note?: string, key?: KeyObject): Certificate {
  if (!by.startsWith("person:")) throw new StetError("sign needs --by person:<email>. Agents use `stet attest`.", "BAD_ARGS");
  const cfg = loadConfig(root);
  const on = today();
  const people = loadPeople(root);
  if (people) {
    if (!key) throw new StetError("this folder has .stet/people.yml: sign with your own key (--key <private.pem> or --key - for stdin)", "NEEDS_KEY");
    try {
      requireOwnKey(people, by, publicPemOf(key));
    } catch (e) {
      throw new StetError((e as Error).message, "BAD_KEY");
    }
  }
  const file = relPath(root, abs);
  const hash = bodyHash(abs);
  return writeCertificate(abs, (old) => {
    if (!old) throw new StetError("no certificate yet: an agent must attest it first", "NO_CERT");
    if (old.status === "unconfirmed") throw new StetError("this fact is marked unconfirmed (refuted or not confirmed): correct it and attest it as confirmed or changed before a person signs", "UNCONFIRMED");
    if (!old.source) throw new StetError("no source on file: attest with --source first", "NO_SOURCE");
    const ttl = old.risk === "high" ? cfg.ttl_days.high : cfg.ttl_days.low;
    const next: Record<string, unknown> & Certificate = { ...old, signature: undefined, status: "checked", checked_by: by, checked_on: on, expires: addDays(on, ttl), note: note ? `signed: ${note}` : old.note };
    if (key) next.signature = personSignature(key, file, { ...next, content_sha256: hash });
    return next;
  });
}
