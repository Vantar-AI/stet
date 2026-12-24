import { command, said, say, shellWord, type Shown } from "./show";
import { constants } from "node:fs";
import { relative, sep } from "node:path";
import { publicPemOf, type SigningKey } from "./keys";
import { loadPeople, personSignature, requireOwnKey } from "./people";
import { parseDocument } from "yaml";
import { factMeta, metaHash, metaSignature } from "./meta";
import { highRiskPath } from "./anchor";
import { loadConfig } from "./config";
import { again, fileStamp, replaceFile } from "./safefs";
import { factBytes, FactTooLarge, MAX_FACT, splitFrontmatter, withFactFile } from "./scan";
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
  key?: SigningKey; // the person's own private key, when .stet/people.yml exists
  seen?: string; // factText() from before the source was loaded: a later change is CHANGED
  asked?: string; // askedPath(): the name the caller used, which can be high risk too
}

export class StetError extends Error {
  constructor(message: string | Shown, public code: string) {
    super(typeof message === "string" ? message : message.exact());
    if (typeof message !== "string") Object.assign(this, said("message", message));
  }
}

/** The whole text of a fact file, to notice a change before its certificate is written. */
export const factText = (root: string, abs: string): string => withFactFile(root, abs, constants.O_RDONLY, (fd) => factBytes(fd).toString("utf8"));

/**
 * Rewrite only the `stet:` block of a file's frontmatter. Other keys and the body stay as they are.
 * `first`: the file as the caller read it. Any change since then is CHANGED, also in the frontmatter: nobody certifies
 * a value or a source that came in after they looked. Only a file that was saved again as it was is tried once more.
 */
export function writeCertificate(root: string, abs: string, update: (old: Certificate | undefined, wasHigh: boolean, meta: string | undefined) => Record<string, unknown>, first?: string): Certificate {
  return again(() =>
    withFactFile(root, abs, constants.O_RDWR, (fd, base, path) => {
      const seen = fileStamp(fd);
      const text = factBytes(fd).toString("utf8");
      if (text !== (first ??= text)) throw new StetError("the file changed while it was checked: look at the new text and its stet: block, then try again", "CHANGED");
      const { cert, next } = certifiedText(text, update);
      if (Buffer.byteLength(next) > MAX_FACT) throw new FactTooLarge(); // nobody could read it any more
      replaceFile(base, path, fd, next, seen);
      return cert;
    }),
  );
}

function certifiedText(text: string, update: (old: Certificate | undefined, wasHigh: boolean, meta: string | undefined) => Record<string, unknown>): { cert: Certificate; next: string } {
  const { yaml, body } = splitFrontmatter(text);
  const doc = parseDocument(yaml ?? "");
  if (doc.errors.length) throw new StetError(`frontmatter is not valid YAML: ${doc.errors[0]!.message}`, "BAD_FRONTMATTER");
  const fm0 = (doc.toJS() ?? {}) as Record<string, unknown>;
  const raw = fm0.stet;
  const old = raw ? parseCertificate(raw).cert : undefined;
  const next = update(old, wasHighRisk(raw, old), metaHash(factMeta(fm0)));
  next.content_sha256 = contentHash(body); // the certificate covers exactly this text
  for (const k of Object.keys(next)) if (next[k] === undefined) delete next[k];
  const { cert, errors } = parseCertificate(next);
  if (!cert) throw new StetError(`invalid certificate: ${errors.join("; ")}`, "BAD_CERT");
  doc.set("stet", next);
  const fm = doc.toString({ lineWidth: 0 }).replace(/\n+$/, ""); // lineWidth 0: never re-wrap other keys
  return { cert, next: `---\n${fm}\n---\n${body}` }; // body exactly as it was, blank lines included
}

/** A block with a mistake in it is not "no certificate": what may have been a high risk stays one. */
export function wasHighRisk(raw: unknown, old: Certificate | undefined): boolean {
  const broken: [string, unknown][] = raw && !old ? (typeof raw === "object" && !Array.isArray(raw) ? Object.entries(raw) : [["risk", raw]]) : [];
  return old?.risk === "high" || broken.some(([k, v]) => k.trim().toLowerCase() === "risk" && v !== "low");
}
/** The risk that attest() writes: risk.high_paths always wins. `asked`: askedPath(). */
export const attestRisk = (root: string, file: string, asked: string | undefined, given: Risk | undefined, wasHigh: boolean): Risk => (highRiskPath(root, file, asked) ? "high" : (given ?? (wasHigh ? "high" : "low")));

export function attest(root: string, abs: string, input: AttestInput): Certificate {
  if (!/^(agent|person):.+/.test(input.by)) throw new StetError("--by must be agent:<id> or person:<id>", "BAD_ARGS");
  if (!input.evidence?.trim()) throw new StetError("--evidence is required: say what you checked", "BAD_ARGS");
  const cfg = loadConfig(root);
  const on = today();
  const people = loadPeople(root);
  const file = relPath(root, abs);
  const text = input.seen ?? factText(root, abs);
  const hash = contentHash(splitFrontmatter(text).body);
  return writeCertificate(root, abs, (old, wasHigh, meta_sha256) => {
    if (wasHigh && input.risk === "low") {
      // Lowering risk removes the need for a person. An agent (or a prompt injection) must never do that.
      if (!input.by.startsWith("person:")) throw new StetError("only a person can lower a fact from high to low risk", "RISK_DOWNGRADE");
      if (!people) throw new StetError(say`this folder has no .stet/people.yml, so anyone could type ${input.by}. List who may lower a risk first: ${command(`stet person add ${shellWord(input.by, "person")} --pub <their public.pem>`)}`, "NEEDS_PEOPLE");
      if (!input.key) throw new StetError("this folder has .stet/people.yml: lowering risk needs your own key (--key)", "NEEDS_KEY");
      requireOwnKey(people, input.by, publicPemOf(input.key));
    }
    const risk = attestRisk(root, file, input.asked, input.risk, wasHigh);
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
      meta_sha256,
      meta_signature: undefined as string | undefined,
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
    if (needsKey && input.key) {
      next.signature = personSignature(input.key, file, { ...next, content_sha256: hash });
      next.meta_signature = metaSignature(input.key, file, next);
    }
    return next;
  }, text);
}

const relPath = (root: string, abs: string) => relative(root, abs).split(sep).join("/");

/** `seen`: the text that the person was shown (readFactText). When the file has another one, it is CHANGED and nothing is signed. */
export function sign(root: string, abs: string, by: string, note?: string, key?: SigningKey, seen?: string): Certificate {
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
  const text = seen ?? factText(root, abs);
  const hash = contentHash(splitFrontmatter(text).body);
  return writeCertificate(root, abs, (old, _high, meta_sha256) => {
    if (!old) throw new StetError("no certificate yet: an agent must attest it first", "NO_CERT");
    if (old.status === "unconfirmed") throw new StetError("this fact is marked unconfirmed (refuted or not confirmed): correct it and attest it as confirmed or changed before a person signs", "UNCONFIRMED");
    if (!old.source) throw new StetError("no source on file: attest with --source first", "NO_SOURCE");
    const ttl = old.risk === "high" ? cfg.ttl_days.high : cfg.ttl_days.low;
    const next: Record<string, unknown> & Certificate = { ...old, signature: undefined, meta_sha256, meta_signature: undefined, status: "checked", checked_by: by, checked_on: on, expires: addDays(on, ttl), note: note ? `signed: ${note}` : old.note };
    if (key) {
      next.signature = personSignature(key, file, { ...next, content_sha256: hash });
      next.meta_signature = metaSignature(key, file, next);
    }
    return next;
  }, text);
}
