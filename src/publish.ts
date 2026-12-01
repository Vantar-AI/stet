// Public facts between companies (VISION.md level 3).
// `stet publish` writes a signed `.well-known/stet.json` with the valid facts marked `public: true`.
// `stet fetch` reads another domain's file and checks signature, content hashes and validity today.
import { createPublicKey } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { stetDir } from "./config";
import { dirname, join } from "node:path";
import { publicKeyPem, sha, signCanonical, verifyCanonical, writeReceipt } from "./receipts";
import { conflictedPaths } from "./check";
import { scan } from "./scan";
import { parseCertificate, today, validity, type Certificate } from "./spec";

export interface PublishedFact {
  path: string;
  title?: string;
  subject?: string;
  value?: string;
  content: string;
  sha256: string; // sha256 of `content`
  cert: Certificate;
}

export interface FactsDoc {
  v: 1;
  origin: string;
  published: string;
  key: string; // Ed25519 public key (SPKI PEM) that signed this document
  facts: PublishedFact[];
  sig?: string;
}

export const WELL_KNOWN = ".well-known/stet.json";

export function buildFactsDoc(root: string, origin: string, on: string = today()): { doc: FactsDoc; skipped: { file: string; reason: string }[] } {
  const skipped: { file: string; reason: string }[] = [];
  const facts: PublishedFact[] = [];
  const files = scan(root);
  const conflicted = conflictedPaths(files, on);
  for (const f of files) {
    if (f.cert?.public !== true) continue;
    const base = validity(f.cert, on);
    const v = base.valid && conflicted.has(f.path) ? ({ valid: false, reason: "conflict" } as const) : base;
    if (!v.valid) {
      skipped.push({ file: f.path, reason: v.reason });
      continue;
    }
    const content = f.body.trim();
    const title = typeof f.frontmatter.title === "string" ? f.frontmatter.title : undefined;
    facts.push({ path: f.path, title, subject: f.cert.subject, value: f.cert.value, content, sha256: sha(content), cert: f.cert });
  }
  const doc: FactsDoc = { v: 1, origin, published: new Date().toISOString(), key: publicKeyPem(root), facts };
  doc.sig = signCanonical(root, doc);
  return { doc, skipped };
}

export function writeFactsDoc(outDir: string, doc: FactsDoc): string {
  const path = join(outDir, WELL_KNOWN);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(doc, null, 2) + "\n");
  return path;
}

export interface CheckedFact extends PublishedFact {
  valid: boolean;
  reason?: string;
}

export interface VerifyDocResult {
  ok: boolean; // signature, key pin and every content hash are fine
  problems: string[];
  facts: CheckedFact[];
}

const samePem = (a: string, b: string) => {
  try {
    return createPublicKey(a).export({ type: "spki", format: "der" }).equals(createPublicKey(b).export({ type: "spki", format: "der" }));
  } catch {
    return false;
  }
};

export function verifyFactsDoc(doc: FactsDoc, opts: { key?: string; on?: string; origin?: string } = {}): VerifyDocResult {
  const problems: string[] = [];
  if (!doc || doc.v !== 1 || !Array.isArray(doc.facts) || typeof doc.key !== "string") {
    return { ok: false, problems: ["not a stet.json v1 document"], facts: [] };
  }
  const { sig, ...rest } = doc;
  if (!verifyCanonical(rest, sig, doc.key)) problems.push("bad_signature: the document was changed or not signed by its key");
  if (opts.key && !samePem(opts.key, doc.key)) problems.push("key_mismatch: signed with a different key than the pinned one");
  if (opts.origin && doc.origin !== opts.origin) problems.push(`origin_mismatch: document says ${doc.origin}, fetched from ${opts.origin}`);
  const on = opts.on ?? today();
  const facts: CheckedFact[] = doc.facts.map((f) => {
    if (sha(f.content ?? "") !== f.sha256) problems.push(`bad_hash: ${f.path}`);
    const { cert, errors } = parseCertificate(f.cert);
    if (!cert) return { ...f, valid: false, reason: `bad_cert: ${errors.join("; ")}` };
    const v = validity(cert, on);
    return { ...f, cert, valid: v.valid, reason: v.valid ? undefined : v.reason };
  });
  return { ok: problems.length === 0, problems, facts };
}

/** `acme.com` → https://acme.com/.well-known/stet.json; a full URL is used as given. */
export function factsUrl(target: string): string {
  if (/^https?:\/\//.test(target)) return target;
  return `https://${target.replace(/\/+$/, "")}/${WELL_KNOWN}`;
}

export async function fetchFactsDoc(target: string): Promise<{ url: string; doc: FactsDoc }> {
  const url = factsUrl(target);
  let res: Response;
  try {
    res = await fetch(url, { headers: { accept: "application/json" }, redirect: "error", signal: AbortSignal.timeout(10_000) });
  } catch (e) {
    const err = e as Error & { cause?: { code?: string; errors?: { code?: string }[] } };
    const cause = err.cause?.code ?? err.cause?.errors?.[0]?.code ?? (err.name === "TimeoutError" ? "timeout after 10 s" : err.message);
    throw new Error(`cannot reach ${url} (${cause})`);
  }
  if (!res.ok) throw new Error(`GET ${url}: HTTP ${res.status}`);
  return { url, doc: (await res.json()) as FactsDoc };
}

export interface FetchResult {
  url: string;
  origin: string;
  ok: boolean;
  problems: string[];
  mode: "verified" | "annotate";
  facts: CheckedFact[];
  withheld: { file: string; reason?: string }[];
}

/** Fetch, verify and gate another domain's facts. Writes a receipt when `root` has a .stet folder. */
export async function fetchVerified(root: string, target: string, opts: { mode?: "verified" | "annotate"; agent: string; receipts?: boolean; key?: string }): Promise<FetchResult> {
  const mode = opts.mode ?? "verified";
  const { url, doc } = await fetchFactsDoc(target);
  const v = verifyFactsDoc(doc, { key: opts.key, origin: new URL(url).host });
  const facts = v.ok ? v.facts.filter((f) => f.valid || mode === "annotate") : [];
  const withheld = v.ok
    ? v.facts.filter((f) => !f.valid && mode === "verified").map((f) => ({ file: f.path, reason: f.reason }))
    : v.facts.map((f) => ({ file: f.path, reason: "document_not_verified" }));
  if (opts.receipts !== false && existsSync(stetDir(root))) {
    writeReceipt(root, {
      kind: "read",
      agent: opts.agent,
      tool: "fetch",
      query: url,
      facts: v.facts.map((f) => ({ file: `${doc.origin}/${f.path}`, sha256: f.sha256, valid: v.ok && f.valid, reason: !v.ok ? "document_not_verified" : f.reason, expires: f.cert?.expires, checked_by: f.cert?.checked_by })),
    });
  }
  return { url, origin: doc.origin, ok: v.ok, problems: v.problems, mode, facts, withheld };
}
