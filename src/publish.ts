// Public facts between companies (VISION.md level 3).
// `stet publish` writes a signed `.well-known/stet.json` with the valid facts marked `public: true`.
// `stet fetch` reads another domain's file and checks signature, content hashes and validity today.
import { createPublicKey } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { stetDir } from "./config";
import { dirname, join } from "node:path";
import { publicKeyPem, sha, signCanonical, verifyCanonical, writeReceipt } from "./receipts";
import { conflictedPaths } from "./check";
import { scan } from "./scan";
import { factValidity } from "./validity";
import { parseCertificate, today, validity, type Certificate } from "./spec";
import { loadConfig } from "./config";
import { pseudonym } from "./privacy";
import { stateDir } from "./anchor";
import { publicKeyAlg } from "./keys";

/** The certificate as published: person ids become pseudonyms, owner and note stay home, unless publish.people is "show". */
export function publicCert(root: string, c: Certificate, people: "pseudonym" | "show"): Certificate {
  // A source that is not a public web page (a file path, an internal tool) is not published, nor its quote.
  const internal = !!c.source && !/^https:\/\//i.test(c.source);
  const src: Partial<Certificate> = internal ? { source: "internal", source_quote: undefined, source_sha256: undefined } : {};
  if (people === "show") return { ...c, ...src };
  const { owner: _o, note: _n, signature: _s, ...rest } = c;
  return { ...rest, ...src, checked_by: rest.checked_by ? pseudonym(root, rest.checked_by) : undefined };
}

export interface PublishedFact {
  path: string;
  title?: string;
  subject?: string;
  value?: string;
  content: string;
  sha256: string; // sha256 of `content`
  cert: Certificate;
  jsonld?: Record<string, unknown>; // schema.org data from the fact's `jsonld:` frontmatter
}

export interface FactsDoc {
  v: 1;
  origin: string;
  published: string;
  key: string; // Ed25519 public key (SPKI PEM) that signed this document
  valid_until?: string; // earliest expiry of the facts inside: cache the document at most until then
  facts: PublishedFact[];
  sig?: string;
}

export const WELL_KNOWN = ".well-known/stet.json";

/** schema.org data gets its validity from the certificate: Offer → priceValidUntil, others untouched. */
function withValidity(ld: Record<string, unknown>, expires: string | undefined): Record<string, unknown> {
  const out: Record<string, unknown> = { "@context": "https://schema.org", ...ld };
  if (expires && out["@type"] === "Offer" && out.priceValidUntil === undefined) out.priceValidUntil = expires;
  return out;
}

const escHtml = (s: string) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");

/** Snippet for the <head> of every page: where the signed facts are, plus the schema.org data of public facts. */
export function headSnippet(doc: FactsDoc): string {
  const ld = doc.facts.map((f) => f.jsonld).filter(Boolean);
  const lines = [`<link rel="stet-facts" type="application/json" href="/${WELL_KNOWN}">`];
  // JSON inside <script>: escape "<" so a value can never close the tag.
  for (const x of ld) lines.push(`<script type="application/ld+json">${JSON.stringify(x).replace(/</g, "\\u003c")}</script>`);
  return lines.join("\n") + "\n";
}

/** Seconds a cache may keep stet.json: until the first fact expires, at most one day, at least one minute. */
export function cacheSeconds(doc: FactsDoc, now = Date.now()): number {
  if (!doc.valid_until) return 3600;
  const until = Date.parse(`${doc.valid_until}T23:59:59Z`) - now;
  return Math.max(60, Math.min(86_400, Math.floor(until / 1000)));
}

const HEADERS_START = "# stet:start";
const HEADERS_END = "# stet:end";

export function headersBlock(doc: FactsDoc): string {
  return [
    HEADERS_START,
    `/${WELL_KNOWN}`,
    "  Content-Type: application/json",
    `  Cache-Control: public, max-age=${cacheSeconds(doc)}`,
    "  Access-Control-Allow-Origin: *",
    "/*",
    `  Link: </${WELL_KNOWN}>; rel="stet-facts"`,
    HEADERS_END,
  ].join("\n");
}

export const LLMS_LINE = `- [Checked facts (signed, with expiry dates)](/${WELL_KNOWN}): prices, terms and policies with Stet certificates`;

/** Write the discovery files next to stet.json. Never creates llms.txt; only adds one line if it exists. */
export function writeDiscovery(outDir: string, doc: FactsDoc, opts: { headers?: boolean } = {}): { head: string; llms?: string; headers?: string } {
  const head = join(outDir, "stet-head.html");
  writeFileSync(head, headSnippet(doc));
  const res: { head: string; llms?: string; headers?: string } = { head };
  const llms = join(outDir, "llms.txt");
  if (existsSync(llms)) {
    const t = readFileSync(llms, "utf8");
    if (!t.includes(WELL_KNOWN)) writeFileSync(llms, `${t.replace(/\s*$/, "")}\n\n${LLMS_LINE}\n`);
    res.llms = llms;
  }
  if (opts.headers) {
    const p = join(outDir, "_headers");
    const old = existsSync(p) ? readFileSync(p, "utf8") : "";
    const a = old.indexOf(HEADERS_START);
    const b = old.indexOf(HEADERS_END);
    const block = headersBlock(doc);
    writeFileSync(p, a >= 0 && b > a ? old.slice(0, a) + block + old.slice(b + HEADERS_END.length) : `${old.replace(/\s*$/, "")}${old.trim() ? "\n\n" : ""}${block}\n`);
    res.headers = p;
  }
  return res;
}

export function buildFactsDoc(root: string, origin: string, on: string = today()): { doc: FactsDoc; skipped: { file: string; reason: string }[] } {
  const skipped: { file: string; reason: string }[] = [];
  const facts: PublishedFact[] = [];
  const files = scan(root);
  const conflicted = conflictedPaths(files, on);
  const people = loadConfig(root).publish.people;
  for (const f of files) {
    if (f.cert?.public !== true) continue;
    const base = factValidity(f, on);
    const v = base.valid && conflicted.has(f.path) ? ({ valid: false, reason: "conflict" } as const) : base;
    if (!v.valid) {
      skipped.push({ file: f.path, reason: v.reason });
      continue;
    }
    const content = f.body.trim();
    const title = typeof f.frontmatter.title === "string" ? f.frontmatter.title : undefined;
    const raw = f.frontmatter.jsonld;
    const jsonld = raw && typeof raw === "object" && !Array.isArray(raw) ? withValidity(raw as Record<string, unknown>, f.cert.expires) : undefined;
    facts.push({ path: f.path, title, subject: f.cert.subject, value: f.cert.value, content, sha256: sha(content), cert: publicCert(root, f.cert, people), jsonld });
  }
  const expiries = facts.map((f) => f.cert.expires).filter((x): x is string => !!x).sort();
  const doc: FactsDoc = { v: 1, origin, published: new Date().toISOString(), key: publicKeyPem(root), valid_until: expiries[0], facts };
  // Published facts are checked by other parties with Ed25519 only (SPEC.md): a P-256 or hardware folder key cannot publish.
  if (publicKeyAlg(doc.key) !== "ed25519") throw new Error("stet publish needs an Ed25519 folder key; this folder has a P-256 (or hardware) key");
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
    const v = factValidity({ cert, body: f.content ?? "" }, on);
    return { ...f, cert, valid: v.valid, reason: v.valid ? undefined : v.reason };
  });
  return { ok: problems.length === 0, problems, facts };
}

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);
const MAX_BYTES = 2_000_000; // a facts document larger than 2 MB is refused

export interface FetchSafety {
  /** CLI and tests: true. MCP (the agent picks the target): false, so no private or loopback address and no plain http. */
  allowPrivate?: boolean;
}

/** `acme.com` → https://acme.com/.well-known/stet.json; a full URL is used as given. Plain http only for localhost. */
export function factsUrl(target: string, safety: FetchSafety = {}): string {
  const url = /^https?:\/\//i.test(target) ? target : `https://${target.replace(/\/+$/, "")}/${WELL_KNOWN}`;
  const u = new URL(url);
  if (u.protocol === "http:" && !(safety.allowPrivate !== false && LOOPBACK.has(u.hostname))) throw new Error(`${url}: only https (plain http only for localhost, for tests)`);
  return url;
}

/** True for loopback, private, link-local, CGNAT and unique-local addresses. */
export function privateAddress(ip: string): boolean {
  const v4 = ip.startsWith("::ffff:") ? ip.slice(7) : ip;
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(v4);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a >= 224;
  }
  const x = ip.toLowerCase();
  return x === "::" || x === "::1" || /^f[cd]/.test(x) || /^fe[89ab]/.test(x);
}

async function assertPublicHost(url: string): Promise<void> {
  const host = new URL(url).hostname.replace(/^\[|\]$/g, "");
  const { lookup } = await import("node:dns/promises");
  const addrs = /^[\d.]+$|:/.test(host) ? [{ address: host }] : await lookup(host, { all: true }).catch(() => []);
  if (!addrs.length) throw new Error(`cannot resolve ${host}`);
  const bad = addrs.find((a) => privateAddress(a.address));
  if (bad) throw new Error(`${host} resolves to a private address (${bad.address}): refused`);
}

async function readCapped(res: Response, url: string): Promise<string> {
  const len = Number(res.headers.get("content-length") ?? "0");
  if (len > MAX_BYTES) throw new Error(`${url}: larger than ${MAX_BYTES} bytes`);
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_BYTES) {
      await reader.cancel();
      throw new Error(`${url}: larger than ${MAX_BYTES} bytes`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

export function discoverLink(linkHeader: string | null, html: string): string | undefined {
  const h = linkHeader?.match(/<([^>]+)>\s*;\s*rel="?stet-facts"?/i);
  if (h) return h[1];
  for (const tag of html.match(/<link\b[^>]*>/gi) ?? []) {
    if (/\brel=["']?stet-facts["'\s>]/i.test(tag)) return tag.match(/\bhref=["']([^"']+)["']/i)?.[1];
  }
  return undefined;
}

export async function fetchFactsDoc(target: string, depth = 0, safety: FetchSafety = {}): Promise<{ url: string; doc: FactsDoc }> {
  const url = factsUrl(target, safety);
  if (safety.allowPrivate === false) await assertPublicHost(url);
  let res: Response;
  try {
    res = await fetch(url, { headers: { accept: "application/json" }, redirect: "error", signal: AbortSignal.timeout(10_000) });
  } catch (e) {
    const err = e as Error & { cause?: { code?: string; errors?: { code?: string }[] } };
    const cause = err.cause?.code ?? err.cause?.errors?.[0]?.code ?? (err.name === "TimeoutError" ? "timeout after 10 s" : err.message);
    throw new Error(`cannot reach ${url} (${cause})`);
  }
  if (!res.ok) throw new Error(`GET ${url}: HTTP ${res.status}`);
  const text = await readCapped(res, url);
  if ((res.headers.get("content-type") ?? "").includes("html") && depth === 0) {
    // A normal page: follow its rel="stet-facts" link (HTML or Link header), same origin only.
    const href = discoverLink(res.headers.get("link"), text);
    if (!href) throw new Error(`${url} is a page without a rel="stet-facts" link`);
    const next = new URL(href, url);
    if (next.origin !== new URL(url).origin) throw new Error(`rel="stet-facts" points to another origin: ${next.origin}`);
    return fetchFactsDoc(next.toString(), 1, safety);
  }
  try {
    return { url, doc: JSON.parse(text) as FactsDoc };
  } catch {
    throw new Error(`${url}: not JSON`);
  }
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
export async function fetchVerified(root: string, target: string, opts: { mode?: "verified" | "annotate"; agent: string; receipts?: boolean; key?: string; acceptNewKey?: boolean } & FetchSafety): Promise<FetchResult> {
  const mode = opts.mode ?? "verified";
  const { url, doc } = await fetchFactsDoc(target, 0, opts);
  const v = verifyFactsDoc(doc, { key: opts.key, origin: new URL(url).host });
  // Without --key: remember the key seen first for this origin; a different key later is refused (like SSH known_hosts).
  if (v.ok && !opts.key && typeof doc.key === "string") {
    const k = knownKey(new URL(url).host, doc.key, opts.acceptNewKey === true);
    if (k) {
      v.ok = false;
      v.problems.push(k);
    }
  }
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

/** The known-origins file (outside the folder). Returns a problem text when the origin's key changed. */
function knownKey(origin: string, keyPem: string, acceptNew: boolean): string | undefined {
  const file = join(stateDir(), "known-origins.json");
  const known: Record<string, string> = existsSync(file) ? (JSON.parse(readFileSync(file, "utf8")) as Record<string, string>) : {};
  const fp = sha(keyPem.trim());
  if (known[origin] && known[origin] !== fp && !acceptNew) return `key_changed: ${origin} signed with a different key than seen before (${file}). If the company rotated its key, fetch again with --accept-new-key`;
  if (known[origin] !== fp) {
    known[origin] = fp;
    mkdirSync(stateDir(), { recursive: true });
    writeFileSync(file, JSON.stringify(known, null, 2) + "\n", { mode: 0o600 });
  }
  return undefined;
}
