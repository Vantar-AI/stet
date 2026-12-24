// Public facts between companies (VISION.md level 3).
// `stet publish` writes a signed `.well-known/stet.json` with the valid facts marked `public: true`.
// `stet fetch` reads another domain's file and checks signature, content hashes and validity today.
import { createPublicKey } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { stetDir } from "./config";
import { join } from "node:path";
import { publicKeyPem, sha, signCanonical, verifyCanonical, writeReceipt } from "./receipts";
import { conflictedPaths } from "./check";
import { checkedMeta, type MetaNote } from "./meta";
import { scan } from "./scan";
import { readUrl, shownUrl } from "./net";
import { writeInside } from "./safefs";
import { factValidity } from "./validity";
import { parseCertificate, today, validity, type Certificate } from "./spec";
import { loadConfig } from "./config";
import { pseudonym } from "./privacy";
import { stateDir, writeRecord } from "./anchor";
import { withStateLock } from "./issuer";
import { publicKeyAlg } from "./keys";
import { bounded, MAX_LINE, MAX_TEXT } from "./bounds";

const hostOf = (s: unknown): string | undefined => {
  if (typeof s !== "string" || !/^[^\s/@?#\\]+$/.test(s)) return undefined;
  try {
    return new URL(`https://${s}`).host;
  } catch {
    return undefined;
  }
};

/**
 * The address of a source as it may go out, or undefined: only an https page of the origin (or its www.) or of a host
 * in publish.sources. Any other one can name an internal system. Without user name, query and fragment, which can hold
 * a password or a token. `cut`: a user name or a query was there, so the quote and the hash are of another page.
 */
export function publicSource(source: string, origin: string, hosts: string[]): { url: string; cut: boolean } | undefined {
  let u: URL;
  try {
    u = new URL(source);
  } catch {
    return undefined;
  }
  const allowed = [origin, `www.${origin}`, ...hosts].map(hostOf);
  if (u.protocol !== "https:" || !allowed.includes(u.host)) return undefined;
  return { url: `https://${u.host}${u.pathname}`, cut: !!(u.username || u.password || u.search) };
}

/** The certificate as published: person ids become pseudonyms, owner and note stay home, unless publish.people is "show". */
export function publicCert(root: string, c: Certificate, people: "pseudonym" | "show", source: ReturnType<typeof publicSource>): Certificate {
  const src: Partial<Certificate> = { source: source?.url ?? "internal", ...(!source || source.cut ? { source_quote: undefined, source_sha256: undefined } : {}) };
  const { meta_sha256: _h, meta_signature: _m, ...own } = c; // for this folder: the reader gets the signed document
  if (people === "show") return { ...own, ...src };
  const { owner: _o, note: _n, signature: _s, ...rest } = own;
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
/** Limits of a facts document (since 0.24). One receipt names every fact that was read, and it has a limit of its own. */
export const MAX_FACTS = 2000;
export const MAX_PATH = 1024;
const MAX_PROBLEMS = 20;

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

/** Write the discovery files next to stet.json, never through a link in `outDir` (by default the fact folder). Never creates llms.txt; only adds one line if it exists. */
export function writeDiscovery(outDir: string, doc: FactsDoc, opts: { headers?: boolean } = {}): { head: string; llms?: string; headers?: string } {
  const head = join(outDir, "stet-head.html");
  writeInside(outDir, head, headSnippet(doc));
  const res: { head: string; llms?: string; headers?: string } = { head };
  const llms = join(outDir, "llms.txt");
  if (existsSync(llms)) {
    const t = readFileSync(llms, "utf8");
    if (!t.includes(WELL_KNOWN)) writeInside(outDir, llms, `${t.replace(/\s*$/, "")}\n\n${LLMS_LINE}\n`);
    res.llms = llms;
  }
  if (opts.headers) {
    const p = join(outDir, "_headers");
    const old = existsSync(p) ? readFileSync(p, "utf8") : "";
    const a = old.indexOf(HEADERS_START);
    const b = old.indexOf(HEADERS_END);
    const block = headersBlock(doc);
    writeInside(outDir, p, a >= 0 && b > a ? old.slice(0, a) + block + old.slice(b + HEADERS_END.length) : `${old.replace(/\s*$/, "")}${old.trim() ? "\n\n" : ""}${block}\n`);
    res.headers = p;
  }
  return res;
}

export function buildFactsDoc(root: string, origin: string, on: string = today()): { doc: FactsDoc; skipped: { file: string; reason: string }[]; meta: MetaNote[]; sources: { file: string; source: string }[] } {
  const meta: MetaNote[] = [];
  const sources: { file: string; source: string }[] = [];
  const skipped: { file: string; reason: string }[] = [];
  const facts: PublishedFact[] = [];
  const files = scan(root);
  const conflicted = conflictedPaths(files, on);
  const { people, sources: hosts } = loadConfig(root).publish;
  for (const f of files) {
    if (f.unreadable) skipped.push({ file: f.path, reason: "unreadable" });
    if (f.cert?.public !== true) continue;
    if (f.path.length > MAX_PATH) {
      skipped.push({ file: f.path, reason: "path_too_long" });
      continue;
    }
    const base = factValidity(f, on);
    const v = base.valid && conflicted.has(f.path) ? ({ valid: false, reason: "conflict" } as const) : base;
    if (!v.valid) {
      skipped.push({ file: f.path, reason: v.reason });
      continue;
    }
    const content = f.body.trim();
    const m = checkedMeta(f);
    if (m.note) meta.push(m.note);
    const jsonld = m.meta.jsonld && withValidity(m.meta.jsonld, f.cert.expires);
    const source = publicSource(f.cert.source ?? "", origin, hosts);
    if (source) sources.push({ file: f.path, source: source.url });
    facts.push({ path: f.path, title: m.meta.title, subject: f.cert.subject, value: f.cert.value, content, sha256: sha(content), cert: publicCert(root, f.cert, people, source), jsonld });
  }
  if (facts.length > MAX_FACTS) throw new Error(`${facts.length} public facts, and a reader takes at most ${MAX_FACTS} from one domain: mark fewer facts public, or publish some of them on another host`);
  const expiries = facts.map((f) => f.cert.expires).filter((x): x is string => !!x).sort();
  // A reader keeps each fact in one receipt line, and serves nothing without its receipt.
  const line = JSON.stringify(readerRefs(origin, facts.map((x) => ({ ...x, valid: false, reason: "changed_since_check" })))).length;
  if (line > MAX_LINE - 65_536) throw new Error(`${facts.length} public facts with paths this long do not fit in one receipt of a reader, so nobody could fetch them: use shorter paths, mark fewer facts public, or publish some of them on another host`);
  const doc: FactsDoc = { v: 1, origin, published: new Date().toISOString(), key: publicKeyPem(root), valid_until: expiries[0], facts };
  // Published facts are checked by other parties with Ed25519 only (SPEC.md): a P-256 or hardware folder key cannot publish.
  if (publicKeyAlg(doc.key) !== "ed25519") throw new Error("stet publish needs an Ed25519 folder key; this folder has a P-256 (or hardware) key");
  doc.sig = signCanonical(root, doc);
  return { doc, skipped, meta, sources };
}

/** The facts of a document as they stand in the reader's receipt. */
const readerRefs = (origin: string, facts: CheckedFact[]) => facts.map((f) => ({ file: `${origin}/${f.path}`, sha256: f.sha256, valid: f.valid, reason: f.reason, expires: f.cert?.expires, checked_by: f.cert?.checked_by }));

export function writeFactsDoc(outDir: string, doc: FactsDoc): string {
  const path = join(outDir, WELL_KNOWN);
  const text = JSON.stringify(doc, null, 2) + "\n";
  if (Buffer.byteLength(text) > MAX_BYTES) throw new Error(`the document is larger than ${MAX_BYTES} bytes, and no reader takes it: mark fewer facts public, or publish some of them on another host`);
  writeInside(outDir, path, text);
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
  // Before any work on them: how many facts, and is each one a fact?
  if (doc.facts.length > MAX_FACTS) return { ok: false, problems: [`too_many_facts: ${doc.facts.length}, at most ${MAX_FACTS}`], facts: [] };
  const text = (x: unknown) => typeof x === "string";
  const bad = doc.facts.findIndex((f: unknown) => {
    const x = f as Partial<PublishedFact> | null;
    return typeof x !== "object" || x === null || !text(x.path) || !x.path || x.path.length > MAX_PATH || !text(x.sha256) || !(x.content === undefined || text(x.content));
  });
  if (bad >= 0) return { ok: false, problems: [`bad_fact: number ${bad + 1} is not a fact with a path of at most ${MAX_PATH} characters, a text and its hash`], facts: [] };
  const { sig, ...rest } = doc;
  if (!verifyCanonical(rest, sig, doc.key)) problems.push("bad_signature: the document was changed or not signed by its key");
  if (opts.key && !samePem(opts.key, doc.key)) problems.push("key_mismatch: signed with a different key than the pinned one");
  if (opts.origin && doc.origin !== opts.origin) problems.push(`origin_mismatch: document says ${String(doc.origin).slice(0, 253)}, fetched from ${opts.origin}`);
  const on = opts.on ?? today();
  const facts: CheckedFact[] = doc.facts.map((f) => {
    if (sha(f.content ?? "") !== f.sha256) problems.push(`bad_hash: ${f.path}`);
    const { cert, errors } = parseCertificate(f.cert);
    if (!cert) return { ...f, valid: false, reason: `bad_cert: ${errors.join("; ")}`.slice(0, 300) };
    const v = factValidity({ cert, body: f.content ?? "" }, on);
    return { ...f, cert, valid: v.valid, reason: v.valid ? undefined : v.reason };
  });
  const more = problems.length - MAX_PROBLEMS;
  return { ok: problems.length === 0, problems: more > 0 ? [...problems.slice(0, MAX_PROBLEMS), `and ${more} more problems`] : problems, facts };
}

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);
const MAX_BYTES = 2_000_000; // a facts document larger than 2 MB is refused

export interface FetchSafety {
  /** CLI and tests: true. MCP (the agent picks the target): false, so no private or loopback address and no plain http. */
  allowPrivate?: boolean;
  /** The reader gives the key, so any path will do. Else only /.well-known/stet.json speaks for its host. */
  anyPath?: boolean;
}

const speaksForHost = (url: string): boolean => {
  const u = new URL(url);
  return u.pathname === `/${WELL_KNOWN}` && !u.search;
};

/** `acme.com` → https://acme.com/.well-known/stet.json; `acme.com/pricing` is that page; a full URL is used as given. Plain http only for localhost. */
export function factsUrl(target: string, safety: FetchSafety = {}): string {
  // Another scheme, or http(s) without both slashes: with https:// before it, "ftp" would be the host.
  if (/^(?!https?:\/\/)[a-z][a-z0-9+.-]*:\//i.test(target)) throw new Error(`${shownUrl(target)}: only https://, or a host name like acme.com`);
  const host = target.replace(/\/+$/, "");
  const url = /^https?:\/\//i.test(target) ? target : `https://${/[/?#]/.test(host) ? target : `${host}/${WELL_KNOWN}`}`;
  if (!URL.canParse(url)) throw new Error(`${shownUrl(url)}: not a web address`);
  const u = new URL(url);
  if (u.protocol === "http:" && !(safety.allowPrivate !== false && LOOPBACK.has(u.hostname))) throw new Error(`${shownUrl(url)}: only https (plain http only for localhost, for tests)`);
  return url;
}

export function discoverLink(linkHeader: string | null, html: string): string | undefined {
  const h = linkHeader?.slice(0, 8192).match(/<([^>]+)>\s*;\s*rel="?stet-facts"?/i);
  if (h) return h[1];
  const open = /<link\b/gi;
  for (let m = open.exec(html); m; m = open.exec(html)) {
    const end = html.indexOf(">", m.index);
    if (end < 0) break;
    open.lastIndex = end + 1;
    const tag = html.slice(m.index, end + 1);
    if (/\brel=["']?stet-facts["'\s>]/i.test(tag)) return tag.match(/\bhref=["']([^"']+)["']/i)?.[1];
  }
  return undefined;
}

const ONLY_WELL_KNOWN = `only /${WELL_KNOWN} speaks for a host. A person who has the publisher's key can read another path with stet fetch <url> --key <pem>`;

export async function fetchFactsDoc(target: string, depth = 0, safety: FetchSafety = {}): Promise<{ url: string; doc: FactsDoc; sha256: string }> {
  const url = factsUrl(target, safety);
  const res = await readUrl(url, { publicOnly: safety.allowPrivate === false, max: MAX_BYTES, headers: { accept: "application/json" } });
  const text = new TextDecoder().decode(res.body);
  if ((res.headers.get("content-type") ?? "").includes("html") && depth === 0) {
    // A normal page: follow its rel="stet-facts" link (HTML or Link header), same origin only.
    const href = discoverLink(res.headers.get("link"), text);
    if (!href) throw new Error(`${shownUrl(url)} is a page without a rel="stet-facts" link`);
    const next = new URL(href, url);
    if (next.origin !== new URL(url).origin) throw new Error(`rel="stet-facts" points to another origin: ${next.origin}`);
    // Other paths of a host can belong to other people: a user's page, an upload.
    if (!safety.anyPath && !speaksForHost(next.toString())) throw new Error(`rel="stet-facts" points to ${next.pathname.slice(0, 200)}, and ${ONLY_WELL_KNOWN}`);
    return fetchFactsDoc(next.toString(), 1, safety);
  }
  if (!safety.anyPath && !speaksForHost(url)) throw new Error(`${shownUrl(url)}: ${ONLY_WELL_KNOWN}`);
  try {
    return { url, doc: JSON.parse(text) as FactsDoc, sha256: sha(text) };
  } catch {
    throw new Error(`${shownUrl(url)}: not JSON`);
  }
}

export interface FetchResult {
  url: string;
  origin: string;
  ok: boolean;
  problems: string[];
  warnings?: string[]; // served all the same: an older copy that a cache may still hold, or a document past valid_until
  mode: "verified" | "annotate";
  facts: CheckedFact[];
  withheld: { file: string; reason?: string }[];
}

/** Fetch, verify and gate another domain's facts. Writes a receipt when `root` has a .stet folder. */
export async function fetchVerified(root: string, target: string, opts: { mode?: "verified" | "annotate"; agent: string; receipts?: boolean; key?: string; acceptNewKey?: boolean } & FetchSafety): Promise<FetchResult> {
  const mode = opts.mode ?? "verified";
  const { url, doc, sha256 } = await fetchFactsDoc(target, 0, { allowPrivate: opts.allowPrivate, anyPath: opts.key !== undefined });
  const origin = new URL(url).host;
  const v = verifyFactsDoc(doc, { key: opts.key, origin });
  const warnings: string[] = [];
  if (v.ok) {
    const at = Date.parse(doc.published);
    if (typeof doc.published !== "string" || !ISO_RE.test(doc.published) || !Number.isFinite(at)) v.problems.push("bad_published: the document does not say when it was published");
    else if (at > Date.now() + SKEW_MS) v.problems.push(`future_published: published ${doc.published}, later than now: check the clocks`);
    else if (speaksForHost(url)) {
      // Without --key: remember the key seen first for this origin; a different key later is refused (like known_hosts of SSH).
      const r = remember(origin, doc.key, doc.published, { pin: opts.key === undefined, acceptNew: opts.acceptNewKey === true });
      if (r.problem) v.problems.push(r.problem);
      if (r.warning) warnings.push(r.warning);
    }
    v.ok = v.problems.length === 0;
    if (typeof doc.valid_until === "string" && DAY_RE.test(doc.valid_until) && doc.valid_until < today()) warnings.push(`past_valid_until: the document was good until ${doc.valid_until} and was not published again. Each fact is checked on its own`);
  }
  const facts = v.ok ? v.facts.filter((f) => f.valid || mode === "annotate") : [];
  // Nothing of a document that does not verify is known to be true, not even how many facts it has.
  const withheld = v.ok ? v.facts.filter((f) => !f.valid && mode === "verified").map((f) => ({ file: f.path, reason: f.reason })) : v.facts.slice(0, MAX_PROBLEMS).map((f) => ({ file: f.path, reason: "document_not_verified" }));
  if (opts.receipts !== false && existsSync(stetDir(root))) {
    writeReceipt(root, {
      kind: "read",
      agent: opts.agent,
      tool: "fetch",
      query: shownUrl(url), // never a password or a query: receipts are kept and shown to others
      facts: v.ok
        ? readerRefs(origin, v.facts)
        : [{ file: bounded(shownUrl(url), MAX_TEXT), sha256, valid: false, reason: `document_not_verified: ${v.problems[0]!.split(":")[0]}` }],
    });
  }
  return { url: shownUrl(url), origin, ok: v.ok, problems: v.problems, ...(warnings.length && v.ok ? { warnings } : {}), mode, facts, withheld };
}

const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const SKEW_MS = 5 * 60_000;
/** `stet publish` lets caches keep the document for at most one day, so for a day an older copy can be honest. */
const OLDER_COPY_MS = 86_400_000;

interface Seen {
  v: 1;
  /**
   * Host, then the fingerprint of the key: the last documents, oldest first, each with the time when this machine saw it
   * first. One document is not enough: at a publisher with a new one each day the 24 hours would start again each day,
   * and with the last two only, two in one day would refuse a cache that is one day old.
   */
  origins: Record<string, Record<string, SeenDoc[]>>;
}
interface SeenDoc {
  published: string;
  seen_at?: string;
}
const MAX_SEEN = 16;

/**
 * At most MAX_SEEN documents: the one goes whose absence leaves the smallest gap in time. So the ones that stay are
 * spread over the day at any pace of the publisher, and after a day the next one is there to decide. The first one (it
 * decides now) and the newest always stay.
 */
function thin(list: SeenDoc[]): SeenDoc[] {
  const out = [...list];
  const t = (i: number) => Date.parse(out[i]!.seen_at ?? "");
  while (out.length > MAX_SEEN) {
    let drop = 1;
    let least = Infinity;
    for (let i = 1; i < out.length - 1; i++) {
      const gap = Math.abs(t(i + 1) - t(i - 1)); // NaN (no time): never the least
      if (gap < least) [drop, least] = [i, gap];
    }
    out.splice(drop, 1);
  }
  return out;
}

const stateJson = <T extends object>(file: string, none: T): T => {
  if (!existsSync(file)) return none;
  try {
    const x = JSON.parse(readFileSync(file, "utf8")) as unknown;
    if (typeof x === "object" && x !== null && !Array.isArray(x)) return x as T;
  } catch {
    // below
  }
  throw new Error(`${file} is damaged: put it back from a backup. Without one, delete it: then this machine has seen no other company's document yet`);
};
const get = <T>(o: Record<string, T> | undefined, k: string): T | undefined => (o && Object.hasOwn(o, k) ? o[k] : undefined);

/**
 * What this machine knows about other companies' documents, outside the folder: the key seen first per origin
 * (known-origins.json, as before 0.24), and since 0.24 the newest document per origin and key (origins-seen.json, a
 * file of its own because older versions read each entry of the first one as a key). An older document with a good
 * signature is a replay, or a cache that has not heard of the new one.
 */
function remember(origin: string, keyPem: string, published: string, o: { pin: boolean; acceptNew: boolean }): { problem?: string; warning?: string } {
  const keys = join(stateDir(), "known-origins.json");
  const docs = join(stateDir(), "origins-seen.json");
  const fp = sha(keyPem.trim());
  const judge = (): { problem?: string; warning?: string; write?: () => void } => {
    const known = stateJson<Record<string, string>>(keys, {});
    const seen = stateJson<Seen>(docs, { v: 1, origins: {} });
    const pinned = get(known, origin);
    if (o.pin && pinned && pinned !== fp && !o.acceptNew) return { problem: `key_changed: ${origin} signed with a different key than seen before (${keys}). If the company rotated its key, fetch again with --accept-new-key` };
    const now = Date.now();
    const list = get(get(seen.origins, origin), fp);
    // A time from the future (a wrong clock when it was written) is no measure: it would call every document old.
    // It stays in the file: the clock may be the one of now that is wrong, and after that the entry counts again.
    const all = Array.isArray(list) ? list : [];
    const past = all.filter((d) => Date.parse(d?.published) <= now + SKEW_MS);
    const later = all.filter((d) => Date.parse(d?.published) > now + SKEW_MS);
    const at = Date.parse(published);
    const newer = past.filter((d) => Date.parse(d.published) > at);
    // Caches may keep a document for a day after the next one came. A time that is missing or in the future counts as old.
    const old = (d: SeenDoc) => {
      const age = now - Date.parse(d.seen_at ?? "");
      return !(age >= -SKEW_MS && age < OLDER_COPY_MS);
    };
    const stop = newer.filter(old).at(-1);
    if (stop) return { problem: `rollback: ${origin} gave a document of ${published}, and this machine has seen a newer one of ${stop.published}${stop.seen_at ? ` on ${String(stop.seen_at).slice(0, 10)}` : ""}. The publisher runs stet publish again if the older facts are right` };
    const writeKey = o.pin && pinned !== fp;
    const writeDoc = !newer.length && !past.some((d) => Date.parse(d.published) === at);
    const write = () => {
      if (writeKey) writeRecord(keys, { ...known, [origin]: fp });
      if (!writeDoc) return;
      // The newest one that is older than a day decides, so it stays also when many came after it.
      const from = Math.max(0, past.findLastIndex(old));
      const kept = [...thin([...past.slice(from), { published, seen_at: new Date(now).toISOString() }]), ...later];
      writeRecord(docs, { v: 1, origins: { ...seen.origins, [origin]: { ...get(seen.origins, origin), [fp]: kept } } });
    };
    return {
      ...(newer.length ? { warning: `older_copy: published ${published}, and this machine has seen a newer document of ${newer.at(-1)!.published}. A cache may still hold it; 24 hours after the newer one was seen it is refused` } : {}),
      ...(writeKey || writeDoc ? { write } : {}),
    };
  };
  const first = judge();
  if (!first.write) return first;
  // Two fetches at the same time must not undo each other: read again and write under a lock.
  return withStateLock(
    stateDir(),
    () => {
      const r = judge();
      r.write?.();
      return r;
    },
    { what: "memory of other companies' documents" },
  );
}
