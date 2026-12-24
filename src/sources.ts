// Source drift: did the source of a fact change since it was checked?
// At attest time Stet stores source_sha256 (normalized text of the source) and optionally source_quote
// (a short text that must still appear). `stet sources` checks them again.
import { command, quoted, shellFile, shellFlag } from "./show";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { NotRead, proxyHint, readUrl, type Net } from "./net";
import { linkOnWay, readInside } from "./safefs";
import { factPath, type FactFile } from "./scan";

/**
 * Who named the source, and so what may be read. SECURITY CODE: the answer (unchanged, quote found or not) tells about
 * the content, so a source is read only where its author could read it anyway.
 * - chosen: a person at the command line (stet attest, --local-sources): any file and address this user can read
 * - folder: a fact did (stet sources, renew --sources): files inside the folder, not below a dot-folder, and public addresses
 * - agent: over MCP: the files that stet_get shows, and public addresses
 */
export type SourceScope = "chosen" | "folder" | "agent";
export type SourceKind = "url" | "file" | "none" | "outside"; // outside: not looked at, whether it exists or not

const MB = 1 << 20;
const MAX_PAGE = 5 * MB;
const MAX_FILE = 50 * MB;
const MAX_REDIRECTS = 5;

/** A regular file inside the folder, also by its real path, and not below a dot-folder. */
function insideFolder(root: string, path: string): { kind: SourceKind; target?: string } {
  const hidden = (rel: string) => !rel || isAbsolute(rel) || rel.split(sep).some((p) => p.startsWith("."));
  const abs = resolve(root, path);
  if (hidden(relative(resolve(root), abs))) return { kind: "outside" };
  if (!existsSync(abs)) return { kind: linkOnWay(resolve(root), abs) ? "outside" : "none" }; // a dangling link does not tell
  const base = realpathSync(root);
  const real = realpathSync(abs);
  if (hidden(relative(base, real))) return { kind: "outside" };
  return statSync(real).isFile() ? { kind: "file", target: join(resolve(root), relative(base, real)) } : { kind: "none" };
}

/** Where a source string points: an http(s) URL, a local file (absolute, ~, or relative to the folder), or nothing checkable. */
export function locateSource(root: string, source: string | undefined, scope: SourceScope = "chosen"): { kind: SourceKind; target?: string } {
  if (!source) return { kind: "none" };
  const s = source.trim();
  if (/^https?:\/\/\S+$/i.test(s)) return { kind: "url", target: s };
  if (/[\s\0]/.test(s)) return { kind: "none" };
  const expanded = s.startsWith("~/") ? resolve(homedir(), s.slice(2)) : s;
  if (scope === "agent") {
    const target = factPath(root, expanded);
    return target ? { kind: "file", target } : { kind: "outside" };
  }
  if (scope === "folder") return insideFolder(root, expanded);
  for (const p of isAbsolute(expanded) ? [expanded] : [resolve(root, expanded), resolve(expanded)]) {
    if (existsSync(p) && statSync(p).isFile()) return { kind: "file", target: p };
  }
  return { kind: "none" };
}

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', "#39": "'", apos: "'", nbsp: " " };

/** Every part from a match of `open` to the end that `close` finds becomes a space. An end that is not there is looked for once. */
function dropParts(t: string, open: RegExp, close: (name: string | undefined) => { key: string; re: RegExp }): string {
  const missing = new Set<string>();
  let out = "";
  let at = 0;
  for (let m = open.exec(t); m; m = open.exec(t)) {
    const { key, re } = close(m[1]);
    if (missing.has(key)) continue;
    re.lastIndex = open.lastIndex;
    if (!re.test(t)) {
      missing.add(key);
      continue;
    }
    out += `${t.slice(at, m.index)} `;
    at = open.lastIndex = re.lastIndex;
  }
  return out + t.slice(at);
}

/** `/<[^>]+>/g` to a space: a "<" up to the next ">", with something in between. */
function dropTags(t: string): string {
  let out = "";
  let at = 0;
  for (let i = t.indexOf("<"); i >= 0; i = t.indexOf("<", i)) {
    if (t[i + 1] === ">") {
      i++;
      continue;
    }
    const end = t.indexOf(">", i);
    if (end < 0) break;
    out += `${t.slice(at, i)} `;
    at = i = end + 1;
  }
  return out + t.slice(at);
}

/**
 * Text of a source for comparison: HTML without scripts, styles and tags; whitespace collapsed. Its sha256 is in the
 * certificates (source_sha256), so the same page must always give the same text. Since 0.24 in linear time;
 * test/source-text.test.ts compares it with the expressions of 0.23.
 */
export function sourceText(raw: string, isHtml: boolean): string {
  let t = raw;
  if (isHtml) {
    t = dropParts(t, /<(script|style|noscript|template)/gi, (name) => ({ key: name!.toLowerCase(), re: new RegExp(`</${name}>`, "gi") }));
    t = dropParts(t, /<!--/g, () => ({ key: "-->", re: /-->/g }));
    t = dropTags(t).replace(/&(amp|lt|gt|quot|#39|apos|nbsp);/g, (_, e: string) => ENTITIES[e]!);
  }
  return t.replace(/\s+/g, " ").trim();
}

export const textHash = (t: string) => createHash("sha256").update(t).digest("hex");

/** The text of a source. `outside` as the kind: this scope does not read it. */
export async function readSource(root: string, source: string | undefined, timeoutMs = 10_000, scope: SourceScope = "chosen", net?: Net): Promise<{ kind: SourceKind; text?: string; error?: string }> {
  try {
    const loc = locateSource(root, source, scope);
    if (loc.kind === "none" || loc.kind === "outside") return { kind: loc.kind };
    if (loc.kind === "file") {
      const file = loc.target!;
      if (statSync(file).size > MAX_FILE) return { kind: "file", error: `larger than ${MAX_FILE / MB} MB` };
      const raw = scope === "chosen" ? readFileSync(file) : readInside(resolve(root), file);
      return { kind: "file", text: sourceText(raw.toString("utf8"), /\.html?$/i.test(file)) };
    }
    const page = await readUrl(loc.target!, {
      publicOnly: scope !== "chosen",
      plainHttp: true,
      redirects: MAX_REDIRECTS,
      max: MAX_PAGE,
      timeoutMs,
      net,
      headers: { "user-agent": "stet (https://github.com/Vantar-AI/stet)", accept: "text/html,text/plain,application/json;q=0.9,*/*;q=0.5" },
    });
    return { kind: "url", text: sourceText(new TextDecoder().decode(page.body), (page.headers.get("content-type") ?? "").includes("html")) };
  } catch (e) {
    if (!(e instanceof NotRead)) return { kind: "file", error: (e as Error).message };
    // One answer for a private address and for a name that nobody knows: it does not tell which names a network has.
    if (e.kind === "refused" || (e.kind === "unresolved" && scope !== "chosen")) return { kind: "outside" };
    return { kind: "url", error: e.kind === "status" ? `HTTP ${e.status}` : e.detail };
  }
}

const NOT_READ = "outside the folder, or not a public address that is known here: add --local-sources";
const norm = (s: string) => s.replace(/\s+/g, " ").trim().toLowerCase();
export const quoteFound = (text: string, quote: string) => norm(text).includes(norm(quote));

export interface Fingerprint {
  source_sha256?: string;
  source_quote?: string;
}

const KEPT = "The fingerprint from the last check stays";
const NONE_STORED = "No fingerprint of the source was stored";
const keep = (old: (Fingerprint & { source?: string }) | undefined, source: string): Fingerprint | undefined =>
  old?.source === source && (old.source_sha256 || old.source_quote) ? { source_sha256: old.source_sha256, source_quote: old.source_quote } : undefined;

/** The agent chose these three texts, and a person pastes the line. */
function personAttest(file: string, source: string, quote: string): string {
  const all = [file, source, quote];
  const words = [shellFile(file, all), "--by person:<email> --result confirmed --evidence ...", shellFlag("source", source, all), shellFlag("quote", quote, all)];
  return words.includes(undefined) ? "Ask a person to check it with stet attest in a terminal. There is no command to paste: the file, the source or the quote has quotes, a backslash, control or invisible characters, or is too long" : `Ask a person to run in a terminal: ${command(`stet attest ${words.join(" ")}`)}`;
}

/**
 * The same for an agent (MCP), which chooses the source and gets the answer. What it may not read it is told in one
 * text, whether the file or the address exists or not. Without a quote the attest goes on: the fingerprint of the same
 * source stays (`old`), so `stet sources` still sees a change since then.
 */
export async function agentFingerprint(root: string, file: string, source: string | undefined, quote?: string, old?: Fingerprint & { source?: string }): Promise<Fingerprint & { note?: string }> {
  if (!source) return {};
  const r = await readSource(root, source, undefined, "agent");
  if (r.text !== undefined) {
    if (quote && !quoteFound(r.text, quote)) throw new Error(`the quote is not in the source: "${quote}"`);
    return { source_sha256: textHash(r.text), source_quote: quote };
  }
  const why = `the source cannot be read from here: over MCP Stet reads only the fact files of this folder and public web pages${proxyHint()}`;
  if (quote) throw new Error(`${why}. The quote was not checked. ${personAttest(file, source, quote)}`);
  const kept = keep(old, source);
  return { ...kept, note: `${why}. ${kept ? KEPT : NONE_STORED}` };
}

const FILE_NAME = /\.(?:mdx?|markdown|txt|csv|tsv|json|ya?ml|toml|xml|html?|pdf|docx?|xlsx?|pptx?|odt|ods|rtf|log)$/i;
/**
 * A warning for a source that is meant as a path but leads to no file: probably a typing mistake. Undefined for free text
 * ("Anna said so", "and/or") and for an address without https:// (acme.com/terms.html): nobody can tell those from a path.
 */
function noFile(source: string): string | undefined {
  const s = source.trim();
  const end = "so stet sources cannot see a change. Correct --source when it is a path";
  if (/^file:/i.test(s)) return `Stet does not read a file: address, ${end}: give the path alone (${quoted(s)})`;
  const path = /^(?:\.{0,2}|~)\//.test(s);
  if (/\s/.test(s)) return path && FILE_NAME.test(s) ? `Stet does not read a path with a space, ${end} (${quoted(s)})` : undefined;
  if (!path && !(FILE_NAME.test(s) && !/^[\w-]+(?:\.[\w-]+)+\//.test(s))) return undefined;
  return `there is no file ${quoted(s)}, ${end}`;
}

/**
 * What attest stores about the source. Throws when a given quote is not in the source: the evidence must be real. A
 * source that cannot be read gives a note, and the fingerprint of the same source stays (`old`).
 */
export async function sourceFingerprint(root: string, source: string | undefined, quote?: string, old?: Fingerprint & { source?: string }): Promise<Fingerprint & { note?: string; warning?: string }> {
  if (!source) return {};
  const r = await readSource(root, source);
  if (r.kind === "none") {
    if (quote) throw new Error(`--quote needs a source Stet can read (http(s) URL or local file), got: ${source}`);
    return { warning: noFile(source) };
  }
  if (r.error || r.text === undefined) {
    if (quote) throw new Error(`cannot read the source to check the quote: ${r.error}`);
    const kept = keep(old, source);
    return { ...kept, note: `the source was not read (${r.error}). ${kept ? KEPT : `${NONE_STORED}, so stet sources cannot see a change`}` };
  }
  if (quote && !quoteFound(r.text, quote)) throw new Error(`the quote is not in the source: "${quote}"`);
  return { source_sha256: textHash(r.text), source_quote: quote };
}

export type SourceStatus = "unchanged" | "changed" | "quote_missing" | "unreachable" | "not_read" | "not_checkable" | "no_fingerprint";

export interface SourceResult {
  file: string;
  source?: string;
  status: SourceStatus;
  detail?: string;
}

export async function checkSources(root: string, files: FactFile[], opts: { concurrency?: number; timeoutMs?: number; local?: boolean; net?: Net } = {}): Promise<SourceResult[]> {
  const scope: SourceScope = opts.local ? "chosen" : "folder";
  const todo = files.filter((f) => f.cert && !f.cert.superseded_by && f.cert.status !== "unconfirmed");
  const results: SourceResult[] = [];
  let i = 0;
  const worker = async () => {
    while (i < todo.length) {
      const f = todo[i++]!;
      const c = f.cert!;
      const base = { file: f.path, source: c.source };
      if (!c.source_sha256 && !c.source_quote) {
        const none = locateSource(root, c.source, scope).kind === "none";
        // A source that a new attest cannot read either (too large, gone) is named, else the advice would not help.
        const error = none ? undefined : (await readSource(root, c.source, opts.timeoutMs, scope, opts.net)).error;
        results.push({ ...base, status: none ? "not_checkable" : "no_fingerprint", detail: error ? `the source cannot be read: ${error}` : "re-attest to store a source fingerprint" });
        continue;
      }
      const r = await readSource(root, c.source, opts.timeoutMs, scope, opts.net);
      if (r.kind === "none") results.push({ ...base, status: "not_checkable" });
      else if (r.kind === "outside") results.push({ ...base, status: "not_read", detail: `${NOT_READ}${/^https?:/i.test(c.source ?? "") ? proxyHint() : ""}` });
      else if (r.error || r.text === undefined) results.push({ ...base, status: "unreachable", detail: r.error });
      else if (c.source_quote) results.push({ ...base, status: quoteFound(r.text, c.source_quote) ? "unchanged" : "quote_missing", detail: quoteFound(r.text, c.source_quote) ? undefined : `"${c.source_quote}" is no longer in the source` });
      else results.push({ ...base, status: textHash(r.text) === c.source_sha256 ? "unchanged" : "changed" });
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, opts.concurrency ?? 5) }, worker));
  return results.sort((a, b) => a.file.localeCompare(b.file));
}

export const drifted = (r: SourceResult) => r.status === "changed" || r.status === "quote_missing";
