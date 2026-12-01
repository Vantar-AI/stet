// Source drift: did the source of a fact change since it was checked?
// At attest time Stet stores source_sha256 (normalized text of the source) and optionally source_quote
// (a short text that must still appear). `stet sources` checks them again.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, resolve } from "node:path";
import type { FactFile } from "./scan";

export type SourceKind = "url" | "file" | "none";

/** Where a source string points: an http(s) URL, a local file (absolute, ~, or relative to the folder), or nothing checkable. */
export function locateSource(root: string, source: string | undefined): { kind: SourceKind; target?: string } {
  if (!source) return { kind: "none" };
  const s = source.trim();
  if (/^https?:\/\/\S+$/.test(s)) return { kind: "url", target: s };
  if (/\s/.test(s)) return { kind: "none" };
  const expanded = s.startsWith("~/") ? resolve(homedir(), s.slice(2)) : s;
  for (const p of isAbsolute(expanded) ? [expanded] : [resolve(root, expanded), resolve(expanded)]) {
    if (existsSync(p) && statSync(p).isFile()) return { kind: "file", target: p };
  }
  return { kind: "none" };
}

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', "#39": "'", apos: "'", nbsp: " " };

/** Text of a source for comparison: HTML without scripts, styles and tags; whitespace collapsed. */
export function sourceText(raw: string, isHtml: boolean): string {
  let t = raw;
  if (isHtml) {
    t = t
      .replace(/<(script|style|noscript|template)[\s\S]*?<\/\1>/gi, " ")
      .replace(/<!--[\s\S]*?-->/g, " ")
      .replace(/<[^>]+>/g, " ")
      .replace(/&(amp|lt|gt|quot|#39|apos|nbsp);/g, (_, e: string) => ENTITIES[e]!);
  }
  return t.replace(/\s+/g, " ").trim();
}

export const textHash = (t: string) => createHash("sha256").update(t).digest("hex");

export async function readSource(root: string, source: string | undefined, timeoutMs = 10_000): Promise<{ kind: SourceKind; text?: string; error?: string }> {
  const loc = locateSource(root, source);
  if (loc.kind === "none") return { kind: "none" };
  try {
    if (loc.kind === "file") {
      return { kind: "file", text: sourceText(readFileSync(loc.target!, "utf8"), /\.html?$/i.test(loc.target!)) };
    }
    const res = await fetch(loc.target!, { headers: { "user-agent": "stet (https://github.com/Vantar-AI/stet)", accept: "text/html,text/plain,application/json;q=0.9,*/*;q=0.5" }, signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) return { kind: "url", error: `HTTP ${res.status}` };
    const isHtml = (res.headers.get("content-type") ?? "").includes("html");
    return { kind: "url", text: sourceText(await res.text(), isHtml) };
  } catch (e) {
    const err = e as Error & { cause?: { code?: string } };
    return { kind: loc.kind, error: err.cause?.code ?? (err.name === "TimeoutError" ? "timeout" : err.message) };
  }
}

const norm = (s: string) => s.replace(/\s+/g, " ").trim().toLowerCase();
export const quoteFound = (text: string, quote: string) => norm(text).includes(norm(quote));

/** What attest stores about the source. Throws when a given quote is not in the source: the evidence must be real. */
export async function sourceFingerprint(root: string, source: string | undefined, quote?: string): Promise<{ source_sha256?: string; source_quote?: string }> {
  if (!source) return {};
  const r = await readSource(root, source);
  if (r.kind === "none") {
    if (quote) throw new Error(`--quote needs a source Stet can read (http(s) URL or local file), got: ${source}`);
    return {};
  }
  if (r.error || r.text === undefined) {
    if (quote) throw new Error(`cannot read the source to check the quote: ${r.error}`);
    return {};
  }
  if (quote && !quoteFound(r.text, quote)) throw new Error(`the quote is not in the source: "${quote}"`);
  return { source_sha256: textHash(r.text), source_quote: quote };
}

export type SourceStatus = "unchanged" | "changed" | "quote_missing" | "unreachable" | "not_checkable" | "no_fingerprint";

export interface SourceResult {
  file: string;
  source?: string;
  status: SourceStatus;
  detail?: string;
}

export async function checkSources(root: string, files: FactFile[], opts: { concurrency?: number; timeoutMs?: number } = {}): Promise<SourceResult[]> {
  const todo = files.filter((f) => f.cert && !f.cert.superseded_by && f.cert.status !== "unconfirmed");
  const results: SourceResult[] = [];
  let i = 0;
  const worker = async () => {
    while (i < todo.length) {
      const f = todo[i++]!;
      const c = f.cert!;
      const base = { file: f.path, source: c.source };
      if (!c.source_sha256 && !c.source_quote) {
        results.push({ ...base, status: locateSource(root, c.source).kind === "none" ? "not_checkable" : "no_fingerprint", detail: "re-attest to store a source fingerprint" });
        continue;
      }
      const r = await readSource(root, c.source, opts.timeoutMs);
      if (r.kind === "none") results.push({ ...base, status: "not_checkable" });
      else if (r.error || r.text === undefined) results.push({ ...base, status: "unreachable", detail: r.error });
      else if (c.source_quote) results.push({ ...base, status: quoteFound(r.text, c.source_quote) ? "unchanged" : "quote_missing", detail: quoteFound(r.text, c.source_quote) ? undefined : `"${c.source_quote}" is no longer in the source` });
      else results.push({ ...base, status: textHash(r.text) === c.source_sha256 ? "unchanged" : "changed" });
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, opts.concurrency ?? 5) }, worker));
  return results.sort((a, b) => a.file.localeCompare(b.file));
}

export const drifted = (r: SourceResult) => r.status === "changed" || r.status === "quote_missing";
