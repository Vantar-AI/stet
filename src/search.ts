import { spawnSync } from "node:child_process";
import type { Config } from "./config";
import type { FactFile } from "./scan";

export interface Hit {
  file: string; // path relative to root
  score: number;
}

function qmdAvailable(): boolean {
  const r = spawnSync("qmd", ["--help"], { encoding: "utf8", timeout: 5000 });
  return r.status === 0;
}

/**
 * BM25 search through the qmd CLI. Returns null when qmd cannot serve this query. It only names and ranks files: its
 * own text comes from its index, which can be old or of another file, and would be served next to `valid: true`.
 */
export function qmdSearch(query: string, cfg: Config, limit: number): Hit[] | null {
  if (cfg.search === "builtin" || !cfg.qmd_collection) return null;
  if (!qmdAvailable()) return null;
  const r = spawnSync("qmd", ["search", query, "-c", cfg.qmd_collection, "-n", String(limit), "--json"], { encoding: "utf8", timeout: 30000 });
  if (r.status !== 0) return null;
  try {
    const rows = JSON.parse(r.stdout) as { file: string; score: number }[];
    const prefix = `qmd://${cfg.qmd_collection}/`;
    return rows
      .filter((x) => x.file.startsWith(prefix))
      .map((x) => ({ file: x.file.slice(prefix.length), score: x.score }))
      .slice(0, limit);
  } catch {
    return null;
  }
}

const termsOf = (query: string) => query.toLowerCase().split(/\W+/).filter((t) => t.length > 1);

/** The text around the first word of the query that the checked body has, else its start. */
export function snippetOf(query: string, body: string): string {
  const text = body.toLowerCase();
  const i = termsOf(query).map((t) => text.indexOf(t)).find((n) => n >= 0) ?? 0;
  return body.slice(Math.max(0, i - 80), i + 240).trim();
}

/** Simple term-frequency search, no dependencies. */
export function builtinSearch(query: string, files: FactFile[], limit: number): Hit[] {
  const terms = termsOf(query);
  if (!terms.length) return [];
  const hits: Hit[] = [];
  for (const f of files) {
    const text = `${f.path}\n${String(f.frontmatter.description ?? "")}\n${f.body}`.toLowerCase();
    let score = 0;
    let matched = 0;
    for (const t of terms) {
      const n = text.split(t).length - 1;
      if (n) matched++;
      score += Math.log(1 + n);
    }
    if (!matched) continue;
    score *= matched / terms.length;
    hits.push({ file: f.path, score: Number(score.toFixed(3)) });
  }
  return hits.sort((a, b) => b.score - a.score).slice(0, limit);
}

export function search(query: string, files: FactFile[], cfg: Config, limit = 10): { engine: "qmd" | "builtin"; hits: Hit[] } {
  const viaQmd = cfg.search !== "builtin" ? qmdSearch(query, cfg, limit) : null;
  if (viaQmd) return { engine: "qmd", hits: viaQmd };
  return { engine: "builtin", hits: builtinSearch(query, files, limit) };
}
