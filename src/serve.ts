// The read path agents use (CLI `get`/`search` and MCP). Applies the certificate gate and writes receipts.
import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { conflictedPaths } from "./check";
import { nextStep } from "./renew";
import { loadConfig } from "./config";
import { factRef, writeReceipt, type FactRef } from "./receipts";
import { queryHmac } from "./privacy";
import { askedPath, factPath, readFact, scan, scanFact, type FactFile } from "./scan";
import { search, snippetOf } from "./search";
import { today, type Certificate } from "./spec";
import { factValidity } from "./validity";

export type Mode = "verified" | "annotate";

export interface ServedFact {
  file: string;
  valid: boolean;
  reason?: string;
  certificate?: Certificate;
  content?: string; // only for valid facts, or any fact in annotate mode
  snippet?: string;
}

export interface ServeResult {
  mode: Mode;
  facts: ServedFact[];
  withheld: { file: string; reason: string; next: string }[]; // found but not served in verified mode, with the step that makes it valid again
  receipt?: string;
  engine?: string;
}

function gate(f: FactFile, mode: Mode, on: string, withContent: boolean, conflicted: Set<string>, snippet?: string): { served?: ServedFact; withheld?: { file: string; reason: string; next: string } } {
  const base = factValidity(f, on);
  // A fact that contradicts another valid fact is not served as true: the agent cannot know which one is right.
  const v = base.valid && conflicted.has(f.path) ? ({ valid: false, reason: "conflict" } as const) : base;
  if (!v.valid && mode === "verified") return { withheld: { file: f.path, reason: v.reason, next: nextStep(f, v.reason).exact() } };
  return {
    served: {
      file: f.path,
      valid: v.valid,
      reason: v.valid ? undefined : v.reason,
      certificate: f.cert,
      content: withContent ? f.body : undefined,
      snippet,
    },
  };
}

function record(root: string, agent: string, tool: string, query: string | undefined, refs: FactRef[], receipts: boolean): string | undefined {
  if (!receipts) return undefined;
  return writeReceipt(root, { kind: "read", agent, tool, query, facts: refs }).id;
}

export interface ServeOptions {
  mode?: Mode;
  agent?: string;
  receipts?: boolean;
}

export function getFact(rootIn: string, rel: string, opts: ServeOptions = {}): ServeResult {
  const root = resolve(rootIn);
  const abs = factPath(root, rel);
  if (!abs) throw new Error(`no such fact file: ${rel} (only .md files inside the folder, not in .stet or other dot-folders)`);
  const mode = opts.mode ?? "verified";
  const on = today();
  const f = readFact(root, abs, askedPath(root, rel));
  const conflicted = f.cert?.subject ? conflictedPaths(scan(root), on) : new Set<string>();
  const g = gate(f, mode, on, true, conflicted);
  const receipt = record(root, opts.agent ?? "unknown", "get", rel, [factRef(f, on, conflicted.has(f.path))], opts.receipts ?? true);
  return { mode, facts: g.served ? [g.served] : [], withheld: g.withheld ? [g.withheld] : [], receipt };
}

export function searchFacts(rootIn: string, query: string, opts: ServeOptions & { limit?: number } = {}): ServeResult {
  const root = resolve(rootIn);
  const mode = opts.mode ?? "verified";
  const on = today();
  const cfg = loadConfig(root);
  const files = scan(root);
  const byPath = new Map(files.map((f) => [f.path, f]));
  const conflicted = conflictedPaths(files, on);
  const { engine, hits } = search(query, files, cfg, opts.limit ?? 10);
  const facts: ServedFact[] = [];
  const withheld: { file: string; reason: string; next: string }[] = [];
  const refs: FactRef[] = [];
  for (const h of hits) {
    const safe = byPath.has(h.file) ? undefined : factPath(root, h.file);
    const f = byPath.get(h.file) ?? (safe ? scanFact(root, safe, (r, a) => readFact(r, a, askedPath(root, h.file))) : undefined);
    if (!f) continue;
    if (f.unreadable) {
      withheld.push({ file: f.path, reason: "unreadable", next: `The file could not be read: ${f.unreadable}` });
      continue;
    }
    const g = gate(f, mode, on, false, conflicted, snippetOf(query, f.body));
    if (g.served) facts.push(g.served);
    if (g.withheld) withheld.push(g.withheld);
    if (g.served) refs.push(factRef(f, on, conflicted.has(f.path)));
  }
  const mode_ = cfg.receipts.query;
  const recorded = mode_ === "plain" ? query : mode_ === "none" ? undefined : queryHmac(root, query);
  const receipt = record(root, opts.agent ?? "unknown", "search", recorded, refs, opts.receipts ?? true);
  return { mode, facts, withheld, receipt, engine };
}
