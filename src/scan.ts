import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { parse as parseYaml } from "yaml";
import { parseCertificate, type Certificate } from "./spec";

export interface FactFile {
  path: string; // relative to root, forward slashes
  abs: string;
  frontmatter: Record<string, unknown>;
  body: string;
  cert?: Certificate;
  certErrors: string[];
  frontmatterError?: string;
  mtime: string; // YYYY-MM-DD
}

const FM_RE = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?/;
const SKIP_DIRS = new Set([".git", "node_modules", ".stet", ".obsidian", ".trash"]);

export function splitFrontmatter(text: string): { yaml: string | null; body: string } {
  const m = text.match(FM_RE);
  if (!m) return { yaml: null, body: text };
  return { yaml: m[1] ?? "", body: text.slice(m[0].length) };
}

export function readFact(root: string, abs: string): FactFile {
  const text = readFileSync(abs, "utf8");
  const { yaml, body } = splitFrontmatter(text);
  let frontmatter: Record<string, unknown> = {};
  let frontmatterError: string | undefined;
  if (yaml !== null) {
    try {
      const parsed = parseYaml(yaml);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) frontmatter = parsed as Record<string, unknown>;
    } catch (e) {
      frontmatterError = (e as Error).message.split("\n")[0];
    }
  }
  const { cert, errors } = parseCertificate(frontmatter.stet);
  return {
    path: relative(root, abs).split(sep).join("/"),
    abs,
    frontmatter,
    body,
    cert,
    certErrors: errors,
    frontmatterError,
    mtime: statSync(abs).mtime.toISOString().slice(0, 10),
  };
}

export function scan(root: string): FactFile[] {
  const out: FactFile[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name.startsWith(".") && entry.isDirectory()) continue;
      if (SKIP_DIRS.has(entry.name)) continue;
      const abs = join(dir, entry.name);
      if (entry.isDirectory()) walk(abs);
      else if (entry.isFile() && entry.name.toLowerCase().endsWith(".md")) out.push(readFact(root, abs));
    }
  };
  walk(root);
  return out.sort((a, b) => a.path.localeCompare(b.path));
}
