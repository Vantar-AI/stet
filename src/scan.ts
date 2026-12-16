import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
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

/**
 * The absolute path of a fact file given by a caller (CLI, MCP, search engine), or null.
 * Only Markdown files inside the folder: no `..`, no dot-folders (.stet holds the keys), no
 * skipped folders, and no symlink that leads outside the folder.
 */
export function factPath(root: string, rel: string): string | null {
  if (typeof rel !== "string" || !rel || rel.includes("\0")) return null;
  const top = resolve(root);
  const base = realpathSync(top);
  const abs = resolve(top, rel);
  const inside = relative(top, abs);
  if (!inside || inside.startsWith("..") || isAbsolute(inside)) return null;
  const parts = inside.split(sep);
  if (parts.some((p) => p.startsWith(".") || SKIP_DIRS.has(p))) return null;
  if (!abs.toLowerCase().endsWith(".md")) return null;
  if (!existsSync(abs)) return null;
  const real = realpathSync(abs);
  const realInside = relative(base, real);
  if (!realInside || realInside.startsWith("..") || isAbsolute(realInside)) return null;
  if (realInside.split(sep).some((p) => p.startsWith(".") || SKIP_DIRS.has(p))) return null;
  if (!statSync(real).isFile()) return null;
  return abs;
}

/** Instruction files for coding agents (stet init --agents-file writes Stet's rules there). They are not facts. */
const AGENT_FILES = new Set(["agents.md", "claude.md"]);

export function scan(root: string): FactFile[] {
  const out: FactFile[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name.startsWith(".") && entry.isDirectory()) continue;
      if (SKIP_DIRS.has(entry.name)) continue;
      const abs = join(dir, entry.name);
      if (entry.isDirectory()) walk(abs);
      else if (entry.isFile() && entry.name.toLowerCase().endsWith(".md") && !AGENT_FILES.has(entry.name.toLowerCase())) out.push(readFact(root, abs));
    }
  };
  walk(root);
  return out.sort((a, b) => a.path.localeCompare(b.path));
}
