import { closeSync, constants, existsSync, fstatSync, lstatSync, readdirSync, readSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { parse as parseYaml } from "yaml";
import { LinkRefused, openInside, refuseLinks } from "./safefs";
import { parseCertificate, today, type Certificate } from "./spec";

export interface FactFile {
  path: string; // relative to root, forward slashes
  asked?: string; // the name the caller asked for, when it is another one (a link, another letter case)
  abs: string;
  frontmatter: Record<string, unknown>;
  body: string;
  cert?: Certificate;
  certErrors: string[];
  frontmatterError?: string;
  unreadable?: string; // why scan() could not read it (a file over MAX_FACT too); the other fields are empty then
  mtime: string; // YYYY-MM-DD
}

const FM_RE = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?/;
const SKIP_DIRS = new Set([".git", "node_modules", ".stet", ".obsidian", ".trash"]);

export function splitFrontmatter(text: string): { yaml: string | null; body: string } {
  const m = text.match(FM_RE);
  if (!m) return { yaml: null, body: text };
  return { yaml: m[1] ?? "", body: text.slice(m[0].length) };
}

/**
 * Open a fact file. The rules of factPath() are checked again on the open file: whoever can write the folder
 * can swap the file for a link after factPath() (stet_attest waits for a web page in between).
 */
function openFact(root: string, abs: string, flags: number): { fd: number; base: string; path: string } {
  try {
    return { fd: openInside(root, abs, flags), base: root, path: abs };
  } catch (e) {
    if (!(e instanceof LinkRefused)) throw e;
  }
  // A link to another fact of this folder is fine, like in factPath().
  const base = realpathSync(resolve(root));
  const real = realpathSync(abs);
  const dirs = relative(base, real).split(sep);
  const name = dirs.pop()!;
  if (dirs.some((p) => p.startsWith(".") || SKIP_DIRS.has(p)) || (name.startsWith(".") && !name.toLowerCase().endsWith(".md")) || SKIP_DIRS.has(name)) {
    throw new LinkRefused(`${abs} is a symbolic link to a file that is not a fact of this folder: refusing to use it`);
  }
  return { fd: openInside(base, real, flags), base, path: real };
}

export function withFactFile<T>(root: string, abs: string, flags: number, fn: (fd: number, base: string, path: string) => T): T {
  const { fd, base, path } = openFact(root, abs, flags);
  try {
    return fn(fd, base, path);
  } finally {
    closeSync(fd);
  }
}

/** Since 0.24: a fact is a page of text. One huge file must not stop the check of the whole folder. */
export const MAX_FACT = 2 * 1024 * 1024;
export class FactTooLarge extends Error {
  constructor() {
    super("larger than 2 MB, the most that Stet reads as one fact");
  }
}

/** The bytes of an open fact file, never more than the limit, also when the file grows while it is read. */
export function factBytes(fd: number): Buffer {
  if (fstatSync(fd).size > MAX_FACT) throw new FactTooLarge();
  const buf = Buffer.alloc(Math.min(fstatSync(fd).size, MAX_FACT) + 1);
  const parts: Buffer[] = [];
  for (let total = 0, n: number; (n = readSync(fd, buf, 0, buf.length, null)) > 0; ) {
    if ((total += n) > MAX_FACT) throw new FactTooLarge();
    parts.push(Buffer.from(buf.subarray(0, n)));
  }
  return Buffer.concat(parts);
}

export const readFactBytes = (root: string, abs: string): Buffer => withFactFile(root, abs, constants.O_RDONLY, factBytes);

export function readFact(root: string, abs: string, asked?: string): FactFile {
  return readFactText(root, abs, asked).fact;
}

/** The fact with the exact text it was read from (since 0.25): a person signs the text that was on the screen, not a later one. */
export function readFactText(root: string, abs: string, asked?: string): { fact: FactFile; text: string } {
  const { text, mtime } = withFactFile(root, abs, constants.O_RDONLY, (fd) => ({ text: factBytes(fd).toString("utf8"), mtime: fstatSync(fd).mtime }));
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
  const path = relative(root, abs).split(sep).join("/");
  const fact = {
    path,
    ...(asked !== undefined && asked !== path ? { asked } : {}),
    abs,
    frontmatter,
    body,
    cert,
    certErrors: errors,
    frontmatterError,
    mtime: mtime.toISOString().slice(0, 10),
  };
  return { fact, text };
}

/**
 * The absolute path of a fact file given by a caller (CLI, MCP, search engine), or null.
 * Only Markdown files inside the folder: no `..`, no dot-folders (.stet holds the keys), no
 * skipped folders, and no symlink that leads outside the folder. The path is the one on the disk (letter case, links
 * inside the folder), as scan() sees it: conflicts and signatures are judged by it, not by what the caller typed.
 * risk.high_paths is judged by both names: pass askedPath() on to readFact() or attest().
 */
export function factPath(root: string, rel: string): string | null {
  if (typeof rel !== "string" || !rel || rel.includes("\0")) return null;
  const top = resolve(root);
  const base = realpathSync.native(top);
  const abs = resolve(top, rel);
  const inside = relative(top, abs);
  if (!inside || inside.startsWith("..") || isAbsolute(inside)) return null;
  const parts = inside.split(sep);
  if (parts.some((p) => p.startsWith(".") || SKIP_DIRS.has(p))) return null;
  if (!abs.toLowerCase().endsWith(".md")) return null;
  if (!existsSync(abs)) return null;
  const real = realpathSync.native(abs);
  const realInside = relative(base, real);
  if (!realInside || realInside.startsWith("..") || isAbsolute(realInside)) return null;
  if (realInside.split(sep).some((p) => p.startsWith(".") || SKIP_DIRS.has(p))) return null;
  if (!real.toLowerCase().endsWith(".md") || !statSync(real).isFile()) return null;
  return join(top, realInside);
}

/** The name a caller asked for, relative to the folder and without `..`: for a link not the path of factPath(). */
export const askedPath = (root: string, rel: string): string => relative(resolve(root), resolve(root, rel)).split(sep).join("/");

/** Instruction files for coding agents (stet init --agents-file writes Stet's rules there). They are not facts. */
const AGENT_FILES = new Set(["agents.md", "claude.md"]);

/**
 * Read a fact for scan(). A link, a file behind a link and a file that is gone are skipped (undefined). A regular file
 * that changed at the moment it was opened (an editor saved it) is read once more; if that fails too, it is reported as
 * unreadable: a fact never goes missing silently.
 */
export function scanFact(root: string, abs: string, read = readFact): FactFile | undefined {
  const gone = (e: unknown) => (e as NodeJS.ErrnoException).code === "ENOENT";
  const bad = (e: unknown): FactFile => ({ path: relative(root, abs).split(sep).join("/"), abs, frontmatter: {}, body: "", certErrors: [], unreadable: (e as Error).message, mtime: today() });
  try {
    return read(root, abs);
  } catch (e) {
    if (gone(e)) return undefined;
    if (e instanceof FactTooLarge) return bad(e);
    if (!(e instanceof LinkRefused)) throw e;
  }
  try {
    refuseLinks(root, abs);
  } catch {
    return undefined;
  }
  if (!lstatSync(abs, { throwIfNoEntry: false })?.isFile()) return undefined;
  try {
    return read(root, abs);
  } catch (e) {
    if (gone(e)) return undefined;
    return bad(e);
  }
}

export function scan(root: string): FactFile[] {
  const out: FactFile[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name.startsWith(".") && entry.isDirectory()) continue;
      if (SKIP_DIRS.has(entry.name)) continue;
      const abs = join(dir, entry.name);
      if (entry.isDirectory()) walk(abs);
      else if (entry.isFile() && entry.name.toLowerCase().endsWith(".md") && !AGENT_FILES.has(entry.name.toLowerCase())) {
        const f = scanFact(root, abs);
        if (f) out.push(f);
      }
    }
  };
  walk(root);
  return out.sort((a, b) => a.path.localeCompare(b.path));
}
