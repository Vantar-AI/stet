// Build manifest (stet-build v1): one hash over what decides how an agent behaves.
// See plan-build-fingerprint.md and AGENT-CERT.md "Build fingerprint".
// No network: the only outside call is git (git.ts) for `code: { commit: auto }`.
import { existsSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { parse as parseYaml } from "yaml";
import { stetDir } from "./config";
import { gitHead, gitState, GitTimeout } from "./git";
import { canonical, sha } from "./keys";
import { writeInside } from "./safefs";

export interface BuildModel { provider: string; id: string; revision?: string }
export interface BuildItem { name: string; version: string }
export interface BuildCode { commit?: string; dirty?: boolean; image?: string }

export interface BuildManifest {
  v: 1;
  type: "stet-build";
  model: BuildModel;
  prompts: { path: string; sha256: string }[];
  prompts_material: boolean;
  tools: BuildItem[];
  mcp: BuildItem[];
  code: BuildCode;
  mandate_sha256: string;
  material_sha256: string; // model, tools, mcp, mandate (+ prompts when prompts_material)
  prompts_sha256: string; // prompts only: material at the audited level
  sha256: string; // everything above except the three hashes
}

export interface BuildInput {
  model?: { provider?: string; id?: string; revision?: string };
  prompts?: string[];
  prompts_material?: boolean;
  tools?: { name?: string; version?: string }[];
  mcp?: { name?: string; version?: string }[];
  code?: { commit?: string; image?: string };
}

export class BuildError extends Error {
  constructor(public code: string, message: string) {
    super(message);
  }
}

export const buildPath = (root: string) => join(stetDir(root), "agent", "build.json");

/** `agent.build` from .stet/config.yml, or undefined. */
export function loadBuildInput(root: string): BuildInput | undefined {
  const p = join(stetDir(root), "config.yml");
  if (!existsSync(p)) return undefined;
  const raw = parseYaml(readFileSync(p, "utf8")) as { agent?: { build?: BuildInput } } | null;
  return raw?.agent?.build ?? undefined;
}

const FLOATING = /^(latest|stable|current|default|main|master|head|\*|x|any)$/i;
const ALIAS_SUFFIX = /(^|[-_.:/@])(latest|stable|current|default|preview|beta)$/i;
// A pinned snapshot carries a date (20261001, 2026-10-01, 2410) or an explicit revision.
const DATED = /(^|[^0-9])(20\d{6}|20\d{2}-\d{2}-\d{2}|\d{4})([^0-9]|$)/;

/** Problems with a model reference; empty = pinned. */
// Exact pins only (F-004): a release version, a hex digest or commit, or a date. Ranges and words are refused.
const EXACT_VERSION = /^v?\d+\.\d+\.\d+(-[0-9A-Za-z][0-9A-Za-z.-]*)?(\+[0-9A-Za-z.-]+)?$/;
const DIGEST = /^(sha256:[0-9a-f]{64}|[0-9a-f]{7,64})$/;
const DATE_PIN = /^(20\d{2}-\d{2}-\d{2}|20\d{6})$/;
export const exactPin = (v: string) => EXACT_VERSION.test(v) || DIGEST.test(v) || DATE_PIN.test(v);
// YAML turns `1.10` into the number 1.1 (F-003): only quoted strings are accepted.
const notString = (v: unknown) => v !== undefined && typeof v !== "string";

export function modelProblems(m: BuildInput["model"]): string[] {
  const p: string[] = [];
  for (const k of ["provider", "id", "revision"] as const) if (notString((m as Record<string, unknown> | undefined)?.[k])) p.push(`model.${k} must be a quoted string in .stet/config.yml (YAML reads 1.10 as 1.1)`);
  if (p.length) return p;
  if (!m?.provider) p.push("model.provider is required");
  if (!m?.id) return [...p, "model.id is required"];
  if (/latest/i.test(m.id) || ALIAS_SUFFIX.test(m.id)) p.push(`model.id "${m.id}" is an alias: a provider can change what it points to. Use a dated snapshot id`);
  else if (!m.revision && !DATED.test(m.id)) p.push(`model.id "${m.id}" has no date or revision: add the snapshot id (for example …-20261001) or model.revision (a commit or digest)`);
  if (m.revision !== undefined && (!m.revision || FLOATING.test(m.revision) || !(DIGEST.test(m.revision) || DATE_PIN.test(m.revision)))) p.push(`model.revision "${m.revision}" is not pinned: use a commit hash (7+ hex), sha256:<digest> or a date`);
  return p;
}

function items(kind: "tools" | "mcp", list: BuildInput["tools"]): BuildItem[] {
  const out: BuildItem[] = [];
  for (const [i, t] of (list ?? []).entries()) {
    if (!t?.name || typeof t.name !== "string") throw new BuildError("BAD_BUILD", `${kind}[${i}].name is required (a string)`);
    if (notString(t.version)) throw new BuildError("BAD_BUILD", `${kind} "${t.name}": quote the version in .stet/config.yml ("${String(t.version)}"): YAML reads 1.10 as 1.1`);
    const v = t.version ?? "";
    if (!v || !exactPin(v)) throw new BuildError("BAD_BUILD", `${kind} "${t.name}": version "${v}" is not pinned (use an exact version like 2.3.1, a digest or a date; no ranges)`);
    out.push({ name: t.name, version: v });
  }
  const names = out.map((x) => x.name);
  const dup = names.find((n, i) => names.indexOf(n) !== i);
  if (dup) throw new BuildError("BAD_BUILD", `${kind} "${dup}" is listed twice`);
  return out.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

// Stet's own files (.stet: receipts, build.json) never make the tree dirty (F-006). A short cache keeps
// receipts fast on the MCP path: the files are compared at most every 2 seconds per folder.
const gitCache = new Map<string, { at: number; v: BuildCode; why?: string }>();
export const clearGitCache = () => gitCache.clear();
function gitCode(root: string): BuildCode {
  const key = `${resolve(root)}\0${gitHead(root)}`;
  const hit = gitCache.get(key);
  if (hit && Date.now() - hit.at < 2000) return hit.v;
  // The whole repository counts, also when the Stet folder is a subfolder of it (review G-004).
  const { commit, dirty, why } = gitState(root, ".stet");
  const v: BuildCode = dirty ? { commit, dirty: true } : { commit };
  gitCache.set(key, { at: Date.now(), v, why });
  return v;
}
/** Which files made the last answer for this folder dirty, for a person. Not a part of the manifest. */
export const dirtyWhy = (root: string): string | undefined => [...gitCache].findLast(([k]) => k.startsWith(`${resolve(root)}\0`))?.[1].why;

function code(root: string, c: BuildInput["code"]): BuildCode {
  if (!c) return {};
  if (c.image !== undefined) {
    if (!/@sha256:[0-9a-f]{64}$/.test(c.image)) throw new BuildError("BAD_BUILD", `code.image "${c.image}" must end with @sha256:<digest> (a tag can move)`);
    return { image: c.image };
  }
  if (c.commit === "auto") {
    try {
      return gitCode(root);
    } catch (e) {
      if (e instanceof GitTimeout) throw new BuildError("BAD_BUILD", `code.commit: ${e.message}`);
      throw new BuildError("BAD_BUILD", "code.commit: auto needs a git repository with at least one commit");
    }
  }
  if (c.commit !== undefined) {
    if (!/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(c.commit)) throw new BuildError("BAD_BUILD", `code.commit "${c.commit}" must be a full commit hash or auto`);
    return { commit: c.commit };
  }
  return {};
}

function prompts(root: string, list: BuildInput["prompts"]): BuildManifest["prompts"] {
  const base = realpathSync(resolve(root));
  const inside = (abs: string) => abs !== base && abs.startsWith(base + sep);
  const out = (list ?? []).map((rel) => {
    if (typeof rel !== "string" || !rel) throw new BuildError("BAD_BUILD", "prompts must be a list of file paths");
    const abs = resolve(base, rel);
    if (!inside(abs)) throw new BuildError("BAD_BUILD", `prompt "${rel}" is outside the folder`);
    if (!existsSync(abs)) throw new BuildError("NOT_FOUND", `prompt file not found: ${rel}`);
    if (!inside(realpathSync(abs))) throw new BuildError("BAD_BUILD", `prompt "${rel}" is a link to a file outside the folder`);
    if (!statSync(abs).isFile()) throw new BuildError("BAD_BUILD", `prompt "${rel}" is not a file`);
    // One spelling per file: ./a.md and a.md give the same path (F-010).
    return { path: relative(base, abs).split(sep).join("/"), sha256: sha(readFileSync(abs)) };
  });
  const paths = out.map((x) => x.path);
  const dup = paths.find((x, i) => paths.indexOf(x) !== i);
  if (dup) throw new BuildError("BAD_BUILD", `prompt "${dup}" is listed twice`);
  return out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

/** The mandate hash: from .stet/agent/request.json, or a mandate file. */
export function mandateHash(root: string, mandateFile?: string): string {
  if (mandateFile) {
    if (!existsSync(mandateFile)) throw new BuildError("NOT_FOUND", `no such mandate file: ${mandateFile}`);
    return sha(readFileSync(mandateFile));
  }
  const req = join(stetDir(root), "agent", "request.json");
  if (existsSync(req)) {
    const h = (JSON.parse(readFileSync(req, "utf8")) as { mandate?: { sha256?: string } }).mandate?.sha256;
    if (h) return h;
  }
  throw new BuildError("BAD_ARGS", "no mandate: run stet agent init first, or pass --mandate <file>");
}

// The material recipe carries its own tag, so a later recipe change can never collide with an old hash.
const MATERIAL_RECIPE = "stet-build-material-v1";
function materialOf(m: Pick<BuildManifest, "model" | "tools" | "mcp" | "mandate_sha256" | "prompts" | "prompts_material">) {
  return { recipe: MATERIAL_RECIPE, model: m.model, tools: m.tools, mcp: m.mcp, mandate_sha256: m.mandate_sha256, ...(m.prompts_material ? { prompts: m.prompts } : {}) };
}

/** Build the manifest. Throws BuildError on anything that is not pinned. */
export function buildManifest(root: string, input: BuildInput, mandate_sha256: string): BuildManifest {
  const mp = modelProblems(input.model);
  if (mp.length) throw new BuildError("MODEL_NOT_PINNED", mp.join("; "));
  const model: BuildModel = { provider: input.model!.provider!, id: input.model!.id!, ...(input.model!.revision ? { revision: input.model!.revision } : {}) };
  const body = {
    v: 1 as const,
    type: "stet-build" as const,
    model,
    prompts: prompts(root, input.prompts),
    prompts_material: input.prompts_material === true,
    tools: items("tools", input.tools),
    mcp: items("mcp", input.mcp),
    code: code(root, input.code),
    mandate_sha256,
  };
  const material = materialOf(body);
  return { ...body, material_sha256: sha(canonical(material)), prompts_sha256: sha(canonical(body.prompts)), sha256: sha(canonical(body)) };
}

/** The same build under another mandate (since 0.31, killswitch.ts): the hashes follow. */
export function underMandate(m: BuildManifest, mandate_sha256: string): BuildManifest {
  const { material_sha256: _m, prompts_sha256, sha256: _s, ...rest } = m;
  const body = { ...rest, mandate_sha256 };
  return { ...body, material_sha256: sha(canonical(materialOf(body))), prompts_sha256, sha256: sha(canonical(body)) };
}

/** Problems with a manifest read from disk (hashes recomputed). */
export function manifestProblems(m: BuildManifest): string[] {
  const p: string[] = [];
  if (m?.v !== 1 || m?.type !== "stet-build") return ["not a stet-build v1"];
  const { material_sha256, prompts_sha256, sha256, ...body } = m;
  const material = materialOf(m);
  if (sha(canonical(body)) !== sha256) p.push("sha256 does not match the manifest");
  if (sha(canonical(material)) !== material_sha256) p.push("material_sha256 does not match the manifest");
  if (sha(canonical(m.prompts)) !== prompts_sha256) p.push("prompts_sha256 does not match the manifest");
  return p;
}

export function writeManifest(root: string, m: BuildManifest, out?: string): string {
  const text = JSON.stringify(m, null, 2) + "\n";
  const file = out ?? buildPath(root);
  if (out === undefined) writeInside(root, file, text);
  else {
    // --out: the person's own choice of path.
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, text);
  }
  archiveManifest(root, m);
  return file;
}

// ---------- diff (stet agent diff) ----------

export type ChangeClass = "material" | "prompts" | "code";
export interface BuildChange { field: string; from?: string; to?: string; class: ChangeClass }

const itemMap = (l: BuildItem[]) => new Map(l.map((x) => [x.name, x.version]));

/** Field-level differences between two manifests, each with its class. */
export function diffManifests(a: BuildManifest, b: BuildManifest): BuildChange[] {
  const out: BuildChange[] = [];
  const modelStr = (m: BuildModel) => `${m.provider}/${m.id}${m.revision ? `@${m.revision}` : ""}`;
  if (modelStr(a.model) !== modelStr(b.model)) out.push({ field: "model", from: modelStr(a.model), to: modelStr(b.model), class: "material" });
  for (const kind of ["tools", "mcp"] as const) {
    const x = itemMap(a[kind]);
    const y = itemMap(b[kind]);
    for (const [n, v] of x) if (!y.has(n)) out.push({ field: `${kind}.${n}`, from: v, class: "material" });
    for (const [n, v] of y) if (x.get(n) !== v) out.push({ field: `${kind}.${n}`, from: x.get(n), to: v, class: "material" });
  }
  if (a.mandate_sha256 !== b.mandate_sha256) out.push({ field: "mandate", from: a.mandate_sha256.slice(0, 12), to: b.mandate_sha256.slice(0, 12), class: "material" });
  if (a.prompts_material !== b.prompts_material) out.push({ field: "prompts_material", from: String(a.prompts_material), to: String(b.prompts_material), class: "material" });
  const pa = new Map(a.prompts.map((p) => [p.path, p.sha256]));
  const pb = new Map(b.prompts.map((p) => [p.path, p.sha256]));
  for (const [path, h] of pa) if (!pb.has(path)) out.push({ field: `prompts.${path}`, from: h.slice(0, 12), class: "prompts" });
  for (const [path, h] of pb) if (pa.get(path) !== h) out.push({ field: `prompts.${path}`, from: pa.get(path)?.slice(0, 12), to: h.slice(0, 12), class: "prompts" });
  const codeStr = (c: BuildCode) => c.image ?? (c.commit ? `${c.commit.slice(0, 12)}${c.dirty ? "+dirty" : ""}` : "");
  if (codeStr(a.code) !== codeStr(b.code)) out.push({ field: "code", from: codeStr(a.code) || undefined, to: codeStr(b.code) || undefined, class: "code" });
  return out;
}

/** What a set of changes means for a certificate at this level (decision 1 in plan-build-fingerprint.md). */
export function changeVerdict(changes: BuildChange[], level: "self_declared" | "verified" | "audited", promptsMaterial: boolean): "none" | "minor" | "material" {
  if (changes.some((c) => c.class === "material")) return "material";
  if (changes.some((c) => c.class === "prompts") && (level === "audited" || promptsMaterial)) return "material";
  return changes.length ? "minor" : "none";
}

export const archivePath = (root: string, sha256: string) => join(stetDir(root), "agent", "builds", `${sha256}.json`);

/** Keep every manifest by its hash, so `stet agent diff` can find the one a certificate was issued for. */
export function archiveManifest(root: string, m: BuildManifest): string {
  const p = archivePath(root, m.sha256);
  if (!existsSync(p)) writeInside(root, p, JSON.stringify(m, null, 2) + "\n");
  return p;
}
