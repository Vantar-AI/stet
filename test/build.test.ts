import { afterEach, beforeEach, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BuildError, buildManifest, manifestProblems, mandateHash, modelProblems, type BuildInput } from "../src/build";

let tmp: string;
const M = "a".repeat(64);
const base = (): BuildInput => ({
  model: { provider: "anthropic", id: "claude-sonnet-5-5-20261001" },
  prompts: ["prompts/system.md"],
  tools: [{ name: "search_kb", version: "1.0.0" }, { name: "issue_refund", version: "2.3.1" }],
  mcp: [{ name: "stet", version: "0.12.0" }],
});
const code = (fn: () => unknown) => {
  try {
    fn();
  } catch (e) {
    return (e as BuildError).code;
  }
  return "no error";
};

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-build-"));
  mkdirSync(join(tmp, "prompts"));
  writeFileSync(join(tmp, "prompts", "system.md"), "You answer refund questions.\n");
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

test("same inputs give the same hashes, list order does not matter", () => {
  const a = buildManifest(tmp, base(), M);
  const b = buildManifest(tmp, { ...base(), tools: [...base().tools!].reverse() }, M);
  expect(a.sha256).toBe(b.sha256);
  expect(a.material_sha256).toBe(b.material_sha256);
  expect(a.tools.map((t) => t.name)).toEqual(["issue_refund", "search_kb"]);
  expect(manifestProblems(a)).toEqual([]);
});

test("a prompt edit changes sha256 and prompts_sha256, not material_sha256", () => {
  const a = buildManifest(tmp, base(), M);
  writeFileSync(join(tmp, "prompts", "system.md"), "You answer refund questions. Be generous.\n");
  const b = buildManifest(tmp, base(), M);
  expect(b.sha256).not.toBe(a.sha256);
  expect(b.prompts_sha256).not.toBe(a.prompts_sha256);
  expect(b.material_sha256).toBe(a.material_sha256);
});

test("prompts_material puts the prompts into material_sha256", () => {
  const a = buildManifest(tmp, { ...base(), prompts_material: true }, M);
  writeFileSync(join(tmp, "prompts", "system.md"), "changed\n");
  const b = buildManifest(tmp, { ...base(), prompts_material: true }, M);
  expect(b.material_sha256).not.toBe(a.material_sha256);
});

test("model, tool, MCP or mandate changes are material", () => {
  const a = buildManifest(tmp, base(), M).material_sha256;
  expect(buildManifest(tmp, { ...base(), model: { provider: "anthropic", id: "claude-opus-5-5-20261001" } }, M).material_sha256).not.toBe(a);
  expect(buildManifest(tmp, { ...base(), tools: [...base().tools!, { name: "wire_money", version: "1.0.0" }] }, M).material_sha256).not.toBe(a);
  expect(buildManifest(tmp, { ...base(), mcp: [{ name: "stet", version: "0.12.1" }] }, M).material_sha256).not.toBe(a);
  expect(buildManifest(tmp, base(), "b".repeat(64)).material_sha256).not.toBe(a);
});

test("model aliases and undated ids are refused", () => {
  expect(modelProblems({ provider: "x", id: "claude-sonnet-latest" })[0]).toContain("alias");
  expect(modelProblems({ provider: "x", id: "gpt-5-preview" })[0]).toContain("alias");
  expect(modelProblems({ provider: "x", id: "claude-sonnet-5-5" })[0]).toContain("no date or revision");
  expect(modelProblems({ provider: "x", id: "mistral-large-2411" })).toEqual([]);
  expect(modelProblems({ provider: "hf", id: "allenai/olmo-3-7b", revision: "3f2a9c1" })).toEqual([]);
  expect(modelProblems({ provider: "hf", id: "allenai/olmo-3-7b", revision: "main" })[0]).toContain("not pinned");
  expect(code(() => buildManifest(tmp, { ...base(), model: { provider: "x", id: "latest" } }, M))).toBe("MODEL_NOT_PINNED");
});

test("floating tool versions, tag-only images and duplicates are refused", () => {
  expect(code(() => buildManifest(tmp, { ...base(), tools: [{ name: "t", version: "latest" }] }, M))).toBe("BAD_BUILD");
  expect(code(() => buildManifest(tmp, { ...base(), tools: [{ name: "t", version: "^1.2.0" }] }, M))).toBe("BAD_BUILD");
  expect(code(() => buildManifest(tmp, { ...base(), mcp: [{ name: "s", version: "1.0.0" }, { name: "s", version: "1.0.1" }] }, M))).toBe("BAD_BUILD");
  expect(code(() => buildManifest(tmp, { ...base(), code: { image: "ghcr.io/acme/bot:v3" } }, M))).toBe("BAD_BUILD");
  expect(buildManifest(tmp, { ...base(), code: { image: `ghcr.io/acme/bot@sha256:${"c".repeat(64)}` } }, M).code.image).toContain("@sha256:");
});

test("prompt files must exist and stay inside the folder", () => {
  expect(code(() => buildManifest(tmp, { ...base(), prompts: ["prompts/missing.md"] }, M))).toBe("NOT_FOUND");
  expect(code(() => buildManifest(tmp, { ...base(), prompts: ["../outside.md"] }, M))).toBe("BAD_BUILD");
});

test("code: commit auto reads git HEAD and flags a dirty tree", () => {
  const git = (...a: string[]) => execFileSync("git", a, { cwd: tmp, stdio: "ignore" });
  git("init", "-q");
  git("-c", "user.email=t@t", "-c", "user.name=t", "add", ".");
  git("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x");
  const a = buildManifest(tmp, { ...base(), code: { commit: "auto" } }, M);
  expect(a.code.commit).toMatch(/^[0-9a-f]{40}$/);
  expect(a.code.dirty).toBeUndefined();
  writeFileSync(join(tmp, "prompts", "system.md"), "edit\n");
  expect(buildManifest(tmp, { ...base(), code: { commit: "auto" } }, M).code.dirty).toBe(true);
});

test("an edited manifest no longer matches its hashes", () => {
  const m = buildManifest(tmp, base(), M);
  expect(manifestProblems({ ...m, model: { ...m.model, id: "claude-opus-5-5-20261001" } })).toContain("material_sha256 does not match the manifest");
});

test("mandate hash comes from request.json or a file", () => {
  expect(code(() => mandateHash(tmp))).toBe("BAD_ARGS");
  mkdirSync(join(tmp, ".stet", "agent"), { recursive: true });
  writeFileSync(join(tmp, ".stet", "agent", "request.json"), JSON.stringify({ mandate: { sha256: M } }));
  expect(mandateHash(tmp)).toBe(M);
  writeFileSync(join(tmp, "mandate.json"), "{}");
  expect(mandateHash(tmp, join(tmp, "mandate.json"))).toHaveLength(64);
  expect(readFileSync(join(tmp, "mandate.json"), "utf8")).toBe("{}");
});
