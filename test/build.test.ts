import { generateEd25519 } from "../src/keys";
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BuildError, buildManifest, buildPath, clearGitCache, manifestProblems, mandateHash, modelProblems, writeManifest, type BuildInput } from "../src/build";
import { currentBuild, readReceipts, verifyLines, writeReceipt } from "../src/receipts";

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
  // Stet's own files never make the tree dirty (receipts, build.json under .stet)
  mkdirSync(join(tmp, ".stet"), { recursive: true });
  writeFileSync(join(tmp, ".stet", "tracked.txt"), "a\n");
  git("add", ".stet/tracked.txt");
  git("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "y");
  writeFileSync(join(tmp, ".stet", "tracked.txt"), "b\n");
  clearGitCache();
  expect(buildManifest(tmp, { ...base(), code: { commit: "auto" } }, M).code.dirty).toBeUndefined();
  writeFileSync(join(tmp, "prompts", "system.md"), "edit\n");
  clearGitCache();
  expect(buildManifest(tmp, { ...base(), code: { commit: "auto" } }, M).code.dirty).toBe(true);
}, 30_000);

test("pins: quoted exact versions only, revisions must be digests or dates, prompt paths normalized", () => {
  const bad = (o: Partial<BuildInput>) => () => buildManifest(tmp, { ...base(), ...o }, M);
  for (const v of [">=2.3.0", "<3", "1.2.0 || 2.0.0", "1", "nightly", "latest", "^1.0.0", "1.x"]) expect(bad({ tools: [{ name: "t", version: v }] })).toThrow("not pinned");
  expect(bad({ tools: [{ name: "t", version: 1.1 as unknown as string }] })).toThrow("quote the version");
  for (const v of ["1.0.0-linux-x64", "v2.3.1", "1.0.0+build.5", "sha256:" + "a".repeat(64), "abc1234", "2026-10-01"]) expect(buildManifest(tmp, { ...base(), tools: [{ name: "t", version: v }] }, M).tools[0]!.version).toBe(v);
  expect(bad({ model: { provider: "openai", id: "gpt-4o", revision: "1" } })).toThrow("not pinned");
  expect(bad({ model: { provider: "openai", id: "gpt-4o", revision: "nightly" } })).toThrow("not pinned");
  expect(bad({ model: { provider: "hf", id: 7 as unknown as string } })).toThrow("quoted string");
  expect(buildManifest(tmp, { ...base(), model: { provider: "hf", id: "allenai/olmo", revision: "0123abc" } }, M).model.revision).toBe("0123abc");
  const a = buildManifest(tmp, { ...base(), prompts: ["./prompts/system.md"] }, M);
  expect(a.prompts_sha256).toBe(buildManifest(tmp, base(), M).prompts_sha256);
  expect(bad({ prompts: ["prompts/system.md", "./prompts/system.md"] })).toThrow("listed twice");
  expect(bad({ prompts: ["prompts"] })).toThrow("not a file");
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

// ---- task 2: receipts carry the build ----

const withConfig = (root: string, extra = "") => {
  mkdirSync(join(root, ".stet", "agent"), { recursive: true });
  writeFileSync(join(root, ".stet", "agent", "request.json"), JSON.stringify({ mandate: { sha256: M } }));
  writeFileSync(join(root, ".stet", "config.yml"), `agent:\n  build:\n    model: { provider: anthropic, id: claude-sonnet-5-5-20261001 }\n    prompts: [prompts/system.md]\n    tools: [{ name: issue_refund, version: "2.3.1" }]\n${extra}`);
};

test("receipts carry the build hashes and stay signed", () => {
  withConfig(tmp);
  const m = buildManifest(tmp, { model: { provider: "anthropic", id: "claude-sonnet-5-5-20261001" }, prompts: ["prompts/system.md"], tools: [{ name: "issue_refund", version: "2.3.1" }] }, M);
  const r = writeReceipt(tmp, { kind: "read", agent: "agent:x", tool: "get", facts: [] });
  expect(r.build_sha256).toBe(m.sha256);
  expect(r.build_material_sha256).toBe(m.material_sha256);
  expect(r.build_prompts_sha256).toBe(m.prompts_sha256);
  const pub = readFileSync(join(tmp, ".stet", "keys", "public.pem"), "utf8");
  expect(verifyLines(readReceipts(tmp).map((x) => x.line), pub).ok).toBe(true);
  const forged = readReceipts(tmp)[0]!.line.replace(m.sha256, "f".repeat(64));
  expect(verifyLines([forged], pub).problems[0]!.problem).toBe("bad_signature");
});

test("a prompt edited without stet agent build still shows in the next receipt", () => {
  withConfig(tmp);
  writeManifest(tmp, buildManifest(tmp, { model: { provider: "anthropic", id: "claude-sonnet-5-5-20261001" }, prompts: ["prompts/system.md"], tools: [{ name: "issue_refund", version: "2.3.1" }] }, M));
  const a = writeReceipt(tmp, { kind: "read", agent: "agent:x", tool: "get", facts: [] });
  writeFileSync(join(tmp, "prompts", "system.md"), "new instructions\n");
  const b = writeReceipt(tmp, { kind: "read", agent: "agent:x", tool: "get", facts: [] });
  expect(b.build_prompts_sha256).not.toBe(a.build_prompts_sha256);
  expect(b.build_material_sha256).toBe(a.build_material_sha256);
});

test("a tampered build.json or a broken config gives build_error, and receipts still work", () => {
  mkdirSync(join(tmp, ".stet", "agent"), { recursive: true });
  const m = buildManifest(tmp, base(), M);
  writeFileSync(buildPath(tmp), JSON.stringify({ ...m, model: { ...m.model, id: "claude-opus-5-5-20261001" } }));
  expect(currentBuild(tmp)).toEqual({ build_error: "BAD_MANIFEST" });
  writeFileSync(buildPath(tmp), JSON.stringify(m));
  expect(currentBuild(tmp).build_sha256).toBe(m.sha256);
  withConfig(tmp); // config with no mandate problem
  writeFileSync(join(tmp, ".stet", "config.yml"), "agent:\n  build:\n    model: { provider: x, id: some-latest }\n");
  expect(currentBuild(tmp)).toEqual({ build_error: "MODEL_NOT_PINNED" });
  const r = writeReceipt(tmp, { kind: "read", agent: "agent:x", tool: "get", facts: [] });
  expect(r.build_sha256).toBeUndefined();
  expect(r.build_error).toBe("MODEL_NOT_PINNED");
});

test("STET_BUILD wins, and a missing file gives build_error NO_MANIFEST", () => {
  const m = buildManifest(tmp, base(), M);
  const f = join(tmp, "elsewhere.json");
  writeFileSync(f, JSON.stringify(m));
  process.env.STET_BUILD = f;
  try {
    expect(currentBuild(tmp).build_sha256).toBe(m.sha256);
    process.env.STET_BUILD = join(tmp, "nope.json");
    expect(currentBuild(tmp)).toEqual({ build_error: "NO_MANIFEST" });
  } finally {
    delete process.env.STET_BUILD;
  }
});

// ---- tasks 3 + 4: certificate field and verify ----
import { buildRequest, certShapeProblems, checkBuild, selfDeclare, verifyCert, type AgentCert } from "../src/agentcert";

const B = { sha256: "1".repeat(64), material_sha256: "2".repeat(64), prompts_sha256: "3".repeat(64), proof: "declared" as const };
const cert = (level: AgentCert["level"], build: AgentCert["agent"]["build"] | null = B, issued = "2026-12-10T12:00:00Z") =>
  ({ level, issued, agent: { id: "agent:acme.com/bot", receipt_key: "", autonomy: "acts_alone", ...(build ? { build } : {}) } }) as unknown as AgentCert;
let n = 0;
const rc = (ts: string, b?: Partial<{ s: string; m: string; p: string }>) =>
  JSON.stringify({ v: 1, id: `r${++n}`, ts, kind: "read", agent: "agent:x", tool: "get", facts: [], prev: null, ...(b ? { build_sha256: b.s ?? B.sha256, build_material_sha256: b.m ?? B.material_sha256, build_prompts_sha256: b.p ?? B.prompts_sha256 } : {}) });
const reasons = (c: ReturnType<typeof checkBuild>) => c.reasons.map((r) => r.reason);

test("same build after issue: no reasons, no retest", () => {
  const c = checkBuild(cert("verified"), [rc("2026-12-11T00:00:00Z", {}), rc("2026-12-12T00:00:00Z", {})]);
  expect(reasons(c)).toEqual([]);
  expect(c.retest_due).toBe(false);
});

test("material change after the certified build is build_changed", () => {
  const c = checkBuild(cert("verified"), [rc("2026-12-11T00:00:00Z", {}), rc("2026-12-12T00:00:00Z", { m: "9".repeat(64) })]);
  expect(reasons(c)).toEqual(["build_changed"]);
});

test("drift that switches back is still build_changed", () => {
  const c = checkBuild(cert("verified"), [rc("2026-12-11T00:00:00Z", {}), rc("2026-12-12T00:00:00Z", { m: "9".repeat(64) }), rc("2026-12-13T00:00:00Z", {})]);
  expect(reasons(c)).toEqual(["build_changed"]);
});

test("renew before deploy: old-build receipts right after issue only warn (rollout)", () => {
  const c = checkBuild(cert("verified"), [rc("2026-12-10T13:00:00Z", { m: "8".repeat(64) }), rc("2026-12-11T00:00:00Z", {})]);
  expect(reasons(c)).toEqual([]);
  expect(c.warnings.join(" ")).toContain("rollout");
});

test("never deployed the certified build: build_changed", () => {
  expect(reasons(checkBuild(cert("verified"), [rc("2026-12-11T00:00:00Z", { m: "8".repeat(64) })]))).toEqual(["build_changed"]);
});

test("receipts before issue are ignored, and a back-dated line after them cannot hide", () => {
  const c = checkBuild(cert("verified"), [rc("2026-12-01T00:00:00Z", { m: "7".repeat(64) }), rc("2026-12-11T00:00:00Z", {}), rc("2026-12-01T00:00:00Z", { m: "9".repeat(64) })]);
  expect(reasons(c)).toEqual(["build_changed"]);
  expect(reasons(checkBuild(cert("verified"), [rc("2026-12-01T00:00:00Z", { m: "7".repeat(64) })]))).toEqual([]);
});

test("prompt change: retest_due at verified, build_changed at audited or with prompts_material", () => {
  const lines = [rc("2026-12-11T00:00:00Z", {}), rc("2026-12-12T00:00:00Z", { p: "4".repeat(64), s: "5".repeat(64) })];
  const v = checkBuild(cert("verified"), lines);
  expect(reasons(v)).toEqual([]);
  expect(v.retest_due).toBe(true);
  expect(reasons(checkBuild(cert("audited"), lines))).toEqual(["build_changed"]);
  expect(reasons(checkBuild(cert("verified", { ...B, prompts_material: true }), lines))).toEqual(["build_changed"]);
});

test("code-only change (sha256 differs, material and prompts same) is retest_due", () => {
  const c = checkBuild(cert("audited"), [rc("2026-12-11T00:00:00Z", {}), rc("2026-12-12T00:00:00Z", { s: "6".repeat(64) })]);
  expect(reasons(c)).toEqual([]);
  expect(c.retest_due).toBe(true);
});

test("receipts without a build: warning at verified, build_unreported at audited", () => {
  const lines = [rc("2026-12-11T00:00:00Z")];
  expect(reasons(checkBuild(cert("verified"), lines))).toEqual([]);
  expect(checkBuild(cert("verified"), lines).warnings[0]).toContain("build_unreported");
  expect(reasons(checkBuild(cert("audited"), lines))).toEqual(["build_unreported"]);
});

test("a certificate without a build warns when receipts name one", () => {
  expect(checkBuild(cert("verified", null), [rc("2026-12-11T00:00:00Z", {})]).warnings[0]).toContain("no build fingerprint");
});

test("bad agent.build shapes are refused", () => {
  const RK = generateEd25519().publicPem;
  const shape = (b: unknown) => certShapeProblems({ v: 1, type: "stet-agent-cert", serial: "sac_2026_000001", level: "self_declared", agent: { id: "agent:acme.com/bot", receipt_key: RK, build: b }, operator: { legal_name: "A", domain: "acme.com" }, mandate: { sha256: "x" }, checks: [], auditor: {}, issued: "2026-12-10T00:00:00Z", not_before: "2026-12-10", expires: "2027-03-10", issuer: { key_id: "k" }, sig: "s" });
  expect(shape(B)).toEqual([]);
  expect(shape({ ...B, proof: "attested" }).join()).toContain("proof must be declared");
  expect(shape({ ...B, sha256: "abc" }).join()).toContain("sha256 hex");
  expect(shape({ ...B, extra: 1 }).join()).toContain("unknown field agent.build.extra");
  expect(shape({ ...B, prompts_material: false }).join()).toContain("prompts_material");
  expect(shape(null).join()).toContain("must be an object");
});

test("end to end: request takes build.json, self-declared cert carries it, verify sees a change", () => {
  const mandate = join(tmp, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.com/bot", actions: ["answer"] }));
  const input = { id: "agent:acme.com/bot", operator: "Acme Inc.", domain: "acme.com", mandateFile: mandate };
  const { sha: hash } = { sha: (s: Buffer) => require("node:crypto").createHash("sha256").update(s).digest("hex") as string };
  writeManifest(tmp, buildManifest(tmp, base(), hash(readFileSync(mandate))));
  const req = buildRequest(tmp, input);
  expect(req.agent.build?.proof).toBe("declared");
  const c = selfDeclare(tmp, req, { issued: "2026-12-01T12:00:00Z" });
  expect(c.agent.build?.material_sha256).toBe(req.agent.build!.material_sha256);
  // a manifest for another mandate is refused
  writeManifest(tmp, buildManifest(tmp, base(), M));
  expect(() => buildRequest(tmp, input)).toThrow("another mandate");
  // a tampered manifest is refused
  const m = buildManifest(tmp, base(), hash(readFileSync(mandate)));
  writeFileSync(buildPath(tmp), JSON.stringify({ ...m, model: { ...m.model, id: "claude-opus-5-5-20261001" } }));
  expect(() => buildRequest(tmp, input)).toThrow("does not match its hashes");
  // a changed agent build makes verify fail: a self-declared cert is never valid, but the reason is listed
  // an unsigned line with another build is skipped (review F-011) ...
  expect(verifyCert(c, { roots: [], on: "2026-12-11", receipts: [rc("2026-12-11T00:00:00Z", { m: "9".repeat(64) })] }).reasons).not.toContain("build_changed");
  // ... a real signed receipt with another model is build_changed
  const other = join(tmp, "other.build.json");
  writeManifest(tmp, buildManifest(tmp, { ...base(), model: { provider: "anthropic", id: "claude-opus-5-5-20261001" } }, hash(readFileSync(mandate))), other);
  process.env.STET_BUILD = other;
  writeReceipt(tmp, { kind: "read", agent: "agent:acme.com/bot", tool: "get", facts: [] });
  delete process.env.STET_BUILD;
  const signed = readReceipts(tmp).map((x) => x.line);
  const r = verifyCert(c, { roots: [], on: "2026-12-11", receipts: signed });
  expect(r.reasons).toContain("build_changed");
  expect(r.status).toBe("invalid");
  const ok = verifyCert(c, { roots: [], on: "2026-12-11" });
  expect(ok.warnings.join()).toContain("build not checked");
});

// ---- task 5: diff ----
import { changeVerdict, diffManifests } from "../src/build";

test("diffManifests names each changed field with its class", () => {
  const a = buildManifest(tmp, base(), M);
  writeFileSync(join(tmp, "prompts/system.md"), "changed prompt\n");
  const b = buildManifest(tmp, { ...base(), model: { provider: "anthropic", id: "claude-opus-5-5-20261001" }, tools: [{ name: "issue_refund", version: "2.4.0" }, { name: "pay", version: "1.0.0" }] }, M);
  const d = diffManifests(a, b);
  const f = Object.fromEntries(d.map((c) => [c.field, c.class]));
  expect(f.model).toBe("material");
  expect(f["tools.issue_refund"]).toBe("material");
  expect(f["tools.pay"]).toBe("material");
  expect(f["prompts.prompts/system.md"]).toBe("prompts");
  expect(diffManifests(a, a)).toEqual([]);
  const removed = diffManifests(b, { ...b, tools: b.tools.filter((t) => t.name !== "pay") });
  expect(removed).toEqual([{ field: "tools.pay", from: "1.0.0", class: "material" }]);
});

test("changeVerdict follows decision 1", () => {
  const p = [{ field: "prompts.x", class: "prompts" as const }];
  const c = [{ field: "code", class: "code" as const }];
  expect(changeVerdict([], "verified", false)).toBe("none");
  expect(changeVerdict(p, "verified", false)).toBe("minor");
  expect(changeVerdict(p, "verified", true)).toBe("material");
  expect(changeVerdict(p, "audited", false)).toBe("material");
  expect(changeVerdict(c, "audited", false)).toBe("minor");
  expect(changeVerdict([{ field: "model", class: "material" }], "self_declared", false)).toBe("material");
});

// ---- review fixes F-001, F-005, F-009, F-011 ----
const rcx = (ts: string, extra: Record<string, unknown>) => JSON.stringify({ v: 1, id: `x${++n}`, ts, kind: "read", agent: "agent:x", tool: "get", facts: [], prev: null, ...extra });

test("F-001: a receipt with build_error is build_changed at every level; no build after a reported one too", () => {
  const lines = [rc("2026-12-11T00:00:00Z", {}), rcx("2026-12-12T00:00:00Z", { build_error: "MODEL_NOT_PINNED" })];
  expect(reasons(checkBuild(cert("verified"), lines))).toEqual(["build_changed"]);
  expect(reasons(checkBuild(cert("verified"), [rc("2026-12-11T00:00:00Z", {}), rc("2026-12-12T00:00:00Z")]))).toEqual(["build_changed"]);
});

test("F-005: rollout only for one previous build within 24 h", () => {
  const one = [rc("2026-12-10T13:00:00Z", { m: "8".repeat(64) }), rc("2026-12-10T20:00:00Z", { m: "8".repeat(64) }), rc("2026-12-11T00:00:00Z", {})];
  expect(reasons(checkBuild(cert("verified"), one))).toEqual([]);
  const two = [rc("2026-12-10T13:00:00Z", { m: "8".repeat(64) }), rc("2026-12-10T14:00:00Z", { m: "7".repeat(64) }), rc("2026-12-11T00:00:00Z", {})];
  expect(reasons(checkBuild(cert("verified"), two))).toEqual(["build_changed"]);
  const late = [rc("2026-12-12T13:00:00Z", { m: "8".repeat(64) }), rc("2026-12-13T00:00:00Z", {})];
  expect(reasons(checkBuild(cert("verified"), late))).toEqual(["build_changed"]);
});

test("F-009: issued with an offset is compared as a time, not as text", () => {
  const c = cert("verified", B, "2026-12-01T10:00:00+01:00");
  expect(reasons(checkBuild(c, [rc("2026-12-01T09:30:00Z", { m: "9".repeat(64) })]))).toEqual(["build_changed"]);
});

test("F-011: skipped (unverified) lines and other agents' receipts do not count", () => {
  const mine = (ts: string, b?: Partial<{ m: string }>) => JSON.stringify({ ...JSON.parse(rc(ts, b)), agent: "agent:acme.com/bot" });
  const lines = [mine("2026-12-11T00:00:00Z", {}), rc("2026-12-12T00:00:00Z", { m: "9".repeat(64) })];
  expect(reasons(checkBuild(cert("verified"), lines))).toEqual([]);
  const bad = rc("2026-12-12T00:00:00Z", { m: "9".repeat(64) });
  expect(reasons(checkBuild(cert("verified"), [rc("2026-12-11T00:00:00Z", {}), bad], new Set([JSON.parse(bad).id])))).toEqual([]);
});

test("F-002: an unknown field inside agent is bad_format", () => {
  const c = { v: 1, type: "stet-agent-cert", serial: "sac_2026_000001", level: "self_declared", agent: { id: "agent:acme.com/bot", receipt_key: "k", future: 1 }, operator: { legal_name: "A", domain: "acme.com" }, mandate: { sha256: "x" }, checks: [], auditor: {}, issued: "2026-12-10T00:00:00Z", not_before: "2026-12-10", expires: "2027-03-10", issuer: { key_id: "k" }, sig: "s" };
  expect(certShapeProblems(c)).toContain("unknown field agent.future");
});

test("F-007: agent init refuses a build.json older than the config, or a config without build.json", () => {
  const mandate = join(tmp, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.com/bot", actions: ["answer"] }));
  const input = { id: "agent:acme.com/bot", operator: "Acme Inc.", domain: "acme.com", mandateFile: mandate };
  mkdirSync(join(tmp, ".stet"), { recursive: true });
  writeFileSync(join(tmp, ".stet", "config.yml"), "agent:\n  build:\n    model: { provider: anthropic, id: claude-sonnet-5-5-20261001 }\n    prompts: [prompts/system.md]\n");
  expect(() => buildRequest(tmp, input)).toThrow("no build.json");
  const h = require("node:crypto").createHash("sha256").update(readFileSync(mandate)).digest("hex") as string;
  writeManifest(tmp, buildManifest(tmp, { model: { provider: "anthropic", id: "claude-sonnet-5-5-20261001" }, prompts: ["prompts/system.md"] }, h));
  expect(buildRequest(tmp, input).agent.build).toBeDefined();
  writeFileSync(join(tmp, "prompts", "system.md"), "new prompt\n");
  expect(() => buildRequest(tmp, input)).toThrow("older than agent.build");
});

test("G-004: an edit elsewhere in the repo makes a Stet subfolder's build dirty", () => {
  const git = (...a: string[]) => execFileSync("git", a, { cwd: tmp, stdio: "ignore" });
  const sub = join(tmp, "agent");
  mkdirSync(join(sub, "prompts"), { recursive: true });
  writeFileSync(join(sub, "prompts", "system.md"), "p\n");
  mkdirSync(join(tmp, "src"));
  writeFileSync(join(tmp, "src", "tool.py"), "a = 1\n");
  git("init", "-q");
  git("add", ".");
  git("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x");
  clearGitCache();
  expect(buildManifest(sub, { ...base(), code: { commit: "auto" } }, M).code.dirty).toBeUndefined();
  writeFileSync(join(tmp, "src", "tool.py"), "a = 2\n");
  clearGitCache();
  expect(buildManifest(sub, { ...base(), code: { commit: "auto" } }, M).code.dirty).toBe(true);
});
