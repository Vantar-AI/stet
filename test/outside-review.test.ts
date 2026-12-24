// Fixes from the outside review of 0.18.0 (12.2026): unkeyed signing, unknown flags, empty or untrusted folders,
// default high-risk paths, agent instruction files.
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { KNOWN_FLAGS, suggestFlag } from "../src/flags";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
let tmp: string;
let state: string;
let keys: string;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-or-"));
  state = mkdtempSync(join(tmpdir(), "stet-or-state-"));
  keys = mkdtempSync(join(tmpdir(), "stet-or-keys-"));
});
afterEach(() => {
  for (const d of [tmp, state, keys]) rmSync(d, { recursive: true, force: true });
});

const cli = (args: string[], json = true) => {
  const r = Bun.spawnSync(["bun", CLI, ...args, ...(json ? ["--json"] : [])], { cwd: tmp, env: { ...process.env, STET_TODAY: "2026-12-01", STET_TEST: "1", STET_STATE_DIR: state, STET_TERM_STATE: "0" } });
  const text = r.stdout.toString();
  let out: any;
  try {
    out = JSON.parse(text);
  } catch {}
  return { code: r.exitCode, json: out, text, err: r.stderr.toString() };
};

const fact = (rel: string, body = "Refunds within 30 days.") => {
  mkdirSync(join(tmp, rel, ".."), { recursive: true });
  writeFileSync(join(tmp, rel), `---\ntitle: ${rel}\n---\n${body}\n`);
};

const attestHigh = (rel: string) =>
  cli(["attest", rel, "--by", "agent:t", "--result", "confirmed", "--source", "https://example.com/p", "--evidence", "matches the page", "--risk", "high", "--owner", "anna@example.com"]);

const codes = (r: ReturnType<typeof cli>) => (r.json?.findings ?? []).map((f: any) => f.code);

test("sign without people.yml is refused; --unkeyed signs and check warns UNKEYED_SIGN", () => {
  expect(cli(["init"]).code).toBe(0);
  fact("policies/refunds.md");
  expect(attestHigh("policies/refunds.md").code).toBe(0);

  const refused = cli(["sign", "policies/refunds.md", "--by", "person:mallory@evil.example"]);
  expect(refused.code).toBe(2);
  expect(refused.json.error.code).toBe("NEEDS_PEOPLE");
  expect(codes(cli(["check"]))).toContain("NEEDS_SIGN");

  expect(cli(["sign", "policies/refunds.md", "--by", "person:anna@example.com", "--unkeyed"]).code).toBe(0);
  const after = cli(["check"]);
  expect(after.code).toBe(0); // a warning, not an error: old folders keep working
  expect(codes(after)).toContain("UNKEYED_SIGN");
}, 30_000);

test("with people.yml a listed person signs with a key and gets no UNKEYED_SIGN", () => {
  expect(cli(["init"]).code).toBe(0);
  fact("policies/refunds.md");
  expect(cli(["person", "keygen", "--out", keys]).code).toBe(0);
  expect(cli(["person", "add", "person:anna@example.com", "--pub", join(keys, "person.pub.pem")]).code).toBe(0);
  expect(attestHigh("policies/refunds.md").code).toBe(0);
  expect(cli(["sign", "policies/refunds.md", "--by", "person:anna@example.com", "--key", join(keys, "person.pem")]).code).toBe(0);
  const r = cli(["check"]);
  expect(r.code).toBe(0);
  expect(codes(r)).not.toContain("UNKEYED_SIGN");
}, 30_000);

test("an unknown flag fails with exit 2 and names the closest known flag", () => {
  fact("a.md");
  const r = cli(["check", "--stirct"]);
  expect(r.code).toBe(2);
  expect(r.json.error.code).toBe("BAD_ARGS");
  expect(r.json.error.message).toContain("--stirct");
  expect(r.json.error.message).toContain("did you mean --strict?");
  expect(suggestFlag("zzzzzzzzzz")).toBeUndefined();
});

test("--version prints only the version", () => {
  const r = cli(["--version"], false);
  expect(r.code).toBe(0);
  expect(r.text.trim()).toMatch(/^\d+\.\d+\.\d+/);
  expect(r.text.trim().split("\n")).toHaveLength(1);
});

test("an empty folder and a folder with no valid fact do not look like a clean pass", () => {
  const empty = cli(["check"]);
  expect(empty.code).toBe(0);
  expect(codes(empty)).toContain("NO_FACTS");

  fact("a.md");
  fact("b.md");
  const none = cli(["check"]);
  expect(codes(none)).toContain("NONE_VALID");
  expect(none.json.findings.find((f: any) => f.code === "NONE_VALID").message).toContain("0 of 2");
  expect(cli(["check", "--strict"]).code).toBe(1);
});

test("init makes pricing, policies and legal high risk; an agent alone cannot make a price valid", () => {
  expect(cli(["init"]).code).toBe(0);
  expect(readFileSync(join(tmp, ".stet", "config.yml"), "utf8")).toContain('high_paths: ["pricing/**", "policies/**", "legal/**"]');
  fact("pricing/pro-plan.md", "Pro costs USD 49 per month.");
  // The START.md example, without --risk high.
  expect(cli(["attest", "pricing/pro-plan.md", "--by", "agent:t", "--result", "confirmed", "--source", "https://example.com/pricing", "--evidence", "matches the page"]).code).toBe(0);
  const r = cli(["check"]);
  expect(r.code).toBe(1);
  expect(codes(r).some((c: string) => c === "RISK_POLICY" || c === "NEEDS_SIGN")).toBe(true);
});

test("AGENTS.md and CLAUDE.md are not facts", () => {
  expect(cli(["init", "--agents-file", "AGENTS.md"]).code).toBe(0);
  writeFileSync(join(tmp, "CLAUDE.md"), "# rules\n");
  fact("a.md");
  const r = cli(["check", "--strict"]);
  const files = (r.json.findings ?? []).map((f: any) => f.file);
  expect(files).not.toContain("AGENTS.md");
  expect(files).not.toContain("CLAUDE.md");
  expect(r.json.stats.files).toBe(1);
});

test("every flag cli.ts reads is in KNOWN_FLAGS", () => {
  // Strip comments first, so a flag named only in a comment does not count.
  const src = readFileSync(join(import.meta.dir, "..", "src", "cli.ts"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
  const read = new Set<string>();
  const patterns = [
    /flags\["([a-z0-9-]+)"\]/g,
    /flags\.([a-z][a-zA-Z0-9]*)\b/g,
    /\b(?:str|num|list)\((?:flags|f), "([a-z0-9-]+)"\)/g,
    /\b(?:need|int|readArg)\("([a-z0-9-]+)"/g,
  ];
  for (const re of patterns) for (const m of src.matchAll(re)) read.add(m[1]!);
  for (const m of src.matchAll(/readArg\("([a-z0-9-]+)"/g)) read.add(`${m[1]}-file`);
  for (const m of src.matchAll(/for \(const k of \[([^\]]*)\]/g)) for (const x of m[1]!.matchAll(/"([a-z][a-z0-9-]*)"/g)) read.add(x[1]!);
  const missing = [...read].filter((k) => !KNOWN_FLAGS.has(k));
  expect(missing).toEqual([]);
});

test("agent verify --strict fails when revocation, log or domain could not be checked", () => {
  const V = join(import.meta.dir, "vectors", "agent-cert");
  const run = (extra: string[]) => {
    const r = Bun.spawnSync(["bun", CLI, "agent", "verify", join(V, "valid.json"), "--offline", "--issuer", join(V, "issuer.json"), ...extra, "--json"], {
      cwd: tmp,
      env: { ...process.env, STET_TEST: "1", STET_TRUST_ROOTS: join(V, "root.pub.pem"), STET_TODAY: "2026-12-01" },
    });
    return { code: r.exitCode, json: JSON.parse(r.stdout.toString()) };
  };
  const soft = run([]);
  expect(soft.code).toBe(0);
  expect(soft.json.results[0].warnings).toContain("revocation not checked");
  const strict = run(["--strict"]);
  expect(strict.code).toBe(1);
  expect(strict.json.valid).toBe(false);
  expect(strict.json.results[0].reasons).toContain("strict_unchecked");
});

test("renew lists conflicts and says how many tasks are left", () => {
  expect(cli(["init"]).code).toBe(0);
  for (const [f, v] of [["faq/hours.md", "9-17"], ["team/office.md", "8-16"]] as const) {
    fact(f, `Office hours ${v}.`);
    expect(cli(["attest", f, "--by", "agent:t", "--result", "confirmed", "--source", "https://example.com/hours", "--evidence", "matches the page", "--subject", "office-hours", "--value", v]).code).toBe(0);
  }
  for (let i = 0; i < 5; i++) fact(`notes/n${i}.md`);
  const r = cli(["renew", "--max", "3"]);
  expect(r.json.total).toBe(7);
  expect(r.json.remaining).toBe(4);
  const all = cli(["renew", "--max", "50"]);
  expect(all.json.tasks.filter((t: any) => t.why === "conflict").map((t: any) => t.file).sort()).toEqual(["faq/hours.md", "team/office.md"]);
}, 30_000);

test("github annotations for folder-level findings carry no empty file=", () => {
  const r = Bun.spawnSync(["bun", CLI, "check", "--format", "github"], { cwd: tmp, env: { ...process.env, STET_STATE_DIR: state, STET_TERM_STATE: "0", GITHUB_STEP_SUMMARY: "" } });
  const out = r.stdout.toString();
  expect(out).toContain("title=stet NO_FACTS");
  expect(out).not.toContain("file=,");
});

test("G9-002: --strict fails when the log does not have the receipt that the certificate names", async () => {
  const { applyStrict } = await import("../src/agentverify");
  const r = { valid: true, label: "x", status: "certified", reasons: [], details: [], warnings: ["head_not_checked: no line of this log is the last receipt", "gateway_unproven: 1"] };
  const rep = applyStrict({ target: "x", valid: true, results: [r as never] });
  expect(rep).toMatchObject({ valid: false, results: [{ valid: false, label: null, reasons: ["strict_unchecked"], details: ["strict: head_not_checked: no line of this log is the last receipt"] }] });
});

test("applyStrict is shared: the MCP tool and the CLI fail the same way", async () => {
  const { applyStrict } = await import("../src/agentverify");
  const rep: any = { target: "x", valid: true, results: [{ valid: true, label: "Stet Certified Agent: Verified", reasons: [], details: [], warnings: ["log not checked"] }] };
  applyStrict(rep);
  expect(rep.valid).toBe(false);
  expect(rep.results[0].reasons).toEqual(["strict_unchecked"]);
  applyStrict(rep); // idempotent
  expect(rep.results[0].reasons).toEqual(["strict_unchecked"]);
});
