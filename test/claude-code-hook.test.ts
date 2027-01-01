// examples/claude-code: the hook must end with 2 for every problem, because Claude Code runs the tool for any other
// failure. The parts of managed-settings.json that a user can get around when they are missing are fixed here too.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const EX = join(import.meta.dir, "..", "examples", "claude-code");
const HOOK = join(EX, "stet-claude-code-hook.mjs");
let tmp: string, cli: string, mandate: string;
beforeAll(async () => {
  tmp = mkdtempSync(join(tmpdir(), "stet-cc-"));
  expect((await Bun.build({ entrypoints: [join(import.meta.dir, "..", "src", "cli.ts")], target: "node", outdir: join(tmp, "dist"), naming: "cli.js" })).success).toBe(true);
  writeFileSync(join(tmp, "dist", "package.json"), '{"type":"module"}');
  cli = join(tmp, "dist", "cli.js");
  mandate = join(tmp, "mandate.json");
  const m = JSON.parse(readFileSync(join(EX, "mandate.json"), "utf8"));
  writeFileSync(mandate, JSON.stringify({ ...m, actions: [...m.actions, "Fetch"], arg_rules: { ...m.arg_rules, Fetch: { url: { url_host: ["example.com"], on_fail: "ask" } } } }));
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

let n = 0;
function folder() {
  const root = join(tmp, `w${n++}`);
  mkdirSync(root);
  expect(Bun.spawnSync(["node", cli, "init"], { cwd: root, env: env() }).exitCode).toBe(0);
  return root;
}
const env = () => ({ ...process.env, HOME: join(tmp, "home"), STET_STATE_DIR: join(tmp, "state"), STET_AGENT: undefined });
function hook(step: string, root: string, stdin: string, over: Record<string, string> = {}, extra: Record<string, string> = {}) {
  const f = { stet: cli, agent: "agent:example.com/dev", mandate, root, ...over };
  const r = Bun.spawnSync(["node", HOOK, step, ...Object.entries(f).flatMap(([k, v]) => (v === "" ? [] : [`--${k}`, v]))], { stdin: Buffer.from(stdin), env: { ...env(), ...extra } });
  return { code: r.exitCode, out: r.stdout.toString(), err: r.stderr.toString() };
}
const call = (tool_name: string, tool_input: object) => JSON.stringify({ tool_name, tool_input });
const receipts = (root: string) => {
  const dir = join(root, ".stet/receipts");
  return readdirSync(dir).filter((f) => f.endsWith(".jsonl")).flatMap((f) => readFileSync(join(dir, f), "utf8").trim().split("\n")).map((l) => JSON.parse(l)).map((r) => [r.action, r.decision, r.outcome]);
};

test("allowed: no word of its own, then a receipt; denied: 2 with the reason, and a receipt; ask: Claude Code asks the person", () => {
  const root = folder();
  expect(hook("pre", root, call("Bash", { command: "ls", description: "x" }))).toEqual({ code: 0, out: "", err: "" });
  expect(hook("post", root, call("Bash", { command: "ls", description: "x" })).code).toBe(0);
  const no = hook("pre", root, call("Bash", { command: "ls; rm -rf /" }));
  expect(no).toMatchObject({ code: 2, out: "" });
  expect(no.err).toContain("not one of the allowed values");
  expect(hook("pre", root, call("Write", { file_path: "/tmp/x" })).err).toContain("Write is not in the mandate's actions");
  const ask = hook("pre", root, call("Fetch", { url: "https://other.example/x" }));
  expect(ask.code).toBe(0);
  expect(JSON.parse(ask.out).hookSpecificOutput).toMatchObject({ hookEventName: "PreToolUse", permissionDecision: "ask" });
  expect(receipts(root)).toEqual([["Bash", "allow", "ok"], ["Bash", "deny", "blocked"], ["Write", "deny", "blocked"]]);
});

test("every problem ends with 2", () => {
  const root = folder();
  // The hook cannot hold a history rule (a yes here is a click), so it says so and lets nothing through.
  const counted = join(tmp, "counted.json");
  writeFileSync(counted, JSON.stringify({ ...JSON.parse(readFileSync(mandate, "utf8")), history: [{ action: "Bash", max_calls: 1, per_minutes: 60 }] }));
  const h = hook("pre", root, call("Bash", { command: "ls" }), { mandate: counted });
  expect([h.code, h.err]).toEqual([2, expect.stringContaining("history rules")]);
  const ok = call("Bash", { command: "ls" });
  const cases: [string, () => { code: number | null }][] = [
    ["no stet", () => hook("pre", root, ok, { stet: join(tmp, "gone.js") })],
    ["no flag for stet", () => hook("pre", root, ok, { stet: "" })],
    ["no mandate file", () => hook("pre", root, ok, { mandate: join(tmp, "gone.json") })],
    ["another agent than the one of the mandate", () => hook("pre", root, ok, { agent: "agent:example.com/other" })],
    ["no folder", () => hook("pre", join(tmp, "gone"), ok)],
    ["no JSON", () => hook("pre", root, "x")],
    ["nothing on stdin", () => hook("pre", root, "")],
    ["no tool name", () => hook("pre", root, "{}")],
    ["an odd tool name", () => hook("pre", root, call("Bash --agent=x", {}))],
    ["an unknown step", () => hook("later", root, ok)],
    ["a stopped agent", () => (writeFileSync(join(root, ".stet", "agent.STOP"), "{}"), mkdirSync(join(root, ".stet", "agent"), { recursive: true }), writeFileSync(join(root, ".stet", "agent", "STOP"), "{}"), hook("pre", root, ok))],
  ];
  for (const [name, run] of cases) expect([name, run().code]).toEqual([name, 2]);
});

test("the mandate of the command counts, not one in the environment of the user", () => {
  const root = folder();
  const own = join(tmp, "own.json");
  writeFileSync(own, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:example.com/dev", actions: ["Write"] }));
  expect(hook("pre", root, call("Write", { file_path: "/tmp/x" }), {}, { STET_MANDATE: own }).code).toBe(2);
});

test("managed-settings.json has each part that the README says must not be left out", () => {
  const s = JSON.parse(readFileSync(join(EX, "managed-settings.json"), "utf8"));
  expect(s).toMatchObject({ allowManagedHooksOnly: true, env: { NODE_OPTIONS: "" } });
  const [pre, post] = [s.hooks.PreToolUse, s.hooks.PostToolUse].map((h) => h[0]);
  expect([pre.matcher, post.matcher]).toEqual(["*", "*"]);
  expect(pre.hooks[0].command).toEndWith(" || exit 2");
  for (const h of [pre.hooks[0], post.hooks[0]]) {
    expect(h.command).toMatch(/^\/\S+\/node \/\S+hook\.mjs (pre|post) --stet \/\S+\/dist\/cli\.js --agent \S+ --mandate \/etc\/\S+ --root /);
    expect(h.timeout).toBeGreaterThan(20);
  }
  expect(readFileSync(HOOK, "utf8")).toContain("timeout: 20_000");
});
