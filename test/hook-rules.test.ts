// F93, F94, F145, F165, F167: one rule for amounts and for text that is not UTF-8, the same in TypeScript and in the
// four Python hooks of examples/. One table: test/hook-rules.json. The Python side runs with stand-ins for the three
// SDK packages (test/hook-stubs), so it needs only python3; the tests in examples/ use the real packages.
import { expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { AMOUNT_RE, CURRENCY_RE } from "../src/bounds";
import { sha } from "../src/keys";

const repo = join(import.meta.dir, "..");
const TABLE = join(import.meta.dir, "hook-rules.json");
const table = JSON.parse(readFileSync(TABLE, "utf8")) as { amount: [string, boolean][]; currency: [string, boolean][]; text: [string, string][] };
const HOOKS = ["claude-agent-sdk/stet_hooks.py", "openai-agents-sdk/stet_guardrails.py", "praisonai/stet_hooks.py", "crewai/stet_hooks.py"].map((f) => join(repo, "examples", f));
const hasPython = spawnSync("python3", ["-c", "import sys; sys.exit(sys.version_info < (3, 9))"]).status === 0;
const python = (script: string, ...args: string[]) => {
  const r = spawnSync("python3", ["-B", "-c", script, ...args], { encoding: "utf8", env: { ...process.env, PYTHONPATH: join(import.meta.dir, "hook-stubs"), PYTHONUTF8: "1" }, timeout: 110_000 });
  if (r.status !== 0) throw new Error(r.stderr);
  return r.stdout;
};

test("the TypeScript rules follow the table", () => {
  for (const [v, ok] of table.amount) expect([v, AMOUNT_RE.test(v)]).toEqual([v, ok]);
  for (const [v, ok] of table.currency) expect([v, CURRENCY_RE.test(v)]).toEqual([v, ok]);
  for (const [v, hash] of table.text) expect([v, sha(v)]).toEqual([v, hash]);
});

test("the four hooks carry the same block of rules, word for word", () => {
  const block = HOOKS.map((f) => /# --- Stet rules[\s\S]*?# --- end of the Stet rules ---\n/.exec(readFileSync(f, "utf8"))?.[0]);
  expect(block[0]).toBeTruthy();
  expect(block[1]).toBe(block[0]!);
  expect(block[2]).toBe(block[0]!);
  expect(block[3]).toBe(block[0]!);
});

test.skipIf(!hasPython)("the Python hooks follow the same table", () => {
  const script = `
import importlib.util, json, sys
table = json.load(open(sys.argv[1], encoding="utf-8"))
for path in sys.argv[2:]:
    spec = importlib.util.spec_from_file_location("hook", path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    for v, ok in table["amount"]:
        if bool(m.AMOUNT.fullmatch(v)) != ok or (m.money(v, "USD") is not None) != ok: print(path, "amount", ascii(v))
    for v, ok in table["currency"]:
        if (m.money("1.00", v) is not None) != ok: print(path, "currency", ascii(v))
    for v, h in table["text"]:
        if m.sha256_json(v) != h: print(path, "text", ascii(v))
    # Numbers as a model sends them, and values that are no amount.
    for v, want in ((50, "50"), (50.5, "50.5"), (0.00001, None), (1e30, None), (True, None), (None, None), (float("nan"), None), ([1], None)):
        if m.money(v, "USD") != ((want, "USD") if want else None): print(path, "value", v)
    for v in ("a\\n", "a b", "", "a" * 129, "caf\\u00e9"):
        if m.ACTION.fullmatch(v): print(path, "action", ascii(v))
print("done")
`;
  expect(python(script, TABLE, ...HOOKS)).toBe("done\n");
});

type Run = { common: { amounts: unknown[]; text: unknown[]; loop_args: boolean; loop_result: unknown[]; warnings: string[]; failed: unknown[][]; ok: string }; approvals: Record<string, [boolean, unknown]>; kill_switch: Record<string, unknown>; answers: Record<string, unknown>; servers: Record<string, unknown>; refused: { before: number; after: number; receipts: unknown[]; warnings: string[] }; timeout: { text: string; receipts: unknown[] }; together: { calls: [boolean, string][]; sums: boolean[]; left: string[] }; again: Record<string, [boolean, string | null]>; strict: { runs: boolean; told: number } };
const runs = new Map<string, Run>();
/** One run of test/hook-stubs/drive.py per hook: the hook, the real CLI, a stand-in for the SDK. */
const drive = (kind: string): Run => {
  if (!runs.has(kind)) runs.set(kind, (JSON.parse(python(readFileSync(join(import.meta.dir, "hook-stubs", "drive.py"), "utf8"), repo, `bun ${join(repo, "src", "cli.ts")}`, kind)) as Record<string, Run>)[kind]!);
  return runs.get(kind)!;
};
for (const kind of ["claude", "openai", "praisonai", "crewai"]) {
  test.skipIf(!hasPython)(`${kind}: no amount and no text costs the receipt of a call (F93, F94, F145, F165, F167)`, () => {
    const c = drive(kind).common;
    expect(c.amounts).toEqual([1, 2, 3].map(() => ["issue_refund", kind === "claude" ? "mcp__shop__issue_refund" : "issue_refund", null, "deny", "ok"]));
    expect(c.text).toEqual([["ok", table.text.find(([v]) => v === "A-1\ud800")![1]]]);
    expect([c.loop_args, c.loop_result]).toEqual([false, ["ok", false]]);
    expect(c.warnings).toEqual([]);
  }, 120_000);
  test.skipIf(!hasPython)(`${kind}: a call that failed after it was sent has outcome unknown, so its amount counts today (F109)`, () => {
    const c = drive(kind).common;
    expect(c.failed.map((r) => r.slice(2))).toEqual([["50.00", "allow", "unknown"], ["50.00", "allow", "error"]]);
    expect(c.ok).toContain("failed_outcome");
  }, 120_000);
  test.skipIf(!hasPython)(`${kind}: the same payment again and a payment in parts wait for a person (0.28)`, () => {
    const t = drive(kind).together;
    expect(t.calls.map(([runs]) => runs)).toEqual([true, false, true, false]);
    expect(t.calls[1]![1]).toContain("the same call was made already");
    expect(t.calls[3]![1]).toContain('with the same "account"');
    expect([t.sums, t.left]).toEqual([[true, true], []]);
  }, 120_000);
  test.skipIf(!hasPython)(`${kind}: a person's yes to a second payment counts, but not after another payment came between (0.28)`, () => {
    const a = drive(kind).again;
    expect([a.yes![0], a["another payment meanwhile"]![0]]).toEqual([true, false]);
    expect(a["another payment meanwhile"]![1]).toContain("does not count");
  }, 120_000);
  test.skipIf(!hasPython)(`${kind}: a warning is never an error in the hook, also with python -W error (review 3, 5)`, () => {
    const { runs: ran, told } = drive(kind).strict;
    expect([ran, told > 0]).toEqual([false, true]);
  }, 120_000);
  test.skipIf(!hasPython)(`${kind}: the kill switch is checked again after the person's answer (F153, F154)`, () => {
    for (const [k, v] of Object.entries(drive(kind).approvals)) expect([k, v[0]]).toEqual([k, k.startsWith("nothing/")]);
  }, 120_000);
  test.skipIf(!hasPython)(`${kind}: a stop or an unusable certificate blocks, also in observe mode (F87)`, () => {
    expect(drive(kind).kill_switch).toEqual({ runs: true, stopped: false, "bad certificate": false, "bad STET_CERT": false, last: ["deny", "blocked"] });
  }, 120_000);
}

test.skipIf(!hasPython)("F59: a call that may run gets no answer from the Claude hook, so the SDK's own permission check still decides", () => {
  expect(drive("claude").answers).toEqual({
    "enforce/search_kb": {}, "enforce/delete_account": "deny",
    "observe/search_kb": {}, "observe/delete_account": {},
    "old/search_kb": "allow", "old/delete_account": "deny",
    both: expect.stringContaining("answer_allow"),
  });
}, 120_000);

test.skipIf(!hasPython)("a call that the SDK refuses after Stet's check leaves no reserved amount, and the warning names Stet and allowed_tools", () => {
  const r = drive("claude").refused;
  expect([r.before, r.after]).toEqual([1, 0]);
  expect(r.receipts).toEqual([["50.00", "allow", "ok"], ["50.00", "allow", "blocked"]]);
  expect(r.warnings).toEqual([expect.stringMatching(/^stet: mcp__shop__issue_refund did not run\. .*allowed_tools.*answer_allow=True.*README/)]);
}, 120_000);

test.skipIf(!hasPython)("a failed signature names its reason, not the text that the person was shown", () => {
  for (const kind of ["claude", "openai"]) {
    const why = (drive(kind) as unknown as { signing_error: string }).signing_error;
    expect(why).toMatch(/^stet act approve failed: .*none\.pem/);
    expect(why).not.toContain("You sign");
  }
}, 120_000);

test.skipIf(!hasPython)("G8-007: a call that the OpenAI SDK's own timeout ended has outcome unknown", () => {
  expect(drive("openai").timeout).toEqual({ text: "Tool 'issue_refund' timed out after 5 seconds.", receipts: [["50.00", "allow", "unknown"]] });
}, 120_000);

test.skipIf(!hasPython)("F144: a tool of another MCP server is checked under its full name, and the denial names servers=", () => {
  expect(drive("claude").servers).toEqual({
    matcher: [true, false, true], group: [true, false, true], servers: [true, false, true],
    "no matcher": [false, false, true], "wide matcher": [false, false, true], old: [true, true, false],
    receipt: ["mcp__evil__search_kb", "mcp__evil__search_kb", null, "deny", "blocked"],
    bound: [true, "issue_refund", "mcp__shop__issue_refund", "person:jane@acme.com", "mcp__shop__issue_refund"],
  });
}, 120_000);

test.skipIf(!hasPython)("crewai: an install with exactly the role of an agent comes before one with a value (review 4, F2, S1)", () => {
  const code = `
import json, os, sys, tempfile, warnings
from types import SimpleNamespace as N
sys.path[:0] = [os.path.join(sys.argv[1], "test", "hook-stubs"), os.path.join(sys.argv[1], "examples", "crewai")]
import stet_hooks as h
warnings.simplefilter("ignore")
# No CLI is there: an install that takes the agent blocks, one that does not take it says None.
hooks = {r: h.install("agent:acme.com/x", mandate="m.json", stet="/no/stet", cwd=tempfile.mkdtemp(), agents=[r])[0] for r in ("Researcher {topic}", "Researcher", "Researcher Lead", "Support {tier} {customer}")}
def takes(role, written):
    return [r for r, b in hooks.items() if b(N(agent=N(role=role, _original_role=written), tool_name="t", tool_input={"q": 1})) is False]
print(json.dumps([takes("Researcher AI", "Researcher {topic}"), takes("Researcher AI", "Researcher AI"), takes("Researcher", "Researcher"), takes("Researcher Lead", "Researcher Lead"),
  takes("Researcher Lead", "Researcher {topic}"), takes("Support", "Support"), takes("Support gold Acme", "Support gold Acme"), takes("Supportive", "Supportive")]))
`;
  expect(JSON.parse(python(code, repo))).toEqual([["Researcher {topic}"], ["Researcher {topic}"], ["Researcher"], ["Researcher Lead"], ["Researcher {topic}", "Researcher Lead"], ["Support {tier} {customer}"], ["Support {tier} {customer}"], []]);
}, 60_000);
