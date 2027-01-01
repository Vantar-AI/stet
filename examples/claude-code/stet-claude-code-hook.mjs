#!/usr/bin/env node
// Claude Code asks this hook before and after each tool call. It asks `stet act check` with the mandate of the company
// and writes a receipt. It only takes away: a call that the mandate allows still needs the normal permission.
//
//   /usr/local/bin/node stet-claude-code-hook.mjs pre|post --stet <path of dist/cli.js> --agent agent:<id> --mandate <file> --root <folder with .stet>
//
// The action is the name of the tool, for example "Bash", "Read" or "mcp__shop__refund". The rules for the arguments
// are the arg_rules of the mandate. Claude Code runs the tool when a hook fails with any exit code but 2, so each
// problem here ends with 2, and the command in managed-settings.json ends with `|| exit 2`.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";

const block = (why) => {
  process.stderr.write(`stet: ${why}\n`);
  process.exit(2);
};
try {
  const [step, ...rest] = process.argv.slice(2);
  const flag = (name) => rest[rest.indexOf(`--${name}`) + 1] ?? "";
  const [cli, agent, mandate, root] = ["stet", "agent", "mandate", "root"].map((n) => (rest.includes(`--${n}`) ? flag(n) : block(`the hook needs --${n}`)));
  const call = JSON.parse(readFileSync(0, "utf8"));
  if (typeof call.tool_name !== "string" || !/^[A-Za-z0-9_.-]{1,128}$/.test(call.tool_name)) block("this tool has no plain name");
  // The same arguments in another order are the same call: a payment with an unknown result must not run again.
  const sorted = (_key, v) => (v && typeof v === "object" && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1))) : v);
  const stet = (...args) => {
    // This Node and a fixed file: a program called stet or node in the PATH of the user has no part in it.
    // And only this environment: STET_TODAY or another state folder in the shell of the user would change the answer.
    const env = { HOME: homedir(), PATH: "/usr/bin:/bin", ...(process.env.STET_STOP ? { STET_STOP: process.env.STET_STOP } : {}) };
    const r = spawnSync(process.execPath, [cli, "act", ...args, `--action=${call.tool_name}`, "--args-file=-", `--agent=${agent}`, `--mandate=${mandate}`, `--root=${root}`, "--json"], { input: JSON.stringify(call.tool_input ?? {}, sorted), encoding: "utf8", timeout: 20_000, env });
    let said = {};
    try {
      said = JSON.parse(r.stdout);
    } catch {}
    return { code: r.status, why: said.why ?? said.error?.message ?? r.error?.message ?? "no answer from stet" };
  };
  // Here a yes is a click that no receipt shows, and a failed call has no receipt: neither rule could be held. So say it.
  if (step === "pre" && JSON.parse(readFileSync(mandate, "utf8")).history !== undefined) block("the mandate has history rules, and this hook cannot hold them: use stet gateway");
  if (step === "pre") {
    const r = stet("check");
    if (r.code === 4) {
      // A person decides in the window of Claude Code. The yes is a click, not a signature: use stet gateway for signed approvals.
      console.log(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason: `stet: ${r.why}` } }));
    } else if (r.code !== 0) {
      stet("record", "--decision=deny", "--outcome=blocked");
      block(`${r.why}. Do not try it another way: tell the person`);
    }
  } else if (step === "post") {
    const r = stet("record", "--decision=allow", "--outcome=ok");
    if (r.code !== 0) process.stderr.write(`stet: no receipt: ${r.why}\n`);
  } else block(`unknown step ${step}`);
} catch (e) {
  block(`the check failed: ${e.message}`);
}
