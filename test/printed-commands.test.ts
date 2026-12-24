// G4-018: a command that Stet prints and a person pastes. Names from a receipt, a file or a tool call never run in the shell.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { writeDefaultConfig } from "../src/config";
import { checkedMeta } from "../src/meta";
import { address, forgetAdvice } from "../src/seen";
import { agentFingerprint } from "../src/sources";
import { check } from "../src/check";
import { loadConfig } from "../src/config";
import { parseMandate, UNKNOWN_ACTION } from "../src/mandate";
import { spentToday, todaySpend } from "../src/act";
import { readReceipts, writeReceipt, type Receipt } from "../src/receipts";
import { stopPath } from "../src/killswitch";
import { nextStep, renewQueue } from "../src/renew";
import { buildReport } from "../src/report";
import { scan } from "../src/scan";
import { RENAME_FIRST, shellArg, shellFile } from "../src/show";
import { today } from "../src/spec";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
// What JSON makes of a value: ' stays and \ becomes \\, so '\'' opens the quotes when a person copies the raw JSON text.
const QUOTED = ["';touch ran;'", "a' ; touch ran; '", "a\"$(touch ran)\"", "a\\", "'$(touch ran)'", "O'x --outcome blocked '", "O'x=y"];
const BAD = ["$(touch ran)", "`touch ran`", "a;touch ran", "John's notes", "=ls", "~", "*", "a b", "--agent", "-rf", "!!", "a&touch ran", "a|touch ran", "a>ran", "é"];
let tmp: string;
let elsewhere: string;
beforeEach(() => {
  delete process.env.STET_TODAY; // another test file may have set it, and receipts here are of the real day
  tmp = mkdtempSync(join(tmpdir(), "stet-cmd-"));
  elsewhere = join(tmp, "elsewhere");
  mkdirSync(join(elsewhere, "bin"), { recursive: true });
  writeFileSync(join(elsewhere, "bin", "stet"), `#!/bin/sh\nexec bun ${CLI} "$@"\n`, { mode: 0o755 });
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));
const SHELLS = ["/bin/sh", "/bin/bash", "/bin/zsh"].filter((s) => existsSync(s));
const paste = (shell: string, line: string) => spawnSync(shell, ["-c", line], { cwd: elsewhere, encoding: "utf8", input: "", env: { ...process.env, PATH: `${join(elsewhere, "bin")}:${process.env.PATH}`, STET_AGENT: "", STET_STOP: "", STET_MANDATE: "" } });
const clean = () => expect(readdirSync(elsewhere)).toEqual(["bin"]);

test("G4-018: every value comes back unchanged from sh, bash and zsh; one with invisible characters gets no command", () => {
  for (const sh of SHELLS) {
    for (const v of BAD) expect([sh, v, paste(sh, `printf %s x${shellArg(v)}; printf '|%s' ${shellArg(v)}`).stdout]).toEqual([sh, v, `x${v}|${v}`]);
  }
  clean();
  for (const v of [...QUOTED, "a\nb", "a\u001b[2Kb", "a\u202eb", "\u200b", "a\u0007"]) expect([v, shellArg(v)]).toEqual([v, undefined]);
  // Beside a value with a ' the others must be plain too: in the raw JSON it turns their quotes around.
  expect(shellArg("O'x", ["a;touch ran;"])).toBeUndefined();
  expect(shellArg("O'x", ["a --outcome blocked"])).toBeUndefined();
  expect(shellArg("O'x", ["agent:acme.com/a", "/tmp/a b"])).toBeDefined();
  expect(shellArg("pricing/pro-plan.md")).toBe("pricing/pro-plan.md");
});

const doc = { actions: ["refund"], limits: [{ action: "refund", max_per_day: "200", currency: "USD" }] };
const cut = (root: string, requester?: string) => todaySpend(root, doc as never, { action: "refund", amount: "1", currency: "USD" }, requester).cut;
/** The tool name of the repair of the line with this index. */
const repairs = (i = 0) => `repair:${readReceipts(tmp)[i]!.receipt.id}`;
const odd = (root: string, o: Partial<Receipt> = {}) => writeReceipt(root, { kind: "act", agent: "agent:acme.com/a", action: "refund", decision: "allow", outcome: "ok", facts: [], started_at: `${today()}T00:00:01.000Z`, ...o } as never);

test("G4-018: the repair in the denial runs as printed, in another folder, and only as the call of the receipt", () => {
  const peer = "agent:peer.example/b";
  let n = 0;
  for (const [o, name] of [...BAD.map((agent) => [{ agent }, "brain"] as const), [{ on_behalf_of: peer }, "brain"] as const, [{ decision: "ask" as const, action: UNKNOWN_ACTION }, "brain"] as const, [{}, "a $(touch ran) b"] as const]) {
    const root = join(tmp, `${n++}`, name);
    mkdirSync(root, { recursive: true });
    const requester = "on_behalf_of" in o ? peer : undefined;
    odd(root, o);
    const why = cut(root, requester)!;
    const line = /stet act record .*$/.exec(why)![0].replace("<amount>", "30.00").replace("<currency>", "USD").replace("<action>", "refund");
    expect([why, /<[a-z]/.test(line)]).toEqual([why, false]);
    const r = paste(SHELLS[n % SHELLS.length]!, line);
    expect([line, r.stderr.replace(/^warning.*\n/, ""), r.status]).toEqual([line, "", 0]);
    const all = readReceipts(root).map((x) => x.receipt);
    expect(all.length).toBe(2);
    expect(all[1]).toMatchObject({ agent: all[0]!.agent, decision: all[0]!.decision, action: "refund", amount: "30.00", started_at: all[0]!.started_at });
    expect(all[1]!.on_behalf_of).toBe(requester);
    expect(cut(root, requester)).toBeUndefined();
    expect(todaySpend(root, doc as never, { action: "refund", amount: "1", currency: "USD" }, requester).spent).toBe("30.00");
  }
  clean();
}, 60_000);

test("G4-018: a receipt whose values nobody can paste gives its line and no command", () => {
  for (const agent of [...QUOTED, "a\nstet act resume", "a\u001b[2K", "a\u202e", "a".repeat(5000)]) {
    const root = mkdtempSync(join(tmp, "r"));
    odd(root, { agent });
    const why = cut(root)!;
    expect(why).toContain("line 1 of the log");
    expect(why).not.toContain("stet act record --");
    expect(why).not.toContain(agent);
  }
});

test("G4-018: a repair without the requester of the odd receipt does not free the requester's sum", () => {
  odd(tmp, { on_behalf_of: "agent:peer.example/b" });
  odd(tmp, { amount: "30.00", currency: "USD", tool: repairs() });
  expect(cut(tmp, "agent:peer.example/b")).toBeDefined();
  odd(tmp, { amount: "30.00", currency: "USD", tool: repairs(), on_behalf_of: "agent:peer.example/b" });
  expect(cut(tmp, "agent:peer.example/b")).toBeUndefined();
});

test("G4-019: one repair counts for one odd receipt", () => {
  odd(tmp);
  odd(tmp, { action: UNKNOWN_ACTION });
  odd(tmp);
  const repair = (o: Partial<Receipt> = {}) => odd(tmp, { amount: "10.00", currency: "USD", ...o });
  // An ordinary later call with the same start time is no repair.
  repair();
  for (const i of [0, 1, 2]) {
    expect(cut(tmp)).toBeDefined();
    repair({ tool: repairs(i) });
    repair({ tool: repairs(i) });
  }
  expect(cut(tmp)).toBeUndefined();
  expect(spentToday(tmp, "refund", "USD")).toBe("70.00");
  // G4-022: a call that was denied is no repair (a gateway in observe mode on the same folder writes such receipts).
  odd(tmp);
  repair({ tool: repairs(10), decision: "deny" });
  expect(cut(tmp)).toBeDefined();
  repair({ tool: repairs(10) });
  expect(cut(tmp)).toBeUndefined();
  // The repair must say what is missing.
  odd(tmp);
  odd(tmp, { tool: repairs(10) });
  expect(cut(tmp)).toBeDefined();
});

test("G4-018: a file name in the commands of check, renew and report never runs in the shell", () => {
  const names = BAD.filter((x) => !x.includes("/")).map((x) => `${x}.md`);
  const front = (extra: string) => `---\nstet:\n  status: checked\n  source: https://acme.example/a\n  checked_by: agent:a\n  checked_on: 2026-01-01\n  expires: 2030-01-01\n  risk: high\n${extra}---\nPrice: USD 49.\n`;
  for (const n of names) writeFileSync(join(tmp, n), front(""));
  writeFileSync(join(tmp, "a\nstet act resume.md"), front(""));
  const files = scan(tmp);
  const cfg = loadConfig(tmp);
  const lines = [
    ...check(files, { expiringDays: cfg.expiring_days }).filter((f) => f.code !== "BAD_NAME").map((f) => [f.file, f.fix ?? ""]),
    ...renewQueue(files, {}).map((t) => [t.file, t.next]),
    ...buildReport(tmp).needs_sign.map((x) => [x.file, x.command]),
  ] as [string, string][];
  let ran = 0;
  for (const [file, text] of lines) {
    const cmd = /stet (?:sign|attest) .*$/.exec(text)?.[0];
    if (file.includes("\n")) {
      expect([file, cmd]).toEqual([file, undefined]);
      continue;
    }
    if (!cmd) continue;
    ran++;
    for (const sh of SHELLS) {
      const shown = spawnSync(sh, ["-c", `stet() { printf '%s' "$2"; }; ${cmd.replaceAll(/<[^>]*>/g, "x").replaceAll(/confirmed\|changed\|refuted/g, "x")}`], { cwd: elsewhere, encoding: "utf8" });
      expect([sh, cmd, shown.stdout]).toEqual([sh, cmd, file.startsWith("-") ? `./${file}` : file]);
    }
  }
  expect(ran).toBeGreaterThan(3 * names.length - 1);
  clean();
}, 60_000);

test("no mandate can list the action unknown_action: it is the name of a call that nobody could read", () => {
  const m = (actions: string[]) => JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.com/a", actions });
  expect(() => parseMandate(m(["refund", UNKNOWN_ACTION]), "m.json")).toThrow(/unknown_action/);
  expect(parseMandate(m(["refund"]), "m.json").actions).toEqual(["refund"]);
});

test("G4-018, G4-021: the command of a refused quote, the notes of publish, the way out of the registry memory", async () => {
  let n = 0;
  const line = async (root: string, file: string, source: string, quote: string) => {
    const said = await agentFingerprint(root, file, source, quote).then(() => "", (e) => (e as Error).message);
    return [said, /stet attest .*--by.*$/.exec(said)?.[0]] as const;
  };
  const print = (cmd: string, name: string) => cmd.replace(name, "printf '%s\\n'").replace("person:<email>", "person:a@b.example").replace("<private.pem>", "k");
  const evil = [...BAD, "it's 5 EUR", "-$(touch ran)`touch ran`!", "https://a.example/$(touch ran)`touch ran`!!"];
  for (const sh of SHELLS) {
    for (const v of evil) {
      const root = join(tmp, `s${n++}`);
      writeDefaultConfig(root);
      const name = `${v.replaceAll("/", "_")}.md`;
      writeFileSync(join(root, name), "---\nstet:\n  status: unconfirmed\n  risk: low\n---\nx\n");
      // The agent names the file, the source and the quote.
      const [said, cmd] = await line(root, name, v, v);
      expect([v, cmd === undefined]).toEqual([v, shellArg(v, [name]) === undefined]);
      if (!cmd) expect(said).toContain("no command to paste");
      else {
        const words = [v.startsWith("-") ? `./${name}` : name, "--by", "person:a@b.example", "--result", "confirmed", "--evidence", "..."];
        const flags = v.startsWith("-") ? [`--source=${v}`, `--quote=${v}`] : ["--source", v, "--quote", v];
        expect([sh, cmd, paste(sh, print(cmd, "stet attest")).stdout.split("\n").slice(0, -1)]).toEqual([sh, cmd, [...words, ...flags]]);
      }
      const reg = join("/r", v);
      const again = /--registry.*$/.exec(forgetAdvice(reg).exact())![0];
      if (shellArg(reg) === undefined) expect(again).toContain("not safe to paste");
      else expect([sh, paste(sh, `printf '%s\\n' ${again}`).stdout]).toEqual([sh, `--registry\n${address(reg)}\n`]);
      const by = `person:${v}@b.example`;
      const next = checkedMeta({ path: name, frontmatter: { title: "T" }, body: "x", cert: { risk: "high", checked_by: by } } as never).note!.next;
      if (shellFile(name, [by]) === undefined) expect(next).toStartWith("Rename the file first");
      else expect([sh, paste(sh, print(next, "stet sign")).stdout.split("\n")[2]]).toEqual([sh, by]);
    }
  }
  // Values that are harmless alone, and the line copied out of raw JSON: a quote in one opens the others.
  const values = ["O'x", ";touch ran;", "';touch ran;'", "$(touch ran)", "a'b"];
  const root = join(tmp, "json");
  writeDefaultConfig(root);
  for (const file of values) for (const source of values) for (const quote of values) {
    const cmds = [(await line(root, file, source, quote))[1], checkedMeta({ path: file, frontmatter: { title: "T" }, body: "x", cert: { risk: "high", checked_by: `person:${source}@b` } } as never).note!.next, forgetAdvice(`/r/${file}`).exact()];
    const text = cmds.filter((c) => c?.includes("stet ")).map((c) => JSON.stringify(c!.slice(c!.indexOf("stet "))).slice(1, -1).replaceAll(/<[^>]*>/g, "x"));
    if (text.length) paste(SHELLS[n++ % SHELLS.length]!, text.join("\n"));
  }
  clean();
  for (const v of ["a\nstet pin", "a\u202eb", "x".repeat(1001)]) {
    const [e] = await line(tmp, "a.md", "/no/such", v);
    expect([v, e.includes("no command to paste"), e.includes("--quote")]).toEqual([v, true, false]);
    expect(checkedMeta({ path: `${v}.md`, frontmatter: { title: "T" }, body: "x", cert: { risk: "high" } } as never).note!.next).toStartWith("Rename the file first");
  }
}, 120_000);

test("G4-021: the command copied out of the raw JSON of act check, gateway or check runs nothing else", async () => {
  const m = join(tmp, "m.json");
  writeFileSync(m, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.com/a", ...doc }));
  const values = ["O'x", ...BAD, ...QUOTED];
  for (const [i, agent] of values.entries()) {
    // Two values of a stranger in one command: each looks harmless alone.
    for (const decision of ["allow", "';touch ran;'", ";touch ran;"]) {
      const root = join(tmp, `j'${i}${decision.length}`);
      mkdirSync(root);
      odd(root, { agent, decision: decision as never });
      const raw = JSON.stringify({ why: cut(root) });
      const line = /stet act record --.*(?="})/.exec(raw)?.[0].replace("<amount>", "3").replace("<currency>", "USD");
      if (line) for (const sh of SHELLS) paste(sh, line);
      expect([agent, decision, readdirSync(elsewhere)]).toEqual([agent, decision, ["bin"]]);
    }
  }
  // The same through the CLI once.
  const root = join(tmp, "cli");
  mkdirSync(root);
  odd(root, { agent: "';touch ran;'" });
  const out = spawnSync("bun", [CLI, "act", "check", "--action", "refund", "--amount", "1", "--currency", "USD", "--mandate", m, "--agent", "agent:acme.com/a", "--root", root], { encoding: "utf8", input: "", env: { ...process.env } });
  expect([out.status, out.stdout]).toEqual([3, expect.stringContaining("line 1 of the log")]);
  expect(out.stdout).not.toContain("touch ran");
}, 120_000);

test("G4-021: a file name with ' beside a signer that is not plain gets no command", () => {
  const front = (by: string) => `---\nstet:\n  status: checked\n  source: https://acme.example/a\n  checked_by: ${JSON.stringify(by)}\n  checked_on: 2026-01-01\n  expires: 2030-01-01\n  risk: high\n---\nPrice: USD 49.\n`;
  writeFileSync(join(tmp, "O'x.md"), front("person:;touch ran;"));
  writeFileSync(join(tmp, "R&D plan.md"), front("person:o'x@acme.example"));
  writeFileSync(join(tmp, "John's notes.md"), front("person:jo@acme.example"));
  const next = Object.fromEntries(scan(tmp).map((f) => [f.path, String(nextStep(f, "bad_signer"))]));
  expect(next["O'x.md"]).toBe(RENAME_FIRST);
  expect(next["R&D plan.md"]).toContain("stet sign 'R&D plan.md' --by person:<email> --key");
  expect(next["John's notes.md"]).toContain("stet sign 'John'\\''s notes.md' --by person:jo@acme.example --key");
});

test("I4-101: the attest command of a refused quote and of stet renew --json, copied out of the raw JSON", async () => {
  const evil = "it's; touch X; echo '";
  for (const [i, [file, source, quote]] of [["a.md", "https://acme.example/a", evil], [`${evil}.md`, "https://acme.example/a", "USD 5"], ["a.md", evil, "USD 5"], [`${evil}.md`, evil, evil], ["it's.md", ";touch X;", "it's"]].entries()) {
    const root = join(tmp, `i${i}`);
    writeDefaultConfig(root);
    writeFileSync(join(root, file!), `---\nstet:\n  status: checked\n  source: ${JSON.stringify(source)}\n  checked_by: "agent:t"\n  checked_on: 2020-01-01\n  expires: 2020-02-01\n  risk: low\n---\nPrice: USD 49.\n`);
    const said = await agentFingerprint(root, file!, source!, quote!).then(() => "", (e) => (e as Error).message);
    expect(said).not.toBe("");
    const renew = spawnSync("bun", [CLI, "renew", "--json", "--root", root], { encoding: "utf8", input: "", env: { ...process.env } });
    expect(renew.stdout).toContain("expired");
    for (const raw of [JSON.stringify({ error: said }), renew.stdout, said]) {
      for (const m of raw.matchAll(/stet (?:attest|sign|renew|check|get) [^\n]*/g)) for (const sh of SHELLS) paste(sh, m[0].replace(/",?$/, "").replaceAll(/<[^>]*>/g, "x"));
      expect([file, readdirSync(elsewhere)]).toEqual([file, ["bin"]]);
    }
  }
}, 120_000);

test("I4-102: each resume and stop command names the folder, and works from another one", () => {
  const cli = (...a: string[]) => spawnSync("bun", [CLI, "act", ...a, "--json"], { cwd: elsewhere, encoding: "utf8", input: "", env: { ...process.env, STET_STOP: "" } });
  const m = join(tmp, "m.json");
  writeFileSync(m, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.com/a", ...doc }));
  for (const name of ["plain", "with space", "$(touch ran)", "it's", 'a"b']) {
    const root = join(tmp, name);
    mkdirSync(root);
    expect(cli("stop", "--root", root).status).toBe(0);
    const why = JSON.parse(cli("check", "--action", "refund", "--amount", "1", "--currency", "USD", "--mandate", m, "--root", root).stdout).why as string;
    if (name === 'a"b') {
      expect(why).toContain("run stet act resume --root <the agent's folder>");
      continue;
    }
    const cmd = /run (stet act resume --root .*) to go on/.exec(why)![1]!;
    expect(existsSync(stopPath(root))).toBe(true);
    expect([name, paste("/bin/sh", cmd).status, existsSync(stopPath(root))]).toEqual([name, 0, false]);
    expect(JSON.parse(cli("resume", "--root", root).stdout)).toMatchObject({ was_stopped: false, file: stopPath(root) });
  }
  clean();
}, 120_000);
