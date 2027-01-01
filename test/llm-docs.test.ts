// llm/*.md is what another LLM reads to use Stet, with nothing else. So each command block runs here, in a new empty
// folder, with the exit code and the output that the file names. A block that cannot run here is named below.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { cpSync, mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { commandsMd, LINKING, LLM_URL, PERSON_ONLY, withLinks, withVersion } from "../scripts/make-llm-commands";
import { blocks, llmFiles, readLlm, REPO, runBlocks, wrong } from "./helpers/llm-docs";
import { at, world } from "./helpers/registry-world";

const FILES = ["certificate.md", "commands.md", "errors.md", "facts.md", "gateway.md", "hooks.md", "index.md", "keys.md", "page.md", "ready.md", "upgrade-0.24.md", "upgrade-0.25.md", "upgrade-0.26.md", "upgrade-0.27.md", "upgrade-0.28.md", "upgrade-0.29.md", "upgrade-0.30.md", "upgrade-0.31.md", "upgrade-0.32.md", "verify.md"];

/** Blocks that need the network, a registry or a certificate from Stet: file and first command. */
const NOT_RUN = [
  "certificate.md: stet agent verify .stet/agent/certificate.json",
  "facts.md: stet fetch example.com",
  "hooks.md: curl -fsSLO https://raw.githubusercontent.com/Vantar-AI/stet/main/examples/claude-agent-sdk/stet_hooks.py",
  "page.md: stet page open 'https://pages.example/s/<id>#<key>'",
  "upgrade-0.24.md: npm i -g @stetdev/stet@latest",
  "upgrade-0.25.md: npm i -g @stetdev/stet@latest",
  "upgrade-0.26.md: npm i -g @stetdev/stet@latest",
  "upgrade-0.27.md: npm i -g @stetdev/stet@latest",
  "upgrade-0.28.md: npm i -g @stetdev/stet@latest",
  "upgrade-0.29.md: npm i -g @stetdev/stet@latest",
  "upgrade-0.30.md: npm i -g @stetdev/stet@latest",
  "upgrade-0.31.md: npm i -g @stetdev/stet@latest",
  "upgrade-0.32.md: npm i -g @stetdev/stet@latest",
  "verify.md: stet act check --action refund --amount 20.00 --currency USD --mandate mandate.json --cert agent:example.com/support-bot",
];
/** Blocks for a person. The test plays the person, with keys of its own. */
const PERSON = [
  "certificate.md: stet person keygen --out ~/.stet-person",
  `errors.md: ID=$(node -p 'JSON.parse(require("fs").readFileSync("denied.json")).why.match(/repair:([\\w-]+)/)[1]')`,
  "facts.md: sed -i.bak 's/^stet:/stet:\\n  public: true/' hours.md && rm hours.md.bak",
  "facts.md: stet person keygen --out ~/.stet-person",
  "gateway.md: stet act approve --agent agent:example.com/support-bot --action refund --amount 40.00 --currency USD --args-sha256 37fe9c75a2f35d4e9595d8362db96edd7424b17c0901681a40dd3b0f89f70786 --by person:owner@example.com --key ~/.stet-person/person.pem --mandate mandate.json --out .stet/approvals/inbox/a3.json",
  "gateway.md: stet act resume",
  "gateway.md: stet person add person:owner@example.com --pub ~/.stet-person/person.pub.pem",
  "gateway.md: stet person keygen --out ~/.stet-person",
  "hooks.md: stet act check --action refund --amount 40.00 --currency USD --agent agent:example.com/support-bot --reserve --approved-by person:owner@example.com > check.json",
  "keys.md: stet person keygen --out ~/.stet-person",
  "page.md: stet page publish --to https://pages.example",
  "ready.md: stet answers sign answers.json --by person:jane@example.com --key ~/.stet-jane/person.pem --out signed-answers.json",
  "ready.md: stet person keygen --out ~/.stet-jane",
];

let tmp: string;
beforeAll(() => void (tmp = mkdtempSync(join(tmpdir(), "stet-llm-"))));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));
const all = () => FILES.filter((f) => f !== "commands.md").flatMap((f) => blocks(f));

describe("the command blocks", () => {
  for (const f of ["certificate.md", "facts.md", "gateway.md", "hooks.md", "errors.md", "keys.md", "page.md", "ready.md", "upgrade-0.24.md", "upgrade-0.25.md", "upgrade-0.26.md", "upgrade-0.27.md", "upgrade-0.28.md", "upgrade-0.29.md", "upgrade-0.30.md", "upgrade-0.31.md", "upgrade-0.32.md"]) {
    test(`${f}: each block gives what the file says`, async () => {
      expect(wrong(await runBlocks(join(tmp, f), blocks(f)))).toEqual([]);
    }, 120_000);
  }

  test("verify.md: the same, with a registry of the test", async () => {
    const dir = join(tmp, "verify.md");
    const state = { STET_STATE_DIR: join(dir, "state") };
    const cli = (...args: string[]) => {
      const r = Bun.spawnSync([process.execPath, join(REPO, "src/cli.ts"), ...args], { env: { ...process.env, ...state } });
      if (r.exitCode) throw new Error(`${args.join(" ")}: ${r.stdout}${r.stderr}`);
    };
    const w = world(dir);
    const acme = w.op("acme", ["answer_questions", "refund"], { limits: [{ action: "refund", max_per_action: "50.00", max_per_day: "100.00", currency: "USD" }] });
    const record = (...x: string[]) => cli("act", "record", "--root", acme.root, "--agent", acme.id, "--decision", "allow", "--outcome", "ok", "--mandate", acme.mandate, ...x);
    record("--action", "answer_questions");
    w.issue(acme, w.iss, at(-0.001));
    w.revoke(w.issue(w.op("old")).serial, at(-1), "mandate_breach");
    w.refresh();
    w.build();
    record("--action", "refund", "--amount", "20.00", "--currency", "USD");
    const [work, log] = [join(dir, "work"), join(acme.root, ".stet/receipts")];
    mkdirSync(work);
    const days = readdirSync(log).filter((f) => f.endsWith(".jsonl")).sort();
    const lines = days.map((f) => readFileSync(join(log, f), "utf8")).join("");
    writeFileSync(join(work, "receipts.jsonl"), lines);
    cpSync(join(acme.root, ".stet/keys/public.pem"), join(work, "acme.pub.pem"));
    cli("receipts", "prove", JSON.parse(lines.split("\n")[1]!).id, "--root", acme.root, "--out", join(work, "proof.json"));
    writeFileSync(join(dir, "root.pem"), w.root.pem);
    expect(wrong(await runBlocks(dir, blocks("verify.md"), { STET_TEST: "1", STET_REGISTRY: w.reg, STET_TRUST_ROOTS: join(dir, "root.pem") }))).toEqual([]);
  }, 120_000);

  test("a block that does not run, or that is for a person, is named here", () => {
    const named = (mark: string) => all().filter((b) => b.mark === mark).map((b) => `${b.file}: ${b.commands[0]!.text}`).sort();
    expect(named("NOT RUN IN THE TEST")).toEqual(NOT_RUN);
    expect(named("PERSON ONLY")).toEqual(PERSON);
  });

  test("each stet command has its exit code, and a command for a person stands only in a block for a person", () => {
    const person = PERSON_ONLY.map(([c]) => c);
    const odd: string[] = [];
    for (const b of all()) {
      for (const c of b.commands) {
        if (/^(\(.*\| )?stet /.test(c.text) && c.exit === undefined && b.mark !== "NOT RUN IN THE TEST") odd.push(`${b.file}:${b.line}: no "# exit N": ${c.text}`);
        const p = person.find((x) => c.text.startsWith(x)) ?? (/--approved-by|\bperson keygen\b/.test(c.text) ? "a name or a key of a person" : undefined);
        if (p && b.mark !== "PERSON ONLY") odd.push(`${b.file}:${b.line}: ${p}`);
      }
    }
    expect(odd).toEqual([]);
  });
});

describe("the files", () => {
  test("they are all there, in the package, and the index links each one", () => {
    expect(llmFiles()).toEqual(FILES);
    expect(JSON.parse(readFileSync(join(REPO, "package.json"), "utf8")).files).toContain("llm");
    const links = [...readLlm("index.md").matchAll(/^- \[[^\]]+\]\((https:[^)]*\/)([^)/]+)\): /gm)].map((m) => (m[1] === LLM_URL ? m[2]! : m[0]));
    expect(links.sort()).toEqual(FILES.filter((f) => f !== "index.md"));
  });

  test("commands.md is the help of this version, and the index names it (bun scripts/make-llm-commands.ts)", async () => {
    expect(readLlm("commands.md")).toBe(await commandsMd());
    const { version } = JSON.parse(readFileSync(join(REPO, "package.json"), "utf8"));
    expect(readLlm("index.md")).toBe(withVersion(readLlm("index.md"), version));
    expect(readLlm("index.md")).toContain(`\nVersion: ${version}\n`);
  });

  test("no page but the one for the upgrade says since which version; the index says it once for all", () => {
    for (const f of FILES.filter((x) => !x.startsWith("upgrade-") && x !== "index.md")) expect([f, readLlm(f).split("\n").filter((l) => /\b0\.\d\d\b/.test(l) && !/verifiers (before )?0/.test(l))]).toEqual([f, []]);
    expect(readLlm("index.md")).toContain("These pages describe the version in the line above.");
  });

  test("the address of the pages stands in one place, LLM_URL in scripts/make-llm-commands.ts", () => {
    const all = [...FILES.map((f) => `llm/${f}`), "START.md", "AGENTS.md", "README.md", "skills/stet/SKILL.md", "server.json"];
    expect(all.filter((f) => readFileSync(join(REPO, f), "utf8").includes("/stet/llm/")).sort()).toEqual([...LINKING].sort());
    for (const f of LINKING) expect(readFileSync(join(REPO, f), "utf8")).toBe(withLinks(readFileSync(join(REPO, f), "utf8")));
    expect(withLinks("https://old.example/a/llm/facts.md")).toBe(`${LLM_URL}facts.md`);
  });

  test("the index has each command that only a person may run", () => {
    const index = readLlm("index.md");
    for (const [c] of PERSON_ONLY) expect(index).toContain(`| \`${c}\` | `);
  });

  test("facts.md names each MCP tool", () => {
    const tools = [...readFileSync(join(REPO, "src/mcp.ts"), "utf8").matchAll(/"(stet_[a-z_]+)"/g)].map((m) => m[1]!);
    const line = readLlm("facts.md").split("\n").find((l) => l.startsWith("Tools: "))!;
    expect([...line.matchAll(/`(stet_[a-z_]+)`/g)].map((m) => m[1]!).sort()).toEqual([...new Set(tools)].sort());
  });

  test("each says first what it is for; JSON blocks are JSON; plain words", () => {
    for (const f of FILES) {
      const text = readLlm(f);
      if (f !== "index.md") expect(text.split("\n")[2]).toStartWith("What it is for: ");
      for (const m of text.matchAll(/^```json\n([\s\S]*?)^```$/gm)) expect(() => JSON.parse(m[1]!)).not.toThrow();
      expect(text).not.toMatch(/[—–]/); // no dashes that join sentences
      expect(text).not.toMatch(/\b[FGIWXV]\d?-\d{2,3}\b|\breview [A-Z]/); // no numbers of internal reviews
      expect(text).not.toMatch(/€\s?\d|\$\d{2,}|\b\d+ (?:EUR|euros?|dollars?) (?:per|a) (?:month|year)/i); // no prices
    }
  });

  test("START.md, AGENTS.md, the skill, README.md and server.json say the same as llm/", () => {
    const page = (f: string) => readFileSync(join(REPO, f), "utf8");
    for (const f of ["START.md", "AGENTS.md", "README.md", "skills/stet/SKILL.md"]) expect([f, /llm\/index\.md/.test(page(f))]).toEqual([f, true]);
    for (const f of ["AGENTS.md", "skills/stet/SKILL.md", "START.md"]) {
      const missing = ["stet sign", "stet person add", "stet pin", "stet mandate sign", "stet act approve", "stet act resume", "stet receipts accept-head", "stet agent forget-registry"].filter((c) => !page(f).includes(`\`${c}`));
      expect([f, missing]).toEqual([f, []]);
    }
    const tools = (t: string) => [...t.split("\n").find((l) => l.startsWith("Tools: "))!.matchAll(/`(stet_[a-z_]+)`/g)].map((m) => m[1]!).sort();
    expect(tools(page("START.md"))).toEqual(tools(readLlm("facts.md")));
    // A command that is in one of these pages is a command of this version.
    const help = readLlm("commands.md");
    const unknown = ["START.md", "skills/stet/SKILL.md", ...FILES.map((f) => `llm/${f}`)].flatMap((f) =>
      [...page(f).matchAll(/\bstet (agent|act|receipts|mandate|person|deal|evidence|behave|issuer) ([a-z][a-z-]+)/g)].filter((m) => !new RegExp(`^ +${m[1]} (?:\\[)?(?:[a-z|]+\\|)?${m[2]}\\b`, "m").test(help)).map((m) => `${f}: ${m[0]}`));
    expect(unknown).toEqual([]);
    expect(JSON.parse(page("server.json")).description.length).toBeLessThanOrEqual(100); // the MCP registry refuses more
  });

  test("a file in llm/ that another one names is there", () => {
    for (const f of FILES) for (const m of readLlm(f).matchAll(/`([a-z0-9.-]+\.md)`/g)) if (isOurs(m[1]!)) expect([f, FILES.includes(m[1]!)]).toEqual([f, true]);
  });
});
/** hours.md is an example fact, not a file of this folder. */
const isOurs = (name: string) => !["hours.md", "system.md"].includes(name);
