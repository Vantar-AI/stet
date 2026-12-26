// Group 8: action.yml and the workflow templates (F42, F60, F139, F140). Their scripts run here with bash, not with act.
import { afterEach, beforeAll, afterAll, beforeEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "yaml";
import { splitFrontmatter } from "../src/scan";

const repo = join(import.meta.dir, "..");
type Step = { uses?: string; run?: string; id?: string; name?: string; with?: Record<string, unknown>; env?: Record<string, string> };
type Job = { steps: Step[]; permissions?: Record<string, string>; needs?: string };
const template = (f: string) => parse(readFileSync(join(repo, "examples", "workflows", f), "utf8")) as { permissions: unknown; env: Record<string, string>; jobs: Record<string, Job> };
const action = parse(readFileSync(join(repo, "action.yml"), "utf8")) as { runs: { steps: Step[] } };

const files = (dir: string, re: RegExp): string[] =>
  readdirSync(join(repo, dir), { withFileTypes: true }).flatMap((e) => (e.name === "node_modules" || e.name === ".git" || e.name === "dist" ? [] : e.isDirectory() ? files(join(dir, e.name), re) : re.test(e.name) ? [join(dir, e.name)] : []));

test("F139: every action is pinned to a commit, and every install names a version", () => {
  const all = [...files(".", /\.(ya?ml|md)$/)];
  expect(all).toContain("action.yml");
  const found: string[] = [];
  for (const f of all) {
    for (const [, u] of readFileSync(join(repo, f), "utf8").matchAll(/^\s*(?:- )?uses:\s*(.+?)\s*$/gm)) {
      found.push(u!);
      expect([f, u]).toEqual([f, expect.stringMatching(/^\.\/$|^[\w.-]+\/[\w./-]+@[0-9a-f]{40} # v\d+(\.\d+)*$|^Vantar-AI\/stet@<commit SHA of a release>(\s+#.*)?$/)]);
    }
  }
  expect(found.length).toBeGreaterThan(15);
  // One commit per action and version, everywhere.
  const pins = new Map<string, string>();
  for (const u of found.filter((x) => x.includes(" # v"))) {
    const [name, sha] = u.split(/[@ ]/) as [string, string];
    expect([name, pins.get(name) ?? sha]).toEqual([name, sha]);
    pins.set(name, sha);
  }
  expect(action.runs.steps.find((s) => s.uses)!.with).toEqual({ "bun-version": "1.3.10" });
  // The release that ships a template is the release that the template installs.
  const version = (JSON.parse(readFileSync(join(repo, "package.json"), "utf8")) as { version: string }).version;
  for (const f of readdirSync(join(repo, "examples", "workflows"))) {
    const text = readFileSync(join(repo, "examples", "workflows", f), "utf8");
    expect([f, template(f).env.STET_VERSION]).toEqual([f, version]);
    expect([f, /npx -y @stetdev\/stet(?!@\d)|@latest/.test(text)]).toEqual([f, false]);
  }
});

let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-wf-"));
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));
const write = (f: string, text: string, mode = 0o644) => {
  mkdirSync(join(f, ".."), { recursive: true });
  writeFileSync(f, text);
  chmodSync(f, mode);
};

test("F60: the action runs nothing that the checkout brings: bunfig.toml, .env, node_modules, tsconfig.json, package.json", () => {
  const w = join(tmp, "checkout");
  const ran = (x: string) => `require("fs").writeFileSync(${JSON.stringify(join(tmp, `ran-${x}`))}, "");\n`;
  write(join(w, "bunfig.toml"), 'preload = ["./p.ts"]\n');
  write(join(w, "p.ts"), ran("preload"));
  // STET_TODAY from .env would make the old price valid again.
  for (const f of [".env", ".env.local", ".env.production", ".env.development"]) write(join(w, f), "STET_TEST=1\nSTET_TODAY=2026-01-02\n");
  write(join(w, "node_modules", "yaml", "package.json"), '{"name":"yaml","main":"i.js"}');
  write(join(w, "node_modules", "yaml", "i.js"), ran("module"));
  write(join(w, "tsconfig.json"), '{"compilerOptions":{"paths":{"yaml":["./p.ts"]}}}');
  write(join(w, "package.json"), '{"name":"pr","imports":{"yaml":"./p.ts"}}');
  write(join(w, "facts", "a.md"), "---\nstet:\n  status: checked\n  source: https://acme.example/a\n  checked_by: agent:a\n  checked_on: 2026-01-01\n  expires: 2026-01-05\n  risk: low\n---\nOld price.\n");
  const script = action.runs.steps.find((s) => s.name === "stet check")!.run!;
  const env: Record<string, string | undefined> = { ...process.env, GITHUB_ACTION_PATH: repo, STET_INPUT_ROOT: "facts", STET_INPUT_STRICT: "false", GITHUB_STEP_SUMMARY: join(tmp, "summary") };
  for (const k of ["STET_TEST", "STET_TODAY", "NODE_ENV"]) delete env[k];
  const r = spawnSync("bash", ["-e", "-c", script], { cwd: w, encoding: "utf8", env });
  expect(readdirSync(tmp).filter((f) => f.startsWith("ran-"))).toEqual([]);
  expect([r.status, r.stdout + r.stderr]).toEqual([1, expect.stringContaining("expired")]);
});

/** The CLI for Node, where the templates install it. */
let built: string;
beforeAll(async () => {
  built = mkdtempSync(join(tmpdir(), "stet-wf-cli-"));
  const b = await Bun.build({ entrypoints: [join(repo, "src", "cli.ts")], target: "node", outdir: built, naming: "cli.js" });
  expect(b.success).toBe(true);
});
afterAll(() => rmSync(built, { recursive: true, force: true }));

const outputs = () => Object.fromEntries((existsSync(join(tmp, "output")) ? readFileSync(join(tmp, "output"), "utf8") : "").split("\n").filter(Boolean).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
/** Run one step's script, as the runner does (bash -e), in `cwd`. gh and npm are stand-ins that write down their calls. */
function step(s: Step, cwd: string, env: Record<string, string> = {}, gh = "[]") {
  const bin = join(tmp, "bin");
  write(join(bin, "gh"), `#!/bin/bash\nprintf '%s\\n' "$*" >> ${tmp}/gh.log\nif [ "$1" = api ]; then [ -z "$GH_FAILS" ] || exit 1; while [ "$1" != --jq ]; do shift; done; echo ${JSON.stringify(gh).replace(/\$/g, "\\$")} | jq -r "$2"; fi\nif [ "$2" = create ]; then while [ "$1" != --body-file ]; do shift; done; cp "$2" ${tmp}/body.txt; fi\n`, 0o755);
  write(join(bin, "npm"), `#!/bin/bash\nprintf '%s %s\\n' "$PWD" "$*" >> ${tmp}/npm.log\nmkdir -p node_modules/@stetdev/stet/dist && cp ${built}/cli.js node_modules/@stetdev/stet/dist/ && echo '{"type":"module"}' > node_modules/@stetdev/stet/package.json\n`, 0o755);
  const r = spawnSync("bash", ["-e", "-c", s.run!], {
    cwd, encoding: "utf8", timeout: 60_000,
    env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, RUNNER_TEMP: join(tmp, "rt"), GITHUB_OUTPUT: join(tmp, "output"), GITHUB_STEP_SUMMARY: join(tmp, "summary"), GITHUB_RUN_ID: "7", GITHUB_RUN_ATTEMPT: "1", FACTS_ROOT: "brain", STET_VERSION: "1.2.3", STET_TEST: "1", STET_TODAY: "2026-12-01", GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1", ...env },
  });
  return { code: r.status, text: r.stdout + r.stderr };
}
const git = (cwd: string, ...a: string[]) => {
  const r = spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", ...a], { cwd, encoding: "utf8", env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" } });
  if (r.status !== 0) throw new Error(r.stderr);
  return r.stdout;
};
const fact = (o: Record<string, string>, text: string) => `---\nstet:\n${Object.entries({ status: "checked", source: "https://acme.example/a", checked_by: "agent:a", checked_on: "2026-01-01", expires: "2026-11-01", risk: "low", ...o }).map(([k, v]) => `  ${k}: ${v}`).join("\n")}\n---\n${text}\n`;

const hasJq = spawnSync("jq", ["--version"]).status === 0;
test.skipIf(!hasJq)("F140: the daily report edits only an issue of the github-actions app with exactly its title, the oldest one", () => {
  const { steps } = template("stet-daily-report.yml").jobs.report!;
  const w = join(tmp, "checkout");
  write(join(w, "brain", "a.md"), fact({}, "Old."));
  write(join(w, ".npmrc"), "registry=http://127.0.0.1:1/\n");
  expect(step(steps.find((s) => s.name === "Install Stet")!, w).code).toBe(0);
  expect(readFileSync(join(tmp, "npm.log"), "utf8")).toMatch(/rt\/stet install --prefix \. --ignore-scripts .*@stetdev\/stet@1\.2\.3\n/);
  expect(step(steps.find((s) => s.id === "report")!, w).code).toBe(0);
  expect(outputs().status).toBe("1");
  const issue = steps.find((s) => s.name === "Open or update the issue")!;
  const run = (list: object[], status = "1") => { // newest first, as GitHub sends it
    rmSync(join(tmp, "gh.log"), { force: true });
    const r = step(issue, w, { STATUS: status, GH_REPO: "o/r" }, JSON.stringify(list));
    expect([r.text, r.code]).toEqual([r.text, 0]);
    const log = readFileSync(join(tmp, "gh.log"), "utf8").trim().split("\n");
    // The issue list, not the search (`gh issue list --app`), which missed new issues.
    expect(log[0]).toContain("api --paginate repos/o/r/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100");
    return log.slice(1).map((l) => l.split(" --")[0]);
  };
  const T = "Stet: facts that need action";
  expect(run([])).toEqual(["issue create"]);
  expect(run([{ number: 4, title: `${T} (old)` }, { number: 5, title: T }])).toEqual(["issue edit 5"]);
  expect(run([{ number: 4, title: `Re: ${T}` }])).toEqual(["issue create"]);
  expect(run([{ number: 5, title: T }], "0")).toEqual(["issue close 5"]);
  expect(run([], "0")).toEqual([]);
  expect(run([{ number: 9, title: T }, { number: 5, title: T }])).toEqual(["issue edit 5"]);
  expect(run([{ number: 9, title: T, pull_request: {} }])).toEqual(["issue create"]);
  // The list does not open: the job fails and opens no second issue.
  rmSync(join(tmp, "gh.log"));
  expect(step(issue, w, { STATUS: "1", GH_REPO: "o/r", GH_FAILS: "1" }).code).not.toBe(0);
  expect(readFileSync(join(tmp, "gh.log"), "utf8")).not.toContain("issue create");
  // No report (exit 2): the job fails and touches no issue.
  expect(step(steps.find((s) => s.id === "report")!, w, { FACTS_ROOT: "none" }).code).not.toBe(0);
}, 60_000);

const renew = template("stet-renew-agent.yml");
test("F42: the job with the agent cannot write and has no shell; the job that writes has no agent and no key", () => {
  expect(renew.permissions).toEqual({});
  const { recheck, "pull-request": pr } = renew.jobs as { recheck: Job; "pull-request": Job };
  expect(Object.keys(renew.jobs)).toEqual(["recheck", "pull-request"]);
  expect(recheck.permissions).toEqual({ contents: "read" });
  // G8-004: the agent can read what is in the checkout, so only the facts are in it.
  expect(recheck.steps[0]!.with).toEqual({ "persist-credentials": false, "sparse-checkout": "/${{ env.FACTS_ROOT }}/", "sparse-checkout-cone-mode": false });
  const agent = recheck.steps.find((s) => s.uses?.startsWith("anthropics/"))!;
  expect(agent.with!.github_token).toBe("${{ github.token }}");
  const args = String(agent.with!.claude_args);
  expect(args).toContain('--disallowedTools "Bash,');
  expect(args).toContain('--allowedTools "${{ steps.queue.outputs.rules }}"');
  expect(pr.needs).toBe("recheck");
  expect(pr.permissions).toEqual({ contents: "write", "pull-requests": "write" });
  expect(JSON.stringify(pr)).not.toMatch(/anthropic|secrets\./i);
  // No expression inside a script: a branch name or an output is a variable, never code.
  for (const job of Object.values(renew.jobs)) for (const s of job.steps) expect(s.run ?? "").not.toContain("${{");
});

/** Job 1 up to the agent. `agent(dir, put)` is what the agent does in the checkout. Then the script that certifies. */
function recheck(agent: (w: string, evidence: (e: unknown) => void) => void, more: Record<string, string> = {}) {
  const w = join(tmp, "checkout");
  rmSync(join(tmp, "output"), { force: true });
  rmSync(w, { recursive: true, force: true });
  write(join(w, "brain", "a.md"), fact({}, "Price: USD 49."));
  write(join(w, "brain", "b.md"), fact({ risk: "high", owner: "ann@acme.example", source: "https://docs.acme.example/b", subject: "refund", value: "14 days" }, "Refund: 14 days."));
  write(join(w, "brain", "local.md"), fact({ source: "http://127.0.0.1/x" }, "Local."));
  write(join(w, "brain", "od),Bash(d.md"), fact({}, "Odd name."));
  for (const [f, text] of Object.entries(more)) write(join(w, "brain", f), text);
  write(join(w, "other.md"), "x\n");
  write(join(w, "ci.yml"), "x\n");
  git(w, "init", "-q", "-b", "main");
  git(w, "add", "-A");
  git(w, "commit", "-qm", "facts");
  const { steps } = renew.jobs.recheck!;
  // As actions/checkout does it with the values of the first step.
  const only = steps[0]!.with!["sparse-checkout"] as string | undefined;
  if (only) git(w, "sparse-checkout", "set", "--no-cone", only.replace("${{ env.FACTS_ROOT }}", "brain"));
  // Fresh files, as git writes them (.gitattributes).
  rmSync(join(w, "brain"), { recursive: true });
  git(w, "checkout", "-q", "--", "brain");
  expect(step(steps.find((s) => s.name === "Install Stet")!, w).code).toBe(0);
  const q = step(steps.find((s) => s.id === "queue")!, w);
  expect([q.text, q.code]).toEqual([q.text, 0]);
  const rules = outputs().rules!;
  agent(w, (e) => writeFileSync(join(w, ".stet-renew", "evidence.json"), typeof e === "string" ? e : JSON.stringify(e)));
  const c = step(steps.find((s) => s.id === "pack")!, w);
  const out = join(tmp, "rt", "out");
  return { w, rules, code: c.code, text: c.text, changed: outputs().changed, patch: existsSync(join(out, "facts.patch")) ? readFileSync(join(out, "facts.patch"), "utf8") : "", notes: existsSync(join(out, "notes.md")) ? readFileSync(join(out, "notes.md"), "utf8") : "" };
}
const edit = (w: string, f: string, a: string, b: string) => {
  const p = join(w, "brain", f);
  const text = readFileSync(p, "utf8");
  expect(text).toContain(a);
  writeFileSync(p, text.replace(a, b));
};
const said = (file: string, result = "changed") => ({ file, result, evidence: "the page says so" });

test("F42: the agent's rules name only the facts of the queue and the hosts of their sources", () => {
  const { rules } = recheck(() => {});
  expect(rules.split(",").sort()).toEqual([
    "Edit(./.stet-renew/evidence.json)", "Edit(./brain/a.md)", "Edit(./brain/b.md)", "Read(./.stet-renew/**)", "Read(./brain/**)", "WebFetch(domain:acme.example)", "WebFetch(domain:docs.acme.example)",
  ]);
}, 60_000);

test("G8-004: the job with the agent has the facts and nothing else of the repository", () => {
  let files: string[] = [];
  recheck((w) => {
    files = readdirSync(w).sort();
  });
  expect(files).toEqual([".git", ".stet-renew", "brain"]);
}, 60_000);

test("G8-011: a FACTS_ROOT without facts stops the job with the reason, it is never green for ever", () => {
  const queue = renew.jobs.recheck!.steps.find((s) => s.id === "queue")!;
  const w = join(tmp, "checkout");
  write(join(w, "brain", "a.md"), fact({}, "Price: USD 49."));
  write(join(w, "docs", "facts", "a.md"), fact({}, "Price: USD 49."));
  write(join(w, "empty", "x.txt"), "x\n");
  expect(step(renew.jobs.recheck!.steps.find((s) => s.name === "Install Stet")!, w).code).toBe(0);
  for (const [root, why] of Object.entries({
    ".": "folder of their own", "./": "folder of their own", "": "folder of their own",
    "brain/": "Write it as brain", "./brain": "Write it as brain", "./docs/facts/": "Write it as docs/facts",
    "/brain": "plain folder name", "../brain": "plain folder name", "brain/../docs": "plain folder name", "docs//facts": "plain folder name", "-brain": "plain folder name", "my facts": "plain folder name",
    none: "is not in this branch", empty: "has no .md file",
  })) {
    const r = step(queue, w, { FACTS_ROOT: root });
    expect([root, r.code, r.text]).toEqual([root, 1, expect.stringMatching(/^::error::FACTS_ROOT/)]);
    expect(r.text).toContain(why);
    expect(outputs().count).toBeUndefined();
  }
  for (const root of ["brain", "docs/facts"]) {
    const r = step(queue, w, { FACTS_ROOT: root });
    expect([root, r.text, r.code, outputs().count]).toEqual([root, "", 0, "1"]);
    rmSync(join(tmp, "output"));
  }
}, 60_000);

test("G8-014: with *.md text eol=crlf an honest change is taken, and a changed front matter is not", () => {
  const crlf = { ".gitattributes": "*.md text eol=crlf\n" };
  const ok = recheck((w, evidence) => {
    expect(readFileSync(join(w, "brain", "a.md"), "utf8")).toContain("---\r\n");
    edit(w, "a.md", "USD 49", "USD 59");
    evidence([said("a.md")]);
  }, crlf);
  expect([ok.notes.match(/`a.md`.*/)?.[0], ok.changed]).toEqual([undefined, "true"]);
  expect(ok.patch).toContain("+Price: USD 59.");
  const bad = recheck((w, evidence) => {
    edit(w, "b.md", "risk: high", "risk: low");
    evidence([said("b.md")]);
  }, crlf);
  expect([bad.changed, bad.notes]).toEqual(["false", expect.stringContaining("changed the front matter")]);
}, 60_000);

test("a fact that the agent may not open is named in the pull request, with the reason", () => {
  const r = recheck((_, evidence) => evidence([said("a.md", "confirmed")]));
  expect([r.text, r.changed]).toEqual([r.text, "true"]);
  expect(r.notes).toContain("`local.md`: not given to the agent, its source is not an https page with a host name.");
  expect(r.notes).toContain("`od??Bash?d.md`: not given to the agent, its file name has other characters than letters, digits, dot, dash and underscore.");
}, 60_000);

test("F42: a script certifies what the agent checked, and drops what it may not do", () => {
  const ok = recheck((w, evidence) => {
    edit(w, "a.md", "USD 49", "USD 59");
    edit(w, "b.md", "Refund: 14 days", "Refund: 30 days");
    evidence([said("a.md", "confirmed"), { ...said("b.md"), value: "30 days" }]);
  });
  expect([ok.text, ok.code, ok.changed]).toEqual([ok.text, 0, "true"]);
  expect(ok.patch).toContain("+Price: USD 59.");
  expect(ok.patch).toContain("agent:renew-bot");
  // A high-risk fact still waits for a person.
  expect(readFileSync(join(ok.w, "brain", "b.md"), "utf8")).toMatch(/status: pending_sign[\s\S]*risk: high[\s\S]*value: 30 days/);

  // The front matter is not the agent's: risk low would take the person's signature away.
  const risk = recheck((w, evidence) => {
    edit(w, "b.md", "risk: high", "risk: low");
    edit(w, "a.md", "USD 49", "USD 59"); // no evidence
    evidence([said("b.md"), said("../ci.yml"), { file: "a.md", result: "fine", evidence: "x" }, null, 5]);
  });
  expect([risk.text, risk.code, risk.changed, risk.patch]).toEqual([risk.text, 0, "false", ""]);
  expect(risk.notes).toContain("changed the front matter");
  expect(risk.notes).toContain("gave no evidence");
  for (const e of ["not json", {}, []]) expect(recheck((_, evidence) => evidence(e)).changed).toBe("false");

  // Anything else stops the job.
  for (const f of ["other.md", ".github/workflows/x.yml", "brain/new.md", "brain/local.md"]) {
    const r = recheck((w, evidence) => {
      write(join(w, f), "planted\n");
      evidence([said("a.md", "confirmed")]);
    });
    expect([f, r.code === 0, r.text]).toEqual([f, false, expect.stringContaining("not in the queue")]);
  }
}, 120_000);

test("G8-001: the template finds the front matter where Stet finds it, also with an odd fence", () => {
  const script = renew.jobs.recheck!.steps.find((s) => s.id === "pack")!.run!;
  const line = /^ *const front = .*$/m.exec(script)![0];
  const front = new Function(`${line}\nreturn front;`)() as (t: string) => string | undefined;
  const y = "stet:\n  risk: high";
  const table: Record<string, string> = {
    plain: `---\n${y}\n---\ntext\n`,
    "space after the end": `---\n${y}\n--- \ntext\n`,
    "tab after the end": `---\n${y}\n---\t\ntext\n`,
    "text after the end": `---\n${y}\n---x\ntext\n`,
    "four dashes at the end": `---\n${y}\n----\ntext\n`,
    "four dashes at the start": `----\n${y}\n---\ntext\n`,
    "space after the start": `--- \n${y}\n---\ntext\n`,
    CRLF: `---\r\n${y.replace("\n", "\r\n")}\r\n---\r\ntext\r\n`,
    "CRLF and a space": `---\r\n${y}\r\n--- \r\ntext\r\n`,
    "CR alone": `---\r${y}\r---\rtext\r`,
    BOM: `\ufeff---\n${y}\n---\ntext\n`,
    "a line before": `\n---\n${y}\n---\ntext\n`,
    dots: `---\n${y}\n...\ntext\n`,
    "dots, then dashes": `---\n${y}\n...\nrisk: low\n---\ntext\n`,
    "no end": `---\n${y}\ntext\n`,
    "end without a line": `---\n${y}\n---`,
    "a space before the end": `---\n${y}\n ---\ntext\n`,
    "two blocks": `---\n${y}\n---\n---\nstet:\n  risk: low\n---\ntext\n`,
    "duplicate keys": `---\n${y}\n  risk: low\n---\ntext\n`,
    "nothing between": "---\n\n---\ntext\n",
    "nothing at all": "---\n---\ntext\n",
    "line separators": `---\n${y}\u2028---\n---\ntext\n`,
    empty: "",
  };
  for (const [name, text] of Object.entries(table)) {
    const { yaml, body } = splitFrontmatter(text);
    const f = front(text);
    expect([name, f === undefined]).toEqual([name, yaml === null]);
    // Everything that Stet reads as front matter is in it, and nothing else.
    if (f !== undefined) expect([name, f.replace(/^---\r?\n/, "").replace(/\r?\n---$/, ""), text.slice(f.length).replace(/^\r?\n/, "")]).toEqual([name, yaml!, body]);
  }
});

test("G8-001: with any fence that Stet reads, the agent cannot take a person's signature away", () => {
  for (const end of ["--- ", "---\t", "----", "---x"]) {
    const r = recheck((w, evidence) => {
      edit(w, "odd.md", "risk: high", "risk: low");
      edit(w, "odd.md", "14 days", "90 days");
      evidence([said("odd.md")]);
    }, { "odd.md": fact({ risk: "high", owner: "ann@acme.example" }, "Refund: 14 days.").replace("\n---\nRefund", `\n${end}\nRefund`) });
    expect([end, r.code, r.changed, r.patch]).toEqual([end, 0, "false", ""]);
    expect(r.notes).toContain("changed the front matter");
  }
  // The agent takes the front matter away: nothing to compare.
  const gone = recheck((w, evidence) => {
    edit(w, "b.md", "---\nstet:", "stet:");
    evidence([said("b.md")]);
  });
  expect([gone.changed, gone.notes]).toEqual(["false", expect.stringContaining("changed the front matter")]);
}, 120_000);

test("F42: the pull request job takes only changes to facts that exist", () => {
  const good = recheck((w, evidence) => {
    edit(w, "a.md", "USD 49", "USD 59");
    evidence([said("a.md")]);
  });
  const { steps } = renew.jobs["pull-request"]!;
  const apply = steps.find((s) => s.name === "Take only changes to existing facts")!;
  const base = git(good.w, "rev-parse", "HEAD").trim();
  const origin = join(tmp, "origin.git");
  git(tmp, "clone", "-q", "--bare", good.w, origin);
  const fresh = () => {
    const w = join(tmp, "job2");
    rmSync(w, { recursive: true, force: true });
    git(tmp, "clone", "-q", origin, w);
    return w;
  };
  const inbox = (patch: string) => {
    for (const [f, t] of [["facts.patch", patch], ["notes.md", "### Not renewed\n"], ["report.md", "report\n"]] as const) write(join(tmp, "rt", "in", f), t);
  };
  /** A patch that a hostile first job could send. */
  const hostile = (change: (w: string) => void) => {
    const w = fresh();
    change(w);
    git(w, "add", "-A");
    return git(w, "diff", "--binary", "--cached", "HEAD");
  };
  for (const [name, change] of Object.entries<(w: string) => void>({
    "another file": (w) => write(join(w, "ci.yml"), "planted\n"),
    "a new workflow": (w) => write(join(w, ".github", "workflows", "x.yml"), "on: push\n"),
    "a new fact": (w) => write(join(w, "brain", "new.md"), "x\n"),
    "stet's own files": (w) => write(join(w, "brain", ".stet", "config.yml"), "x\n"),
    "a program": (w) => chmodSync(join(w, "brain", "a.md"), 0o755),
    "a deleted fact": (w) => rmSync(join(w, "brain", "a.md")),
    "a symlink": (w) => {
      rmSync(join(w, "brain", "a.md"));
      spawnSync("ln", ["-s", "../ci.yml", join(w, "brain", "a.md")]);
    },
  })) {
    inbox(hostile(change));
    const r = step(apply, fresh());
    expect([name, r.code === 0]).toEqual([name, false]);
  }
  inbox("");
  expect(step(apply, fresh()).code).not.toBe(0);

  inbox(good.patch);
  const w = fresh();
  const a = step(apply, w);
  expect([a.text, a.code]).toEqual([a.text, 0]);
  const open = step(steps.find((s) => s.name === "Open the pull request")!, w, { BASE: "main" });
  expect([open.text, open.code]).toEqual([open.text, 0]);
  expect(readFileSync(join(tmp, "gh.log"), "utf8")).toContain("pr create --base main --head stet/renew-7-1 --title Renew facts");
  expect(readFileSync(join(tmp, "body.txt"), "utf8")).toContain("### Not renewed");
  expect(git(origin, "diff", "--name-only", base, "refs/heads/stet/renew-7-1").trim()).toBe("brain/a.md");
  expect(git(origin, "rev-parse", "main").trim()).toBe(base);
}, 120_000);

test("stet-renew-certificate.yml: renews with the key outside the checkout, and commits one certificate and nothing else", () => {
  const w = template("stet-renew-certificate.yml");
  const { steps } = w.jobs.renew!;
  const by = (name: string) => steps.find((s) => s.name === name)!;
  const [install, renewStep, commit] = [by("Install Stet"), by("Renew"), by("Commit only the certificate")];
  const git = (cwd: string, ...a: string[]) => {
    const r = spawnSync("git", a, { cwd, encoding: "utf8", env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" } });
    if (r.status) throw new Error(r.stderr);
    return r.stdout.trim();
  };
  const [agent, site, remote] = [join(tmp, "agent"), join(tmp, "site"), join(tmp, "remote.git")];
  mkdirSync(agent);
  const made = spawnSync("node", [join(built, "cli.js"), "agent", "start", "--domain", "acme.example", "--name", "bot", "--operator", "Acme", "--by", "person:o@acme.example", "--action", "answer", "--out", join(site, "public")], { cwd: agent, encoding: "utf8", env: { ...process.env, STET_TEST: "1", STET_TODAY: "2026-11-01" } });
  expect([made.status, made.stderr]).toEqual([0, ""]);
  git(tmp, "init", "-q", "--bare", remote);
  git(site, "init", "-q", "-b", "main");
  git(site, "-c", "user.name=a", "-c", "user.email=a@acme.example", "commit", "-q", "--allow-empty", "-m", "start");
  git(site, "add", "-A");
  git(site, "-c", "user.name=a", "-c", "user.email=a@acme.example", "commit", "-q", "-m", "site");
  git(site, "remote", "add", "origin", remote);
  git(site, "push", "-q", "-u", "origin", "main");
  // The five files, as step 1 of the template names them.
  const says = readFileSync(join(repo, "examples", "workflows", "stet-renew-certificate.yml"), "utf8");
  const pack = /tar -czf - (.*?) \| base64/.exec(says)![1]!.split(" ");
  const secret = spawnSync("bash", ["-c", `tar -czf - ${pack.join(" ")} | base64`], { cwd: agent, encoding: "utf8" }).stdout;
  const env = { WEBSITE: "public", STET_AGENT_FOLDER: secret };
  const list = readFileSync(join(site, "public", ".well-known", "stet-agent.json"), "utf8");
  for (const s of [install, renewStep, commit]) expect([s.name, step(s, site, env).code]).toEqual([s.name, 0]);
  expect(git(site, "diff", "--name-only", "HEAD~1", "HEAD")).toBe("public/.well-known/stet-agents/bot.json");
  expect(readFileSync(join(site, "public", ".well-known", "stet-agent.json"), "utf8")).toBe(list);
  expect(git(site, "status", "--porcelain")).toBe("");
  expect(git(remote, "rev-parse", "main")).toBe(git(site, "rev-parse", "HEAD"));
  expect(existsSync(join(tmp, "rt", "agent"))).toBe(false); // the key is gone after the step
  // Nothing new, and something more than the certificate: no commit.
  expect(step(commit, site, env).code).toBe(1);
  expect(step(renewStep, site, env).code).toBe(0);
  write(join(site, "public", ".well-known", "other.json"), "{}");
  expect(step(commit, site, env).code).toBe(1);
  expect(git(site, "rev-list", "--count", "HEAD")).toBe("3");
  // A website at the top of the repository, in each way to write it.
  git(site, "reset", "-q", "--hard");
  git(site, "clean", "-qfd");
  git(site, "mv", "public/.well-known", ".well-known");
  git(site, "-c", "user.name=a", "-c", "user.email=a@acme.example", "commit", "-q", "-m", "move");
  for (const WEBSITE of [".", "./"]) expect([WEBSITE, step(renewStep, site, { ...env, WEBSITE }).code, step(commit, site, { ...env, WEBSITE }).code]).toEqual([WEBSITE, 0, 0]);
  expect(git(site, "diff", "--name-only", "HEAD~1", "HEAD")).toBe(".well-known/stet-agents/bot.json");
  // The mandate is narrower on the website now: the old copy in the secret does not bring the wide one back.
  writeFileSync(join(site, ".well-known/stet-agents/bot.json"), readFileSync(join(site, ".well-known/stet-agents/bot.json"), "utf8").replace('"answer"', '"read"'));
  expect(step(renewStep, site, { ...env, WEBSITE: "." }).code).toBe(2);
  expect(readFileSync(join(site, ".well-known/stet-agents/bot.json"), "utf8")).toContain('"read"');
  // A wrong folder and a missing secret say so.
  expect(step(renewStep, site, { ...env, WEBSITE: "docs" }).code).toBe(1);
  expect(step(renewStep, site, { ...env, STET_AGENT_FOLDER: "" }).code).toBe(1);
}, 60_000);
