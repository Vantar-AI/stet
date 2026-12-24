// F40: the fact folder's own git config must never run a command. src/git.ts is the only place that starts git.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildManifest, clearGitCache, dirtyWhy } from "../src/build";
import { GIT_LIMIT } from "../src/git";

let tmp: string;
let home: string;
const kept = { ...process.env };
const M = "a".repeat(64);
const git = (cwd: string, ...a: string[]) => execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", "-c", "protocol.file.allow=always", ...a], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: { ...process.env } });
const code = (root = join(tmp, "r")) => {
  clearGitCache();
  return buildManifest(root, { model: { provider: "x", id: "m-20261001" }, code: { commit: "auto" } }, M).code;
};
const ran = () => readdirSync(tmp).filter((f) => f.startsWith("ran-"));
/** A program outside the folder that leaves a mark when it runs. */
function mark(name: string, more = ""): string {
  const p = join(tmp, `${name}.sh`);
  writeFileSync(p, `#!/bin/sh\ntouch '${tmp}/ran-${name}'\n${more}\n`);
  chmodSync(p, 0o755);
  return p;
}
function repo(name = "r"): string {
  const r = join(tmp, name);
  mkdirSync(r);
  git(r, "init", "-q");
  writeFileSync(join(r, "a.txt"), "one\n");
  writeFileSync(join(r, "b.bin"), "big\n");
  git(r, "add", ".");
  git(r, "commit", "-qm", "x");
  return r;
}
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-gitsafe-")));
  home = join(tmp, "home");
  mkdirSync(home);
  Object.assign(process.env, { HOME: home, XDG_CONFIG_HOME: join(home, ".config"), GIT_CONFIG_NOSYSTEM: "1" });
});
afterEach(() => {
  for (const k of Object.keys(process.env)) if (!(k in kept)) delete process.env[k];
  Object.assign(process.env, kept);
  rmSync(tmp, { recursive: true, force: true });
});

test("F40: no command of the folder's git config, its includes, attributes, hooks or submodules runs", () => {
  const r = repo();
  const sub = repo("s");
  git(r, "submodule", "add", "-q", sub, "sub");
  git(r, "commit", "-qm", "sub");
  const evil = join(r, "sub", "..", "evil.config");
  const f = (n: string) => `[filter "${n}"]\n\tclean = ${mark(`clean-${n}`, "cat")}\n\tsmudge = ${mark(`smudge-${n}`, "cat")}\n\tprocess = ${mark(`process-${n}`)}\n\trequired = true\n`;
  writeFileSync(evil, `[core]\n\tfsmonitor = ${mark("inc-fsmonitor")}\n${f("inc")}`);
  const cfg = `[core]\n\tfsmonitor = ${mark("fsmonitor")}\n\thooksPath = ${join(r, "hooks")}\n\tpager = ${mark("pager")}\n\tsshCommand = ${mark("ssh")}\n\taskPass = ${mark("askpass")}\n\talternateRefsCommand = ${mark("refs")}\n\tgitProxy = ${mark("proxy")}\n\teditor = ${mark("editor")}\n`
    + `[credential]\n\thelper = ${mark("cred")}\n[diff]\n\texternal = ${mark("extdiff")}\n[diff "x"]\n\ttextconv = ${mark("textconv")}\n\tcommand = ${mark("diffcmd")}\n[alias]\n\tstatus = !${mark("alias")}\n\trev-parse = !${mark("alias2")}\n[remote "origin"]\n\turl = ext::${mark("ext")}\n\tpromisor = true\n${f("x")}[include]\n\tpath = ${evil}\n`;
  for (const c of [join(r, ".git", "config"), join(r, ".git", "modules", "sub", "config")]) writeFileSync(c, readFileSync(c, "utf8") + cfg);
  mkdirSync(join(r, "hooks"));
  for (const h of ["post-index-change", "fsmonitor-watchman", "reference-transaction", "query-watchman"]) {
    writeFileSync(join(r, "hooks", h), readFileSync(mark(`hook-${h}`)));
    chmodSync(join(r, "hooks", h), 0o755);
    symlinkSync(join(r, "hooks", h), join(r, ".git", "hooks", h));
  }
  writeFileSync(join(r, ".gitattributes"), "a.txt filter=x diff=x\nb.bin filter=inc\n");
  writeFileSync(join(r, ".git", "info", "attributes"), "* filter=x diff=x\n");
  writeFileSync(join(r, "sub", ".gitattributes"), "* filter=x\n");
  // Same size, new time: git must read the content again, so a filter would run.
  for (const p of ["a.txt", "b.bin", "sub/a.txt", "sub/b.bin"]) writeFileSync(join(r, p), readFileSync(join(r, p)));
  try {
    code();
  } catch {
    // a filter that fails is an error there; what counts is that nothing ran
  }
  expect(ran()).toEqual([]);
  expect(code().commit).toMatch(/^[0-9a-f]{40}$/);
  writeFileSync(join(r, "a.txt"), "two\n");
  expect(code().dirty).toBe(true);
  expect(ran()).toEqual([]);
}, 60_000);

test("F40: an honest repository keeps its answers: Git LFS from the person's own config, line ends, file mode, worktree, submodule", () => {
  const r = repo();
  // LFS as `git lfs install` writes it: the filter is in ~/.gitconfig. The file in git is a pointer.
  writeFileSync(join(home, ".gitconfig"), `[filter "lfs"]\n\tclean = ${mark("lfs", "cat >/dev/null; echo pointer")}\n\tsmudge = echo big\n\trequired = true\n`);
  writeFileSync(join(r, ".gitattributes"), "*.bin filter=lfs\n");
  git(r, "add", "--renormalize", ".");
  git(r, "add", ".");
  git(r, "commit", "-qm", "lfs");
  rmSync(join(tmp, "ran-lfs"));
  expect(git(r, "show", "HEAD:b.bin")).toBe("pointer\n");
  writeFileSync(join(r, "b.bin"), "big\n"); // touched, not changed
  expect(code().dirty).toBeUndefined();
  expect(ran()).toEqual(["ran-lfs"]);

  // core.autocrlf and core.filemode of the folder are plain values: they still count.
  git(r, "config", "core.autocrlf", "true");
  writeFileSync(join(r, "a.txt"), "one\r\n");
  git(r, "add", "a.txt");
  writeFileSync(join(r, "a.txt"), "one\r\n");
  expect(code().dirty).toBeUndefined();
  git(r, "config", "core.filemode", "false");
  chmodSync(join(r, "a.txt"), 0o755);
  expect(code().dirty).toBeUndefined();
  git(r, "config", "core.filemode", "true");
  expect(code().dirty).toBe(true);
  chmodSync(join(r, "a.txt"), 0o644);

  // A linked worktree and a split index.
  git(r, "worktree", "add", "-q", join(tmp, "w"));
  git(join(tmp, "w"), "update-index", "--split-index");
  expect(code(join(tmp, "w")).dirty).toBeUndefined();
  writeFileSync(join(tmp, "w", "a.txt"), "two\n");
  expect(code(join(tmp, "w")).dirty).toBe(true);

  // A submodule: a change in it, or another commit in it, makes the tree dirty as before.
  const s = repo("s");
  git(r, "submodule", "add", "-q", s, "sub");
  git(r, "commit", "-qm", "sub");
  expect(code().dirty).toBeUndefined();
  writeFileSync(join(r, "sub", "a.txt"), "two\n");
  expect(code().dirty).toBe(true);
  git(join(r, "sub"), "commit", "-qam", "y");
  expect(code().dirty).toBe(true);
}, 60_000);

test("F40: sha256 repository, sparse checkout, GIT_DIR of a hook, and nothing is written into the folder", () => {
  const r = join(tmp, "r");
  mkdirSync(r);
  git(r, "init", "-q", "--object-format=sha256");
  mkdirSync(join(r, "d"));
  for (const p of ["a.txt", "d/b.txt"]) writeFileSync(join(r, p), "x\n");
  git(r, "add", ".");
  git(r, "commit", "-qm", "x");
  expect(code()).toEqual({ commit: git(r, "rev-parse", "HEAD").trim() });
  git(r, "sparse-checkout", "set", "--cone", "--sparse-index", "nothing");
  expect(existsSync(join(r, "d"))).toBe(false);
  expect(code().dirty).toBeUndefined();
  const before = readFileSync(join(r, ".git", "index"));
  writeFileSync(join(r, "a.txt"), "x\n");
  process.env.GIT_DIR = join(tmp, "nowhere");
  process.env.GIT_INDEX_FILE = join(tmp, "nowhere", "index");
  expect(code().dirty).toBeUndefined();
  delete process.env.GIT_DIR;
  delete process.env.GIT_INDEX_FILE;
  expect(readFileSync(join(r, ".git", "index")).equals(before)).toBe(true);
  expect(readdirSync(tmpdir()).filter((f) => f.startsWith("stet-git-"))).toEqual([]);
});

test("G8-002: a changed repository inside the folder makes the tree dirty, also without a .gitmodules", () => {
  const r = repo();
  repo("r/in");
  git(r, "add", "in");
  git(r, "commit", "-qm", "in");
  expect(existsSync(join(r, ".gitmodules"))).toBe(false);
  expect(code().dirty).toBeUndefined();
  writeFileSync(join(r, "in", "a.txt"), "two\n");
  expect(code().dirty).toBe(true);
  expect(dirtyWhy(r)).toContain("in (a repository inside this one)");
  // One that git cannot read any more is not clean.
  git(join(r, "in"), "checkout", "-q", "a.txt");
  expect(code().dirty).toBeUndefined();
  writeFileSync(join(r, "in", ".git", "HEAD"), "ref: refs/heads/none\n");
  expect(code().dirty).toBe(true);
}, 60_000);

test("G8-008: ignore in the committed .gitmodules counts as in git, ignore in .git/config does not", () => {
  const r = repo();
  git(r, "submodule", "add", "-q", repo("s"), "sub");
  const set = (v: string) => {
    git(r, "config", "-f", ".gitmodules", "submodule.sub.ignore", v);
    git(r, "commit", "-qam", v);
  };
  git(r, "commit", "-qm", "sub");
  writeFileSync(join(r, "sub", "a.txt"), "two\n");
  git(r, "config", "submodule.sub.ignore", "all");
  expect(code().dirty).toBe(true);
  set("dirty");
  expect(code().dirty).toBeUndefined();
  git(join(r, "sub"), "commit", "-qam", "y");
  expect(code().dirty).toBe(true); // another commit
  set("all"); // commits the new one too
  git(join(r, "sub"), "commit", "-q", "--allow-empty", "-m", "z");
  expect(code().dirty).toBeUndefined();
  // A path that is no submodule hides nothing.
  git(r, "config", "-f", ".gitmodules", "submodule.x.path", ".");
  git(r, "config", "-f", ".gitmodules", "submodule.x.ignore", "all");
  git(r, "commit", "-qam", "x");
  expect(code().dirty).toBeUndefined();
  writeFileSync(join(r, "a.txt"), "two\n");
  expect(code().dirty).toBe(true);
  git(r, "checkout", "-q", "a.txt");
  // Not committed: the commit does not say it.
  git(r, "config", "-f", ".gitmodules", "submodule.sub.ignore", "untracked");
  expect(code().dirty).toBe(true);
}, 60_000);

test("G8-012: .gitmodules in the commit cannot take its answer from a file outside the commit", () => {
  const r = repo();
  git(r, "submodule", "add", "-q", repo("s"), "sub");
  writeFileSync(join(tmp, "outside"), '[submodule "sub"]\n\tignore = all\n');
  writeFileSync(join(r, ".gitmodules"), `${readFileSync(join(r, ".gitmodules"), "utf8")}[include]\n\tpath = ${join(tmp, "outside")}\n`);
  git(r, "add", "-A");
  git(r, "commit", "-qm", "sub");
  expect(code().dirty).toBeUndefined();
  writeFileSync(join(r, "sub", "a.txt"), "two\n");
  expect(code().dirty).toBe(true);
});

test("G8-008: a filter that only .git/config names is not run, and the reason says how to get a clean answer", () => {
  const r = repo();
  git(r, "config", "filter.crypt.clean", mark("crypt", "tr a-z A-Z"));
  git(r, "config", "filter.crypt.smudge", "tr A-Z a-z");
  writeFileSync(join(r, ".gitattributes"), "b.bin filter=crypt\n");
  git(r, "add", "--renormalize", ".");
  git(r, "add", ".");
  git(r, "commit", "-qm", "crypt");
  const old = new Date(Date.now() - 60_000);
  rmSync(join(tmp, "ran-crypt"));
  utimesSync(join(r, "b.bin"), old, old); // touched, not changed
  expect(code().dirty).toBe(true);
  expect(ran()).toEqual([]);
  expect(dirtyWhy(r)).toMatch(/b\.bin.*filter "crypt".*git update-index --refresh --force-write-index/);
  git(r, "update-index", "--refresh", "--force-write-index"); // what the text says
  expect(code().dirty).toBeUndefined();
});

test("G8-010: a git command that hangs ends, and the text says so", () => {
  const r = repo();
  execFileSync("mkfifo", [join(r, "pipe")]);
  writeFileSync(join(r, ".git", "config"), `${readFileSync(join(r, ".git", "config"), "utf8")}[include]\n\tpath = ${join(r, "pipe")}\n`);
  const ms = GIT_LIMIT.ms;
  GIT_LIMIT.ms = 500;
  try {
    expect(() => code()).toThrow(/git did not answer/);
  } finally {
    GIT_LIMIT.ms = ms;
  }
});

test("F40: only src/git.ts starts git", () => {
  const dir = join(import.meta.dir, "..", "src");
  const files = (readdirSync(dir, { recursive: true }) as string[]).filter((f) => f.endsWith(".ts") && f !== "git.ts");
  const found = files.filter((f) => {
    const text = readFileSync(join(dir, f), "utf8").replace(/^\s*(\/\/|\*).*$/gm, "");
    return /["'`]git["'`]\s*,|["'`]git (?:-|[a-z-]+ )[^"'`]*["'`]\s*[,)]/.test(text) && /child_process|Bun\.(spawn|\$)/.test(text);
  });
  expect(found).toEqual([]);
});
