// The one place that starts git (since 0.24). A fact folder can hold a .git/config that someone else wrote, and
// git runs commands that a config names: core.fsmonitor, hooks, content filters, a pager, an ssh command. So:
// - The folder's own git folder is only asked for paths, the commit and a few plain core.* values. No git command
//   that runs a filter, a hook or fsmonitor works on it.
// - `git status` works in a throw-away git folder with its own config, on the real index, objects and files. The
//   folder's config, its includes, info/attributes and hooks do not exist there. No list of bad keys to keep up to date.
// - The person's own config (~/.gitconfig, /etc/gitconfig) stays: safe.directory and a normal Git LFS install work.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve, sep } from "node:path";

const OPTIONS = ["core.fsmonitor=false", "core.untrackedCache=false", "core.hooksPath=/dev/null", "core.sshCommand=false", "core.pager=cat", "credential.helper=", "diff.external=", "protocol.allow=never", "submodule.recurse=false", "gc.auto=0", "maintenance.auto=false"].flatMap((o) => ["-c", o]);

// The operator's own git config may come from the environment (safe.directory in a container): that stays.
const OWN_CONFIG = /^GIT_CONFIG_(GLOBAL|SYSTEM|NOSYSTEM|COUNT|KEY_\d+|VALUE_\d+)$/;
/** The caller's environment without the other GIT_* (inside a git hook they name another folder). Nothing asks, nothing fetches. */
function safeEnv(more: Record<string, string>): NodeJS.ProcessEnv {
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^GIT_/i.test(k) || OWN_CONFIG.test(k)));
  return { ...env, GIT_OPTIONAL_LOCKS: "0", GIT_TERMINAL_PROMPT: "0", GIT_NO_LAZY_FETCH: "1", GIT_NO_REPLACE_OBJECTS: "1", GIT_ALLOW_PROTOCOL: "none", GIT_ASKPASS: "false", SSH_ASKPASS: "false", GIT_PAGER: "cat", LC_ALL: "C", ...more };
}

/** The longest time for one git command: a FIFO in the folder's config would hold it for ever. */
export const GIT_LIMIT = { ms: 60_000 };
export class GitTimeout extends Error {}

function git(cwd: string, args: string[], more: Record<string, string> = {}): string {
  try {
    return execFileSync("git", ["--no-pager", ...OPTIONS, ...args], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], env: safeEnv(more), maxBuffer: 256 * 1024 * 1024, timeout: GIT_LIMIT.ms, killSignal: "SIGKILL" });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ETIMEDOUT") throw new GitTimeout(`git did not answer in ${GIT_LIMIT.ms / 1000} s (git ${args[0]} in ${cwd}). Look for a named pipe or a slow disk behind .git/config and the files`);
    throw e;
  }
}

// How git compares files on this disk. Only plain values pass, so no value can name a command or a path.
const CORE = /^core\.(filemode|autocrlf|eol|symlinks|ignorecase|precomposeunicode|trustctime|checkstat|checkroundtripencoding|bigfilethreshold)$/;
const PLAIN = /^(true|false|yes|no|on|off|input|lf|crlf|native|default|minimal|\d+[kmg]?)$/i;
function coreValues(root: string): string[] {
  let out: string;
  try {
    out = git(root, ["config", "-z", "--get-regexp", "^core\\."]);
  } catch (e) {
    if (e instanceof GitTimeout) throw e;
    return []; // exit 1: no such key
  }
  return out.split("\0").flatMap((e) => {
    const at = e.indexOf("\n");
    const key = (at < 0 ? e : e.slice(0, at)).toLowerCase();
    const value = at < 0 ? "true" : e.slice(at + 1);
    return CORE.test(key) && PLAIN.test(value) ? [`\t${key.slice(5)} = ${value}`] : [];
  });
}

/** The commit of the repository that holds `root`. Throws when there is none. */
export const gitHead = (root: string): string => git(root, ["rev-parse", "--verify", "HEAD^{commit}"]).trim();

export interface GitState {
  commit: string;
  dirty: boolean;
  why?: string; // dirty: which files, for a person
}

/** What the commit's own .gitmodules says to ignore, as git does. The same keys in .git/config do not count: no commit names them. */
function ignored(base: string, commit: string, env: Record<string, string>, inside: string[]): Map<string, string> {
  let out: string;
  try {
    out = git(base, ["config", "-z", "--no-includes", "--blob", `${commit}:.gitmodules`, "--get-regexp", "^submodule\\..*\\.(path|ignore)$"], env);
  } catch (e) {
    if (e instanceof GitTimeout) throw e;
    return new Map(); // no .gitmodules
  }
  const subs = new Map<string, { path?: string; ignore?: string }>();
  for (const e of out.split("\0")) {
    const m = /^submodule\.([\s\S]*)\.(path|ignore)\n([\s\S]*)$/.exec(e);
    if (m) subs.set(m[1]!, { ...subs.get(m[1]!), [m[2]!]: m[3]! });
  }
  // Only for a path that is a repository in the commit and in the index: "path = ." must not hide the other files.
  const real = (p: string) => inside.includes(p) && git(base, ["ls-tree", "-z", commit, "--", p], env).startsWith("160000 ");
  return new Map([...subs.values()].flatMap((s) => (s.path && (s.ignore === "all" || s.ignore === "dirty") && real(s.path) ? [[s.path, s.ignore] as [string, string]] : [])));
}

// git status alone does not write it down for a file from the same second as the index (each fresh clone).
const REFRESH = "git update-index --refresh --force-write-index in the repository (git then writes down which files are as committed)";

/** Which files differ, and the way out for a file whose filter only the folder's config names (git-crypt): no command of it runs here. */
function reason(base: string, status: string, env: Record<string, string>, attributes: string): string {
  const files = status.split("\0").filter(Boolean).map((l) => l.slice(3));
  const shown = files.slice(0, 5).map((f) => JSON.stringify(f)).join(", ") + (files.length > 5 ? ` and ${files.length - 5} more` : "");
  const attr = git(base, ["check-attr", "-z", "filter", "--", ...files.slice(0, 100)], env).split("\0");
  for (let i = 0; i + 2 < attr.length; i += 3) {
    const name = attr[i + 2]!;
    if (["unspecified", "unset", "set", ""].includes(name)) continue;
    try {
      git(base, ["config", "--get-regexp", `^filter\\.${name.replace(/[^A-Za-z0-9-]/g, ".")}\\.(clean|process)$`], env);
    } catch (e) {
      if (e instanceof GitTimeout) throw e;
      return `${shown}. ${JSON.stringify(attr[i])} goes through the filter ${JSON.stringify(name)}, which only this repository's .git/config names: Stet does not run commands from there, so it cannot compare the file. When you changed nothing, run ${REFRESH}, or put the filter into your own ~/.gitconfig`;
    }
  }
  return existsSync(attributes) ? `${shown}. .git/info/attributes does not count here: when you changed nothing, run ${REFRESH}` : shown;
}

/**
 * The commit of the repository that holds `root`, and if tracked files differ from it. `own` (a path in `root`) never
 * counts. Throws when there is no repository, no commit, or git refuses the folder.
 */
export function gitState(root: string, own?: string, seen = new Set<string>()): GitState {
  const [top, dir, shared, commit] = git(root, ["rev-parse", "--show-toplevel", "--absolute-git-dir", "--git-common-dir", "HEAD^{commit}"]).split("\n") as [string, string, string, string];
  if (!/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(commit)) throw new Error("no commit");
  const common = resolve(root, shared);
  const base = realpathSync(top);
  seen.add(base); // a submodule that points back here ends the walk
  const rel = own === undefined ? undefined : [relative(base, realpathSync(resolve(root))).split(sep).join("/"), own].filter(Boolean).join("/");
  const tmp = mkdtempSync(join(tmpdir(), "stet-git-"));
  try {
    mkdirSync(join(tmp, "refs"));
    mkdirSync(join(tmp, "objects"));
    writeFileSync(join(tmp, "HEAD"), `${commit}\n`);
    const long = commit.length === 64;
    writeFileSync(join(tmp, "config"), ["[core]", `\trepositoryformatversion = ${long ? 1 : 0}`, "\tbare = false", ...coreValues(root), ...(long ? ["[extensions]", "\tobjectformat = sha256"] : []), ""].join("\n"));
    // A split index keeps its larger part beside the index.
    for (const f of readdirSync(dir)) if (/^sharedindex\.[0-9a-f]+$/.test(f)) symlinkSync(join(dir, f), join(tmp, f));
    const env = { GIT_DIR: tmp, GIT_WORK_TREE: base, GIT_OBJECT_DIRECTORY: join(common, "objects"), GIT_INDEX_FILE: join(dir, "index") };
    // ignore-submodules=dirty: git would start another git in the submodule, under the submodule's own config.
    // Every repository inside this one, with or without a .gitmodules.
    const inside = git(base, ["ls-files", "-z", "--stage"], env).split("\0").flatMap((l) => /^160000 \S+ \d\t([\s\S]+)$/.exec(l)?.[1] ?? []);
    const ignore = ignored(base, commit, env, inside);
    const paths = ["--", ".", ...[...(rel === undefined ? [] : [rel]), ...[...ignore].filter(([, v]) => v === "all").map(([p]) => p)].map((p) => `:(exclude,literal)${p}`)];
    const status = git(base, ["status", "--porcelain", "-z", "--untracked-files=no", "--no-renames", "--ignore-submodules=dirty", ...paths], env);
    if (status) return { commit, dirty: true, why: reason(base, status, env, join(common, "info", "attributes")) };
    for (const sub of inside) {
      const at = join(base, sub);
      if (ignore.has(sub) || !existsSync(join(at, ".git")) || seen.has(realpathSync(at))) continue;
      const inner = `${sub} (a repository inside this one)`;
      try {
        const s = gitState(at, undefined, seen);
        if (s.dirty) return { commit, dirty: true, why: `${inner}: ${s.why}` };
      } catch (e) {
        return { commit, dirty: true, why: `${inner}: ${e instanceof GitTimeout ? e.message : "git cannot read it"}` };
      }
    }
    return { commit, dirty: false };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}
