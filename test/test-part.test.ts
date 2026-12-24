// CI runs the suite in parts (scripts/test-part.ts). A file that is in no part would never run there.
import { expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "yaml";
import { PARTS, parts, testFiles } from "../scripts/test-part";

const REPO = join(import.meta.dir, "..");
const workflow = (f: string) => parse(readFileSync(join(REPO, ".github", "workflows", f), "utf8")) as { permissions: object; jobs: Record<string, any> };

test("the parts together have every test file of the repository exactly once", () => {
  const tracked = spawnSync("git", ["ls-files"], { cwd: REPO, encoding: "utf8" }).stdout.split("\n").filter((f) => /[._](test|spec)\.[cm]?[jt]sx?$/.test(f));
  expect(tracked.length).toBeGreaterThan(100);
  expect(tracked.filter((f) => !testFiles().includes(f))).toEqual([]);
  expect(parts().flat().sort()).toEqual(testFiles());
  expect(new Set(parts().flat()).size).toBe(testFiles().length);
  expect(parts().map((p) => p.length > 0)).toEqual(Array(PARTS).fill(true));
  // The program runs the same list, and a new file has a place without a change here.
  const said = Array.from({ length: PARTS }, (_, i) => spawnSync(process.execPath, ["scripts/test-part.ts", String(i + 1), "--list"], { cwd: REPO, encoding: "utf8" }).stdout.trim().split("\n"));
  expect(said).toEqual(parts());
  expect(parts([...testFiles(), "test/new.test.ts"]).flat().filter((f) => f === "test/new.test.ts")).toHaveLength(1);
  for (const n of ["0", String(PARTS + 1), "x", ""]) expect([n, spawnSync(process.execPath, ["scripts/test-part.ts", n], { cwd: REPO }).status]).toEqual([n, 2]);
});

test("ci.yml and release.yml run every part, and the last job needs them all", () => {
  for (const [f, last] of [["ci.yml", "test"], ["release.yml", "npm"]] as const) {
    const w = workflow(f);
    const p = w.jobs.part;
    expect([f, p.strategy.matrix.part, p.strategy["fail-fast"], p["continue-on-error"], p.if]).toEqual([f, Array.from({ length: PARTS }, (_, i) => i + 1), false, undefined, undefined]);
    const run = p.steps.filter((s: { run?: string }) => s.run?.includes("test-part"));
    expect(run).toEqual([{ run: "bun scripts/test-part.ts ${{ matrix.part }}" }]);
    expect([w.jobs[last].needs].flat()).toContain("part");
  }
  // A job that is skipped counts as passed for a branch rule, so the last job of ci.yml always runs and looks itself.
  const ci = workflow("ci.yml").jobs.test;
  expect(ci.if).toBe("${{ always() }}");
  expect([ci.needs, ci.steps[0].run]).toEqual([["part", "build"], 'test "$PART $BUILD" = "success success"']);
  // Only the job that publishes gets the token for npm. It has no `if`, so a failed part stops it.
  const r = workflow("release.yml");
  expect([r.permissions, r.jobs.npm.permissions, r.jobs.npm.if]).toEqual([{ contents: "read" }, { contents: "read", "id-token": "write" }, undefined]);
  expect(r.jobs.npm.steps.at(-1)).toEqual({ run: "npm stage publish . --provenance --access public", env: { STET_TESTED_COMMIT: "${{ github.sha }}" } });
});

test("before a publish the suite runs, unless this very commit passed it in the same run", () => {
  const dir = mkdtempSync(join(tmpdir(), "stet-prepublish-"));
  try {
    const bin = join(dir, "bin");
    const repo = join(dir, "repo");
    for (const d of [bin, repo]) mkdirSync(d);
    writeFileSync(join(bin, "bun"), '#!/bin/sh\necho "bun $*"\nexit 7\n');
    chmodSync(join(bin, "bun"), 0o755);
    const git = (...a: string[]) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", ...a], { cwd: repo, encoding: "utf8" }).stdout.trim();
    git("init", "-q");
    writeFileSync(join(repo, "a"), "1");
    git("add", "a");
    git("commit", "-qm", "a");
    const head = git("rev-parse", "HEAD");
    const run = (commit?: string) => {
      const env: Record<string, string | undefined> = { ...process.env, PATH: `${bin}:${process.env.PATH}`, STET_TESTED_COMMIT: commit };
      const r = spawnSync("sh", [join(REPO, "scripts", "test-before-publish.sh")], { cwd: repo, encoding: "utf8", env });
      return [r.status, r.stdout.trim()];
    };
    const all = [7, "bun test"];
    expect(run(head)).toEqual([0, `tests: ${head} has passed them in this run`]);
    expect([run(), run(""), run("0".repeat(40)), run(head.slice(0, 12))]).toEqual([all, all, all, all]);
    writeFileSync(join(repo, "a"), "2"); // not the commit that was tested
    expect(run(head)).toEqual(all);
    expect(JSON.parse(readFileSync(join(REPO, "package.json"), "utf8")).scripts.prepublishOnly).toBe("bun run build && sh scripts/test-before-publish.sh");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
