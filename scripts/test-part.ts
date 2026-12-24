// The test files in PARTS groups that take about the same time, so that CI runs them side by side (.github/workflows).
//   bun scripts/test-part.ts <1..PARTS>          run one part
//   bun scripts/test-part.ts <1..PARTS> --list   only name its files
// Each file is in one part exactly (test/test-part.test.ts). `bun test` alone still runs all of them.
import { spawnSync } from "node:child_process";
import { join, resolve } from "node:path";
import { Glob } from "bun";

export const PARTS = 4;
const REPO = resolve(import.meta.dir, "..");

/** Seconds on Linux, only for the balance: a file that is not here counts 1. */
const SLOW: Record<string, number> = {
  show: 34, "hook-rules": 27, gateway: 24, "flag-values": 24, "path-safety": 21, "killswitch-hardening": 20, "llm-docs": 19, "printed-commands": 18,
  "policy-anchor": 14, ocsf: 14, drill: 12, witness: 11, onbehalf: 10, frameworkmap: 9, "killswitch-review": 9, evidence: 8, "cli-help-stop": 8,
  "key-revocation": 7, listen: 6, "trust-demo": 5, workflows: 5, spend: 5, "runtime-trust": 5,
};
const seconds = (file: string) => SLOW[file.slice("test/".length, -".test.ts".length)] ?? 1;

/** Every file that `bun test` finds: its name patterns, in the whole repository. */
export function testFiles(): string[] {
  return [...new Glob("**/*{.test,_test,.spec,_spec}.{js,jsx,mjs,cjs,ts,tsx,mts,cts}").scanSync({ cwd: REPO })].filter((f) => !f.split("/").includes("node_modules")).sort();
}

/** The slowest file first, each into the part with the least work so far. */
export function parts(files = testFiles(), n = PARTS): string[][] {
  const out = Array.from({ length: n }, () => ({ files: [] as string[], work: 0 }));
  for (const f of [...files].sort((a, b) => seconds(b) - seconds(a) || (a < b ? -1 : 1))) {
    const least = out.reduce((a, b) => (b.work < a.work ? b : a));
    least.files.push(f);
    least.work += seconds(f);
  }
  return out.map((p) => p.files.sort());
}

if (import.meta.main) {
  const files = parts()[Number(process.argv[2]) - 1];
  if (!files) {
    console.error(`usage: bun scripts/test-part.ts <1..${PARTS}> [--list]`);
    process.exit(2);
  }
  if (process.argv.includes("--list")) console.log(files.join("\n"));
  // With ./ a name is this file, else it is a filter that can match others too.
  else process.exit(spawnSync(process.execPath, ["test", ...files.map((f) => `./${f}`)], { cwd: REPO, stdio: "inherit" }).status ?? 1);
}
