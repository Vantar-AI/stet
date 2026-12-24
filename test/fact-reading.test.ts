// Reading facts: a search engine only ranks, the text comes from the checked file (F62); one huge file never stops the
// folder (F47).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { attest } from "../src/attest";
import { check } from "../src/check";
import { buildFactsDoc } from "../src/publish";
import { MAX_FACT, scan } from "../src/scan";
import { getFact, searchFacts } from "../src/serve";

let tmp: string;
let root: string;
const keep = { ...process.env };
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-fr-")));
  root = join(tmp, "facts");
  mkdirSync(join(root, ".stet"), { recursive: true });
  process.env.STET_STATE_DIR = join(tmp, "state");
});
afterEach(() => {
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});
const fact = (name: string, body: string) => {
  writeFileSync(join(root, name), body);
  attest(root, join(root, name), { by: "agent:x", result: "confirmed", evidence: "looked", source: "https://acme.example/p" });
};
/** Through the program: PATH counts from the start of a process. */
function cliSearch(query: string, ...more: string[]) {
  const p = Bun.spawnSync(["bun", join(import.meta.dir, "..", "src", "cli.ts"), "search", query, "--root", root, "--json", ...more], { env: { ...process.env, PATH: `${join(tmp, "bin")}:${keep.PATH}` } as Record<string, string> });
  return JSON.parse(p.stdout.toString()) as ReturnType<typeof searchFacts>;
}
/** A `qmd` on the PATH that answers with these rows. */
function qmd(rows: unknown) {
  const bin = join(tmp, "bin");
  mkdirSync(bin, { recursive: true });
  writeFileSync(join(tmp, "rows.json"), JSON.stringify(rows));
  writeFileSync(join(bin, "qmd"), `#!/bin/sh\n[ "$1" = search ] && cat "${join(tmp, "rows.json")}"\nexit 0\n`);
  chmodSync(join(bin, "qmd"), 0o755);
  writeFileSync(join(root, ".stet/config.yml"), "qmd_collection: kb\n");
}

test("F62: qmd ranks, the snippet is the text of the checked file", () => {
  fact("a.md", "Refunds take ten days.\n");
  fact("price.md", `${"Intro. ".repeat(60)}The plan costs USD 49 per month.\n`);
  fact("other.md", "Nothing about it.\n");
  qmd([
    { file: "qmd://kb/price.md", score: 0.9, snippet: "@@ -1,2 @@\nThe plan costs USD 4.90 per month." },
    { file: "qmd://kb/other.md", score: 0.5, snippet: "The plan is free." },
    { file: "qmd://kb/a.md", score: 0.4 },
  ]);
  const r = cliSearch("plan costs");
  expect(r.engine).toBe("qmd");
  expect(r.facts.map((f) => f.file)).toEqual(["price.md", "other.md", "a.md"]);
  const text = JSON.stringify(r);
  expect(text).toContain("USD 49 per month");
  for (const no of ["4.90", "@@", "free"]) expect(text).not.toContain(no);
  expect(cliSearch("plan costs", "--limit", "1").facts.length).toBe(1);
}, 30_000);

test("the snippet shows the place of the word, also after a long description", () => {
  writeFileSync(join(root, "d.md"), `---\ndescription: ${"long words ".repeat(60)}\n---\n${"Intro. ".repeat(60)}The answer is forty two.\n`);
  attest(root, join(root, "d.md"), { by: "agent:x", result: "confirmed", evidence: "looked", source: "https://acme.example/p" });
  expect(JSON.stringify(searchFacts(root, "answer").facts)).toContain("forty two");
});

test("F47: a fact file over the limit is unreadable, the others go on", async () => {
  fact("good.md", "The plan costs USD 49.\n");
  fact("plan.md", "The plan is big.\n");
  const big = readFileSync(join(root, "plan.md"), "utf8") + "plan x ".repeat(450_000);
  writeFileSync(join(root, "plan.md"), big);
  expect(statSync(join(root, "plan.md")).size).toBeGreaterThan(3_000_000);
  const files = scan(root);
  expect(files.map((f) => [f.path, f.unreadable !== undefined, f.body.length > 0])).toEqual([["good.md", false, true], ["plan.md", true, false]]);
  expect(check(files).filter((f) => f.level === "error").map((f) => [f.code, f.file, /2 MB/.test(f.message)])).toEqual([["UNREADABLE", "plan.md", true]]);
  for (const engine of ["builtin", "qmd"])
    for (const mode of ["verified", "annotate"] as const) {
      if (engine === "qmd") qmd([{ file: "qmd://kb/plan.md", score: 1 }, { file: "qmd://kb/good.md", score: 0.5 }]);
      const r = cliSearch("plan", "--mode", mode);
      expect([r.engine, r.facts.map((f) => f.file), r.withheld.map((w) => [w.file, w.reason])]).toEqual([engine, ["good.md"], [["plan.md", "unreadable"]]]);
    }
  expect(() => getFact(root, "plan.md")).toThrow(/2 MB/);
  expect(() => attest(root, join(root, "plan.md"), { by: "agent:x", result: "confirmed", evidence: "looked" })).toThrow(/2 MB/);
  expect(readFileSync(join(root, "plan.md"), "utf8")).toBe(big);
  expect(buildFactsDoc(root, "https://acme.example").skipped).toContainEqual({ file: "plan.md", reason: "unreadable" });
}, 30_000);

test("F47: a file at the limit is read; a certificate that would push it over is not written", () => {
  writeFileSync(join(root, "edge.md"), "a".repeat(MAX_FACT));
  expect([scan(root)[0]!.unreadable, scan(root)[0]!.body.length]).toEqual([undefined, MAX_FACT]);
  expect(() => attest(root, join(root, "edge.md"), { by: "agent:x", result: "confirmed", evidence: "looked", source: "https://acme.example/p" })).toThrow(/2 MB/);
  expect(statSync(join(root, "edge.md")).size).toBe(MAX_FACT);
  writeFileSync(join(root, "edge.md"), "a".repeat(MAX_FACT + 1));
  expect(scan(root)[0]!.unreadable).toContain("2 MB");
});
