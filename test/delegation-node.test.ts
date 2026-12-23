// Delegation chain, PR 1: the key-form checks and the public vectors give the same result under Node as under Bun.
// Verifiers will run on Node. The test is skipped, with a message, on a machine without `node`.
import { expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { crossCheck, type CrossCheck } from "./helpers/delegation-crosscheck";

const VEC = join(import.meta.dir, "vectors", "delegation");
const node = Bun.which("node");
const manifest = JSON.parse(readFileSync(join(VEC, "manifest.json"), "utf8")) as { vectors: { file: string; codes: string[] }[] };

const expectKeys = (keys: CrossCheck["keys"]) => {
  // The normal forms reach the signature check (the link of the check has a made-up signature).
  expect(keys["normal keys"]).toEqual(["delegation_bad_signature"]);
  expect(keys["delegate.key normal P-256"]).toEqual(["delegation_bad_signature"]);
  // Any other form of a key is refused before: at the shape of the link, or at the root view.
  expect(keys["delegate.key compressed P-256"]).toEqual(["delegate.key"]);
  expect(keys["delegate.key without final newline"]).toEqual(["delegate.key"]);
  expect(keys["receipt_key compressed P-256"]).toEqual(["delegation_root_invalid"]);
  expect(keys["gateway_key compressed P-256"]).toEqual(["delegation_root_invalid"]);
  expect(keys["gateway_key is the receipt key, compressed"]).toEqual(["delegation_root_invalid"]);
  expect(keys["receipt_key without final newline"]).toEqual(["delegation_root_invalid"]);
};

test("key forms and vectors under Bun: one normal SPKI form for every key, every vector as the manifest says", () => {
  const r = crossCheck(VEC);
  expectKeys(r.keys);
  for (const v of manifest.vectors) expect([v.file, r.vectors[v.file]]).toEqual([v.file, v.codes]);
});

if (!node) console.warn("SKIPPED: `node` is not on this machine, so the delegation key and vector checks did not run under Node. Install Node and run `bun test test/delegation-node.test.ts`.");

test.skipIf(!node)("key forms and vectors under Node: the same results as under Bun", async () => {
  const dir = mkdtempSync(join(tmpdir(), "stet-delegation-node-"));
  try {
    const built = await Bun.build({ entrypoints: [join(import.meta.dir, "helpers", "delegation-crosscheck.ts")], target: "node", format: "esm", outdir: dir, naming: "crosscheck.mjs" });
    expect(built.success).toBe(true);
    // STET_TEST=1: the key checks use a root view built by hand (unverifiedRootForTestsOnly); the vectors do not.
    const p = Bun.spawnSync([node!, join(dir, "crosscheck.mjs"), "--delegation-crosscheck", VEC], { env: { PATH: process.env.PATH ?? "", STET_TEST: "1" }, stdout: "pipe", stderr: "pipe" });
    if (p.exitCode !== 0) throw new Error(`node failed: ${p.stderr.toString().slice(0, 2000)}`);
    const r = JSON.parse(p.stdout.toString()) as CrossCheck;
    expectKeys(r.keys);
    expect(Object.keys(r.vectors).length).toBe(manifest.vectors.length);
    for (const v of manifest.vectors) expect([v.file, r.vectors[v.file]]).toEqual([v.file, v.codes]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 60_000);
