// G8-003: `bun test` runs all files in one process, in another order on each file system.
import { expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

test("a test file that writes to process.env gives it back at its end (keepEnv)", () => {
  const bad = readdirSync(import.meta.dir).filter((f) => f.endsWith(".test.ts") && f !== "env.test.ts").filter((f) => {
    const code = readFileSync(join(import.meta.dir, f), "utf8").replace(/^\s*\/\/.*$/gm, "");
    return /process\.env(\.\w+|\[\w+\])\s*=[^=]|Object\.assign\(process\.env|delete process\.env/.test(code) && !/^keepEnv\(\);$/m.test(code);
  });
  expect(bad).toEqual([]);
});
