// `--key -` and `--args-file -` wait for the text on stdin. A library in the bundle opens process.stdin early, and Node
// then gives EAGAIN for a read while a password manager still asks for a fingerprint.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateEd25519 } from "../src/keys";

let tmp: string;
beforeAll(async () => {
  tmp = mkdtempSync(join(tmpdir(), "stet-stdin-"));
  const b = await Bun.build({ entrypoints: [join(import.meta.dir, "..", "src", "cli.ts")], target: "node", outdir: join(tmp, "dist"), naming: "cli.js" });
  expect(b.success).toBe(true);
  writeFileSync(join(tmp, "dist", "package.json"), '{"type":"module"}');
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

/** The CLI in Node, with stdin that arrives in parts, each after a wait. */
async function late(args: string[], parts: string[], cwd: string) {
  const env = { ...process.env, HOME: join(tmp, "home"), STET_STATE_DIR: join(tmp, "state"), STET_AGENT: undefined };
  const p = Bun.spawn(["node", join(tmp, "dist", "cli.js"), ...args], { cwd, env, stdin: "pipe", stdout: "pipe", stderr: "pipe" });
  for (const part of parts) {
    await Bun.sleep(900);
    p.stdin.write(part);
    await p.stdin.flush();
  }
  await p.stdin.end();
  const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
  return { code, text: out + err };
}

test("--key - waits for a key that comes late and in two parts", async () => {
  const w = join(tmp, "a");
  mkdirSync(w);
  writeFileSync(join(w, "m.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:example.com/a", signed_by: "person:o@example.com", actions: ["refund"], expires: "2030-12-31" }));
  const pem = generateEd25519().privatePem;
  const r = await late(["mandate", "sign", "m.json", "--by", "person:o@example.com", "--key", "-", "--json"], [pem.slice(0, 40), pem.slice(40)], w);
  expect(r.text).not.toContain("EAGAIN");
  // The key arrived whole: Stet goes on to the next rule, the list of people of this folder, or it signs.
  expect(r.text).toMatch(/"ok": true|people\.yml/);
}, 20_000);

test("--args-file - waits for arguments that come late", async () => {
  const w = join(tmp, "b");
  mkdirSync(w);
  writeFileSync(join(w, "m.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:example.com/a", signed_by: "person:o@example.com", actions: ["refund"], expires: "2030-12-31" }));
  const r = await late(["act", "check", "--mandate", "m.json", "--action", "refund", "--agent", "agent:example.com/a", "--args-file", "-", "--json"], ['{"order":', "7}"], w);
  expect(r.text).not.toContain("EAGAIN");
  expect([r.text, r.code]).toEqual([expect.stringContaining('"allow'), 0]);
}, 20_000);
