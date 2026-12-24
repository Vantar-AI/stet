// The published file: people run dist/cli.js in Node, and the other tests run the source.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const REPO = join(import.meta.dir, "..");
let tmp: string, file: string;
beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-bundle-"));
  file = join(tmp, "cli.mjs");
  const build = JSON.parse(readFileSync(join(REPO, "package.json"), "utf8")).scripts.build as string;
  const entry = /^bun build (\S+) --target node --outfile dist\/cli\.js /.exec(build)![1]!;
  const r = Bun.spawnSync([process.execPath, "build", entry, "--target", "node", "--outfile", file], { cwd: REPO });
  if (r.exitCode) throw new Error(r.stderr.toString());
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

test("no module of Stet stands in it twice: two copies do not share what one of them keeps", () => {
  const text = readFileSync(file, "utf8");
  expect(text.match(/\bCHECK_FACTS\d* = new WeakMap/g)).toHaveLength(1);
  expect(text.match(/\bclass Shown\d* \{/g)).toHaveLength(1);
});

test("in Node, a signature goes through all parts: certificate check, person, answers", () => {
  const op = join(tmp, "op");
  const run = (...a: string[]) => {
    const r = Bun.spawnSync(["node", file, ...a], { cwd: tmp, env: { PATH: process.env.PATH!, HOME: join(tmp, "home"), STET_STATE_DIR: join(tmp, "state"), STET_TEST: "1" } });
    if (r.exitCode) throw new Error(`${a.join(" ")}: ${r.stdout}${r.stderr}`);
    return JSON.parse(r.stdout.toString());
  };
  Bun.spawnSync(["mkdir", op]);
  run("init", "--root", op);
  run("person", "keygen", "--no-password", "--out", join(tmp, "jane"), "--root", op);
  run("person", "add", "person:jane@a.example", "--pub", join(tmp, "jane", "person.pub.pem"), "--root", op);
  run("mandate", "new", join(op, "m.json"), "--agent", "agent:a.example/b", "--by", "person:jane@a.example", "--action", "answer", "--root", op);
  run("mandate", "sign", join(op, "m.json"), "--by", "person:jane@a.example", "--key", join(tmp, "jane", "person.pem"), "--root", op);
  run("agent", "init", "--root", op, "--id", "agent:a.example/b", "--operator", "A", "--domain", "a.example", "--mandate", join(op, "m.json"), "--responsible", "person:jane@a.example");
  run("agent", "self-declare", "--root", op);
  writeFileSync(join(tmp, "a.json"), JSON.stringify([{ id: "people_review", answer: "yes", on: new Date().toISOString().slice(0, 10) }]));
  run("answers", "sign", join(tmp, "a.json"), "--root", op, "--by", "person:jane@a.example", "--key", join(tmp, "jane", "person.pem"), "--out", join(tmp, "s.json"));
  const r = run("ready", "--root", op, "--offline", "--answers", join(tmp, "s.json"));
  expect(r.sheet.rows[15]).toMatchObject({ id: "people_review", answer: "yes" });
}, 30_000);
