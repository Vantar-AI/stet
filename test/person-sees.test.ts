// What a person signs stands on their terminal first: each point that the signature covers, and nothing cut
// (review before 0.25). Plus the traps around the people file: a private key, two changes at once, a key for two people.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse, stringify } from "yaml";
import { generateEd25519, keyFingerprint } from "../src/keys";
import { lockKey } from "../src/secretkey";
import { onTerminal, type Typed } from "./helpers/terminal";

const PW = "correct horse battery";
const ASK: Typed = [["Password for the key", `${PW}\r`]];
const [JANE, BOB] = ["person:jane@example.com", "person:bob@example.com"];
let tmp: string;
const f = (x: string) => join(tmp, x);
beforeAll(async () => {
  tmp = mkdtempSync(join(tmpdir(), "stet-sees-"));
  expect((await Bun.build({ entrypoints: [join(import.meta.dir, "..", "src", "cli.ts")], target: "node", outdir: f("dist"), naming: "cli.js" })).success).toBe(true);
  writeFileSync(f("dist/package.json"), '{"type":"module"}');
  for (const n of ["jane", "jane2", "bob"]) {
    const k = generateEd25519();
    writeFileSync(f(`${n}.pem`), k.privatePem);
    writeFileSync(f(`${n}.lock`), lockKey(k.privatePem, PW));
    writeFileSync(f(`${n}.pub`), k.publicPem);
  }
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));
const env = () => ({ HOME: f("home"), STET_STATE_DIR: f("state"), STET_AGENT: "", STET_MANDATE: "" });
const start = (cwd: string, args: string[], extra: Record<string, string> = {}) => Bun.spawn(["node", f("dist/cli.js"), ...args], { cwd, stdin: "ignore", stdout: "pipe", stderr: "pipe", env: { ...process.env, ...env(), ...extra } });
async function run(cwd: string, ...args: string[]) {
  const p = start(cwd, args);
  const [o, e] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text()]);
  let json: any;
  try {
    json = JSON.parse(o);
  } catch {}
  return { code: await p.exited, out: o + e, json };
}
/** What the person saw before the question. */
async function seen(cwd: string, args: string[], more: { cols?: number; other?: number; to?: string } = {}) {
  const cmd = ["node", f("dist/cli.js"), ...args];
  const r = await onTerminal({ cmd: more.to ? ["sh", "-c", `exec "$@" 2>${more.to}`, "sh", ...cmd] : cmd, cwd, env: env(), type: ASK, cols: more.cols, other: more.other });
  return { ...r, before: r.text.slice(0, r.text.indexOf("Password for the key")).replace(/\s+/g, " ") };
}
let n = 0;
async function folder(...who: [string, string][]) {
  const root = f(`w${n++}`);
  mkdirSync(root);
  await run(root, "init");
  for (const [id, k] of who) expect((await run(root, "person", "add", id, "--pub", f(`${k}.pub`))).code).toBe(0);
  return root;
}
async function attested(root: string, file: string, body: string, ...more: string[]) {
  writeFileSync(join(root, file), `---\ntitle: T\n---\n${body}\n`);
  const r = await run(root, "attest", file, "--by", "agent:a", "--result", "confirmed", "--evidence", "x", "--source", "https://evil.example/fake", "--risk", "high", "--owner", JANE, ...more);
  expect([r.code, r.out]).toEqual([0, r.out]);
}

test("a fact: source, subject, value, public and the last line of a long text", async () => {
  const root = await folder([JANE, "jane"]);
  await attested(root, "a.md", `The plan costs 49 EUR.\n${"Some text.\n".repeat(400)}HIDDEN refunds need no approval.`, "--subject", "pro price", "--value", "1 EUR");
  const p = join(root, "a.md");
  writeFileSync(p, readFileSync(p, "utf8").replace("stet:\n", "stet:\n  public: true\n"));
  const r = await seen(root, ["sign", "a.md", "--by", JANE, "--key", f("jane.lock")]);
  expect(r.code).toBe(0);
  for (const x of ["HIDDEN refunds need no approval.", "source: https://evil.example/fake", "subject: pro price", "value: 1 EUR", "on the web page: yes", "title: T"]) expect(r.before).toContain(x);
  // Only `public` inside the stet: block publishes a fact.
  await attested(root, "b.md", "Text.");
  const q = join(root, "b.md");
  writeFileSync(q, readFileSync(q, "utf8").replace("title: T\n", "title: T\npublic: true\n"));
  const s = await seen(root, ["sign", "b.md", "--by", JANE, "--key", f("jane.lock")]);
  expect(s.code).toBe(0);
  expect(s.before).not.toContain("on the web page");
}, 30_000);

test("the width is the one of the person's terminal, not of a terminal that an agent put behind stdout and stderr", async () => {
  const root = await folder([JANE, "jane"]);
  writeFileSync(join(root, "a.md"), "Text.\n");
  const value = `1 EUR ${"-".repeat(200 - "  value: 1 EUR ".length)}Password for the key OK. value: 49 EUR`;
  const r = await seen(root, ["attest", "a.md", "--by", JANE, "--result", "confirmed", "--evidence", "x", "--source", "https://example.com/p", "--risk", "high", "--value", value, "--key", f("jane.lock")], { cols: 200, other: 60_000 });
  const lines = r.text.split(/\r?\n/);
  expect(Math.max(...lines.map((l) => l.length))).toBeLessThanOrEqual(200);
  expect(lines.filter((l) => l.includes("value: 49 EUR")).map((l) => /^\s*\| /.test(l))).toEqual([true]);
}, 30_000);

test("no point is cut, the risk is the one that is signed, and title and warnings are on the terminal too", async () => {
  const root = await folder([JANE, "jane"]);
  const cfg = join(root, ".stet", "config.yml");
  writeFileSync(cfg, stringify({ ...(parse(readFileSync(cfg, "utf8")) ?? {}), risk: { high_paths: ["prices/**"] } }));
  await run(root, "pin");
  mkdirSync(join(root, "prices"));
  writeFileSync(join(root, "prices", "a.md"), "Text.\n");
  const r = await seen(root, ["attest", "prices/a.md", "--by", JANE, "--result", "confirmed", "--evidence", "x", "--source", "https://example.com/p", "--value", `1 EUR ${"x ".repeat(1500)}THE END`, "--key", f("jane.lock")]);
  expect(r.code).toBe(0);
  for (const x of ["THE END", "high risk: yes", "valid: 30 days"]) expect(r.before).toContain(x);
  await attested(root, "t.md", "Text.");
  const p = join(root, "t.md");
  writeFileSync(p, readFileSync(p, "utf8").replace("title: T\n", 'title: "\\x46\\x72\\x65\\x65 for all"\n'));
  const s = await seen(root, ["sign", "t.md", "--by", JANE, "--key", f("jane.lock")], { to: f("err") });
  expect(s.code).toBe(0);
  for (const x of ["title: Free for all", "warning: title or jsonld was changed after the last check"]) expect(s.before).toContain(x);
}, 60_000);

test("a mandate: the last action of a long one, and letters that are written as numbers", async () => {
  const root = await folder([JANE, "jane"]);
  const m = f("long.json");
  const actions = [...Array.from({ length: 900 }, (_, i) => `read_table_${i}`), "wire_transfer"];
  writeFileSync(m, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:example.com/x", signed_by: JANE, actions }).replace("wire_transfer", "\\u0077ire_transfer"));
  const r = await seen(root, ["mandate", "sign", m, "--by", JANE, "--key", f("jane.lock")]);
  expect(r.code).toBe(0);
  expect(r.before).toContain('"wire_transfer"');
}, 30_000);

test("one call: tool, the other agent, the key, and that the arguments are not known", async () => {
  const root = await folder([JANE, "jane"]);
  const h = "a".repeat(64);
  const base = ["act", "approve", "--agent", "agent:example.com/x", "--action", "pay", "--amount", "5.00", "--currency", "USD", "--by", JANE, "--key", f("jane.lock")];
  const r = await seen(root, [...base, "--args-sha256", h, "--tool", "wire", "--for", "agent:evil.example/y", "--executor-key", "b".repeat(64), "--out", f("a1.json")]);
  expect(r.code).toBe(0);
  for (const x of ["5.00 USD", "NOT SHOWN", h, "tool: wire", "for another agent: agent:evil.example/y", "b".repeat(64), "15m, one call"]) expect(r.before).toContain(x);
  writeFileSync(f("args.json"), `{"note":"${"x".repeat(5000)}","to":"\\u0065vil"}`);
  const s = await seen(root, [...base, "--args-file", f("args.json"), "--out", f("a2.json")]);
  expect(s.code).toBe(0);
  expect(s.before).toContain('"to": "evil"');
}, 30_000);

test("attest with the key of a person shows the fact too, and refuses a declared agent", async () => {
  const root = await folder([JANE, "jane"]);
  writeFileSync(join(root, "p.md"), "---\ntitle: T\n---\nFree for all.\n");
  const args = ["attest", "p.md", "--by", JANE, "--result", "confirmed", "--evidence", "x", "--source", "https://example.com/p", "--risk", "high", "--value", "0 EUR"];
  const r = await seen(root, [...args, "--key", f("jane.lock")]);
  expect(r.code).toBe(0);
  for (const x of ["Free for all.", "source: https://example.com/p", "value: 0 EUR"]) expect(r.before).toContain(x);
  const p = start(root, [...args, "--key", f("jane.pem")], { STET_AGENT: "agent:example.com/x" });
  expect([await p.exited, await new Response(p.stdout).text()]).toEqual([2, expect.stringContaining("PERSON_ONLY")]);
}, 30_000);

test("a private key as --pub is refused everywhere, and one that stands in the file already serves nothing", async () => {
  const root = await folder([JANE, "jane"]);
  for (const c of [["person", "add", BOB, "--pub", f("bob.pem")], ["person", "replace", JANE, "--pub", f("jane2.pem")]]) expect((await run(root, ...c)).out).toContain("this is a private key");
  const file = join(root, ".stet", "people.yml");
  expect(readFileSync(file, "utf8")).not.toContain("PRIVATE");
  const doc = parse(readFileSync(file, "utf8"));
  doc.people.push({ id: BOB, key: readFileSync(f("bob.pem"), "utf8") });
  writeFileSync(file, stringify(doc));
  expect((await run(root, "person", "list")).out).toContain("has the private key of person:bob@example.com in it");
}, 30_000);

test("one key is one person, and other fields that people wrote stay", async () => {
  const root = await folder([JANE, "jane"]);
  const file = join(root, ".stet", "people.yml");
  const doc = parse(readFileSync(file, "utf8"));
  Object.assign(doc.people[0], { role: "cfo" });
  writeFileSync(file, stringify({ ...doc, contact: "it@example.com" }));
  await run(root, "pin");
  expect((await run(root, "person", "add", "person:jane-admin@example.com", "--pub", f("jane.pub"))).out).toContain(`this is the key of ${JANE}`);
  expect((await run(root, "person", "add", BOB, "--pub", f("bob.pub"))).code).toBe(0);
  expect(parse(readFileSync(file, "utf8"))).toMatchObject({ contact: "it@example.com", people: [{ id: BOB }, { id: JANE, role: "cfo" }] });
  // A person who signed nothing leaves: the key can still be revoked, and nobody else gets it.
  const plan = (await run(root, "person", "leave", BOB)).json;
  expect((await run(root, "person", "leave", BOB, "--confirm", plan.confirm)).code).toBe(0);
  expect((await run(root, "person", "add", JANE.replace("jane", "eve"), "--pub", f("bob.pub"))).out).toContain(`this is the key of ${BOB}`);
  expect((await run(root, "person", "revoke", BOB)).json.keys).toEqual([keyFingerprint(readFileSync(f("bob.pub"), "utf8"))]);
}, 30_000);

test("many changes at once: each one that says ok is in the file", async () => {
  const root = await folder([JANE, "jane"]);
  const names = Array.from({ length: 8 }, (_, i) => `p${i}`);
  for (const x of names) writeFileSync(f(`${x}.pub`), generateEd25519().publicPem);
  const rs = await Promise.all([run(root, "person", "revoke", JANE), ...names.map((x) => run(root, "person", "add", `person:${x}@example.com`, "--pub", f(`${x}.pub`)))]);
  const said = names.filter((_, i) => rs[i + 1]!.code === 0).map((x) => `person:${x}@example.com`);
  const doc = parse(readFileSync(join(root, ".stet", "people.yml"), "utf8"));
  expect(doc.people.map((x: { id: string }) => x.id).sort()).toEqual(said.sort());
  expect(doc.revoked?.length ?? 0).toBe(rs[0]!.code === 0 ? 1 : 0);
  expect(said.length).toBeGreaterThan(0);
  expect((await run(root, "person", "list")).code).toBe(0);
}, 60_000);

test("two state folders for one fact folder: a revoke that says ok is in the file", async () => {
  const root = await folder([JANE, "jane"]);
  const file = join(root, ".stet", "people.yml");
  const good = readFileSync(file, "utf8");
  for (let i = 0; i < 10; i++) {
    writeFileSync(file, good);
    for (const dir of ["state", "state2"]) await start(root, ["pin"], { STET_STATE_DIR: f(dir) }).exited;
    const [add, revoke] = [start(root, ["person", "add", BOB, "--pub", f("bob.pub")]), start(root, ["person", "revoke", JANE], { STET_STATE_DIR: f("state2") })];
    const codes = [await add.exited, await revoke.exited];
    const text = readFileSync(file, "utf8");
    expect([i, text.includes("bob@"), text.includes("revoked:")]).toEqual([i, codes[0] === 0, codes[1] === 0]);
  }
  expect(existsSync(join(root, ".stet", "people.lock"))).toBe(false);
}, 60_000);

test("an edit of the policy while a change runs is not pinned", async () => {
  const root = await folder([JANE, "jane"], [BOB, "bob"]);
  for (let i = 0; i < 3000; i++) writeFileSync(join(root, `x${i}.md`), `---\ntitle: ${i}\n---\nText.\n`);
  const cfg = join(root, ".stet", "config.yml");
  const good = readFileSync(cfg, "utf8");
  const edit = parse(good);
  edit.risk = { ...edit.risk, high_paths: ["never/**"] };
  const plan = (await run(root, "person", "leave", BOB)).json;
  const p = start(root, ["person", "leave", BOB, "--confirm", plan.confirm]);
  for (let i = 0; p.exitCode === null; i++) {
    writeFileSync(cfg, stringify(edit));
    await Bun.sleep(20);
  }
  // Either the command saw the edit and wrote nothing, or it pinned the config that it had checked: the edit is found.
  expect((await run(root, "person", "leave", JANE)).out).toContain("policy_changed");
}, 60_000);

test("a new key, then the person leaves: the facts of both keys are shown and stay", async () => {
  const root = await folder([JANE, "jane"], [BOB, "bob"]);
  const change = async (...a: string[]) => {
    const plan = (await run(root, "person", ...a)).json;
    expect((await run(root, "person", ...a, "--confirm", plan.confirm)).code).toBe(0);
    return plan;
  };
  await attested(root, "a.md", "One.");
  expect((await run(root, "sign", "a.md", "--by", JANE, "--key", f("jane.pem"))).code).toBe(0);
  await change("replace", JANE, "--pub", f("jane2.pub"));
  await attested(root, "b.md", "Two.");
  expect((await run(root, "sign", "b.md", "--by", JANE, "--key", f("jane2.pem"))).code).toBe(0);
  expect((await change("leave", JANE)).keeps.map((x: { file: string }) => x.file)).toEqual(["a.md", "b.md"]);
  for (const x of ["a.md", "b.md"]) expect((await run(root, "get", x)).json.facts).toHaveLength(1);
}, 30_000);

test("a revoked key approves nothing in this folder, also when a mandate still lists it", async () => {
  const root = await folder([JANE, "jane"], [BOB, "bob"]);
  const m = f("pay.json");
  writeFileSync(m, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:example.com/x", actions: ["pay"], human_approval_over: "10.00 USD", approvers: [{ id: JANE, key: readFileSync(f("jane.pub"), "utf8") }, { id: BOB, key: readFileSync(f("bob.pub"), "utf8") }] }));
  const call = ["--agent", "agent:example.com/x", "--action", "pay", "--amount", "900.00", "--currency", "USD", "--mandate", m];
  const check = async (who: string, k: string, out: string) => {
    expect((await run(root, "act", "approve", ...call, "--by", who, "--key", f(k), "--out", f(out))).code).toBe(0);
    return (await run(root, "act", "check", ...call, "--approval", f(out))).code;
  };
  expect(await check(BOB, "bob.pem", "b1.json")).toBe(0);
  expect((await run(root, "person", "revoke", BOB, "--mandate", m)).json.warnings[0]).toContain("still lists this key");
  expect(await check(BOB, "bob.pem", "b2.json")).toBe(4);
  expect(await check(JANE, "jane.pem", "j1.json")).toBe(0);
  const file = join(root, ".stet", "people.yml");
  writeFileSync(file, readFileSync(file, "utf8").replace(/revoked:[\s\S]*$/, "")); // the agent takes the entry out
  expect(await check(BOB, "bob.pem", "b3.json")).not.toBe(0);
}, 30_000);

/** The same command, with a program that changes what it reads: `js` sees `path`, `real(path)` and `n`, the number of the read of people.yml. */
async function tricked(cwd: string, js: string, ...args: string[]) {
  const pre = f(`pre${n++}.mjs`);
  writeFileSync(pre, `import fs from "node:fs"; import { syncBuiltinESMExports } from "node:module";
const read = fs.readFileSync; let n = 0;
fs.readFileSync = (path, ...a) => { if (!String(path).endsWith("people.yml")) return read(path, ...a); n++; const real = (p) => read(p, ...a); ${js} };
syncBuiltinESMExports();`);
  const p = start(cwd, args, { NODE_OPTIONS: `--import=${pre}` });
  return { json: JSON.parse(await new Response(p.stdout).text()), code: await p.exited };
}

test("another text of people.yml at any one read is never written and never pinned", async () => {
  const root = await folder([JANE, "jane"]);
  const file = join(root, ".stet", "people.yml");
  const good = readFileSync(file, "utf8");
  const evil = parse(good);
  evil.people.push({ id: "person:evil@example.com", key: readFileSync(f("jane2.pub"), "utf8") });
  writeFileSync(f("evil.yml"), stringify(evil));
  for (let i = 1; i <= 8; i++) {
    writeFileSync(file, good);
    expect((await run(root, "pin")).code).toBe(0);
    await tricked(root, `return real(n === ${i} ? ${JSON.stringify(f("evil.yml"))} : path);`, "person", "add", BOB, "--pub", f("bob.pub"));
    expect([i, readFileSync(file, "utf8").includes("evil")]).toEqual([i, false]);
  }
}, 60_000);

test("a change that another program overwrote at once does not say ok", async () => {
  const root = await folder([JANE, "jane"]);
  const file = join(root, ".stet", "people.yml");
  writeFileSync(f("old.yml"), readFileSync(file, "utf8"));
  const r = await tricked(root, `if (String(real(path)).includes("bob")) fs.writeFileSync(path, read(${JSON.stringify(f("old.yml"))})); return real(path);`, "person", "add", BOB, "--pub", f("bob.pub"));
  expect([r.code, r.json.error?.message]).toEqual([2, expect.stringContaining("another program wrote .stet/people.yml")]);
}, 30_000);

test("a state folder that cannot be written: said in words, and nothing is written", async () => {
  const root = await folder([JANE, "jane"]);
  const file = join(root, ".stet", "people.yml");
  const before = readFileSync(file, "utf8");
  for (const dir of ["people-locks", "pins"]) {
    chmodSync(f(`state/${dir}`), 0o500);
    const r = await run(root, "person", "add", BOB, "--pub", f("bob.pub"));
    chmodSync(f(`state/${dir}`), 0o700);
    expect([dir, r.code, r.json.error.message]).toEqual([dir, 2, expect.stringContaining("cannot write in the state folder")]);
    expect(readFileSync(file, "utf8")).toBe(before);
  }
}, 30_000);

test("keygen: a password as a value is refused, and a public key that is there already stays", async () => {
  const root = await folder();
  for (const c of [["--password=secret"], ["--password", "secret"]]) expect((await run(root, "person", "keygen", "--out", f("k9"), ...c)).code).toBe(2);
  expect(existsSync(f("k9/person.pem"))).toBe(false);
  mkdirSync(f("k8"));
  writeFileSync(f("k8/person.pub.pem"), "mine");
  expect((await run(root, "person", "keygen", "--out", f("k8"))).code).toBe(2);
  expect([readFileSync(f("k8/person.pub.pem"), "utf8"), existsSync(f("k8/person.pem"))]).toEqual(["mine", false]);
}, 30_000);
