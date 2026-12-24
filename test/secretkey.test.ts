// A key with a password (src/secretkey.ts): the file format, and the question on a real terminal with the Node build.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateEd25519, isLocked, keyFingerprint, privateKeyFromPem, publicPemOf } from "../src/keys";
import { loadPrivateKey } from "../src/loadkey";
import { mandateSigPath } from "../src/mandatesig";
import { lockedPublicKey, lockKey, unlockKey, WrongPassword } from "../src/secretkey";

const PW = "correct horse battery";
let tmp: string;
beforeAll(async () => {
  tmp = mkdtempSync(join(tmpdir(), "stet-locked-"));
  mkdirSync(join(tmp, "f"));
  expect((await Bun.build({ entrypoints: [join(import.meta.dir, "..", "src", "cli.ts")], target: "node", outdir: join(tmp, "dist"), naming: "cli.js" })).success).toBe(true);
  writeFileSync(join(tmp, "dist", "package.json"), '{"type":"module"}');
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

describe("the file", () => {
  const k = generateEd25519();
  const text = lockKey(k.privatePem, PW);
  const doc = () => JSON.parse(Buffer.from(text.split("\n").slice(1, -2).join(""), "base64").toString());
  const wrap = (d: unknown) => `-----BEGIN STET ENCRYPTED PRIVATE KEY-----\n${Buffer.from(JSON.stringify(d)).toString("base64")}\n-----END STET ENCRYPTED PRIVATE KEY-----\n`;

  test("opens with the password only, and has no part of the key in it", () => {
    expect(isLocked(text)).toBe(true);
    expect(unlockKey(text, PW)).toBe(k.privatePem);
    expect(() => unlockKey(text, `${PW} `)).toThrow(WrongPassword);
    expect(lockedPublicKey(text)).toBe(k.publicPem);
    expect(Buffer.from(text.split("\n").slice(1, -2).join(""), "base64").toString()).not.toContain(k.privatePem.split("\n")[1]!);
    expect(lockKey(k.privatePem, PW)).not.toBe(text); // a new salt each time
    expect(() => lockKey(k.privatePem, "short pass")).toThrow("12 characters");
  });
  test("the same letters in another Unicode form are the same password", () => {
    expect(unlockKey(lockKey(k.privatePem, "Schl\u00fcsselbund 1"), "Schlu\u0308sselbund 1")).toBe(k.privatePem);
  });
  test("a changed file does not open: another public key, a cheap or a huge derivation, a short tag, other bytes", () => {
    const other = generateEd25519().publicPem;
    expect(() => unlockKey(wrap({ ...doc(), public_key: other }), PW)).toThrow(WrongPassword);
    const flip = Buffer.from(doc().data, "base64");
    flip[0]! ^= 1;
    expect(() => unlockKey(wrap({ ...doc(), data: flip.toString("base64") }), PW)).toThrow(WrongPassword);
    for (const d of [{ ...doc(), kdf: { ...doc().kdf, N: 2 } }, { ...doc(), kdf: { ...doc().kdf, N: 2 ** 30 } }, { ...doc(), tag: "AAAA" }, { ...doc(), v: 2 }, null, [], "x"]) expect(() => unlockKey(wrap(d), PW)).toThrow("damaged, or a newer Stet");
    expect(unlockKey(wrap(doc()), PW)).toBe(k.privatePem);
  });
  test("a part of Stet that cannot ask says so and does not take it for no key", () => {
    expect(() => privateKeyFromPem(text)).toThrow("only a command that a person runs in a terminal");
  });
  test("without a password nothing changes", () => {
    const f = join(tmp, "plain.pem");
    writeFileSync(f, k.privatePem);
    expect(publicPemOf(loadPrivateKey(f))).toBe(k.publicPem);
  });
});

/** The Node build on a terminal of its own. `type`: what the person types, each after the text that Stet shows. */
const PTY = `
import json, os, pty, select, sys, termios, time
job = json.load(sys.stdin)
r, w = os.pipe()
pid, fd = pty.fork()
if pid == 0:
    os.close(w)
    if job.get("stdin") is not None: os.dup2(r, 0)
    os.chdir(job["cwd"]); os.execvpe(job["cmd"][0], job["cmd"], {**os.environ, **job["env"]})
os.close(r)
if job.get("stdin") is not None: os.write(w, job["stdin"].encode())
os.close(w)
out, at, end, echo, steps = b"", 0, time.time() + 25, [], job["type"]
while time.time() < end:
    if select.select([fd], [], [], 0.05)[0]:
        try: d = os.read(fd, 65536)
        except OSError: break
        if not d: break
        out += d
    if steps and steps[0][0].encode() in out[at:]:
        time.sleep(0.15)
        for name, content in (steps[0][2] if len(steps[0]) > 2 else {}).items(): open(name, "w").write(content)
        echo.append(bool(termios.tcgetattr(fd)[3] & termios.ECHO))
        at = len(out); os.write(fd, steps.pop(0)[1].encode())
_, st = os.waitpid(pid, 0)
print(json.dumps({"text": out.decode("utf8", "replace"), "code": os.waitstatus_to_exitcode(st), "echo": echo, "left": len(steps)}))
`;
async function terminal(args: string[], type: [string, string, Record<string, string>?][], stdin?: string, sh?: string) {
  const env = { HOME: join(tmp, "home"), STET_STATE_DIR: join(tmp, "state"), STET_AGENT: "" };
  const p = Bun.spawn(["python3", "-I", "-c", PTY], { stdin: new Blob([JSON.stringify({ cmd: [...(sh ? ["/bin/sh", "-c", sh, "sh"] : []), "node", join(tmp, "dist", "cli.js"), ...args], cwd: join(tmp, "f"), env, type, stdin })]), stdout: "pipe", stderr: "inherit" });
  return JSON.parse(await new Response(p.stdout).text()) as { text: string; code: number; echo: boolean[]; left: number };
}
const APPROVE = ["act", "approve", "--agent", "agent:example.com/pay", "--action", "pay", "--amount", "900.00", "--currency", "USD", "--by", "person:jane@example.com"];

describe("on a terminal", () => {
  const dir = () => join(tmp, "jane");
  test("keygen asks twice, shows nothing, and the key signs only with the password", async () => {
    const g = await terminal(["person", "keygen", "--out", dir()], [["New password", `${PW}\r`], ["again", `${PW}\r`]]);
    expect(g).toMatchObject({ code: 0, left: 0, echo: [false, false] });
    expect(g.text).not.toContain(PW);
    expect(g.text).not.toContain("no password");
    const file = join(dir(), "person.pem");
    expect(isLocked(readFileSync(file, "utf8"))).toBe(true);
    expect(statSync(file).mode & 0o777).toBe(0o600);

    const out = join(tmp, "a.json");
    const a = await terminal([...APPROVE, "--key", file, "--out", out], [["Password for the key", "wrong password 1\r"], ["Password for the key", `x\u007f${PW}\r`]]);
    expect(a).toMatchObject({ code: 0, left: 0, echo: [false, false] });
    // The person sees what they sign before they type.
    expect(a.text.indexOf("900.00 USD")).toBeGreaterThan(-1);
    expect(a.text.indexOf("900.00 USD")).toBeLessThan(a.text.indexOf("Password for the key"));
    expect(a.text).toContain(keyFingerprint(readFileSync(join(dir(), "person.pub.pem"), "utf8")).slice(0, 16));
    expect(JSON.parse(readFileSync(out, "utf8"))).toMatchObject({ approver: "person:jane@example.com", amount: "900.00" });
  }, 60_000);

  test("the locked key may come on stdin; the password still comes from the terminal", async () => {
    const out = join(tmp, "b.json");
    const r = await terminal([...APPROVE, "--key", "-", "--out", out], [["Password for the key", `${PW}\r`]], readFileSync(join(dir(), "person.pem"), "utf8"));
    expect(r).toMatchObject({ code: 0, left: 0, echo: [false] });
    expect(existsSync(out)).toBe(true);
  }, 30_000);

  test("three wrong passwords, Ctrl-C, a short password and two different ones: nothing is written", async () => {
    const out = join(tmp, "c.json");
    const file = join(dir(), "person.pem");
    const ask = "Password for the key";
    const [wrong, stop, short, two] = await Promise.all([
      terminal([...APPROVE, "--key", file, "--out", out], [[ask, "a\r"], [ask, "b\r"], [ask, "c\r"]]),
      terminal([...APPROVE, "--key", file, "--out", out], [[ask, "half\u0003"]]),
      terminal(["person", "keygen", "--out", join(tmp, "k1")], [["New password", "short\r"]]),
      terminal(["person", "keygen", "--out", join(tmp, "k2")], [["New password", `${PW}\r`], ["again", `${PW}x\r`]]),
    ]);
    expect([wrong.code, stop.code, short.code, two.code]).toEqual([2, 2, 2, 2]);
    expect(wrong.text).toContain("wrong password");
    expect(stop.text).toContain("cancelled");
    expect([existsSync(out), existsSync(join(tmp, "k1", "person.pem")), existsSync(join(tmp, "k2", "person.pem"))]).toEqual([false, false, false]);
  }, 60_000);

  test("lock puts a password on a key that the person has already; the public key stays the same", async () => {
    const k = generateEd25519();
    const old = join(tmp, "old.pem");
    writeFileSync(old, k.privatePem);
    const r = await terminal(["person", "lock", "--key", old, "--out", join(tmp, "locked")], [["New password", `${PW}\r`], ["again", `${PW}\r`]]);
    expect(r).toMatchObject({ code: 0, left: 0 });
    expect(r.text).toContain("delete");
    const text = readFileSync(join(tmp, "locked", "person.pem"), "utf8");
    expect(unlockKey(text, PW)).toBe(k.privatePem);
    expect(readFileSync(join(tmp, "locked", "person.pub.pem"), "utf8")).toBe(k.publicPem);
    expect(readFileSync(old, "utf8")).toBe(k.privatePem); // Stet deletes nothing
  }, 30_000);
});

describe("the file changes while the person types", () => {
  const JANE = "person:jane@example.com";
  const root = () => join(tmp, "f");
  beforeAll(async () => {
    const run = (...a: string[]) => {
      const p = Bun.spawnSync(["node", join(tmp, "dist", "cli.js"), ...a], { cwd: root(), stdin: "ignore", env: { ...process.env, HOME: join(tmp, "home"), STET_STATE_DIR: join(tmp, "state"), STET_AGENT: undefined } });
      if (p.exitCode !== 0) throw new Error(p.stdout.toString() + p.stderr.toString());
    };
    const k = generateEd25519();
    writeFileSync(join(tmp, "j.pem"), lockKey(k.privatePem, PW));
    writeFileSync(join(tmp, "j.pub"), k.publicPem);
    run("init");
    run("person", "add", JANE, "--pub", join(tmp, "j.pub"));
    writeFileSync(join(root(), "a.md"), "---\ntitle: T\n---\nThe price is 49.\n");
    run("attest", "a.md", "--by", "agent:a", "--result", "confirmed", "--evidence", "x", "--source", "https://example.com/a", "--risk", "high", "--owner", JANE);
  });
  const SIGN = () => ["sign", "a.md", "--by", JANE, "--key", join(tmp, "j.pem")];
  const file = () => join(root(), "a.md");

  test("a fact: another text, title or source is not signed", async () => {
    const good = readFileSync(file(), "utf8");
    for (const [from, to] of [["price is 49", "price is 1"], ["title: T", "title: Free"], ["example.com/a", "example.com/b"]]) {
      const bad = good.replace(from!, to!);
      expect(bad).not.toBe(good);
      const r = await terminal(SIGN(), [["Password for the key", `${PW}\r`, { [file()]: bad }]]);
      expect([from, r.code, r.left]).toEqual([from, 2, 0]);
      expect(r.text).toContain("the file changed");
      expect(readFileSync(file(), "utf8")).toBe(bad); // no signature in it
      writeFileSync(file(), good);
    }
    const ok = await terminal(SIGN(), [["Password for the key", `${PW}\r`]]);
    expect(ok.code).toBe(0);
    expect(ok.text.indexOf("The price is 49.")).toBeGreaterThan(-1);
    expect(ok.text.indexOf("The price is 49.")).toBeLessThan(ok.text.indexOf("Password for the key"));
  }, 60_000);

  test("a mandate: the person sees its text, and only that text is signed", async () => {
    const m = join(tmp, "mandate.json");
    const doc = (actions: string[]) => JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:example.com/x", signed_by: JANE, actions });
    const args = ["mandate", "sign", m, "--by", JANE, "--key", join(tmp, "j.pem")];
    writeFileSync(m, doc(["read"]));
    const r = await terminal(args, [["Password for the key", `${PW}\r`, { [m]: doc(["read", "pay"]) }]]);
    expect(r).toMatchObject({ code: 2, left: 0 });
    expect(r.text).toContain("changed");
    expect(existsSync(mandateSigPath(m))).toBe(false);
    writeFileSync(m, doc(["read"]));
    const ok = await terminal(args, [["Password for the key", `${PW}\r`]]);
    expect(ok.code).toBe(0);
    expect(ok.text.slice(0, ok.text.indexOf("Password for the key"))).toContain('"actions":["read"]');
    expect(existsSync(mandateSigPath(m))).toBe(true);
  }, 60_000);

  test("no password is asked when the person cannot see what it is for", async () => {
    const r = await terminal(SIGN(), [], undefined, `exec "$@" 2>${join(tmp, "err.log")}`);
    expect(r.code).toBe(2);
    expect(r.text).not.toContain("Password");
    expect(readFileSync(join(tmp, "err.log"), "utf8") + r.text).toContain("2>");
  }, 30_000);
});

test("without a terminal: a locked key and --password are refused, and keygen says that the key is open", () => {
  // setsid: no terminal, as for an agent, a hook or CI. What an agent types into stdin is not the password.
  const run = (args: string[], stdin = "") => {
    const p = Bun.spawnSync(["python3", "-I", "-c", "import os,sys; os.setsid(); os.execvp(sys.argv[1], sys.argv[1:])", "node", join(tmp, "dist", "cli.js"), ...args], {
      cwd: join(tmp, "f"), stdin: Buffer.from(stdin), env: { ...process.env, HOME: join(tmp, "home"), STET_STATE_DIR: join(tmp, "state"), STET_AGENT: undefined },
    });
    return { code: p.exitCode, text: p.stdout.toString() + p.stderr.toString() };
  };
  const file = join(tmp, "l.pem");
  writeFileSync(file, lockKey(generateEd25519().privatePem, PW));
  const r = run([...APPROVE, "--key", file, "--out", join(tmp, "n.json")], `${PW}\n`);
  expect(r.code).toBe(2);
  expect(r.text).toContain("there is no terminal to ask on");
  expect(existsSync(join(tmp, "n.json"))).toBe(false);
  expect(run(["person", "keygen", "--out", join(tmp, "p1"), "--password"])).toMatchObject({ code: 2 });
  expect(existsSync(join(tmp, "p1", "person.pem"))).toBe(false);
  const open = run(["person", "keygen", "--out", join(tmp, "p2")]);
  expect(open.code).toBe(0);
  expect(open.text).toContain("no password");
});
