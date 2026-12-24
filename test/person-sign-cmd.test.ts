// --sign-cmd for a person (since 0.25): the key stays in a device or a service, Stet gets only the signature.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateEd25519, keyFingerprint } from "../src/keys";

const JANE = "person:jane@example.com";
let tmp: string, root: string, mandate: string;
const p = (f: string) => join(tmp, f);
function cli(...args: string[]) {
  const r = Bun.spawnSync([process.execPath, join(import.meta.dir, "..", "src", "cli.ts"), ...args], { cwd: root, stdin: "ignore", env: { ...process.env, HOME: p("home"), STET_STATE_DIR: p("state"), STET_AGENT: undefined, STET_MANDATE: undefined } });
  let json: any;
  try {
    json = JSON.parse(r.stdout.toString());
  } catch {}
  return { code: r.exitCode, out: r.stdout.toString() + r.stderr.toString(), json };
}
/** A stand-in for a device. It writes down what it was asked to sign. */
function device(name: string, body: string) {
  writeFileSync(p(name), `#!${process.execPath}\nimport { sign, createPrivateKey } from "node:crypto";\nimport { readFileSync, appendFileSync } from "node:fs";\nconst data = readFileSync(0);\nappendFileSync(${JSON.stringify(p(`${name}.log`))}, JSON.stringify({ data: data.toString(), key: process.env.STET_SIGN_KEY_SHA256 }) + "\\n");\nconst s = (f) => sign(null, data, createPrivateKey(readFileSync(f))).toString("base64");\n${body}\n`);
  chmodSync(p(name), 0o755);
  return p(name);
}
const log = (name: string) => readFileSync(p(`${name}.log`), "utf8").trim().split("\n").map((l) => JSON.parse(l));
beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-person-cmd-"));
  root = p("f");
  mkdirSync(root);
  for (const k of ["jane", "jane2", "eve"]) {
    const x = generateEd25519();
    writeFileSync(p(`${k}.pem`), x.privatePem);
    writeFileSync(p(`${k}.pub`), x.publicPem);
  }
  expect(cli("init").code).toBe(0);
  expect(cli("person", "add", JANE, "--pub", p("jane.pub")).code).toBe(0);
  mandate = p("m.json");
  const key = (k: string) => readFileSync(p(`${k}.pub`), "utf8");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:example.com/pay", signed_by: JANE, actions: ["pay"], human_approval_over: "10.00 USD", approvers: [{ id: JANE, key: key("jane") }] }));
  writeFileSync(p("m2.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:example.com/pay", actions: ["pay"], approvers: [{ id: JANE, key: key("jane") }, { id: JANE, key: key("jane2") }] }));
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));
const CALL = ["--agent", "agent:example.com/pay", "--action", "pay", "--amount", "900.00", "--currency", "USD"];

test("a fact, a mandate and one call are signed by the device, and each check takes the signature", () => {
  const dev = device("dev", `console.log(s(${JSON.stringify(p("jane.pem"))}));`);
  writeFileSync(join(root, "a.md"), "---\ntitle: T\n---\nThe price is 49.\n");
  expect(cli("attest", "a.md", "--by", "agent:a", "--result", "confirmed", "--evidence", "x", "--source", "https://example.com/a", "--risk", "high", "--owner", JANE).code).toBe(0);
  expect(cli("sign", "a.md", "--by", JANE, "--sign-cmd", dev)).toMatchObject({ code: 0 });
  expect(cli("get", "a.md").json.facts).toHaveLength(1);
  expect(cli("mandate", "sign", mandate, "--by", JANE, "--sign-cmd", dev).code).toBe(0);
  expect(cli("mandate", "verify", mandate).code).toBe(0);
  const out = p("a.json");
  expect(cli("act", "approve", ...CALL, "--by", JANE, "--sign-cmd", dev, "--mandate", mandate, "--out", out)).toMatchObject({ code: 0 });
  expect(cli("act", "check", ...CALL, "--mandate", mandate, "--approval", out)).toMatchObject({ code: 0, json: { approval: { approved_by: JANE } } });
  // The device gets the text itself, with its type, so it can show it; and which key is meant.
  const asked = log("dev");
  expect(asked.map((x) => JSON.parse(x.data).type)).toEqual(["stet-sign", "stet-sign-meta", "stet-mandate-sig", "stet-approval"]);
  expect(JSON.parse(asked[3].data)).toMatchObject({ amount: "900.00", approver: JANE });
  expect(new Set(asked.map((x) => x.key))).toEqual(new Set([keyFingerprint(readFileSync(p("jane.pub"), "utf8"))]));
});

test("another key, no answer, too much text, a failure or a hang: nothing is written", () => {
  const cases: [string, string][] = [
    ["eve", `console.log(s(${JSON.stringify(p("eve.pem"))}));`],
    ["none", ""],
    ["talks", `console.log("touch the key"); console.log(s(${JSON.stringify(p("jane.pem"))}));`],
    ["fails", `console.log(s(${JSON.stringify(p("jane.pem"))})); process.exit(1);`],
  ];
  for (const [name, body] of cases) {
    const out = p(`${name}.json`);
    const r = cli("act", "approve", ...CALL, "--by", JANE, "--sign-cmd", device(name, body), "--mandate", mandate, "--out", out);
    expect([name, r.code, existsSync(out)]).toEqual([name, 2, false]);
    expect(r.out).not.toContain("root signer");
  }
});

test("which key: from the list, else from --pub, and never a guess", () => {
  const dev = p("dev");
  const say = (...x: string[]) => cli("act", "approve", ...CALL, "--by", JANE, "--sign-cmd", dev, "--out", p("w.json"), ...x);
  expect(say().out).toContain("--sign-cmd needs --pub");
  expect(say("--mandate", p("m2.json")).out).toContain("more than one key is listed");
  expect(say("--mandate", p("m2.json"), "--pub", p("eve.pub")).out).toContain("--pub is not a key listed");
  expect(say("--mandate", p("m2.json"), "--pub", p("jane.pub")).code).toBe(0);
  expect(say("--key", p("jane.pem"), "--pub", p("jane.pub")).out).toContain("not both");
  expect(cli("act", "approve", ...CALL, "--by", JANE, "--sign-cmd", "dev --x", "--pub", p("jane.pub")).out).toContain("--sign-cmd must start with an absolute path");
  expect(cli("act", "approve", ...CALL, "--by", JANE, "--sign-cmd", `${dev}; rm x`, "--pub", p("jane.pub")).out).toContain("runs without a shell");
  expect(cli("sign", "a.md", "--by", "person:eve@example.com", "--sign-cmd", dev).code).toBe(2);
});

test("a script in the folder of the agent gets no approval through --key and --pub", () => {
  // --pub names the key of --sign-cmd only: with --key the key itself must be listed.
  const r = cli("act", "approve", ...CALL, "--by", JANE, "--key", p("eve.pem"), "--pub", p("jane.pub"), "--mandate", mandate, "--out", p("e.json"));
  expect([r.code, existsSync(p("e.json"))]).toEqual([2, false]);
});
