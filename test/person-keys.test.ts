// A person stays in control (plan-people-and-keys.md, step 1): an agent that says who it is cannot approve for the
// person, a new key says who can read it, and a key of another kind gets an answer that helps.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createPrivateKey, generateKeyPairSync } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateEd25519, privateKeyFromPem } from "../src/keys";

let tmp: string;
beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-person-keys-"));
  mkdirSync(join(tmp, "f"));
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

function cli(args: string[], env: Record<string, string> = {}, stdin?: string) {
  const r = Bun.spawnSync([process.execPath, join(import.meta.dir, "..", "src", "cli.ts"), ...args], {
    cwd: join(tmp, "f"),
    env: { ...process.env, HOME: join(tmp, "home"), STET_STATE_DIR: join(tmp, "state"), STET_AGENT: undefined, ...env },
    stdin: stdin === undefined ? "ignore" : Buffer.from(stdin),
  });
  const out = r.stdout.toString();
  let json: any;
  try {
    json = JSON.parse(out);
  } catch {}
  return { code: r.exitCode, out, err: r.stderr.toString(), json };
}
const JANE = "person:jane@example.com";
const CALL = ["--agent", "agent:example.com/pay", "--action", "pay", "--amount", "900.00", "--currency", "USD", "--by", JANE];

describe("stet act approve", () => {
  test("refuses when STET_AGENT names an agent, reads no key and writes no file; a person may", () => {
    const key = join(tmp, "jane.pem");
    writeFileSync(key, generateEd25519().privatePem);
    const file = join(tmp, "a.json");
    for (const id of ["agent:example.com/pay", "claude"]) {
      for (const k of [key, join(tmp, "none.pem")]) {
        const r = cli(["act", "approve", ...CALL, "--key", k, "--out", file], { STET_AGENT: id });
        expect(r).toMatchObject({ code: 2, json: { error: { code: "PERSON_ONLY" } } });
        expect(r.json.error.message).toContain(`stet act approve is a decision of a person, and this runs as ${id}`);
      }
      expect(existsSync(file)).toBe(false);
    }
    // --agent names the agent of the call, not the one who runs the command.
    expect(cli(["act", "approve", ...CALL, "--key", key, "--out", file], { STET_AGENT: JANE }).json).toMatchObject({ ok: true, approver: JANE });
    expect(cli(["act", "approve", ...CALL, "--key", key, "--out", join(tmp, "b.json")]).json).toMatchObject({ ok: true, approver: JANE });
  });
});

describe("stet person keygen", () => {
  test("says that every program of this user can read the key, and keeps the key out of the answer", () => {
    const dir = join(tmp, "new");
    const r = cli(["person", "keygen", "--out", dir]);
    expect(r.code).toBe(0);
    expect(r.json.warnings).toEqual([expect.stringContaining("no password")]);
    expect(r.json.warnings[0]).toContain("an agent that runs as you can read it");
    expect(statSync(join(dir, "person.pem")).mode & 0o777).toBe(0o600);
    expect(r.out + r.err).not.toContain(readFileSync(join(dir, "person.pem"), "utf8").split("\n")[1]!);
  });
});

describe("a key that Stet cannot use says why", () => {
  const { privateKey } = generateKeyPairSync("ed25519");
  const locked = privateKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "x" }).toString();
  const oldLocked = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
  const ssh = "-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0c2VjcmV0\n-----END OPENSSH PRIVATE KEY-----\n";
  const cases: [string, string, string][] = [
    ["an SSH key", ssh, "this is an SSH key"],
    ["a key with a password", locked, "this key has a password of another program"],
    ["an old key with a password", oldLocked, "this key has a password"],
    ["a public key", generateEd25519().publicPem, "this is a public key"],
    ["nothing", " \n", "no key arrived"],
    ["other text", "hello", "not a valid private key PEM"],
  ];
  for (const [name, pem, says] of cases) {
    test(name, () => {
      expect(() => privateKeyFromPem(pem)).toThrow(says);
      const r = cli(["act", "approve", ...CALL, "--key", "-"], {}, pem);
      expect(r.code).toBe(2);
      expect(r.json.error.message).toContain(says);
      // Never the text of the key, also not in part.
      for (const l of pem.split("\n").filter((x) => x.length > 7 && !x.startsWith("-----"))) expect(r.out + r.err).not.toContain(l);
    });
  }
  test("a good key still works", () => {
    expect(privateKeyFromPem(privateKey.export({ type: "pkcs8", format: "pem" }).toString()).equals(createPrivateKey(privateKey.export({ type: "pkcs8", format: "pem" })))).toBe(true);
  });
});
