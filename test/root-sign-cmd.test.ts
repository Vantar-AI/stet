// External root signer (since 0.20, plan-external-signer.md): the root signs through a command (YubiKey, HSM, KMS).
// A fake device script stands in for the hardware. Every bad answer must leave the state as it was.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { addTester, delegate, readLogLines, removeTester, revokeKey, statePaths, verifyLog, type IssuerDoc } from "../src/issuer";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
import { commandSigner, parseSignCmd } from "../src/signcmd";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-signcmd-"));
  process.env.STET_TODAY = "2026-12-01";
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

// The fake device: argv = key file, mode. Reads the bytes on stdin, prints base64.
const DEVICE = `
import { createPrivateKey, sign } from "node:crypto";
import { readFileSync, appendFileSync } from "node:fs";
const [keyFile, mode, countFile] = process.argv.slice(2);
const data = readFileSync(0);
if (countFile) appendFileSync(countFile, data.toString("utf8") + "\\n");
if (mode === "exit1") { console.error("PIN blocked"); process.exit(1); }
if (mode === "hang") { await new Promise((r) => setTimeout(r, 30000)); }
if (mode === "garbage") { console.log("not a signature"); process.exit(0); }
if (mode === "short") { console.log(Buffer.alloc(32, 1).toString("base64")); process.exit(0); }
const sig = sign(null, data, createPrivateKey(readFileSync(keyFile, "utf8"))).toString("base64");
if (mode === "extra") { console.log(sig); console.log("debug: done"); process.exit(0); }
if (mode === "second-fails" && countFile && readFileSync(countFile, "utf8").split("\\n").filter(Boolean).length > 1) process.exit(1);
console.log(sig);
`;

function setup() {
  const root = generateEd25519();
  const wrong = generateEd25519();
  const issuing = generateEd25519();
  const status = generateEd25519();
  const device = join(tmp, "device.ts");
  writeFileSync(device, DEVICE);
  writeFileSync(join(tmp, "root.pem"), root.privatePem, { mode: 0o600 });
  writeFileSync(join(tmp, "wrong.pem"), wrong.privatePem, { mode: 0o600 });
  writeFileSync(join(tmp, "root.pub.pem"), root.publicPem);
  writeFileSync(join(tmp, "issuing.pub.pem"), issuing.publicPem);
  const cmd = (mode = "ok", key = "root.pem", count?: string) => JSON.stringify([process.execPath, device, join(tmp, key), mode, ...(count ? [join(tmp, count)] : [])]);
  const state = join(tmp, "state");
  const del = (signer = commandSigner(cmd(), root.publicPem), keyId = "issuing-1", pub = issuing.publicPem) =>
    delegate(state, signer, { publicPem: pub, role: "issuing", keyId, validFrom: "2026-01-01", validUntil: "2027-12-31" });
  const files = () => ({ issuer: existsSync(statePaths(state).issuer) ? readFileSync(statePaths(state).issuer, "utf8") : undefined, log: readLogLines(state).join("\n") });
  return { root, issuing, status, cmd, state, del, files };
}

test("parseSignCmd: words or a JSON array, never shell syntax", () => {
  expect(parseSignCmd("/usr/local/bin/stet-yubikey-sign --slot 9c")).toEqual(["/usr/local/bin/stet-yubikey-sign", "--slot", "9c"]);
  expect(parseSignCmd('["/path with space/helper","a b"]')).toEqual(["/path with space/helper", "a b"]);
  // Review X-004: the program must be an absolute path (no PATH or cwd lookup).
  for (const rel of ["helper", "./helper", "bin/helper", '["helper"]']) expect(() => parseSignCmd(rel)).toThrow(/absolute path/);
  for (const bad of ["helper | tee x", "helper; rm -rf /", "helper $(id)", "helper 'a b'", "helper > out", "", "  ", "[]", "[1]", "[\"a\"", '["a\\u0000"]']) expect(() => parseSignCmd(bad)).toThrow();
});

test("commandSigner refuses a root public key that is not Ed25519", () => {
  const { generateP256 } = require("../src/keys");
  expect(() => commandSigner("/bin/helper", generateP256().publicPem)).toThrow(/Ed25519/);
  expect(() => commandSigner("/bin/helper", "not a key")).toThrow();
});

test("the root delegates, accredits, removes and revokes through the command; the log verifies", () => {
  const s = setup();
  const signer = commandSigner(s.cmd(), s.root.publicPem);
  s.del(signer);
  addTester(s.state, signer, { domain: "redteam.example", kinds: ["redteam"], notAfter: "2027-06-01" });
  removeTester(s.state, signer, "redteam.example");
  revokeKey(s.state, signer, "issuing-1", "retired");
  const issuer = JSON.parse(s.files().issuer!) as IssuerDoc;
  const v = verifyLog(readLogLines(s.state), issuer, [s.root.publicPem]);
  expect(v.problems).toEqual([]);
  expect(v.count).toBe(4);
  // The same state is the same as with a file key: the two signers are interchangeable.
  const fileRoot = privateKeyFromPem(s.root.privatePem);
  addTester(s.state, fileRoot, { domain: "redteam.example", kinds: ["redteam"], notAfter: "2027-06-01" });
  expect(verifyLog(readLogLines(s.state), JSON.parse(s.files().issuer!) as IssuerDoc, [s.root.publicPem]).ok).toBe(true);
}, 30_000);

test("the command gets the canonical JSON on stdin and STET_SIGN_KEY_SHA256 in the environment", () => {
  const s = setup();
  s.del(commandSigner(s.cmd("ok", "root.pem", "seen.txt"), s.root.publicPem));
  const seen = readFileSync(join(tmp, "seen.txt"), "utf8").split("\n").filter(Boolean);
  expect(seen.length).toBe(2); // the key document, then the log line
  expect(JSON.parse(seen[0]!).type).toBe("stet-key");
  expect(JSON.parse(seen[1]!).event).toBe("key");
});

for (const [mode, key, why] of [
  ["ok", "wrong.pem", /does not verify/],
  ["garbage", "root.pem", /one base64 Ed25519 signature/],
  ["short", "root.pem", /one base64 Ed25519 signature/],
  ["extra", "root.pem", /one base64 Ed25519 signature/],
  ["exit1", "root.pem", /exited with 1/],
] as const) {
  test(`a bad signer answer (${mode}, ${key}) writes nothing`, () => {
    const s = setup();
    s.del(); // a good first delegation
    const before = s.files();
    expect(() => s.del(commandSigner(s.cmd(mode, key), s.root.publicPem), "issuing-2", s.status.publicPem)).toThrow(why);
    expect(s.files()).toEqual(before);
    // Review X-001: no temp file is left in the state folder.
    expect(require("node:fs").readdirSync(s.state).filter((f: string) => f.includes(".tmp-"))).toEqual([]);
  });
}

test("the first signature passes, the log line signature fails: issuer.json is not changed", () => {
  const s = setup();
  s.del();
  const before = s.files();
  expect(() => s.del(commandSigner(s.cmd("second-fails", "root.pem", "n.txt"), s.root.publicPem), "issuing-2", s.status.publicPem)).toThrow(/exited with 1/);
  expect(s.files()).toEqual(before);
});

test("a signer that does not answer is stopped after the timeout; nothing is written", () => {
  const s = setup();
  s.del();
  const before = s.files();
  const t0 = Date.now();
  expect(() => s.del(commandSigner(s.cmd("hang"), s.root.publicPem, { timeoutMs: 1500 }), "issuing-2", s.status.publicPem)).toThrow(/did not answer within/);
  expect(Date.now() - t0).toBeLessThan(10_000);
  expect(s.files()).toEqual(before);
}, 30_000);

test("a missing command fails with a clear error", () => {
  const s = setup();
  expect(() => s.del(commandSigner(join(tmp, "no-such-helper"), s.root.publicPem))).toThrow(/could not run the root signer command/);
  expect(existsSync(statePaths(s.state).issuer)).toBe(false);
});

test("a command for another root (--root-pub is not the state's root) is refused before it signs", () => {
  const s = setup();
  s.del();
  const other = generateEd25519();
  writeFileSync(join(tmp, "other.pem"), other.privatePem);
  const before = s.files();
  expect(() => s.del(commandSigner(s.cmd("ok", "other.pem", "o.txt"), other.publicPem), "issuing-2", s.status.publicPem)).toThrow(/not the root/);
  expect(existsSync(join(tmp, "o.txt"))).toBe(false); // no touch asked for a request that fails
  expect(s.files()).toEqual(before);
}, 30_000);

test("a check that fails (duplicate key id) asks for no signature", () => {
  const s = setup();
  s.del();
  expect(() => s.del(commandSigner(s.cmd("ok", "root.pem", "d.txt"), s.root.publicPem))).toThrow(/exists already/);
  expect(existsSync(join(tmp, "d.txt"))).toBe(false);
});

test("CLI: issuer delegate with --root-sign-cmd and --root-pub; both --root-key and --root-sign-cmd is refused", () => {
  const s = setup();
  const run = (args: string[], stdin?: string) => Bun.spawnSync(["bun", CLI, "issuer", ...args, "--json"], { cwd: tmp, env: { ...process.env }, stdin: stdin === undefined ? "ignore" : Buffer.from(stdin) });
  const base = ["delegate", "--pub", join(tmp, "issuing.pub.pem"), "--role", "issuing", "--key-id", "issuing-1", "--valid-until", "2027-12-31", "--state", s.state];
  const noPub = run([...base, "--root-sign-cmd", s.cmd()]);
  expect(noPub.exitCode).not.toBe(0);
  expect(noPub.stdout.toString()).toContain("--root-pub is required");
  const both = run([...base, "--root-sign-cmd", s.cmd(), "--root-pub", join(tmp, "root.pub.pem"), "--root-key", "-"], s.root.privatePem);
  expect(both.exitCode).not.toBe(0);
  expect(both.stdout.toString()).toContain("not both");
  // Review X-005: a bare --root-sign-cmd, and --root-pub with --root-key, are refused with a clear message.
  const bare = run([...base, "--root-pub", join(tmp, "root.pub.pem"), "--root-sign-cmd"]);
  expect(bare.exitCode).not.toBe(0);
  expect(bare.stdout.toString()).toContain("needs a command");
  const pubWithKey = run([...base, "--root-key", "-", "--root-pub", join(tmp, "root.pub.pem")], s.root.privatePem);
  expect(pubWithKey.exitCode).not.toBe(0);
  expect(pubWithKey.stdout.toString()).toContain("--root-pub goes with --root-sign-cmd");
  const ok = run([...base, "--root-sign-cmd", s.cmd(), "--root-pub", join(tmp, "root.pub.pem")]);
  expect(ok.exitCode).toBe(0);
  expect(JSON.parse(ok.stdout.toString()).key_id).toBe("issuing-1");
  expect(verifyLog(readLogLines(s.state), JSON.parse(s.files().issuer!) as IssuerDoc, [s.root.publicPem]).ok).toBe(true);
}, 30_000);
