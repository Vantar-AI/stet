// Signed mandates (plan-signed-mandate.md, B1).
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mandateSigProblem, mandateSigStatus, signMandate } from "../src/mandatesig";
import { generateEd25519, privateKeyFromPem, sealWith } from "../src/keys";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
let tmp: string;
let state: string;
let keys: string;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-ms-"));
  state = mkdtempSync(join(tmpdir(), "stet-ms-state-"));
  keys = mkdtempSync(join(tmpdir(), "stet-ms-keys-"));
});
afterEach(() => {
  for (const d of [tmp, state, keys]) rmSync(d, { recursive: true, force: true });
});

const cli = (args: string[]) => {
  const r = Bun.spawnSync(["bun", CLI, ...args, "--json"], { cwd: tmp, env: { ...process.env, STET_STATE_DIR: state, STET_TERM_STATE: "0" } });
  let json: any;
  try {
    json = JSON.parse(r.stdout.toString());
  } catch {}
  return { code: r.exitCode, json, err: r.stderr.toString() };
};

const MANDATE = { v: 1, type: "stet-mandate", agent: "agent:acme.example/bot", actions: ["refund"], limits: [{ action: "refund", currency: "USD", per_call: "100.00" }], signed_by: "person:anna@example.com" };
const mandate = (m: object = MANDATE) => writeFileSync(join(tmp, "mandate.json"), JSON.stringify(m, null, 2));

/** init + Anna listed in people.yml; returns Anna's private key file. */
const setup = () => {
  expect(cli(["init"]).code).toBe(0);
  expect(cli(["person", "keygen", "--out", keys]).code).toBe(0);
  expect(cli(["person", "add", "person:anna@example.com", "--pub", join(keys, "person.pub.pem")]).code).toBe(0);
  mandate();
  return join(keys, "person.pem");
};

const check = () => cli(["act", "check", "--action", "refund", "--amount", "10.00", "--currency", "USD", "--mandate", "mandate.json", "--no-receipt"]);

test("sign, verify, and act check allows a signed mandate", () => {
  const key = setup();
  expect(cli(["mandate", "verify", "mandate.json"]).json.status).toBe("unsigned");
  const s = cli(["mandate", "sign", "mandate.json", "--by", "person:anna@example.com", "--key", key]);
  expect(s.code).toBe(0);
  const v = cli(["mandate", "verify", "mandate.json"]);
  expect(v.code).toBe(0);
  expect(v.json.status).toBe("signed");
  expect(v.json.signed_by).toBe("person:anna@example.com");
  expect(check().json.decision).toBe("allow");
});

test("a mandate changed after signing is denied, and the gateway refuses to start", () => {
  const key = setup();
  expect(cli(["mandate", "sign", "mandate.json", "--by", "person:anna@example.com", "--key", key]).code).toBe(0);
  mandate({ ...MANDATE, limits: [{ action: "refund", currency: "USD", per_call: "100000.00" }] });
  expect(cli(["mandate", "verify", "mandate.json"]).json.status).toBe("bad");
  const r = check();
  expect(r.code).toBe(3);
  expect(r.json.decision).toBe("deny");
  expect(r.json.why).toContain("mandate_bad_signature");
  expect(r.json.why).toContain("changed after it was signed");
  writeFileSync(join(tmp, "gw.pem"), generateEd25519().privatePem);
  writeFileSync(join(tmp, "cert.json"), "{}");
  const g = Bun.spawnSync(["bun", CLI, "gateway", "--upstream-cmd", "true", "--mandate", "mandate.json", "--cert", "cert.json", "--key", "gw.pem"], { cwd: tmp, env: { ...process.env, STET_STATE_DIR: state }, stdin: "ignore" });
  expect(g.exitCode).not.toBe(0);
  expect(g.stdout.toString() + g.stderr.toString()).toContain("mandate_bad_signature");
});

test("only the person the mandate names, with their listed key, can sign", () => {
  const key = setup();
  const other = generateEd25519();
  writeFileSync(join(keys, "mallory.pem"), other.privatePem);
  expect(cli(["mandate", "sign", "mandate.json", "--by", "person:mallory@evil.example", "--key", join(keys, "mallory.pem")]).code).toBe(2);
  expect(cli(["mandate", "sign", "mandate.json", "--by", "person:anna@example.com", "--key", join(keys, "mallory.pem")]).code).toBe(2);
  expect(cli(["mandate", "sign", "mandate.json", "--by", "person:anna@example.com"]).code).toBe(2); // no key
  // A forged signature file with Mallory's key over the right hash is still bad: the key is not Anna's listed key.
  const forged = signMandate(tmp, join(tmp, "mandate.json"), "person:anna@example.com", privateKeyFromPem(readFileSync(key, "utf8")));
  const sig = JSON.parse(readFileSync(forged.file, "utf8"));
  const { sig: _s, ...rest } = sig;
  writeFileSync(forged.file, JSON.stringify(sealWith(privateKeyFromPem(other.privatePem), rest)));
  expect(mandateSigStatus(tmp, join(tmp, "mandate.json")).status).toBe("bad");
});

test("without people.yml signing is refused", () => {
  expect(cli(["init"]).code).toBe(0);
  mandate();
  const k = generateEd25519();
  writeFileSync(join(keys, "k.pem"), k.privatePem);
  const r = cli(["mandate", "sign", "mandate.json", "--by", "person:anna@example.com", "--key", join(keys, "k.pem")]);
  expect(r.code).toBe(2);
  expect(JSON.stringify(r.json)).toContain("people.yml");
});

test("require_signature: an unsigned mandate is denied; off by default", () => {
  setup();
  expect(check().json.decision).toBe("allow"); // default: as before 0.20
  const cfgPath = join(tmp, ".stet", "config.yml");
  writeFileSync(cfgPath, readFileSync(cfgPath, "utf8").replace("require_signature: false", "require_signature: true"));
  expect(mandateSigProblem(tmp, join(tmp, "mandate.json"))?.why).toBe("mandate_unsigned");
  const r = check();
  expect(r.code).toBe(3);
  expect(r.json.why).toContain("mandate_unsigned");
});
