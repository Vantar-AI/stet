// Signed mandates (plan-signed-mandate.md, B1).
import { keepEnv } from "./helpers/env";
keepEnv();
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
const prevState = process.env.STET_STATE_DIR;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-ms-"));
  state = mkdtempSync(join(tmpdir(), "stet-ms-state-"));
  keys = mkdtempSync(join(tmpdir(), "stet-ms-keys-"));
  process.env.STET_STATE_DIR = state; // the in-process library calls must see the same pins as the CLI
});
afterEach(() => {
  if (prevState === undefined) delete process.env.STET_STATE_DIR;
  else process.env.STET_STATE_DIR = prevState;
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

const MANDATE = { v: 1, type: "stet-mandate", agent: "agent:acme.example/bot", actions: ["refund"], limits: [{ action: "refund", currency: "USD", max_per_action: "100.00" }], signed_by: "person:anna@example.com" };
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
}, 30_000);

test("a mandate changed after signing is denied, and the gateway refuses to start", () => {
  const key = setup();
  expect(cli(["mandate", "sign", "mandate.json", "--by", "person:anna@example.com", "--key", key]).code).toBe(0);
  mandate({ ...MANDATE, limits: [{ action: "refund", currency: "USD", max_per_action: "100000.00" }] });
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
}, 30_000);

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
}, 30_000);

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

test("a person added to people.yml by hand after the pin cannot sign or pass (review M-001)", () => {
  setup(); // person add pins the policy
  const evil = generateEd25519();
  writeFileSync(join(keys, "evil.pem"), evil.privatePem);
  const ppl = join(tmp, ".stet", "people.yml");
  writeFileSync(ppl, readFileSync(ppl, "utf8") + `  - id: person:evil@evil.example\n    key: |\n${evil.publicPem.trim().split("\n").map((l) => "      " + l).join("\n")}\n`);
  mandate({ ...MANDATE, signed_by: "person:evil@evil.example" });
  expect(cli(["mandate", "sign", "mandate.json", "--by", "person:evil@evil.example", "--key", join(keys, "evil.pem")]).code).toBe(2);
  // Even a signature file made directly with the library is "bad" while the policy differs from the pin.
  const raw = { v: 1, type: "stet-mandate-sig", mandate_sha256: require("node:crypto").createHash("sha256").update(readFileSync(join(tmp, "mandate.json"))).digest("hex"), signed_by: "person:evil@evil.example", signed_at: "2026-12-17T00:00:00Z", key_sha256: require("../src/keys").keyFingerprint(evil.publicPem) };
  writeFileSync(join(tmp, "mandate.json.sig.json"), JSON.stringify(sealWith(privateKeyFromPem(evil.privatePem), raw)));
  const st = mandateSigStatus(tmp, join(tmp, "mandate.json"));
  expect(st.status).toBe("bad");
  expect(JSON.stringify(st)).toContain("policy_changed");
  expect(check().json.decision).toBe("deny");
});

test("turning require_signature off after the pin is a policy change; the env override cannot be edited in the folder (review M-002)", () => {
  setup();
  const cfgPath = join(tmp, ".stet", "config.yml");
  writeFileSync(cfgPath, readFileSync(cfgPath, "utf8").replace("require_signature: false", "require_signature: true"));
  expect(cli(["pin"]).code).toBe(0);
  expect(check().json.why).toContain("mandate_unsigned");
  writeFileSync(cfgPath, readFileSync(cfgPath, "utf8").replace("require_signature: true", "require_signature: false"));
  // The flag is off again, but the policy no longer matches the pin: facts and mandates are not trusted.
  const st = mandateSigStatus(tmp, join(tmp, "mandate.json"));
  expect(st.status).toBe("unsigned"); // no signature file at all
  const r = Bun.spawnSync(["bun", CLI, "act", "check", "--action", "refund", "--amount", "10.00", "--currency", "USD", "--mandate", "mandate.json", "--no-receipt", "--json"], { cwd: tmp, env: { ...process.env, STET_STATE_DIR: state, STET_REQUIRE_MANDATE_SIGNATURE: "1" } });
  expect(r.exitCode).toBe(3);
  expect(r.stdout.toString()).toContain("mandate_unsigned");
}, 30_000);

test("a malformed people.yml denies instead of crashing (review M-004)", () => {
  const key = setup();
  expect(cli(["mandate", "sign", "mandate.json", "--by", "person:anna@example.com", "--key", key]).code).toBe(0);
  writeFileSync(join(tmp, ".stet", "people.yml"), "people:\n  - id: 5\n");
  const r = check();
  expect(r.code).toBe(3);
  expect(r.json.why).toContain("mandate_bad_signature");
});
