// The policy pin and the receipt head: what Stet keeps about a folder outside the folder (src/anchor.ts), and the
// decisions that rest on it. The attacker here writes everything in the fact folder, but not the state folder.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { checkAction, checkApproval, DaySums, loadMandateBytes, recordAction } from "../src/act";
import { folderId, highRiskPath, pinStatus, policyHash, readHead, writePin } from "../src/anchor";
import { makeApproval } from "../src/approval";
import { attest, sign } from "../src/attest";
import { writeDefaultConfig } from "../src/config";
import { generateEd25519, generateP256, keyFingerprint, privateKeyFromPem, sha } from "../src/keys";
import { mandateSigProblem, signMandate } from "../src/mandatesig";
import { addPerson, loadPeople } from "../src/people";
import { acceptLog, ensureKeys, readReceipts, verifyReceipts, writeReceipt } from "../src/receipts";
import { readFact, scan } from "../src/scan";
import { getFact, searchFacts } from "../src/serve";
import { contentHash } from "../src/spec";
import { factValidity } from "../src/validity";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const ANNA = "person:anna@acme.example";
const AGENT = "agent:acme.example/bot";
const SRC = { result: "confirmed", evidence: "looked", source: "https://acme.example/p" } as const;
const anna = generateEd25519();
const eve = generateEd25519(); // the attacker's key
const priv = (k: { privatePem: string }) => privateKeyFromPem(k.privatePem);
let tmp: string;
let root: string;

beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-anchor-")));
  process.env.STET_TEST = "1";
  process.env.STET_TODAY = "2026-12-01";
  process.env.STET_STATE_DIR = join(tmp, "state");
  for (const k of ["STET_POLICY_SHA256", "STET_REQUIRE_PIN", "STET_MANDATE", "STET_REQUIRE_MANDATE_SIGNATURE"]) delete process.env[k];
  root = folder("facts");
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  for (const k of ["STET_STATE_DIR", "STET_TODAY", "STET_REQUIRE_PIN"]) delete process.env[k];
});

/** A folder with config, key and Anna as the only signer (this pins the policy). */
function folder(name: string): string {
  const dir = join(tmp, name);
  mkdirSync(dir);
  writeDefaultConfig(dir);
  ensureKeys(dir);
  addPerson(dir, ANNA, anna.publicPem);
  return dir;
}
const cli = (dir: string, ...args: string[]) => {
  const p = Bun.spawnSync(["bun", CLI, ...args, "--root", dir, "--json"], { cwd: tmp, env: { ...process.env, HOME: tmp } });
  const out = p.stdout.toString() + p.stderr.toString();
  let json: any;
  try {
    json = JSON.parse(p.stdout.toString());
  } catch {}
  return { code: p.exitCode, out, json };
};
const peopleFile = (dir = root) => join(dir, ".stet", "people.yml");
const configFile = (dir = root) => join(dir, ".stet", "config.yml");
const entry = (id: string, pem: string) => `  - id: ${id}\n    key: |\n${pem.trim().split("\n").map((l) => `      ${l}`).join("\n")}\n`;
/** The attacker puts their own key under Anna's name. */
const evilPeople = (dir = root) => writeFileSync(peopleFile(dir), `people:\n${entry(ANNA, eve.publicPem)}`);
const valid = (rel: string, dir = root) => factValidity(readFact(dir, join(dir, rel)));

function mandate(extra: object = {}): string {
  const f = join(root, "mandate.json");
  writeFileSync(f, JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["pay"], limits: [{ action: "pay", max_per_action: "10.00", currency: "USD" }], signed_by: ANNA, ...extra }));
  return f;
}

// ---------- decisions that did not ask for the pin ----------

test("F16: person add refuses while the policy is changed, and writes nothing", () => {
  const good = readFileSync(peopleFile(), "utf8");
  const edited = good + entry("person:mallory@x.example", eve.publicPem);
  writeFileSync(peopleFile(), edited);
  expect(() => addPerson(root, "person:bob@acme.example", generateEd25519().publicPem)).toThrow(/policy_changed.*stet pin/);
  expect(readFileSync(peopleFile(), "utf8")).toBe(edited);
  expect(pinStatus(root).state).toBe("changed");
  writeFileSync(peopleFile(), good);
  addPerson(root, "person:bob@acme.example", generateEd25519().publicPem);
  expect(pinStatus(root).state).toBe("ok");
  expect(loadPeople(root)?.size).toBe(2);
});

test("F24: a changed policy denies every mandate, also an unsigned one with the flag off", () => {
  writeFileSync(configFile(), readFileSync(configFile(), "utf8").replace("require_signature: false", "require_signature: true"));
  writePin(root);
  const f = mandate();
  signMandate(root, f, ANNA, priv(anna));
  const ask = { action: "pay", amount: "9.00", currency: "USD" };
  expect(checkAction(root, ask, f).decision).toBe("allow");
  writeFileSync(configFile(), readFileSync(configFile(), "utf8").replace("require_signature: true", "require_signature: false"));
  rmSync(`${f}.sig.json`);
  mandate({ limits: [] });
  expect(mandateSigProblem(root, f)?.detail).toMatch(/policy_changed.*stet pin/);
  expect(checkAction(root, ask, f).decision).toBe("deny");
  writePin(root); // a person accepted the policy without signatures
  expect(checkAction(root, ask, f).decision).toBe("allow");
});

test("F156: an approval is not checked against a people file that changed after the pin", () => {
  const exp = { agent: AGENT, action: "pay", args_sha256: "a".repeat(64), at: new Date().toISOString() };
  const by = (k: typeof eve) => makeApproval(priv(k), { agent: AGENT, action: "pay", argsSha256: "a".repeat(64), by: ANNA });
  expect(checkApproval(root, by(anna), exp)).toEqual([]);
  evilPeople();
  expect(checkApproval(root, by(eve), exp).join()).toMatch(/policy_changed.*stet pin/);
});

test("F127: an edit that keeps size and mtime is seen by a running process", () => {
  expect(pinStatus(root).state).toBe("ok");
  loadPeople(root);
  const same = (file: string, from: string, to: string) => {
    Bun.spawnSync(["touch", "-r", file, join(tmp, "ref")]);
    writeFileSync(file, readFileSync(file, "utf8").replace(from, to));
    Bun.spawnSync(["touch", "-r", join(tmp, "ref"), file]);
  };
  same(configFile(), "pricing/**", "pricinX/**");
  expect(pinStatus(root).state).toBe("changed");
  same(configFile(), "pricinX/**", "pricing/**");
  expect(pinStatus(root).state).toBe("ok");
  same(peopleFile(), ANNA, ANNA.replace("anna", "evil"));
  expect(pinStatus(root).state).toBe("changed");
  expect([...loadPeople(root)!.keys()]).toEqual(["person:evil@acme.example"]);
});

test("F8: a backslash in a file name does not switch the signature and policy checks off", () => {
  if (process.platform === "win32") return;
  mkdirSync(join(root, "pricing"));
  const text = "Price: 1 USD\n";
  const cert = (risk: string, by: string) => `---\nstet:\n  status: checked\n  risk: ${risk}\n  source: https://a.example\n  checked_by: ${by}\n  checked_on: 2026-12-01\n  expires: 2026-12-20\n  content_sha256: ${contentHash(text)}\n---\n${text}`;
  writeFileSync(join(root, "pricing", "a\\b.md"), cert("high", ANNA));
  writeFileSync(join(root, "pricing", "c\\d.md"), cert("low", "agent:x"));
  expect(scan(root).map((f) => factValidity(f))).toEqual([{ valid: false, reason: "bad_signer" }, { valid: false, reason: "risk_policy" }]);
  expect(searchFacts(root, "Price", { receipts: false }).facts).toEqual([]);
  evilPeople();
  expect(scan(root).map((f) => factValidity(f))).toEqual([{ valid: false, reason: "policy_changed" }, { valid: false, reason: "policy_changed" }]);
});

test("F120: a line break in a file name does not take it out of risk.high_paths", () => {
  for (const name of ["plan.md", "plan\nx.md", "plan\rx.md", "plan\u2028x.md", "plan\u2029x.md", "sub/plan\u2028x.md"]) expect(highRiskPath(root, `pricing/${name}`)).toBe(true);
  expect(highRiskPath(root, "other/pricing\n/x.md")).toBe(false);
});

// ---------- the pin belongs to the path of the folder ----------

const keysDir = (dir = root) => join(dir, ".stet", "keys");
const pub = (dir = root) => join(keysDir(dir), "public.pem");
const stateFiles = () => Object.fromEntries(["pins", "heads"].flatMap((k) => (existsSync(join(tmp, "state", k)) ? readdirSync(join(tmp, "state", k)).map((f) => [`${k}/${f}`, readFileSync(join(tmp, "state", k, f), "utf8")]) : [])));
/** Only the version 1 files of Stet up to 0.23 are left. */
const onlyV1 = () => {
  for (const [f, text] of Object.entries(stateFiles())) if (JSON.parse(text).v === 2) rmSync(join(tmp, "state", f));
};
function lowFact(name = "hours.md", dir = root) {
  writeFileSync(join(dir, name), "# Hours\nOpen 9 to 17\n");
  attest(dir, join(dir, name), { by: "agent:x", ...SRC, risk: "low" });
}
/** The folder is deleted and made again at the same path; the state folder stays. */
function recreate() {
  rmSync(root, { recursive: true });
  mkdirSync(root);
}

test("F7, F19: other line ends, other text or another line wrap in public.pem keep the pin", () => {
  const pem = readFileSync(pub(), "utf8");
  const body = pem.split("\n").slice(1, -2).join("");
  evilPeople();
  for (const v1 of [false, true]) {
    if (v1) onlyV1();
    for (const text of [pem, pem.replaceAll("\n", "\r\n"), `a comment\n${pem}`, `-----BEGIN PUBLIC KEY-----\n${body.slice(0, 20)}\n${body.slice(20)}\n-----END PUBLIC KEY-----\n`]) {
      writeFileSync(pub(), text);
      expect(pinStatus(root).state).toBe("changed");
    }
  }
});

test("F3, F10: other key files, or none, do not take the pin away", () => {
  lowFact();
  evilPeople();
  const k = generateEd25519();
  const keep = readFileSync(join(keysDir(), "private.pem"), "utf8");
  rmSync(pub());
  expect(pinStatus(root)).toMatchObject({ state: "changed" });
  writeFileSync(pub(), k.publicPem);
  expect(pinStatus(root)).toMatchObject({ state: "changed", why: "key" });
  writeFileSync(join(keysDir(), "private.pem"), k.privatePem);
  expect(pinStatus(root)).toMatchObject({ state: "changed", why: "key" });
  expect(valid("hours.md")).toEqual({ valid: false, reason: "policy_changed" });
  rmSync(keysDir(), { recursive: true });
  expect(valid("hours.md")).toEqual({ valid: false, reason: "policy_changed" });
  expect(() => writeReceipt(root, { kind: "read", agent: "a", tool: "get", facts: [] })).toThrow(/key_changed.*stet pin --root/);
  expect(existsSync(pub())).toBe(false); // no new key without a person
  // The old key back: only the edit of people.yml is left.
  mkdirSync(keysDir());
  writeFileSync(join(keysDir(), "private.pem"), keep);
  expect(pinStatus(root)).toMatchObject({ state: "changed" });
  writePin(root);
  expect(pinStatus(root).state).toBe("ok");
});

test("F3: a version 1 pin counts until the first receipt, which files it under the path", () => {
  onlyV1();
  expect(pinStatus(root).state).toBe("ok");
  writeReceipt(root, { kind: "read", agent: "a", tool: "get", facts: [] });
  const k = generateEd25519();
  evilPeople();
  writeFileSync(pub(), k.publicPem);
  writeFileSync(join(keysDir(), "private.pem"), k.privatePem);
  expect(pinStatus(root)).toMatchObject({ state: "changed", why: "key" });
});

test("a moved folder keeps its pin, also under a parent that was renamed", () => {
  mkdirSync(join(tmp, "a"));
  renameSync(root, join(tmp, "a", "facts"));
  renameSync(join(tmp, "a"), join(tmp, "b"));
  const at = join(tmp, "b", "facts");
  expect(pinStatus(at).state).toBe("ok");
  evilPeople(at);
  expect(pinStatus(at).state).toBe("changed");
  writeReceipt(at, { kind: "read", agent: "a", tool: "get", facts: [] });
  mkdirSync(join(root, ".stet"), { recursive: true }); // something new at the old path does not matter any more
  expect(pinStatus(at).state).toBe("changed");
});

test("two spellings of one path are one folder", () => {
  symlinkSync(root, join(tmp, "link"));
  evilPeople();
  writeFileSync(pub(), generateEd25519().publicPem);
  expect(pinStatus(join(tmp, "link"))).toMatchObject({ state: "changed", why: "key" });
  if (existsSync(join(tmp, "FACTS"))) expect(pinStatus(join(tmp, "FACTS"))).toMatchObject({ state: "changed", why: "key" });
});

test("a copy with the private key has the pin; its own pin leaves the first folder alone", () => {
  const copy = join(tmp, "copy");
  cpSync(root, copy, { recursive: true });
  expect(pinStatus(copy).state).toBe("ok");
  addPerson(copy, "person:bob@acme.example", generateEd25519().publicPem);
  expect(pinStatus(copy).state).toBe("ok");
  expect(pinStatus(root).state).toBe("ok");
});

test("a clone without private.pem gets a new key and stays held to the pin, but the pin is no sign of trust", () => {
  const clone = join(tmp, "clone");
  cpSync(root, clone, { recursive: true });
  rmSync(join(keysDir(clone), "private.pem"));
  expect(pinStatus(clone)).toMatchObject({ state: "none", other: root });
  writeReceipt(clone, { kind: "read", agent: "a", tool: "get", facts: [] });
  expect(readFileSync(pub(clone), "utf8")).not.toBe(readFileSync(pub(), "utf8"));
  expect(pinStatus(clone)).toMatchObject({ state: "none" });
  evilPeople(clone);
  expect(pinStatus(clone).state).toBe("changed");
  expect(pinStatus(root).state).toBe("ok");
  writePin(clone); // a person reviewed the clone
  expect(pinStatus(clone).state).toBe("ok");
  expect(pinStatus(root).state).toBe("ok");
});

for (const v1 of [false, true])
  test(`a foreign folder with the public key of a known one gets no trust and touches nothing${v1 ? " (version 1 records)" : ""}`, () => {
    writeReceipt(root, { kind: "read", agent: "a", tool: "get", facts: [] });
    if (v1) onlyV1();
    const before = stateFiles();
    const foreign = join(tmp, "foreign");
    mkdirSync(keysDir(foreign), { recursive: true });
    cpSync(pub(), pub(foreign));
    cpSync(peopleFile(), peopleFile(foreign));
    cpSync(configFile(), configFile(foreign));
    expect(pinStatus(foreign)).toMatchObject({ state: "none" }); // the same policy: still no sign of trust
    // With a hardware.json that names the copied key nobody has to have the private key here either.
    evilPeople(foreign);
    expect(pinStatus(foreign).state).toBe("changed");
    writePin(foreign);
    const after = () => Object.fromEntries(Object.entries(stateFiles()).filter(([f]) => f in before));
    expect(after()).toEqual(before);
    expect(pinStatus(root).state).toBe("ok");
    // The same through the commands, which make a key of its own for the foreign folder.
    expect(cli(foreign, "pin").code).toBe(0);
    for (let i = 0; i < 3; i++) writeReceipt(foreign, { kind: "read", agent: "a", tool: "get", facts: [] });
    expect(after()).toEqual(before);
    rmSync(foreign, { recursive: true });
    expect(pinStatus(root).state).toBe("ok");
    expect(verifyReceipts(root)).toMatchObject({ ok: true, count: 1 });
  });

test("a folder made new at a pinned path: every command names the reason and stet pin --root, which repairs it", async () => {
  lowFact();
  const repair = `stet pin --root ${root}`;
  recreate();
  const init = cli(root, "init");
  expect(init.code).not.toBe(0);
  for (const text of [init.out, cli(root, "keys", "new").out, cli(root, "person", "add", ANNA, "--pub", pub()).out].slice(0, 2)) {
    expect(text).toContain("key_changed");
    expect(text).toContain(repair);
  }
  lowFact();
  const m = mandate();
  for (const args of [["search", "Open"], ["search", "Open", "--no-receipt"], ["get", "hours.md"], ["check"], ["renew"], ["act", "check", "--action", "pay", "--amount", "1.00", "--currency", "USD", "--mandate", m, "--no-receipt"]]) {
    const r = cli(root, ...args);
    expect([args[0], r.out.includes("key_changed") && r.out.includes(repair)]).toEqual([args[0], true]);
    expect(r.json?.facts ?? []).toEqual([]);
  }
  expect(cli(root, "pin").code).toBe(0);
  expect(cli(root, "init").code).toBe(0);
  expect(pinStatus(root).state).toBe("ok");
  expect(cli(root, "search", "Open").json.facts).toHaveLength(1);
}, 30_000);

test("keys new: the pin moves to the new key, and a changed policy stops it", () => {
  expect(cli(root, "keys", "new", "--alg", "p256", "--replace").code).toBe(0);
  expect(pinStatus(root).state).toBe("ok");
  evilPeople();
  const r = cli(root, "keys", "new", "--replace");
  expect(r.code).not.toBe(0);
  expect(r.out).toMatch(/policy_changed.*stet pin --root/);
  expect(pinStatus(root).state).toBe("changed");
}, 30_000);

// ---------- the receipt head only moves forward ----------

const receiptsDir = (dir = root) => join(dir, ".stet", "receipts");
const logFile = (dir = root) => join(receiptsDir(dir), readdirSync(receiptsDir(dir)).find((f) => f.endsWith(".jsonl"))!);
const log = (dir = root) => readFileSync(logFile(dir), "utf8").split("\n").filter(Boolean);
const setLog = (lines: string[], dir = root) => {
  Bun.sleepSync(20); // Linux gives two writes in the same few milliseconds one time stamp (receipts.ts, verifyEveryMs)
  writeFileSync(logFile(dir), lines.map((l) => l + "\n").join(""));
};
const write = (n: number, dir = root) => {
  for (let i = 0; i < n; i++) writeReceipt(dir, { kind: "read", agent: "agent:t", tool: "get", facts: [] });
};
const problems = (dir = root) => verifyReceipts(dir).problems.map((p) => p.problem);
const headFile = () => join(tmp, "state", "heads", readdirSync(join(tmp, "state", "heads"))[0]!);
const ACCEPT = (dir = root) => `stet receipts accept-head --reason "<why>" --root ${dir}`;

for (const [name, cut] of [
  ["the last lines", (l: string[]) => l.slice(0, 2)],
  ["all lines", () => []],
  ["a line in the middle", (l: string[]) => [l[0]!, ...l.slice(2)]],
] as const)
  test(`F25: receipts written after ${name} were deleted do not hide it, until a person accepts the log`, () => {
    write(4);
    setLog(cut(log()));
    write(5); // more lines than before
    for (let i = 0; i < 2; i++) expect(problems()).toContain("truncated");
    expect(verifyReceipts(root).problems.at(-1)).toMatchObject({ id: expect.stringMatching(/^head [49]$/), detail: expect.stringContaining(ACCEPT()) });
    expect(cli(root, "receipts", "verify").code).toBe(1);
    const from = "2026-01-01";
    expect(cli(root, "report", "--audit", "--from", from, "--to", new Date().toISOString().slice(0, 10)).json.integrity.truncated).toBe(true);
    expect(cli(root, "receipts", "accept-head").code).toBe(2); // the reason is required
    expect(cli(root, "receipts", "accept-head", "--reason", "restored the backup of Monday").code).toBe(0);
    expect(problems()).not.toContain("truncated");
    expect(readReceipts(root).at(-1)!.receipt).toMatchObject({ tool: "receipts accept-head", query: expect.stringMatching(/^truncated head [49]: restored the backup of Monday$/) });
    write(1);
    expect(problems()).not.toContain("truncated");
    expect(cli(root, "receipts", "accept-head", "--reason", "x").out).toContain("nothing to accept");
  }, 30_000);

test("F31: other line ends in public.pem do not take the head away", () => {
  write(4);
  setLog(log().slice(0, 2));
  writeFileSync(pub(), readFileSync(pub(), "utf8").replaceAll("\n", "\r\n"));
  expect(problems()).toContain("truncated");
  onlyV1();
});

test("a head file that cannot be read is a problem, not no head", () => {
  write(2);
  writeFileSync(headFile(), '{"v":2,"cou');
  expect(problems()).toEqual(["truncated"]);
  write(1);
  expect(problems()).toEqual(["truncated"]);
  acceptLog(root, "a", "disk full");
  expect(problems()).toEqual([]);
});

test("a crash between a receipt and its head: verify is ok and the next receipt repairs the head", () => {
  write(2);
  const before = readFileSync(headFile(), "utf8");
  write(1);
  writeFileSync(headFile(), before);
  expect(problems()).toEqual([]);
  write(1);
  expect(readHead(root)).toMatchObject({ count: 4 });
  expect(readHead(root)!.broken).toBeUndefined();
});

test("a version 1 head counts, and a cut before the first new receipt is kept", () => {
  write(3);
  const h = readHead(root)!;
  rmSync(headFile());
  const v1 = join(tmp, "state", "heads", `${folderId(root)}.json`);
  const text = JSON.stringify({ v: 1, folder: folderId(root), count: 3, last_sha256: h.last_sha256, ts: h.ts });
  writeFileSync(v1, text);
  expect(verifyReceipts(root)).toMatchObject({ ok: true });
  setLog(log().slice(0, 1));
  expect(problems()).toEqual(["truncated"]);
  write(3);
  expect(problems()).toEqual(["truncated"]);
  expect(readFileSync(v1, "utf8")).toBe(text);
});

test("a copy on the same machine keeps a head of its own", () => {
  write(3);
  const copy = join(tmp, "copy");
  cpSync(root, copy, { recursive: true });
  expect(verifyReceipts(copy)).toMatchObject({ ok: true, warnings: [expect.stringContaining("head_from_copy")] });
  write(2, copy);
  write(1);
  for (const [dir, count] of [[root, 4], [copy, 5]] as const) {
    expect(verifyReceipts(dir)).toMatchObject({ ok: true, count });
    expect(verifyReceipts(dir).warnings).toBeUndefined();
  }
  setLog(log(copy).slice(0, 2), copy);
  expect(problems(copy)).toEqual(["truncated"]);
  expect(problems()).toEqual([]);
});

test("a moved folder keeps its head", () => {
  write(3);
  const at = join(tmp, "moved");
  renameSync(root, at);
  expect(verifyReceipts(at)).toEqual({ ok: true, count: 3, problems: [] });
  setLog(log(at).slice(0, 1), at);
  expect(problems(at)).toEqual(["truncated"]);
  write(3, at);
  expect(problems(at)).toEqual(["truncated"]);
});

test("a foreign folder with the public key of a known one cannot make it report truncated or key_changed", () => {
  write(3);
  const own = stateFiles();
  const foreign = join(tmp, "foreign");
  mkdirSync(keysDir(foreign), { recursive: true });
  cpSync(pub(), pub(foreign));
  // Lines signed by a gateway key need no folder key. The hardware.json makes Stet keep the copied public key.
  const p256 = generateP256();
  writeFileSync(join(keysDir(foreign), "hardware.json"), JSON.stringify({ v: 1, type: "stet-hardware-key", kind: "tpm", alg: "p256", public_key: p256.publicPem, key_sha256: keyFingerprint(p256.publicPem), handle: "x", created: "2026-12-01T00:00:00Z" }));
  const gw = generateEd25519();
  for (let i = 0; i < 5; i++) writeReceipt(foreign, { kind: "act", agent: "a", tool: "t", facts: [], checked_by: "gateway" }, priv(gw));
  expect(readFileSync(pub(foreign), "utf8")).toBe(readFileSync(pub(), "utf8"));
  const same = () => Object.fromEntries(Object.entries(stateFiles()).filter(([f]) => f in own));
  expect(same()).toEqual(own);
  expect(verifyReceipts(root)).toEqual({ ok: true, count: 3, problems: [] });
  // Also when the known folder has no record of its own path and the foreign one is gone again.
  for (const f of Object.keys(own)) rmSync(join(tmp, "state", f));
  for (const gone of [false, true]) {
    if (gone) rmSync(foreign, { recursive: true });
    expect(verifyReceipts(root)).toMatchObject({ ok: true, warnings: [expect.stringContaining("head_unknown")] });
    expect(pinStatus(root)).toEqual({ state: "none" });
  }
});

test("head_unknown is a warning that changes no exit code", () => {
  write(2);
  rmSync(join(tmp, "state"), { recursive: true });
  const r = cli(root, "receipts", "verify", "--strict");
  expect(r.code).toBe(0);
  expect(r.json.warnings).toEqual([expect.stringContaining("head_unknown")]);
});

test("a path that only had a log: a new folder there serves facts; receipts verify names the reason and the repair", () => {
  rmSync(join(tmp, "state"), { recursive: true }); // no pin
  rmSync(peopleFile());
  write(3);
  recreate();
  expect(cli(root, "init").code).toBe(0);
  lowFact();
  expect(cli(root, "search", "Open").json.facts).toHaveLength(1);
  expect(cli(root, "get", "hours.md").json.facts).toHaveLength(1);
  const v = cli(root, "receipts", "verify");
  expect(v.code).toBe(1);
  expect(v.json.problems).toEqual([{ id: "head 3", problem: "key_changed", detail: expect.stringContaining(ACCEPT()) }]);
  expect(cli(root, "keys", "show").code).toBe(0);
  expect(cli(root, "receipts", "accept-head", "--reason", "new test folder").code).toBe(0);
  expect(cli(root, "receipts", "verify").code).toBe(0);
  // The new key signed nothing, so it can still be replaced.
  recreate();
  expect(cli(root, "init").code).toBe(0);
  expect(cli(root, "keys", "new", "--alg", "p256", "--replace").code).toBe(0);
}, 30_000);

test("keys new --replace is refused when the kept head says that the key signed receipts", () => {
  write(2);
  rmSync(receiptsDir(), { recursive: true });
  const r = cli(root, "keys", "new", "--replace");
  expect(r.code).toBe(2);
  expect(r.out).toContain("signed 2 receipts");
  expect(r.out).toContain("stet init --root");
});

test("F25: a cut log denies calls that need today's sum, and only those, before and after the next receipt", () => {
  delete process.env.STET_TODAY; // receipts carry the real time
  const f = mandate({ actions: ["pay", "refund", "read"], limits: [{ action: "pay", max_per_day: "10.00", currency: "USD" }, { action: "refund", max_per_action: "10.00", currency: "USD" }] });
  const ask = (action: string) => checkAction(root, { action, ...(action === "read" ? {} : { amount: "6.00", currency: "USD" }) }, f);
  recordAction(root, { agent: AGENT, action: "pay", amount: "6.00", currency: "USD", outcome: "ok", decision: "allow" });
  recordAction(root, { agent: AGENT, action: "read", outcome: "ok", decision: "allow" });
  expect(ask("pay")).toMatchObject({ decision: "deny", why: expect.stringContaining("daily limit") });
  setLog(log().slice(1)); // the payment is gone, the last line is still the kept one
  setLog([]);
  for (let i = 0; i < 2; i++) {
    expect(ask("pay")).toMatchObject({ decision: "deny", why: expect.stringContaining(ACCEPT()) });
    expect(ask("refund").decision).toBe("allow");
    expect(ask("read").decision).toBe("allow");
    write(1);
  }
  acceptLog(root, "a", "looked at it");
  expect(ask("pay").decision).toBe("allow");
});

test("F25: a line of today cut out or changed before the last one denies too", () => {
  delete process.env.STET_TODAY;
  const f = mandate({ limits: [{ action: "pay", max_per_day: "10.00", currency: "USD" }] });
  const ask = () => checkAction(root, { action: "pay", amount: "6.00", currency: "USD" }, f);
  recordAction(root, { agent: AGENT, action: "pay", amount: "1.00", currency: "USD", outcome: "ok", decision: "allow" });
  write(2);
  expect(ask().decision).toBe("allow");
  const good = log();
  setLog(good.slice(1));
  expect(ask()).toMatchObject({ decision: "deny", why: expect.stringContaining(ACCEPT()) });
  for (const line of [good[0]!.replace('"amount":"1.00"', '"amount":"0.01"'), good[0]!.replace(/"ts":"\d{4}/, '"ts":"2020')]) {
    setLog([line, ...good.slice(1)]);
    expect(ask()).toMatchObject({ decision: "deny", why: expect.stringContaining(ACCEPT()) });
  }
  acceptLog(root, "a", "looked at it");
  expect(ask().decision).toBe("allow");
  setLog(good.slice(0, 1).concat(log().slice(2)));
  expect(ask().decision).toBe("deny");
});

test("a new folder at a path that had a log: the limit check names key_changed and the repair", () => {
  delete process.env.STET_TODAY;
  write(2);
  recreate();
  rmSync(join(tmp, "state", "pins"), { recursive: true });
  expect(cli(root, "init").code).toBe(0);
  const f = mandate({ limits: [{ action: "pay", max_per_day: "10.00", currency: "USD" }] });
  const check = () => cli(root, "act", "check", "--action", "pay", "--amount", "1.00", "--currency", "USD", "--mandate", f);
  expect(check()).toMatchObject({ code: 3, json: { decision: "deny", why: expect.stringContaining(ACCEPT()) } });
  expect(cli(root, "receipts", "accept-head", "--reason", "new test folder").code).toBe(0);
  expect(check().json.decision).toBe("allow");
}, 30_000);

// ---------- a folder without a pin ----------

test("a folder with people.yml or require_signature but no pin: a warning, closed only with STET_REQUIRE_PIN=1", () => {
  lowFact();
  rmSync(join(tmp, "state"), { recursive: true }); // CI, a new machine
  const repair = `stet pin --root ${root}`;
  const c = cli(root, "check");
  expect(c.code).toBe(0);
  expect(c.json.findings).toContainEqual(expect.objectContaining({ code: "UNPINNED", level: "warn", message: expect.stringContaining(repair) }));
  expect(cli(root, "report").out).toContain(repair);
  expect(cli(root, "search", "Open").json.facts).toHaveLength(1);
  process.env.STET_REQUIRE_PIN = "1";
  expect(valid("hours.md")).toEqual({ valid: false, reason: "policy_changed" });
  expect(cli(root, "check").code).toBe(1);
  expect(cli(root, "search", "Open", "--no-receipt").json.withheld[0].next).toContain(repair);
  const act = cli(root, "act", "check", "--action", "pay", "--amount", "1.00", "--currency", "USD", "--mandate", mandate(), "--no-receipt");
  expect(act.json).toMatchObject({ decision: "deny", why: expect.stringContaining(repair) });
  process.env.STET_POLICY_SHA256 = policyHash(root);
  expect(valid("hours.md").valid).toBe(true); // the pin may also come from the environment
  delete process.env.STET_POLICY_SHA256;
  writePin(root);
  expect(valid("hours.md").valid).toBe(true);
  expect(cli(root, "check").json.findings.map((f: { code: string }) => f.code)).not.toContain("UNPINNED");
}, 30_000);

test("a folder without people.yml and without a pin gets no warning", () => {
  rmSync(join(tmp, "state"), { recursive: true });
  rmSync(peopleFile());
  lowFact();
  expect(cli(root, "check").json.findings.map((f: { code: string }) => f.code)).not.toContain("UNPINNED");
  writeFileSync(configFile(), readFileSync(configFile(), "utf8").replace("require_signature: false", "require_signature: true"));
  expect(cli(root, "check").json.findings.map((f: { code: string }) => f.code)).toContain("UNPINNED");
}, 30_000);

test("stet mcp says at the start what is wrong with the pin, and a search returns the repair", async () => {
  lowFact();
  const start = async () => {
    const t = new StdioClientTransport({ command: "bun", args: [CLI, "mcp", "--root", root], env: { ...(process.env as Record<string, string>) }, stderr: "pipe" });
    let err = "";
    t.stderr!.on("data", (d) => (err += d));
    const c = new Client({ name: "test", version: "1" });
    await c.connect(t);
    const r = JSON.stringify(await c.callTool({ name: "stet_search", arguments: { query: "Open" } }));
    await c.close();
    return { err, r };
  };
  expect((await start()).err).toBe("");
  const keep = join(tmp, "keep");
  renameSync(join(tmp, "state"), keep);
  expect((await start()).err).toContain(`unpinned`);
  rmSync(join(tmp, "state"), { recursive: true });
  renameSync(keep, join(tmp, "state"));
  recreate();
  lowFact();
  const x = await start();
  for (const text of [x.err, x.r]) {
    expect(text).toContain("key_changed");
    expect(text).toContain(`stet pin --root ${root}`);
  }
}, 30_000);

// ---------- one read of the mandate ----------

const APPROVE = { agent: AGENT, action: "pay", argsSha256: "a".repeat(64), by: ANNA };
const approverMandate = (k: { publicPem: string }) => ({ limits: undefined, human_approval_over: "1.00 USD", approvers: [{ id: ANNA, key: k.publicPem }] });

test("F67: an approval is checked with the approvers of the mandate whose signature was checked", () => {
  const f = mandate(approverMandate(anna));
  signMandate(root, f, ANNA, priv(anna));
  const exp = { agent: AGENT, action: "pay", amount: "5.00", currency: "USD", args_sha256: "a".repeat(64), at: new Date().toISOString() };
  const by = (k: typeof eve) => makeApproval(priv(k), { ...APPROVE, amount: "5.00", currency: "USD" });
  const m = loadMandateBytes(f);
  expect(checkAction(root, exp, m).decision).toBe("ask");
  mandate(approverMandate(eve)); // swapped after the first read; the signature file does not fit any more
  expect(checkApproval(root, by(anna), exp, m)).toEqual([]);
  expect(checkApproval(root, by(eve), exp, m).join()).toContain("not listed for");
  // A path means a new read: then the signature is checked again too.
  expect(checkApproval(root, by(eve), exp, f).join()).toContain("mandate_bad_signature");
  expect(() => recordAction(root, { agent: AGENT, action: "pay", amount: "5.00", currency: "USD", argsSha256: "a".repeat(64), outcome: "ok", decision: "ask", approval: by(eve), mandateFile: f })).toThrow(/mandate_bad_signature/);
  expect(readReceipts(root).at(-1)!.receipt.approved_by).toBeUndefined();
});

// ---------- the high-risk rule ----------

test("F104: a fact is judged by its real path in the folder, not by the caller's spelling", () => {
  mkdirSync(join(root, "pricing"));
  lowFact("pricing/b.md");
  writeFileSync(join(root, "pricing/b.md"), readFileSync(join(root, "pricing/b.md"), "utf8").replace("risk: high", "risk: low").replace("pending_sign", "checked"));
  symlinkSync("pricing", join(root, "alias"));
  symlinkSync("pricing/b.md", join(root, "c.md"));
  const names = ["pricing/b.md", "alias/b.md", "c.md", "x/../pricing/b.md", ...(existsSync(join(root, "PRICING")) ? ["Pricing/b.md", "pricing/B.MD"] : [])];
  for (const n of names) {
    const r = getFact(root, n, { receipts: false });
    expect([n, r.facts, r.withheld.map((w) => [w.file, w.reason])]).toEqual([n, [], [["pricing/b.md", "risk_policy"]]]);
  }
});

test("F120: stet check reports file names with control characters", () => {
  lowFact("a\nb.md");
  expect(cli(root, "check").json.findings).toContainEqual(expect.objectContaining({ code: "BAD_NAME", level: "warn", message: expect.stringContaining("a\\u{a}b.md") }));
});

test("F75: a certificate that cannot be read keeps its high risk", () => {
  const at = join(root, "price.md");
  const risk = (block: string) => {
    writeFileSync(at, `---\n${block}\n---\nPro: 49\n`);
    const c = attest(root, at, { by: "agent:x", ...SRC });
    return [c.risk, c.status];
  };
  for (const b of ["stet:\n  risk: high\n  checked_on: 2026-1-5\n  status: checked", "stet:\n  risk: high", "stet:\n  status: checked\n  risk: High", "stet:\n  status: checked\n  risk: [high]", "stet: high", "stet:\n  risk: null", "stet:\n  risk:\n  checked_on: 2026-1-5", "stet:\n  Risk: high", "stet:\n  risk: low\n  RISK: high\n  status: x"]) expect([b, ...risk(b)]).toEqual([b, "high", "pending_sign"]);
  for (const b of ["title: x", "stet:\n  risk: low\n  checked_on: 2026-1-5", "stet:\n  status: nonsense", "stet:"]) expect([b, ...risk(b)]).toEqual([b, "low", "checked"]);
  writeFileSync(at, "---\nstet:\n  risk: high\n---\nPro: 49\n");
  expect(() => attest(root, at, { by: "agent:x", ...SRC, risk: "low" })).toThrow(/only a person can lower/);
});

test("F160: only a listed person with their key can lower a risk, also in a folder without people.yml", () => {
  const at = join(root, "price.md");
  writeFileSync(at, "Pro: 49\n");
  attest(root, at, { by: "agent:x", ...SRC, risk: "high" });
  rmSync(peopleFile());
  writePin(root);
  expect(() => attest(root, at, { by: ANNA, ...SRC, risk: "low" })).toThrow(/stet person add person:anna@acme.example/);
  expect(() => attest(root, at, { by: ANNA, ...SRC, risk: "low", key: priv(eve) })).toThrow(/stet person add/);
  addPerson(root, ANNA, anna.publicPem);
  expect(attest(root, at, { by: ANNA, ...SRC, risk: "low", key: priv(anna) }).risk).toBe("low");
});

test("F157: SCITT export and verify of the folder's own log look at the kept head", () => {
  write(4);
  const out = join(tmp, "scitt");
  const exp = (...x: string[]) => cli(root, "receipts", "export", "--format", "scitt", "--issuer", AGENT, "--out", out, ...x);
  const ver = (...x: string[]) => cli(root, "receipts", "verify", out, "--format", "scitt", ...x);
  expect(exp().code).toBe(0);
  expect(ver().code).toBe(0);
  setLog(log().slice(0, 2));
  rmSync(out, { recursive: true });
  const r = exp();
  expect(r.code).not.toBe(0);
  expect(r.out).toMatch(/truncated.*nothing exported/);
  expect(existsSync(out)).toBe(false);
  // A log given as a file is a copy: no head is kept for it.
  const copy = join(tmp, "log.jsonl");
  cpSync(logFile(), copy);
  expect(exp("--file", copy).code).toBe(0);
  expect(ver("--file", copy).code).toBe(0);
  const v = ver();
  expect(v.code).toBe(1);
  expect(v.json.problems).toContainEqual(expect.objectContaining({ problem: "truncated" }));
}, 30_000);

// ---------- review of the group: the sum of the day ----------

const DAY = "10.00";
const limited = () => mandate({ limits: [{ action: "pay", max_per_day: DAY, currency: "USD" }] });
const pay = (amount: string) => recordAction(root, { agent: AGENT, action: "pay", amount, currency: "USD", outcome: "ok", decision: "allow" });
const askPay = (f: string, amount = "6.00") => checkAction(root, { action: "pay", amount, currency: "USD" }, f);
/** What someone does who can write the folder but has no key: a line that names the last one as its `prev`. */
const junk = (prev: string, ts = "2020-01-01T00:00:00.000Z") => JSON.stringify({ v: 1, id: crypto.randomUUID(), ts, kind: "read", agent: "a", tool: "get", facts: [], prev: sha(prev) });

test("G2-001: lines of other days at the end do not hide a changed line of today", () => {
  delete process.env.STET_TODAY;
  const f = limited();
  pay("9.00");
  write(1);
  const good = log();
  const low = [good[0]!.replace('"9.00"', '"0.10"'), good[1]!];
  const j1 = junk(good[1]!);
  setLog([...low, j1, junk(j1)]);
  expect(askPay(f)).toMatchObject({ decision: "deny", why: expect.stringContaining(ACCEPT()) });
  // Also between today's lines, and in front of them.
  setLog([...good, j1]);
  expect(askPay(f)).toMatchObject({ decision: "deny", why: expect.stringContaining("daily limit of 10.00") });
});

test("G2-001: a line added without a key cannot lower the sum of today", () => {
  delete process.env.STET_TODAY;
  const f = limited();
  pay("9.00");
  const good = log();
  for (const amount of ["-8.90", "-8.9e0", "1e-3", "0x1", " 1", "", ["1"], -8, null]) {
    setLog([...good, JSON.stringify({ ...JSON.parse(good.at(-1)!), amount, prev: sha(good.at(-1)!) })]);
    expect(askPay(limited(), "1.00")).toMatchObject({ decision: "deny", why: expect.stringContaining("line 2 of the log has an amount that is not a plain decimal") });
    expect(askPay(f, "1.00")).toMatchObject({ why: expect.stringContaining(ACCEPT()) });
    // Without a daily limit the sum decides nothing: the line is left out, and nothing stops.
    expect(askPay(mandate())).toMatchObject({ decision: "allow", spent_today: "9.00" });
  }
  limited();
  acceptLog(root, "a", "looked at it"); // a person says that the line is no payment
  expect(askPay(f, "2.00")).toMatchObject({ decision: "deny", why: expect.stringContaining("11.00 USD today would be over") });
  expect(askPay(f, "1.00")).toMatchObject({ decision: "allow", spent_today: "9.00" });
  setLog(good);
  expect(askPay(f)).toMatchObject({ decision: "deny", why: expect.stringContaining("daily limit of 10.00") });
});

test("G2-001: a line that a person accepted cannot be changed afterwards", () => {
  delete process.env.STET_TODAY;
  const f = limited();
  pay("9.00");
  write(2);
  setLog(log().slice(0, 2));
  acceptLog(root, "a", "restored");
  expect(askPay(f)).toMatchObject({ decision: "deny", why: expect.stringContaining("daily limit of 10.00") });
  write(1);
  const good = log();
  setLog([good[0]!.replace('"9.00"', '"0.10"'), ...good.slice(1)]);
  const one = cli(root, "act", "check", "--action", "pay", "--amount", "6.00", "--currency", "USD", "--mandate", f, "--no-receipt");
  expect(one.json).toMatchObject({ decision: "deny", why: expect.stringContaining(ACCEPT()) });
  expect(problems()).toContain("truncated");
  write(1);
  expect(askPay(f).decision).toBe("deny");
  setLog([...good, log().at(-1)!]);
  expect(askPay(f)).toMatchObject({ decision: "deny", why: expect.stringContaining("daily limit of 10.00") });
  expect(problems()).toEqual([]);
});

test("G2-001: a line that is not a receipt allows nothing", () => {
  delete process.env.STET_TODAY;
  const f = limited();
  pay("9.00");
  write(1);
  const good = log();
  for (const x of ["null", "1", "[]", '{"a":']) {
    for (const lines of [[...good, x], [good[0]!.replace('"9.00"', '"0.10"'), x, good[1]!], [x, ...good]]) {
      setLog(lines);
      let d = "deny";
      try {
        d = askPay(f).decision;
      } catch {} // not JSON: every command that reads the log stops
      expect([x, d]).toEqual([x, "deny"]);
    }
  }
  setLog([good[0]!, "null", good[1]!]);
  acceptLog(root, "a", "looked at it");
  expect(askPay(f)).toMatchObject({ decision: "deny", why: expect.stringContaining("daily limit of 10.00") });
});

/** Swaps the log for one with a smaller amount and back, by rename, until it is stopped. */
function swapper(file: string, from: string, to: string) {
  const code = `import { readFileSync, renameSync, writeFileSync } from "node:fs"; const [f, a, b] = process.argv.slice(1); const good = readFileSync(f, "utf8"), low = good.replace(a, b); console.log("go"); for (let i = 0; ; i++) { writeFileSync(f + ".x", i % 2 ? good : low); renameSync(f + ".x", f); }`;
  const p = Bun.spawn(["bun", "-e", code, file, from, to], { stdout: "pipe" });
  return { ready: p.stdout.getReader().read(), stop: async () => (p.kill(), await p.exited) };
}

test("G2-002: the sum uses the lines that were checked, also when the log is swapped all the time", async () => {
  delete process.env.STET_TODAY;
  const f = limited();
  pay("9.00");
  write(1);
  const s = swapper(logFile(), '"amount":"9.00"', '"amount":"0.10"');
  await s.ready;
  const seen = new Set<string>();
  try {
    for (const end = Date.now() + 2000; Date.now() < end; ) {
      try {
        seen.add(askPay(f).decision);
      } catch {} // the file was replaced at every try
    }
  } finally {
    await s.stop();
  }
  expect([...seen]).toEqual(["deny"]);
}, 30_000);

// ---------- the name that was asked for ----------

test("G2-003: a fact is high risk when the asked path or the real path is", async () => {
  mkdirSync(join(root, "pricing"));
  mkdirSync(join(root, "low"));
  lowFact("cheap.md");
  lowFact("low/b.md");
  symlinkSync("../cheap.md", join(root, "pricing/basic.md"));
  symlinkSync("../low", join(root, "pricing/sub"));
  for (const n of ["pricing/basic.md", "x/../pricing/basic.md", "pricing/sub/b.md"]) {
    expect([n, getFact(root, n, { receipts: false })]).toMatchObject([n, { facts: [], withheld: [{ reason: "risk_policy", next: expect.stringContaining("stet attest pricing/") }] }]);
    expect(cli(root, "get", n, "--no-receipt").json.facts).toEqual([]);
  }
  expect(getFact(root, "cheap.md", { receipts: false }).facts).toHaveLength(1);
  // A search engine that knows the link: its name counts too.
  const bin = join(tmp, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "qmd"), `#!/bin/sh\necho '[{"file":"qmd://facts/pricing/basic.md","score":1,"snippet":"Open 9"}]'\n`, { mode: 0o755 });
  const cfg = join(root, ".stet/config.yml");
  const before = readFileSync(cfg, "utf8");
  writeFileSync(cfg, before.replace(/^search:.*\n/m, "").replace(/^qmd_collection:.*\n/m, "") + "search: qmd\nqmd_collection: facts\n");
  const path = process.env.PATH;
  process.env.PATH = `${bin}:${path}`;
  try {
    expect(cli(root, "search", "open", "--no-receipt").json).toMatchObject({ engine: "qmd", facts: [], withheld: [{ reason: "risk_policy" }] });
  } finally {
    process.env.PATH = path;
    writeFileSync(cfg, before);
  }
  const mcp = new Client({ name: "test", version: "1" });
  await mcp.connect(new StdioClientTransport({ command: "bun", args: [join(import.meta.dir, "../src/cli.ts"), "mcp", "--root", root], env: process.env as Record<string, string> }));
  const tool = async (name: string, args: Record<string, unknown>) => JSON.parse(((await mcp.callTool({ name, arguments: args })).content as { text: string }[])[0]!.text);
  try {
    expect(await tool("stet_get", { file: "pricing/basic.md" })).toMatchObject({ facts: [], withheld: [{ reason: "risk_policy" }] });
    expect(await tool("stet_attest", { file: "pricing/basic.md", result: "confirmed", evidence: "looked", risk: "low" })).toMatchObject({ certificate: { risk: "high", status: "pending_sign" } });
  } finally {
    await mcp.close();
  }
  lowFact("cheap.md");
  // Attest by the high-risk name: the fact needs a person, whatever the caller says.
  const by = ["--by", "agent:x", "--result", "confirmed", "--evidence", "looked", "--source", SRC.source, "--risk", "low", "--no-receipt"];
  expect(cli(root, "attest", "pricing/basic.md", ...by).json.certificate).toMatchObject({ risk: "high", status: "pending_sign" });
  expect(cli(root, "attest", "pricing/sub/b.md", ...by).json.certificate).toMatchObject({ risk: "high", status: "pending_sign" });
}, 30_000);

test("G2-003: a high-risk folder renamed to another letter case is still high risk under its old name", () => {
  mkdirSync(join(root, "Pricing"));
  lowFact("Pricing/b.md");
  if (!existsSync(join(root, "pricing"))) return; // a file system that tells the two names apart
  expect(getFact(root, "pricing/b.md", { receipts: false })).toMatchObject({ facts: [], withheld: [{ reason: "risk_policy" }] });
  expect(cli(root, "attest", "pricing/b.md", "--by", "agent:x", "--result", "confirmed", "--evidence", "looked", "--risk", "low", "--no-receipt").json.certificate).toMatchObject({ risk: "high", status: "pending_sign" });
});

test("G2-004: a next step for a person tells an agent to ask, and the command refuses under an agent id", () => {
  lowFact("a.md");
  write(2);
  setLog(log().slice(0, -1));
  writeFileSync(peopleFile(), readFileSync(peopleFile(), "utf8") + "\n# changed\n");
  expect(getFact(root, "a.md", { receipts: false }).withheld[0]!.next).toContain("ask the person to review .stet/people.yml and .stet/config.yml, then to run: stet pin");
  expect(cli(root, "receipts", "verify").out).toContain("ask the person to look at the log, then to run: stet receipts accept-head");
  const pub = join(tmp, "eve.pub");
  writeFileSync(pub, eve.publicPem);
  const cmds = [["pin"], ["person", "add", "person:eve@acme.example", "--pub", pub], ["receipts", "accept-head", "--reason", "ok"]];
  const files = [peopleFile(), headFile()].map((f) => readFileSync(f, "utf8"));
  const refused = () => {
    for (const c of cmds) expect([c[0], cli(root, ...c)]).toMatchObject([c[0], { code: 2, json: { error: { code: "PERSON_ONLY" } } }]);
  };
  try {
    for (const id of ["agent:acme.example/bot", "claude"]) {
      process.env.STET_AGENT = id;
      refused();
    }
  } finally {
    delete process.env.STET_AGENT;
  }
  cmds.forEach((c) => c.push("--agent", AGENT));
  refused();
  expect([peopleFile(), headFile()].map((f) => readFileSync(f, "utf8"))).toEqual(files);
  expect(pinStatus(root).state).toBe("changed");
  process.env.STET_AGENT = ANNA; // a person who puts their own id into the receipts
  try {
    expect(cli(root, "pin").code).toBe(0);
  } finally {
    delete process.env.STET_AGENT;
  }
}, 30_000);

test("sign, mandate sign, act resume and evidence sign refuse when STET_AGENT names an agent, and change nothing; act stop does not", () => {
  const stop = join(root, ".stet", "agent", "STOP");
  lowFact("a.md");
  const mandate = join(tmp, "person-only.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["pay"], signed_by: ANNA }));
  const before = readFileSync(join(root, "a.md"), "utf8");
  const cmds = [["sign", "a.md", "--by", ANNA, "--unkeyed"], ["mandate", "sign", mandate, "--by", ANNA, "--key", "none.pem"], ["act", "resume"], ["evidence", "sign", mandate, "--agent", AGENT]];
  try {
    for (const id of [AGENT, "claude"]) {
      process.env.STET_AGENT = id;
      expect(cli(root, "act", "stop", "--reason", "test").code).toBe(0); // everybody may stop
      for (const c of cmds) {
        const r = cli(root, ...c);
        expect([c[0], r]).toMatchObject([c[0], { code: 2, json: { error: { code: "PERSON_ONLY" } } }]);
        expect(r.json.error.message).toContain(`stet ${c[0] === "sign" ? "sign" : c.slice(0, 2).join(" ")} is a decision of a person, and this runs as ${id}`);
      }
      expect([existsSync(stop), existsSync(`${mandate}.sig.json`), readFileSync(join(root, "a.md"), "utf8")]).toEqual([true, false, before]);
    }
    // --agent names the agent that the command is about, not who runs it; a person's own id is fine.
    process.env.STET_AGENT = ANNA;
    expect(cli(root, "evidence", "sign", mandate, "--agent", AGENT).json.error.code).not.toBe("PERSON_ONLY");
    expect(cli(root, "act", "resume", "--agent", AGENT).code).toBe(0);
    expect(existsSync(stop)).toBe(false);
  } finally {
    delete process.env.STET_AGENT;
  }
}, 30_000);

test("G2-006: a pin that cannot be filed only warns: the read still works", () => {
  if (process.getuid?.() === 0) return;
  lowFact("a.md");
  onlyV1();
  const pins = join(tmp, "state", "pins");
  chmodSync(pins, 0o555);
  try {
    const r = cli(root, "get", "a.md");
    expect(r).toMatchObject({ code: 0, json: { facts: [{ valid: true }] } });
    expect(r.out).toContain("warning: the pin of this folder could not be written");
    evilPeople(); // the version 1 file still counts
    expect(cli(root, "get", "a.md").json).toMatchObject({ facts: [], withheld: [{ reason: "policy_changed" }] });
    expect(cli(root, "pin").code).not.toBe(0); // a person's own command does not hide it
  } finally {
    chmodSync(pins, 0o755);
  }
}, 30_000);

test("G2-013: the head goes on, or says so, when a receipt is written while no folder key can be read", () => {
  const signer = priv(generateEd25519()); // the gateway signs with its own key
  const gatewayLine = () => writeReceipt(root, { kind: "read", agent: "a", tool: "x", facts: [] }, signer);
  const files = ["public.pem", "private.pem"].map((f) => join(root, ".stet/keys", f));
  const keys = files.map((f) => readFileSync(f));
  const unreadable = (fn: () => void) => {
    files.forEach((f) => writeFileSync(f, "x"));
    fn();
    files.forEach((f, i) => writeFileSync(f, keys[i]!));
  };
  const cut = () => setLog(log().slice(0, -1));
  write(2);
  unreadable(gatewayLine);
  expect(problems()).not.toContain("truncated");
  expect(readHead(root)).toMatchObject({ count: 3 });
  cut();
  expect(problems()).toContain("truncated");
  acceptLog(root, "a", "cut by the test");
  // The line before is gone too: marked at once.
  cut();
  unreadable(gatewayLine);
  expect(problems()).toContain("truncated");
  // No head of this path yet: the new one says that no key could be read.
  rmSync(join(tmp, "state"), { recursive: true });
  unreadable(gatewayLine);
  expect(verifyReceipts(root).problems.find((p) => p.problem === "key_changed")!.detail).toContain("the folder key could not be read when a receipt was written");
  acceptLog(root, "a", "the keys are back");
  expect(problems().filter((p) => p !== "bad_signature")).toEqual([]);
});

test("G2-013: DaySums keeps the larger sum, per day, action, currency and requester", () => {
  const d = new DaySums();
  const usd = { action: "pay", currency: "USD" };
  expect(d.atLeast("2026-12-01", usd, undefined, "5.00")).toBe("5.00");
  d.add("2026-12-01", usd, "agent:p.com/p", "10.00");
  expect(d.atLeast("2026-12-01", usd, undefined, "0")).toBe("15.00");
  expect(d.atLeast("2026-12-01", usd, "agent:p.com/p", "0")).toBe("10.00");
  expect(d.atLeast("2026-12-01", usd, "agent:q.com/q", "0")).toBe("0");
  expect(d.atLeast("2026-12-01", { ...usd, currency: "EUR" }, undefined, "0")).toBe("0");
  d.add("2026-12-02", usd, undefined, "1.00"); // the call ended after midnight
  d.add("2026-12-01", usd, "agent:p.com/p", "-10.00");
  expect(d.atLeast("2026-12-01", usd, undefined, "0")).toBe("5.00");
  expect(d.atLeast("2026-12-02", usd, undefined, "0.50")).toBe("1.00");
  expect(d.atLeast("2026-12-02", usd, undefined, "20")).toBe("20");
});

test("G2-011: a head that cannot be read and a missing key file are named", () => {
  write(2);
  writeFileSync(headFile(), "{");
  expect(verifyReceipts(root).problems[0]!.detail).toContain("the head kept outside the folder cannot be read");
  write(1);
  const after = verifyReceipts(root).problems[0]!.detail;
  expect(after).toContain("the head kept outside the folder could not be read");
  expect(after).not.toContain("line 0");
  acceptLog(root, "a", "looked at it");
  expect(problems()).toEqual([]);
  rmSync(join(root, ".stet/keys/public.pem"));
  const r = cli(root, "receipts", "verify");
  expect(r.code).toBe(2);
  expect(r.json.error.message).toContain("public.pem is missing: without it the signatures in the log cannot be checked. Put it back");
});
