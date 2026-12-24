// People change (plan-people-and-keys.md, step 2): a new key, a person who leaves, a stolen key. The holder of an old
// key writes the dates in its signatures, so only the listed signatures count, never "signed before".
import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse, stringify } from "yaml";
import { generateEd25519, keyFingerprint } from "../src/keys";

const tmp = mkdtempSync(join(tmpdir(), "stet-people-change-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));
const [JANE, BOB] = ["person:jane@example.com", "person:bob@example.com"];
let n = 0, dir: string, root: string;
const key = (name: string) => join(dir, `${name}.pem`);
const pub = (name: string) => join(dir, `${name}.pub.pem`);
const people = () => join(root, ".stet", "people.yml");
const text = (f: string) => readFileSync(join(root, f), "utf8");

function cli(args: string[], env: Record<string, string> = {}) {
  const r = Bun.spawnSync([process.execPath, join(import.meta.dir, "..", "src", "cli.ts"), ...args], {
    cwd: root, stdin: "ignore", env: { ...process.env, HOME: join(dir, "home"), STET_STATE_DIR: join(dir, "state"), STET_AGENT: undefined, STET_MANDATE: undefined, STET_TEST: "1", ...env },
  });
  let json: any;
  try {
    json = JSON.parse(r.stdout.toString());
  } catch {}
  return { code: r.exitCode, out: r.stdout.toString() + r.stderr.toString(), json };
}
const ok = (...args: string[]) => {
  const r = cli(args);
  if (r.code !== 0) throw new Error(`${args.join(" ")}: ${r.out}`);
  return r.json;
};
function fact(f: string, by = JANE, k = "jane", body = `Text of ${f}.\n`) {
  writeFileSync(join(root, f), `---\ntitle: T ${f}\n---\n${body}`);
  ok("attest", f, "--by", "agent:a", "--result", "confirmed", "--evidence", "x", "--source", "https://example.com/a", "--risk", "high", "--owner", by);
  ok("sign", f, "--by", by, "--key", key(k));
}
/** Which facts count now. */
const valid = () => ["a.md", "b.md", "c.md"].filter((f) => cli(["get", f, "--no-receipt"]).json?.facts?.length === 1);
const change = (...args: string[]) => ok(...args, "--confirm", ok(...args).confirm);

beforeEach(() => {
  dir = join(tmp, String(n++));
  root = join(dir, "f");
  mkdirSync(root, { recursive: true });
  for (const name of ["jane", "jane2", "bob"]) {
    const k = generateEd25519();
    writeFileSync(key(name), k.privatePem);
    writeFileSync(pub(name), k.publicPem);
  }
  ok("init");
  ok("person", "add", JANE, "--pub", pub("jane"));
  ok("person", "add", BOB, "--pub", pub("bob"));
  fact("a.md");
  fact("b.md");
  fact("c.md", BOB, "bob");
});

describe("a new key for the same person", () => {
  test("person add does not take the old key away any more; replace shows first, then keeps what was signed", () => {
    const no = cli(["person", "add", JANE, "--pub", pub("jane2")]);
    expect(no.code).toBe(2);
    expect(no.out).toContain("stet person replace");
    expect(cli(["person", "add", JANE, "--pub", pub("jane")]).code).toBe(0); // the same key again is no change
    const before = readFileSync(people(), "utf8");
    const plan = ok("person", "replace", JANE, "--pub", pub("jane2"));
    expect(plan).toMatchObject({ written: false, id: JANE, why: "new_key", keeps: [{ file: "a.md" }, { file: "b.md" }], signers_left: [BOB, JANE] });
    expect(plan.next).toContain(`--confirm ${plan.confirm}`);
    expect(readFileSync(people(), "utf8")).toBe(before);
    expect(ok("person", "replace", JANE, "--pub", pub("jane2"), "--confirm", plan.confirm)).toMatchObject({ written: true });
    expect(valid()).toEqual(["a.md", "b.md", "c.md"]);
    expect(cli(["sign", "a.md", "--by", JANE, "--key", key("jane")]).out).toContain("not the key listed");
    ok("sign", "a.md", "--by", JANE, "--key", key("jane2"));
    expect(valid()).toEqual(["a.md", "b.md", "c.md"]);
    change("person", "replace", JANE, "--pub", pub("jane")); // and once more: both old keys keep their own facts
    expect(valid()).toEqual(["a.md", "b.md", "c.md"]);
  });
});

describe("a person leaves", () => {
  test("what was signed stays, nothing new counts: not with an old date, not another text, not another title, not another file", () => {
    // Jane prepares before she leaves: the same facts, signed with her key and today's date, but not in the folder.
    const [a, b] = [text("a.md"), text("b.md")];
    fact("b.md", JANE, "jane", "The price is 1.\n");
    const later = text("b.md");
    writeFileSync(join(root, "a.md"), a.replace("title: T a.md", "title: Another"));
    ok("sign", "a.md", "--by", JANE, "--key", key("jane"));
    const title = text("a.md");
    writeFileSync(join(root, "a.md"), a);
    writeFileSync(join(root, "b.md"), b);
    change("person", "leave", JANE);
    expect(valid()).toEqual(["a.md", "b.md", "c.md"]);
    writeFileSync(join(root, "b.md"), later);
    expect(valid()).toEqual(["a.md", "c.md"]);
    writeFileSync(join(root, "a.md"), title);
    expect(valid()).toEqual(["c.md"]);
    writeFileSync(join(root, "a.md"), a);
    writeFileSync(join(root, "b.md"), a); // a good fact under another name
    expect(valid()).toEqual(["a.md", "c.md"]);
    expect(cli(["sign", "a.md", "--by", JANE, "--key", key("jane")]).code).toBe(2);
    expect(ok("person", "list")).toMatchObject({ people: [{ id: BOB }], former: [{ id: JANE, why: "left", signatures: 2 }], warnings: [expect.stringContaining("only person:bob@example.com can sign")] });
  });

  test("a former key approves no call, signs no mandate and lowers no risk", () => {
    const mandate = join(dir, "m.json");
    writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:example.com/x", actions: ["pay"], signed_by: JANE }));
    ok("mandate", "sign", mandate, "--by", JANE, "--key", key("jane"));
    expect(cli(["mandate", "verify", mandate]).code).toBe(0);
    change("person", "leave", JANE);
    expect(cli(["mandate", "verify", mandate]).code).toBe(1);
    expect(cli(["mandate", "sign", mandate, "--by", JANE, "--key", key("jane")]).code).toBe(2);
    expect(cli(["attest", "a.md", "--by", JANE, "--key", key("jane"), "--result", "confirmed", "--evidence", "x", "--risk", "low"]).code).toBe(2);
    const call = ["--agent", "agent:example.com/x", "--action", "pay"];
    ok("act", "approve", ...call, "--by", JANE, "--key", key("jane"), "--out", join(dir, "ap.json"));
    const r = cli(["act", "record", ...call, "--decision", "ask", "--outcome", "ok", "--approval", join(dir, "ap.json")]);
    expect(r.out).toContain("not in");
  });

  test("a change between the look and the confirm is refused: a new fact, or an edit of people.yml", () => {
    const plan = ok("person", "leave", JANE);
    const wrong = cli(["person", "leave", JANE, "--confirm", "0000000000000000"]);
    expect(wrong).toMatchObject({ code: 2 });
    fact("d.md");
    expect(cli(["person", "leave", JANE, "--confirm", plan.confirm]).out).toContain("something changed since you looked");
    const again = ok("person", "leave", JANE);
    writeFileSync(people(), readFileSync(people(), "utf8") + "# x\n");
    expect(cli(["person", "leave", JANE, "--confirm", again.confirm]).out).toContain("policy_changed");
    expect(parse(readFileSync(people(), "utf8")).people).toHaveLength(2);
  });

  test("the confirm code of leave does not do a replace", () => {
    const plan = ok("person", "leave", JANE);
    expect(cli(["person", "replace", JANE, "--pub", pub("jane2"), "--confirm", plan.confirm]).code).toBe(2);
  });

  test("the last signer, and a mandate that names the person, are said before anything happens", () => {
    change("person", "leave", BOB);
    const mandate = join(dir, "m.json");
    writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:example.com/x", actions: ["pay"], signed_by: JANE, approvers: [{ id: JANE, key: readFileSync(pub("jane"), "utf8") }] }));
    const plan = ok("person", "leave", JANE, "--mandate", mandate);
    expect(plan).toMatchObject({ written: false, signers_left: [], mandates: [{ file: mandate, signed_by: true, approver: true, only_approver: true }] });
    expect(plan.warnings.join(" ")).toMatch(/nobody is left who can sign.*Stet denies each call under it until a new mandate.*can still approve calls.*There is no other approver/s);
  });
});

describe("a stolen key", () => {
  test("stops at once for everything, also after leave, and cannot come back", () => {
    change("person", "replace", JANE, "--pub", pub("jane2"));
    const r = ok("person", "revoke", JANE);
    expect(r.keys.sort()).toEqual([keyFingerprint(readFileSync(pub("jane"), "utf8")), keyFingerprint(readFileSync(pub("jane2"), "utf8"))].sort());
    expect(r.stops.map((x: { file: string }) => x.file).sort()).toEqual(["a.md", "b.md"]);
    expect(valid()).toEqual(["c.md"]);
    for (const k of ["jane", "jane2"]) expect(cli(["person", "add", JANE, "--pub", pub(k)]).out).toContain("was revoked in this folder");
    // By hand, with a pin: a revoked key does not count wherever it stands.
    const doc = parse(readFileSync(people(), "utf8"));
    doc.people.push({ id: JANE, key: readFileSync(pub("jane"), "utf8") });
    writeFileSync(people(), stringify(doc));
    ok("pin");
    expect(valid()).toEqual(["c.md"]);
  });
});

describe("the file", () => {
  test("a mandate that the caller holds (the gateway): no approval counts when people.yml with the revoked key is gone", () => {
    const m = join(dir, "m.json");
    writeFileSync(m, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:example.com/x", actions: ["pay"], approvers: [{ id: BOB, key: readFileSync(pub("bob"), "utf8") }] }));
    const js = `const { approversFor, mandateFromBytes } = await import(${JSON.stringify(join(import.meta.dir, "..", "src", "act.ts"))});
      const doc = mandateFromBytes(require("node:fs").readFileSync(${JSON.stringify(m)}), "m");
      try { console.log(approversFor(${JSON.stringify(root)}, { doc, path: "m" }).approvers.length) } catch (e) { console.log(e.message) }`;
    const approvers = () => Bun.spawnSync([process.execPath, "-e", js], { cwd: dir, env: { ...process.env, HOME: join(dir, "home"), STET_STATE_DIR: join(dir, "state"), STET_TEST: "1" } }).stdout.toString();
    expect(approvers()).toBe("1\n");
    ok("person", "revoke", BOB);
    expect(approvers()).toBe("0\n");
    rmSync(people());
    expect(approvers()).toContain("policy_changed");
  });
  test("an entry in former by hand needs a new pin, and a broken one serves nothing", () => {
    change("person", "leave", JANE);
    const good = readFileSync(people(), "utf8");
    const doc = parse(good);
    doc.former[0].signatures.push("0".repeat(64));
    writeFileSync(people(), stringify(doc));
    expect(valid()).toEqual([]);
    for (const bad of [{ former: "x" }, { former: [{ id: JANE }] }, { revoked: [{ id: JANE, key_sha256: "zz", since: "2026-12-24" }] }, { people: {} }]) {
      writeFileSync(people(), stringify({ ...parse(good), ...bad }));
      cli(["pin"]);
      expect([bad, valid()]).toEqual([bad, []]);
    }
  });

  test("the commands for a person refuse a declared agent and change nothing", () => {
    const before = readFileSync(people(), "utf8");
    for (const c of [["leave", JANE], ["revoke", JANE], ["replace", JANE, "--pub", pub("jane2")], ["lock", "--key", key("jane"), "--out", join(dir, "l")]])
      expect(cli(["person", ...c], { STET_AGENT: "agent:example.com/x" })).toMatchObject({ code: 2, json: { error: { code: "PERSON_ONLY" } } });
    expect(readFileSync(people(), "utf8")).toBe(before);
  });
});

// Independent review of 0.26: whoever writes in the folder must not be able to hold up a revocation without a word.
test("a pipe, a folder or a lock from the future at the place of the lock: an error with the path, or taken over", () => {
  const lock = join(root, ".stet", "people.lock");
  const go = () => cli(["person", "revoke", BOB]);
  for (const make of [() => Bun.spawnSync(["mkfifo", lock]), () => mkdirSync(lock), () => mkdirSync(`${lock}.break`)]) {
    make();
    const t = Date.now();
    const r = go();
    expect([r.code, r.out.includes("is not a normal file"), Date.now() - t < 5000]).toEqual([2, true, true]);
    rmSync(lock, { recursive: true, force: true });
    rmSync(`${lock}.break`, { recursive: true, force: true });
  }
  writeFileSync(lock, "1 1 x");
  utimesSync(lock, new Date("2099-01-01"), new Date("2099-01-01"));
  const r = go();
  expect(`${r.code} ${r.out}`).toStartWith("0 ");
});
