// Payee lists (0.32): a person signs who may be paid. Everything that is not sure allows nobody.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { actProblemsAll, checkAction, recordAction } from "../src/act";
import { checkArgs, parseArgRules } from "../src/argrules";
import { writePin } from "../src/anchor";
import { grantSubset } from "../src/delegation";
import { generateEd25519, privateKeyFromPem, sha } from "../src/keys";
import { allowKey, blockKey, blockPayees, blocksPath, listPath, listSigPath, loadPayeeList, parsePayeeList, payeesFor, planPayeeList, signPayeeList, type PayeeEntry } from "../src/payeelist";
import { addPerson } from "../src/people";
import { ensureKeys, readReceipts } from "../src/receipts";

const ANNA = "person:anna@example.com";
const A = "DE89 3704 0044 0532 0130 00";
const B = "GB82 WEST 1234 5698 7654 32";
let root: string;
let key: ReturnType<typeof privateKeyFromPem>;
let pem: string;

beforeEach(() => {
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-payee-")));
  process.env.STET_STATE_DIR = join(tmp, "state");
  root = join(tmp, "f");
  mkdirSync(join(root, ".stet"), { recursive: true });
  ensureKeys(root);
  const k = generateEd25519();
  key = privateKeyFromPem(k.privatePem);
  pem = k.privatePem;
  addPerson(root, ANNA, k.publicPem);
  writePin(root);
});
afterEach(() => rmSync(join(root, ".."), { recursive: true, force: true }));

const allow = (value: string, more: Partial<PayeeEntry> = {}): PayeeEntry => ({ value, state: "allow", ...more });
const sign = (add: PayeeEntry[], remove: string[] = [], expires = "2099-12-31") => signPayeeList(root, planPayeeList(root, "suppliers", { add, remove, expires }), ANNA, key);
const mandate = (rule: object = { payee_list: "suppliers", on_fail: "ask" }) => {
  const f = join(root, "mandate.json");
  writeFileSync(f, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.example/bot", actions: ["payout"], limits: [{ action: "payout", currency: "EUR", max_per_action: "500.00" }], arg_rules: { payout: { iban: rule } } }));
  return f;
};
const pay = (iban: unknown, rule?: object, amount = "10.00") => {
  const r = checkAction(root, { action: "payout", amount, currency: "EUR", args: { iban } }, mandate(rule));
  return [r.decision, r.rule];
};

test("allow passes, unknown follows on_fail, block is always a deny, and the limits still count", () => {
  sign([allow(A), { value: B, state: "block", note: "changed bank details" }]);
  expect(pay(A)).toEqual(["allow", undefined]);
  expect(pay("de89370400440532013000")).toEqual(["allow", undefined]);
  expect(pay(A, undefined, "501.00")).toEqual(["deny", "over_action_limit"]);
  expect(pay("FR14 2004 1010 0505 0001 3M02 606")).toEqual(["ask", "payee_not_listed"]);
  expect(pay("FR14 2004 1010 0505 0001 3M02 606", { payee_list: "suppliers" })).toEqual(["deny", "payee_not_listed"]);
  expect(pay(B)).toEqual(["deny", "payee_blocked"]);
  // One blocked payee between unknown ones is not hidden behind an ask.
  expect(pay(["XX", "YY", B])).toEqual(["deny", "payee_blocked"]);
  // The note is for people: the agent does not read why.
  const r = checkAction(root, { action: "payout", amount: "1.00", currency: "EUR", args: { iban: B } }, mandate());
  expect(JSON.stringify(r)).not.toContain("changed bank details");
});

test("an allow is strict, a block is broad", () => {
  expect(allowKey("jane.doe@x.com")).not.toBe(allowKey("janedoe@x.com"));
  expect(blockKey("jane.doe@x.com")).toBe(blockKey("JaneDoe@x.com"));
  expect(allowKey("bc1QAbC")).not.toBe(allowKey("bc1qabc"));
  expect(allowKey("de89 3704 0044 0532 0130 00")).toBe("DE89370400440532013000");
  // The form of an IBAN, and the check digits are wrong: another id, so each letter counts.
  for (const id of ["TX12abcdefghijklmnopqrstuvwxyz0123", "DE88370400440532013000x"]) expect(allowKey(id)).not.toBe(allowKey(id.replace(/[a-z]$|c/, (c) => c.toUpperCase())));
  sign([allow("jane.doe@x.com")]);
  expect(pay("janedoe@x.com")).toEqual(["ask", "payee_not_listed"]);
  expect(pay("jane.doe@x.com")).toEqual(["allow", undefined]);
  blockPayees(root, "suppliers", ["JANEDOE@x.com"]);
  expect(pay("jane.doe@x.com")).toEqual(["deny", "payee_blocked"]);
});

test("a list that is missing, changed, not signed, over, or older than the last one allows nobody, whatever on_fail says", () => {
  const invalid = ["deny", "payee_list_invalid"];
  expect(pay(A)).toEqual(invalid);
  sign([allow(A)]);
  const first = [readFileSync(listPath(root, "suppliers")), readFileSync(listSigPath(root, "suppliers"))] as const;
  expect(pay(A)).toEqual(["allow", undefined]);
  writeFileSync(listPath(root, "suppliers"), first[0].toString().replace(A, B));
  expect(pay(B)).toEqual(invalid);
  rmSync(listSigPath(root, "suppliers"));
  expect(pay(B)).toEqual(invalid);
  // The person signs a second list; the first one, with its good signature, does not come back.
  writeFileSync(listPath(root, "suppliers"), first[0]);
  writeFileSync(listSigPath(root, "suppliers"), first[1]);
  sign([], [A]);
  expect(pay(A)).toEqual(["ask", "payee_not_listed"]);
  writeFileSync(listPath(root, "suppliers"), first[0]);
  writeFileSync(listSigPath(root, "suppliers"), first[1]);
  expect(pay(A)).toEqual(invalid);
  sign([allow(A, { until: "2026-12-31" })]);
  const on = (d: string) => loadPayeeList(root, "suppliers", d);
  expect("problem" in on("2099-12-31")).toBe(false);
  expect("problem" in on("2100-01-01")).toBe(true);
  expect((on("2026-12-31") as { allow: ReadonlySet<string> }).allow.size).toBe(1);
  expect((on("2027-01-01") as { allow: ReadonlySet<string> }).allow.size).toBe(0);
});

test("a block works at once without a signature, holds on a damaged list, and the next signed list takes it over", () => {
  sign([allow(A)]);
  expect(blockPayees(root, "suppliers", [A], "call first").already).toBe(0);
  expect(blockPayees(root, "suppliers", [A.toLowerCase()]).already).toBe(1);
  expect(pay(A)).toEqual(["deny", "payee_blocked"]);
  const good = readFileSync(listPath(root, "suppliers"));
  writeFileSync(listPath(root, "suppliers"), "{");
  blockPayees(root, "suppliers", [B]);
  expect(pay(B)).toEqual(["deny", "payee_blocked"]);
  writeFileSync(listPath(root, "suppliers"), good);
  sign([]);
  expect(JSON.parse(readFileSync(blocksPath(root, "suppliers"), "utf8")).blocks).toEqual([]);
  expect(pay(A)).toEqual(["deny", "payee_blocked"]);
  expect(pay(B)).toEqual(["deny", "payee_blocked"]);
  sign([allow(A)]); // the person takes it back
  expect(pay(A)).toEqual(["allow", undefined]);
  // Blocks that cannot be read: nobody knows who is blocked.
  writeFileSync(blocksPath(root, "suppliers"), "{");
  expect(pay(A)).toEqual(["deny", "payee_list_invalid"]);
});

test("nothing is signed when a block came after the person looked; an unsigned list is named", () => {
  sign([allow(A)]);
  const plan = planPayeeList(root, "suppliers", { add: [allow(B)] });
  expect(plan.unsigned).toBeUndefined();
  blockPayees(root, "suppliers", [B]);
  expect(() => signPayeeList(root, plan, ANNA, key)).toThrow("changed after they were shown");
  // Somebody writes an entry into the file: the plan for the next signature says that nobody signed it.
  const doc = JSON.parse(readFileSync(listPath(root, "suppliers"), "utf8"));
  doc.entries.push(allow("XX99 EVIL"));
  writeFileSync(listPath(root, "suppliers"), JSON.stringify(doc));
  const p = planPayeeList(root, "suppliers", {});
  expect([p.unsigned, p.restored?.includes("changed after it was signed"), p.list.entries.some((e) => e.value === "XX99 EVIL")]).toEqual([undefined, true, false]);
  // Without the copy of this computer there is nothing to start from: the person looks at every entry.
  rmSync(join(process.env.STET_STATE_DIR!, "lists"), { recursive: true });
  expect(planPayeeList(root, "suppliers", {}).unsigned).toContain("changed after it was signed");
  expect(() => signPayeeList(root, planPayeeList(root, "suppliers", {}), ANNA, privateKeyFromPem(generateEd25519().privatePem))).toThrow("not the key listed");
});

test("the plan names what the signature changes, and a payee that only looks the same stays", () => {
  sign([allow("jane.doe@x.com"), allow("janedoe@x.com"), allow(B)]);
  const remove = planPayeeList(root, "suppliers", { remove: ["janedoe@x.com", "nobody@x.com"] });
  expect([remove.removed, remove.missing, remove.list.entries.map((e) => e.value)]).toEqual([["janedoe@x.com"], ["nobody@x.com"], ["jane.doe@x.com", B]]);
  blockPayees(root, "suppliers", [A, B]);
  const p = planPayeeList(root, "suppliers", { add: [allow(A), allow("new@x.com")] });
  expect([p.added, p.unblocked, p.blocked, p.removed]).toEqual([[A, "new@x.com"], [A], [B], []]);
});

const cli = (args: string[], env: Record<string, string> = {}) => {
  const r = Bun.spawnSync(["bun", join(import.meta.dir, "..", "src", "cli.ts"), "payee", ...args, "--root", root], { env: { ...process.env, STET_AGENT: "", ...env }, stdin: "ignore" });
  return { code: r.exitCode, out: r.stdout.toString(), err: r.stderr.toString() };
};
test("the commands: a person signs, an agent may only block", () => {
  const k = join(root, "..", "anna.private.pem");
  writeFileSync(k, pem, { mode: 0o600 });
  const as = ["--list", "suppliers", "--by", ANNA, "--key", k];
  expect(cli(["add", A, ...as]).err + cli(["add", A, ...as]).out).toContain("--expires");
  const first = cli(["add", A, ...as, "--expires", "2099-12-31", "--note", "first supplier"]);
  expect([first.code, JSON.parse(first.out)]).toMatchObject([0, { ok: true, number: 1, added: 1 }]);
  expect(first.err).toContain("may be paid now"); // what the person signs is on the screen first
  expect(pay(A)).toEqual(["allow", undefined]);
  // Without quotes an IBAN is many words: nothing is blocked in part.
  const words = cli(["block", ...A.split(" "), "--list", "suppliers"]);
  expect([words.code, words.out + words.err]).toEqual([2, expect.stringContaining("quotes")]);
  const agent = { STET_AGENT: "agent:acme.example/bot" };
  for (const c of ["add", "remove"]) expect(cli([c, B, ...as], agent).out).toContain("PERSON_ONLY");
  expect(cli(["sign", ...as], agent).out).toContain("PERSON_ONLY");
  expect(cli(["block", A, "--list", "suppliers", "--note", "fraud call"], agent).code).toBe(0);
  expect(pay(A)).toEqual(["deny", "payee_blocked"]);
  const shown = cli(["show"], agent);
  expect([shown.code, shown.out]).toEqual([0, expect.not.stringMatching(/first supplier|fraud call/)]);
  expect(cli(["show"]).out).toContain("fraud call");
  writeFileSync(join(root, "..", "many.txt"), `${B}\r\n\n  c@x.com \n`);
  expect(JSON.parse(cli(["add", "--from", join(root, "..", "many.txt"), ...as]).out)).toMatchObject({ added: 2, unblocked: 0, number: 2 });
  expect(JSON.parse(cli(["remove", A, ...as]).out)).toMatchObject({ unblocked: 1, number: 3 });
  // An entry that somebody put in by hand: show fails, and the next signature needs a person who looked.
  const doc = JSON.parse(readFileSync(listPath(root, "suppliers"), "utf8"));
  doc.entries.push(allow("evil@x.com"));
  writeFileSync(listPath(root, "suppliers"), JSON.stringify(doc));
  expect(cli(["show"]).code).toBe(1);
  rmSync(join(process.env.STET_STATE_DIR!, "lists"), { recursive: true }); // as on a computer that never saw the list
  expect(cli(["sign", ...as]).out).toContain("LIST_UNSIGNED");
  expect(pay("evil@x.com")[0]).toBe("deny");
  expect(cli(["remove", "evil@x.com", ...as, "--accept-unsigned"]).code).toBe(0);
  expect(pay(B)).toEqual(["allow", undefined]);
});

test("P-001, P-003: an older signed list does not come back, also before the first payment after the signature, and the next signature stops at it", () => {
  const files = () => [listPath(root, "suppliers"), listSigPath(root, "suppliers")].map((f) => [f, readFileSync(f)] as const);
  sign([allow("EVIL"), allow(A)]);
  const old = files();
  sign([], ["EVIL"]);
  for (const [f, b] of old) writeFileSync(f, b); // no payment in between
  expect(pay("EVIL")).toEqual(["deny", "payee_list_invalid"]);
  // The next list starts from the newest signed one, so the old supplier does not come back.
  const p = planPayeeList(root, "suppliers", { add: [allow(B)] });
  expect([p.restored?.includes("an older list there"), p.added, p.unblocked, p.list.seq]).toEqual([true, [B], [], 3]);
  signPayeeList(root, p, ANNA, key);
  expect([pay("EVIL"), pay(B)]).toEqual([["ask", "payee_not_listed"], ["allow", undefined]]);
});

test("P-002: a block stays when its file is deleted, until a person signs", () => {
  sign([allow(A), allow(B)]);
  blockPayees(root, "suppliers", [A]);
  rmSync(blocksPath(root, "suppliers"));
  expect(pay(A)).toEqual(["deny", "payee_blocked"]);
  // A block that came with the folder from another computer: kept after the first look at it.
  writeFileSync(blocksPath(root, "suppliers"), JSON.stringify({ v: 1, type: "stet-payee-blocks", name: "suppliers", blocks: [{ value: B, at: "2027-01-01T00:00:00Z" }] }));
  expect(pay(B)).toEqual(["deny", "payee_blocked"]);
  rmSync(blocksPath(root, "suppliers"));
  expect(pay(B)).toEqual(["deny", "payee_blocked"]);
  const p = planPayeeList(root, "suppliers", { remove: [B] });
  expect([p.lost.sort(), p.blocked, p.unblocked]).toEqual([[A, B].sort(), [A], [B]]);
  signPayeeList(root, p, ANNA, key);
  expect(pay(A)).toEqual(["deny", "payee_blocked"]);
  sign([allow(A), allow(B)]);
  expect([pay(A), pay(B)]).toEqual([["allow", undefined], ["allow", undefined]]);
  // A list with a higher number, signed on another computer, decides again about a payee that was blocked here.
  blockPayees(root, "suppliers", [A]);
  const here = process.env.STET_STATE_DIR;
  process.env.STET_STATE_DIR = join(root, "..", "state2");
  writePin(root);
  sign([allow(A)]);
  process.env.STET_STATE_DIR = here;
  expect(pay(A)).toEqual(["allow", undefined]);
});

test("Q-001, Q-002: a signed block stays when the list is replaced or deleted, also when the person signs after that", () => {
  const stateLists = () => join(process.env.STET_STATE_DIR!, "lists");
  sign([allow("EVIL"), allow(A)]);
  blockPayees(root, "suppliers", ["EVIL"]);
  sign([]); // the block is in the signed list now
  rmSync(listPath(root, "suppliers"));
  rmSync(listSigPath(root, "suppliers"));
  expect(pay("EVIL")[0]).toBe("deny");
  const p = planPayeeList(root, "suppliers", { add: [allow(B)] });
  expect([p.restored?.includes("gone"), p.unsigned, p.unblocked, p.list.entries.length]).toEqual([true, undefined, [], 4]); // EVIL allow and block, A, B
  signPayeeList(root, p, ANNA, key);
  expect([pay("EVIL"), pay(A), pay(B)]).toEqual([["deny", "payee_blocked"], ["allow", undefined], ["allow", undefined]]);
  // The key of the person is not listed any more: the kept list still gives its blocks, and a person looks at every entry.
  const people = readFileSync(join(root, ".stet", "people.yml"), "utf8");
  writeFileSync(join(root, ".stet", "people.yml"), people.replaceAll(ANNA, "person:other@acme.example"));
  rmSync(listPath(root, "suppliers"));
  const q = planPayeeList(root, "suppliers", {});
  expect([typeof q.unsigned, q.restored, q.list.entries.filter((e) => e.state === "block").map((e) => e.value)]).toEqual(["string", undefined, ["EVIL"]]);
  expect(readdirSync(stateLists()).some((f) => f.endsWith(".copy.json"))).toBe(true);
});

test("Q-003, Q-005: blocking again puts the block back into the file, and a later list from another computer decides about a block made without a good list", () => {
  sign([allow(A)]);
  blockPayees(root, "suppliers", [A]);
  rmSync(blocksPath(root, "suppliers"));
  expect(blockPayees(root, "suppliers", [A])).toMatchObject({ blocked: 0, already: 1 });
  expect(readFileSync(blocksPath(root, "suppliers"), "utf8")).toContain(A);
  const here = process.env.STET_STATE_DIR;
  rmSync(listSigPath(root, "suppliers"));
  blockPayees(root, "suppliers", [B]); // no good list at this moment
  process.env.STET_STATE_DIR = join(root, "..", "state3");
  writePin(root);
  sign([allow(A), allow(B)]);
  sign([]); // a higher number than this computer saw
  process.env.STET_STATE_DIR = here;
  expect([pay(A), pay(B)]).toEqual([["allow", undefined], ["allow", undefined]]);
});

/** Runs `fn` as another computer with the same folder: an own, new state folder. */
function elsewhere(state: string, fn: () => void): void {
  const here = process.env.STET_STATE_DIR;
  process.env.STET_STATE_DIR = join(root, "..", state);
  try {
    writePin(root);
    fn();
  } finally {
    process.env.STET_STATE_DIR = here;
  }
}
const both = () => [listPath(root, "suppliers"), listSigPath(root, "suppliers")].map((f) => [f, readFileSync(f)] as const);
const put = (files: ReturnType<typeof both>) => files.forEach(([f, b]) => writeFileSync(f, b));

test("R-001: two people sign the same number: it stops, and a block of either list stays", () => {
  const k = join(root, "..", "anna.private.pem");
  writeFileSync(k, pem, { mode: 0o600 });
  const as = ["--list", "suppliers", "--by", ANNA, "--key", k];
  sign([allow("EVIL"), allow(A)]);
  const one = both();
  sign([allow(B)]); // number 2 here
  put(one);
  elsewhere("state4", () => {
    blockPayees(root, "suppliers", ["EVIL"]);
    sign([]); // number 2 there, with the block
  });
  expect(pay("EVIL")[0]).toBe("deny");
  const p = planPayeeList(root, "suppliers", {});
  expect([p.unsigned?.includes("two different lists"), p.restored, p.removed]).toEqual([true, undefined, [B]]);
  expect(cli(["sign", ...as]).out).toContain("LIST_UNSIGNED");
  signPayeeList(root, planPayeeList(root, "suppliers", { folder: true, add: [allow(B)] }), ANNA, key);
  expect([pay("EVIL"), pay(B)]).toEqual([["deny", "payee_blocked"], ["allow", undefined]]);
  // A list that nobody signed: its supplier does not get in, its block does, and the plan names it.
  const doc = JSON.parse(readFileSync(listPath(root, "suppliers"), "utf8"));
  doc.entries.push(allow("PLANTED"), { value: A, state: "block" });
  writeFileSync(listPath(root, "suppliers"), JSON.stringify(doc));
  const q = planPayeeList(root, "suppliers", {});
  expect([typeof q.restored, q.theirs, q.added, q.list.entries.some((e) => e.value === "PLANTED")]).toEqual(["string", [A], [], false]);
});

test("R-002: a list that was signed before the block does not end it, also when this computer sees the list only later", () => {
  sign([allow("EVIL")]);
  let two: ReturnType<typeof both>;
  elsewhere("state5", () => {
    signPayeeList(root, planPayeeList(root, "suppliers", { add: [allow(A)] }), ANNA, key, new Date(Date.now() - 60_000));
    two = both();
  });
  rmSync(listSigPath(root, "suppliers"));
  blockPayees(root, "suppliers", ["EVIL"]); // the list does not count at this moment
  put(two!);
  rmSync(blocksPath(root, "suppliers"));
  expect(pay("EVIL")).toEqual(["deny", "payee_blocked"]);
  expect(pay(A)).toEqual(["allow", undefined]);
  // A time in the future in the file does not lock the payee for ever.
  writeFileSync(blocksPath(root, "suppliers"), JSON.stringify({ v: 1, type: "stet-payee-blocks", name: "suppliers", blocks: [{ value: A, at: "2999-01-01T00:00:00Z" }] }));
  expect(pay(A)).toEqual(["deny", "payee_blocked"]);
  elsewhere("state6", () => sign([allow(A)]));
  expect(pay(A)).toEqual(["allow", undefined]);
});

test("S-001: who blocks again makes a new block, and a time in the file is not believed", () => {
  sign([allow("EVIL")]);
  // Another computer signs a list that allows EVIL. This one does not see it yet.
  let two: ReturnType<typeof both>;
  const one = both();
  blockPayees(root, "suppliers", ["EVIL"]);
  const blocks = readFileSync(blocksPath(root, "suppliers"));
  Bun.sleepSync(5);
  elsewhere("state7", () => {
    sign([allow("EVIL")]);
    two = both();
  });
  const empty = readFileSync(blocksPath(root, "suppliers"));
  put(one); // the other computer has its own copy of the folder
  writeFileSync(blocksPath(root, "suppliers"), blocks);
  Bun.sleepSync(5);
  expect(blockPayees(root, "suppliers", ["EVIL"]).already).toBe(1);
  put(two!);
  writeFileSync(blocksPath(root, "suppliers"), empty);
  expect(pay("EVIL")).toEqual(["deny", "payee_blocked"]);
});

test("S-001: a block with an old time that somebody put in the file does not weaken the block of a person", () => {
  sign([allow("EVIL")]);
  const sig = readFileSync(listSigPath(root, "suppliers"));
  rmSync(listSigPath(root, "suppliers"));
  rmSync(join(process.env.STET_STATE_DIR!, "lists"), { recursive: true }); // a computer that never saw the list
  writeFileSync(blocksPath(root, "suppliers"), JSON.stringify({ v: 1, type: "stet-payee-blocks", name: "suppliers", blocks: [{ value: "EVIL", at: "2000-01-01T00:00:00Z" }] }));
  Bun.sleepSync(5);
  blockPayees(root, "suppliers", ["EVIL"]);
  writeFileSync(listSigPath(root, "suppliers"), sig);
  rmSync(blocksPath(root, "suppliers"));
  expect(pay("EVIL")).toEqual(["deny", "payee_blocked"]);
});

test("S-002: --accept-unsigned names who comes back against the last signed list", () => {
  sign([allow("EVIL"), allow(A)]);
  const one = both();
  sign([], ["EVIL"]);
  put(one);
  const p = planPayeeList(root, "suppliers", { folder: true, add: [allow(B)] });
  expect([p.added.sort(), p.removed, p.restored]).toEqual([["EVIL", B].sort(), [], undefined]);
  // Who takes it off again in the same step: it is in the list of the folder, so it is not "not found".
  expect(planPayeeList(root, "suppliers", { folder: true, remove: ["EVIL"] })).toMatchObject({ missing: [], added: [] });
});

test("R-003, R-004: --accept-unsigned takes the list of the folder, and without it the answer names the last signed list", () => {
  const k = join(root, "..", "anna.private.pem");
  writeFileSync(k, pem, { mode: 0o600 });
  const as = ["--list", "suppliers", "--by", ANNA, "--key", k];
  sign([allow(A)]);
  const edit = (seq: number) => {
    const doc = JSON.parse(readFileSync(listPath(root, "suppliers"), "utf8"));
    writeFileSync(listPath(root, "suppliers"), JSON.stringify({ ...doc, entries: [allow(A), allow("BY-HAND")] }));
    expect(doc.seq).toBe(seq);
  };
  edit(1);
  expect(cli(["show"]).out).toContain('"last_signed": 1');
  const no = cli(["remove", "BY-HAND", ...as]);
  expect([no.out.includes("NOT_FOUND"), no.out.includes("stet payee sign brings it back")]).toEqual([true, true]);
  expect(JSON.parse(cli(["sign", ...as]).out).restored).toContain("changed after it was signed");
  expect(pay("BY-HAND")[0]).toBe("ask");
  edit(2);
  expect(JSON.parse(cli(["sign", "--accept-unsigned", ...as]).out).restored).toBeUndefined();
  expect(pay("BY-HAND")).toEqual(["allow", undefined]);
});

test("R-005, R-006: a plan from before another signature is not signed, and a missing copy comes back", () => {
  sign([allow(A)]);
  const plan = planPayeeList(root, "suppliers", { add: [allow(B)] });
  const one = both();
  sign([allow("C-1")]);
  put(one);
  expect(() => signPayeeList(root, plan, ANNA, key)).toThrow("changed after they were shown");
  sign([]);
  const copies = () => readdirSync(join(process.env.STET_STATE_DIR!, "lists")).filter((f) => f.endsWith(".copy.json"));
  for (const f of copies()) rmSync(join(process.env.STET_STATE_DIR!, "lists", f));
  expect(copies()).toEqual([]);
  expect(pay(A)).toEqual(["allow", undefined]);
  expect(copies().length).toBe(1);
});

test("P-005, P-009: no ask where the list cannot answer", () => {
  sign([allow(A)]);
  blockPayees(root, "suppliers", [B]);
  expect(pay([...Array(1000).fill("x"), B])[0]).toBe("deny");
  for (const odd of [[[B]], { iban: B }, [A, 5], 5]) expect(pay(odd)[0]).toBe("deny");
  const optional = { payee_list: "suppliers", optional: true, on_fail: "ask" };
  const without = () => checkAction(root, { action: "payout", amount: "1.00", currency: "EUR", args: {} }, mandate(optional));
  expect(without().decision).toBe("allow");
  rmSync(listSigPath(root, "suppliers"));
  expect([without().decision, without().rule]).toEqual(["deny", "payee_list_invalid"]);
});

test("P-008, P-010: a list that nothing could read is not signed, a strange number locks nobody out, and no note gets out", () => {
  expect(() => sign(Array.from({ length: 9_999 }, (_, i) => allow(`payee-${i}`, { note: "n".repeat(450) })))).toThrow("larger than");
  expect(pay(A)[0]).toBe("deny");
  sign([allow(A)]);
  const doc = JSON.parse(readFileSync(listPath(root, "suppliers"), "utf8"));
  writeFileSync(listPath(root, "suppliers"), JSON.stringify({ ...doc, seq: Number.MAX_SAFE_INTEGER }));
  sign([]); // the person looked at it
  sign([allow(B)]);
  expect(JSON.parse(readFileSync(listPath(root, "suppliers"), "utf8")).seq).toBe(3);
  writeFileSync(blocksPath(root, "suppliers"), '{"v":1,"note":secret-note}');
  expect(JSON.stringify(checkAction(root, { action: "payout", amount: "1.00", currency: "EUR", args: { iban: A } }, mandate()))).not.toContain("secret");
  expect(() => blockPayees(root, "suppliers", [A])).toThrow("suppliers.blocks.json is damaged");
  expect(cli(["show"], { STET_AGENT: "agent:acme.example/bot" }).out).not.toContain("secret");
});

test("links and odd files are refused", () => {
  sign([allow(A)]);
  const other = join(root, "other.json");
  writeFileSync(other, readFileSync(listPath(root, "suppliers")));
  rmSync(listPath(root, "suppliers"));
  symlinkSync(other, listPath(root, "suppliers"));
  expect(pay(A)).toEqual(["deny", "payee_list_invalid"]);
});

test("the reader is strict", () => {
  const ok = { v: 1, type: "stet-payee-list", name: "a", seq: 1, expires: "2099-01-01", entries: [{ value: "X", state: "allow" }] };
  expect(parsePayeeList(JSON.stringify(ok), "a").entries.length).toBe(1);
  const e = (x: object) => ({ ...ok, entries: [{ value: "X", state: "allow", ...x }] });
  for (const bad of [{ ...ok, v: 2 }, { ...ok, name: "b" }, { ...ok, seq: 0 }, { ...ok, seq: 1.5 }, { ...ok, expires: "2027-02-30" }, { ...ok, more: 1 }, e({ state: "maybe" }), e({ value: "" }), e({ value: 5 }), e({ value: "DE\u200b89" }), e({ value: "a\nb" }), e({ until: "soon" }), e({ Note: "x" }), e({ note: "a\nb" })]) expect(() => parsePayeeList(JSON.stringify(bad), "a")).toThrow();
  expect(() => parsePayeeList(JSON.stringify(ok).replace('"value":"X"', '"value":"Y","value":"X"'), "a")).toThrow("has a key twice");
});

test("a caller that did not load the lists lets nobody pass; the mandate refuses an odd name", () => {
  const rules = parseArgRules({ payout: { iban: { payee_list: "suppliers", on_fail: "ask" } } })!.get("payout")!;
  expect(checkArgs(rules, { iban: A })).toMatchObject({ rule: "payee_list_invalid", ask: [], checked: [] });
  expect(payeesFor(root, parseArgRules({ payout: { iban: { one_of: ["x"] } } })!.get("payout"))).toBeUndefined();
  for (const n of ["", "../x", "A", 5, "a/b"]) expect(() => parseArgRules({ payout: { iban: { payee_list: n } } })).toThrow("payee_list");
});

test("the receipt names the list that was used, and verify asks for it", () => {
  sign([allow(A)]);
  const file = mandate();
  const raw = JSON.parse(readFileSync(file, "utf8"));
  const summary = { actions: raw.actions, limits: raw.limits, arg_rules: raw.arg_rules } as never;
  const args = JSON.stringify({ iban: A });
  recordAction(root, { agent: "agent:acme.example/bot", action: "payout", amount: "10.00", currency: "EUR", args, outcome: "ok", decision: "allow", mandateFile: file });
  const r = readReceipts(root).at(-1)!.receipt;
  expect(r.payee_lists).toEqual({ suppliers: sha(readFileSync(listPath(root, "suppliers"))) });
  expect(r.args_checked).toEqual(["iban"]);
  expect(JSON.stringify(r)).not.toMatch(/3704 ?0044/);
  expect(actProblemsAll(summary, [r])).toEqual([]);
  const { payee_lists: _l, ...without } = r;
  expect(actProblemsAll(summary, [without as typeof r]).map((p) => p.problem)).toEqual(["args_unchecked"]);
  for (const bad of [{}, { suppliers: "x" }, { "../a": "a".repeat(64) }, ["a"]]) expect(actProblemsAll(summary, [{ ...r, payee_lists: bad } as never]).map((p) => p.problem)).toContain("bad_act");
});

test("a delegate must have the same list", () => {
  const grant = (iban: object) => ({ actions: ["payout"], arg_rules: { payout: { iban } } });
  const parent = grant({ payee_list: "suppliers" });
  expect(grantSubset(grant({ payee_list: "suppliers", max_length: 40 }), parent).result).toBe("ok");
  for (const r of [{ payee_list: "friends" }, { any: true }, { one_of: [A] }]) expect(grantSubset(grant(r), parent).result).toBe("widened");
  expect(grantSubset(parent, grant({ any: true })).result).toBe("ok");
});
