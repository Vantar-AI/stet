// Writes test/vectors/payee-list (RECEIPTS.md "Payee lists"). The key comes from a public text and each time is fixed, so a
// new run gives the same bytes. Run: bun scripts/make-payee-list-vectors.ts
import { createPrivateKey, createPublicKey } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { keyFingerprint, sealWith, sha } from "../src/keys";
import { parsePayeeList, type PayeeEntry } from "../src/payeelist";

const out = process.argv[2] ?? join(import.meta.dir, "..", "test", "vectors", "payee-list");
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
const testKey = (name: string) => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(sha(`stet payee list test vector: ${name}`), "hex")]), format: "der", type: "pkcs8" });
const pem = (k: ReturnType<typeof testKey>) => createPublicKey(k).export({ type: "spki", format: "pem" }).toString();
const [anna, other] = [testKey("anna"), testKey("somebody else")];
const put = (f: string, v: string | object) => writeFileSync(join(out, f), typeof v === "string" ? v : JSON.stringify(v, null, 2) + "\n");
const seal = (text: string, key = anna) => sealWith(key, { v: 1 as const, type: "stet-payee-list-sig" as const, list_sha256: sha(text), signed_by: "person:anna@example.com", signed_at: "2027-01-04T09:00:00Z", key_sha256: keyFingerprint(pem(key)) });

const IBAN = "DE89 3704 0044 0532 0130 00";
const BAD = "GB82 WEST 1234 5698 7654 32";
const entries: PayeeEntry[] = [
  { value: IBAN, state: "allow" },
  { value: "jane.doe@example.com", state: "allow", until: "2027-02-28" },
  { value: BAD, state: "block", note: "changed bank details, call first" },
  { value: "FR14 2004 1010 0505 0001 3M02 606", state: "allow" },
];
const text = JSON.stringify({ v: 1, type: "stet-payee-list", name: "suppliers", seq: 7, expires: "2027-03-31", entries }, null, 2) + "\n";
parsePayeeList(text, "suppliers");
put("people.json", { "person:anna@example.com": pem(anna) });
put("list.json", text);
put("list.sig.json", seal(text));
put("blocks.json", { v: 1, type: "stet-payee-blocks", name: "suppliers", blocks: [{ value: "FR1420041010050500013M02606", at: "2027-01-05T10:00:00.000Z" }] });
put("changed.json", text.replace("0130 00", "0130 01"));
put("other-key.sig.json", seal(text, other));
const twice = text.replace('"expires": "2027-03-31"', '"expires": "2099-12-31",\n  "expires": "2027-03-31"');
put("key-twice.json", twice);
put("key-twice.sig.json", seal(twice));
const field = text.replace('"state": "allow"\n', '"state": "allow",\n      "max": "100.00"\n');
put("unknown-field.json", field);
put("unknown-field.sig.json", seal(field));

const good = { list: "list.json", sig: "list.sig.json", on: "2027-01-10" };
const no = (list: string, sig: string | null, note: string, more = {}) => ({ list, sig, on: "2027-01-10", value: IBAN, rule: "payee_list_invalid", note, ...more });
put("manifest.json", {
  note: "Test key only: it is sha256 of a public text (scripts/make-payee-list-vectors.ts). `on` is the day of the check. `rule` null: the rule passes. payee_not_listed may become an ask, the others are always a deny.",
  name: "suppliers",
  list_sha256: sha(text),
  cases: [
    { ...good, value: IBAN, rule: null, note: "in the list" },
    { ...good, value: "de89370400440532013000", rule: null, note: "spaces make no difference, nor does the letter case of an IBAN" },
    { ...good, value: "jane.doe@example.com", rule: null, note: "until is not over" },
    { ...good, on: "2027-02-28", value: "jane.doe@example.com", rule: null, note: "the last day counts" },
    { ...good, on: "2027-03-01", value: "jane.doe@example.com", rule: "payee_not_listed", note: "until is over" },
    { ...good, value: "janedoe@example.com", rule: "payee_not_listed", note: "an allow is strict: a dot makes another payee" },
    { ...good, value: "Jane.Doe@example.com", rule: "payee_not_listed", note: "an allow is strict: a capital makes another payee, when it is no IBAN" },
    { ...good, value: "NL91 ABNA 0417 1643 00", rule: "payee_not_listed", note: "not in the list" },
    { ...good, value: BAD, rule: "payee_blocked", note: "blocked in the list" },
    { ...good, value: "gb82-west.1234-5698-7654-32", rule: "payee_blocked", note: "a block is broad: spaces, dots, hyphens and capitals make no difference" },
    { ...good, value: "FR14 2004 1010 0505 0001 3M02 606", rule: null, note: "in the list, and the folder has no blocks" },
    { ...good, blocks: "blocks.json", value: "FR14 2004 1010 0505 0001 3M02 606", rule: "payee_blocked", note: "a block without a signature is stronger than an allow" },
    { ...good, on: "2027-03-31", value: IBAN, rule: null, note: "the last day of the list" },
    { ...good, on: "2027-04-01", value: IBAN, rule: "payee_list_invalid", note: "the list is over" },
    { ...good, on: "2027-04-01", value: BAD, rule: "payee_blocked", note: "a block counts also when the list is over" },
    { ...good, seen: { seq: 8 }, value: IBAN, rule: "payee_list_invalid", note: "the reader saw the list number 8 before" },
    no("list.json", null, "nobody signed it"),
    no("changed.json", "list.sig.json", "changed after the signature"),
    no("list.json", "other-key.sig.json", "signed with a key that is not listed for this person"),
    no("key-twice.json", "key-twice.sig.json", "a key twice has two readings, so it is refused also with a good signature"),
    no("unknown-field.json", "unknown-field.sig.json", "an unknown field is refused: it could be a limit of a newer version"),
  ],
});
