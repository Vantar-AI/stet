import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { attest, sign } from "../src/attest";
import { check } from "../src/check";
import { writeDefaultConfig } from "../src/config";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
import { addPerson, loadPeople } from "../src/people";
import { pseudonym, queryHmac } from "../src/privacy";
import { buildFactsDoc, verifyFactsDoc } from "../src/publish";
import { ensureKeys, readReceipts, verifyReceipts } from "../src/receipts";
import { readFact, scan } from "../src/scan";
import { searchFacts } from "../src/serve";
import { today } from "../src/spec";
import { factValidity } from "../src/validity";

let root: string;
let keysDir: string;
const ON = "2026-12-01";

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "stet-priv-"));
  keysDir = mkdtempSync(join(tmpdir(), "stet-person-"));
  process.env.STET_TODAY = ON;
  writeDefaultConfig(root);
  ensureKeys(root);
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
  rmSync(keysDir, { recursive: true, force: true });
});

function fact(rel: string, text: string, extra = "") {
  const abs = join(root, rel);
  mkdirSync(join(abs, ".."), { recursive: true });
  writeFileSync(abs, `---\ntitle: ${rel}\n${extra}---\n${text}\n`);
  return abs;
}

/** A high-risk price fact, attested by an agent (pending_sign). */
function pendingPrice() {
  const abs = fact("pricing/pro.md", "Pro plan: USD 49 per month.");
  attest(root, abs, { by: "agent:bot", result: "confirmed", evidence: "pricing page", source: "https://acme.example/pricing", risk: "high", owner: "anna@acme.example", subject: "pro-price", value: "USD 49 per month" });
  return abs;
}

function person(id: string) {
  const k = generateEd25519();
  const pub = join(keysDir, `${id.replace(/\W/g, "_")}.pub.pem`);
  writeFileSync(pub, k.publicPem);
  addPerson(root, id, k.publicPem);
  return privateKeyFromPem(k.privatePem);
}

const valid = (abs: string) => factValidity(readFact(root, abs), ON);

// ---------- dates ----------

test("today() is the UTC date", () => {
  delete process.env.STET_TODAY;
  expect(today()).toBe(new Date().toISOString().slice(0, 10));
  process.env.STET_TODAY = ON;
  expect(today()).toBe(ON);
});

// ---------- search text in receipts ----------

test("search receipts store a keyed hash of the text, not the text", () => {
  const abs = fact("faq/hours.md", "We open at 9.");
  attest(root, abs, { by: "agent:bot", result: "confirmed", evidence: "site", source: "https://acme.example" });
  searchFacts(root, "when do you open for anna@example.com", { agent: "agent:t" });
  const r = readReceipts(root).map((x) => x.receipt).filter((x) => x.tool === "search");
  expect(r).toHaveLength(1);
  expect(r[0]!.query).toBe(queryHmac(root, "when do you open for anna@example.com"));
  expect(r[0]!.query).toMatch(/^hmac-sha256:[0-9a-f]{64}$/);
  expect(JSON.stringify(readReceipts(root))).not.toContain("anna@example.com");
  expect(verifyReceipts(root).ok).toBe(true);
});

test("the hash depends on the folder key: another folder cannot match it", () => {
  const other = mkdtempSync(join(tmpdir(), "stet-other-"));
  ensureKeys(other);
  expect(queryHmac(other, "pro price")).not.toBe(queryHmac(root, "pro price"));
  rmSync(other, { recursive: true, force: true });
});

test("receipts.query plain and none", () => {
  const abs = fact("faq/hours.md", "We open at 9.");
  attest(root, abs, { by: "agent:bot", result: "confirmed", evidence: "site", source: "https://acme.example" });
  const cfg = join(root, ".stet", "config.yml");
  writeFileSync(cfg, readFileSync(cfg, "utf8").replace("query: hmac", "query: plain"));
  searchFacts(root, "open", { agent: "agent:t" });
  writeFileSync(cfg, readFileSync(cfg, "utf8").replace("query: plain", "query: none"));
  searchFacts(root, "open", { agent: "agent:t" });
  const q = readReceipts(root).map((x) => x.receipt).filter((x) => x.tool === "search").map((x) => x.query);
  expect(q).toEqual(["open", undefined]);
});

// ---------- people in published facts ----------

test("published certificates carry pseudonyms, no owner and no note", () => {
  const abs = pendingPrice();
  sign(root, abs, "person:anna@acme.example", "checked the price list");
  const text = readFileSync(abs, "utf8").replace("risk: high", "risk: high\n  public: true");
  writeFileSync(abs, text);
  const { doc } = buildFactsDoc(root, "acme.example", ON);
  expect(doc.facts).toHaveLength(1);
  const c = doc.facts[0]!.cert;
  expect(c.checked_by).toBe(pseudonym(root, "person:anna@acme.example"));
  expect(c.checked_by).toMatch(/^person:anon-[0-9a-f]{16}$/);
  expect(c.owner).toBeUndefined();
  expect(c.note).toBeUndefined();
  expect(JSON.stringify(doc)).not.toContain("anna@acme.example");
  // Another company's agent still sees a valid, person-signed high-risk fact.
  const v = verifyFactsDoc(JSON.parse(JSON.stringify(doc)), { on: ON, origin: "acme.example" });
  expect(v.ok).toBe(true);
  expect(v.facts[0]!.valid).toBe(true);
});

test("publish.people: show keeps the names", () => {
  const abs = pendingPrice();
  sign(root, abs, "person:anna@acme.example");
  writeFileSync(abs, readFileSync(abs, "utf8").replace("risk: high", "risk: high\n  public: true"));
  const cfg = join(root, ".stet", "config.yml");
  writeFileSync(cfg, readFileSync(cfg, "utf8").replace("people: pseudonym", "people: show"));
  const { doc } = buildFactsDoc(root, "acme.example", ON);
  expect(doc.facts[0]!.cert.checked_by).toBe("person:anna@acme.example");
});

// ---------- who may sign ----------

test("without people.yml, sign works as before (claim only) and check says nothing new", () => {
  const abs = pendingPrice();
  sign(root, abs, "person:anyone@acme.example");
  expect(valid(abs).valid).toBe(true);
  expect(loadPeople(root)).toBeNull();
});

test("with people.yml, sign needs the listed person's own key", () => {
  const anna = person("person:anna@acme.example");
  const bob = person("person:bob@acme.example");
  const abs = pendingPrice();
  expect(() => sign(root, abs, "person:anna@acme.example")).toThrow(/own key/);
  expect(() => sign(root, abs, "person:anna@acme.example", undefined, bob)).toThrow(/not the key listed/);
  expect(() => sign(root, abs, "person:mallory@acme.example", undefined, anna)).toThrow(/not in .stet\/people.yml/);
  const cert = sign(root, abs, "person:anna@acme.example", undefined, anna);
  expect(cert.signature).toMatch(/==$/);
  expect(valid(abs)).toEqual({ valid: true });
});

test("a hand edit after signing breaks the signature (bad_signer)", () => {
  const anna = person("person:anna@acme.example");
  const abs = pendingPrice();
  sign(root, abs, "person:anna@acme.example", undefined, anna);
  const before = readFileSync(abs, "utf8");
  writeFileSync(abs, before.replace(/expires: \d{4}-\d{2}-\d{2}/, "expires: 2030-01-01"));
  expect(valid(abs)).toEqual({ valid: false, reason: "bad_signer" });
  writeFileSync(abs, before.replace("value: USD 49 per month", "value: USD 19 per month"));
  expect(valid(abs)).toEqual({ valid: false, reason: "bad_signer" });
  writeFileSync(abs, before.replace("checked_by: person:anna@acme.example", "checked_by: person:bob@acme.example"));
  expect(valid(abs)).toEqual({ valid: false, reason: "bad_signer" });
  writeFileSync(abs, before);
  expect(valid(abs).valid).toBe(true);
});

test("facts signed before people.yml existed must be signed again, and check says how", () => {
  const abs = pendingPrice();
  sign(root, abs, "person:anna@acme.example");
  expect(valid(abs).valid).toBe(true);
  person("person:anna@acme.example");
  expect(valid(abs)).toEqual({ valid: false, reason: "bad_signer" });
  const f = check(scan(root), { on: ON }).find((x) => x.code === "BAD_SIGNER");
  expect(f?.fix).toContain("stet sign pricing/pro.md --by person:anna@acme.example --key");
  const served = searchFacts(root, "pro plan", { agent: "agent:t" });
  expect(served.facts).toHaveLength(0);
  expect(served.withheld[0]?.reason).toBe("bad_signer");
});

test("a person attesting a high-risk fact needs a key too; an agent attest drops the old signature", () => {
  const anna = person("person:anna@acme.example");
  const abs = fact("pricing/pro.md", "Pro plan: USD 49 per month.");
  const noKey = attest(root, abs, { by: "person:anna@acme.example", result: "confirmed", evidence: "list", source: "https://acme.example/p", risk: "high" });
  expect(noKey.status).toBe("pending_sign");
  const withKey = attest(root, abs, { by: "person:anna@acme.example", result: "confirmed", evidence: "list", source: "https://acme.example/p", risk: "high", key: anna });
  expect(withKey.status).toBe("checked");
  expect(valid(abs).valid).toBe(true);
  const byAgent = attest(root, abs, { by: "agent:bot", result: "confirmed", evidence: "again", risk: "high" });
  expect(byAgent.signature).toBeUndefined();
  expect(byAgent.status).toBe("pending_sign");
});

test("low-risk facts and agents are not affected by people.yml", () => {
  person("person:anna@acme.example");
  const abs = fact("faq/hours.md", "We open at 9.");
  attest(root, abs, { by: "person:anna@acme.example", result: "confirmed", evidence: "site", source: "https://acme.example" });
  expect(valid(abs).valid).toBe(true);
});
