import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pinStatus, readHead, writePin } from "../src/anchor";
import { attest, sign } from "../src/attest";
import { writeDefaultConfig } from "../src/config";
import { generateEd25519, privateKeyFromPem, signWith, verifyWith } from "../src/keys";
import { addPerson } from "../src/people";
import { buildFactsDoc, factsUrl, fetchFactsDoc, fetchVerified } from "../src/publish";
import { privateAddress } from "../src/net";
import { ensureKeys, verifyReceipts, writeReceipt } from "../src/receipts";
import { readFact } from "../src/scan";
import { today } from "../src/spec";
import { trustRoots } from "../src/trust";
import { factValidity } from "../src/validity";

const ON = "2026-12-01";
let root: string;
let state: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "stet-07-"));
  state = mkdtempSync(join(tmpdir(), "stet-07-state-"));
  process.env.STET_STATE_DIR = state;
  process.env.STET_TODAY = ON;
  delete process.env.STET_POLICY_SHA256;
  writeDefaultConfig(root);
  ensureKeys(root);
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
  rmSync(state, { recursive: true, force: true });
  delete process.env.STET_STATE_DIR;
});

const write = (rel: string, text: string) => {
  const abs = join(root, rel);
  writeFileSync(abs, `---\ntitle: ${rel}\n---\n${text}\n`);
  return abs;
};
const valid = (abs: string) => factValidity(readFact(root, abs), ON);
function signedPrice() {
  const k = generateEd25519();
  addPerson(root, "person:anna@acme.example", k.publicPem); // also pins the policy
  const abs = write("price.md", "Pro: USD 49");
  attest(root, abs, { by: "agent:bot", result: "confirmed", evidence: "page", source: "https://acme.example/p", risk: "high" });
  sign(root, abs, "person:anna@acme.example", undefined, privateKeyFromPem(k.privatePem));
  return abs;
}

test("F4: deleting or editing people.yml after it was pinned withholds every fact", () => {
  const abs = signedPrice();
  const low = write("hours.md", "9-17");
  attest(root, low, { by: "agent:bot", result: "confirmed", evidence: "site", source: "https://acme.example" });
  expect(valid(abs).valid).toBe(true);
  expect(pinStatus(root).state).toBe("ok");
  const people = join(root, ".stet", "people.yml");
  const saved = readFileSync(people, "utf8");
  rmSync(people);
  expect(valid(abs)).toEqual({ valid: false, reason: "policy_changed" });
  expect(valid(low)).toEqual({ valid: false, reason: "policy_changed" });
  writeFileSync(people, saved + "# edited\n");
  expect(valid(abs).valid).toBe(false);
  writeFileSync(people, saved);
  expect(valid(abs).valid).toBe(true);
});

test("F4: STET_POLICY_SHA256 (from CI) wins over the pin file", () => {
  const abs = signedPrice();
  process.env.STET_POLICY_SHA256 = "0".repeat(64);
  expect(valid(abs)).toEqual({ valid: false, reason: "policy_changed" });
  delete process.env.STET_POLICY_SHA256;
  expect(valid(abs).valid).toBe(true);
});

test("F4: risk.high_paths keeps a hand-lowered price high; a high fact without a text hash is invalid", () => {
  const cfg = join(root, ".stet", "config.yml");
  writeFileSync(cfg, readFileSync(cfg, "utf8").replace("high_paths: []", 'high_paths: ["pricing/**"]'));
  writePin(root);
  rmSync(join(root, "pricing"), { recursive: true, force: true });
  require("node:fs").mkdirSync(join(root, "pricing"));
  const abs = write("pricing/pro.md", "Pro: USD 49");
  const c = attest(root, abs, { by: "agent:bot", result: "confirmed", evidence: "page", source: "https://acme.example/p", risk: "low" });
  expect(c.risk).toBe("high"); // the policy wins over the agent's risk
  expect(c.status).toBe("pending_sign");
  // a hand edit to risk: low, status checked
  writeFileSync(abs, readFileSync(abs, "utf8").replace("risk: high", "risk: low").replace("status: pending_sign", "status: checked"));
  expect(valid(abs)).toEqual({ valid: false, reason: "risk_policy" });
  // a high-risk fact without content_sha256
  const h = join(root, "h.md");
  writeFileSync(h, `---\nstet:\n  status: checked\n  source: https://x.example\n  checked_by: person:a@x.example\n  checked_on: 2026-11-20\n  expires: 2026-12-20\n  risk: high\n---\nanything\n`);
  expect(valid(h)).toEqual({ valid: false, reason: "no_hash" });
});

test("F5: deleting the last receipts is detected with the head kept outside the folder", () => {
  for (let i = 0; i < 4; i++) writeReceipt(root, { kind: "read", agent: "agent:t", tool: "get", facts: [] });
  expect(readHead(root)?.count).toBe(4);
  expect(verifyReceipts(root).ok).toBe(true);
  const dir = join(root, ".stet", "receipts");
  const f = join(dir, readdirSync(dir)[0]!);
  const lines = readFileSync(f, "utf8").split("\n").filter(Boolean);
  writeFileSync(f, lines.slice(0, 2).join("\n") + "\n");
  const r = verifyReceipts(root);
  expect(r.ok).toBe(false);
  expect(r.problems.map((p) => p.problem)).toContain("truncated");
});

test("F7: https only, no private addresses for the MCP, size cap, a changed key is refused", async () => {
  expect(() => factsUrl("http://acme.example/x")).toThrow(/only https/);
  expect(factsUrl("http://127.0.0.1:9/x")).toBe("http://127.0.0.1:9/x");
  expect(() => factsUrl("http://127.0.0.1:9/x", { allowPrivate: false })).toThrow(/only https/);
  for (const ip of ["10.0.0.1", "127.0.0.1", "169.254.169.254", "172.20.1.1", "192.168.1.1", "100.64.0.1", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1"]) expect(privateAddress(ip)).toBe(true);
  for (const ip of ["8.8.8.8", "1.1.1.1", "2606:4700::1111"]) expect(privateAddress(ip)).toBe(false);
  await expect(fetchFactsDoc("https://127.0.0.1:9/x", 0, { allowPrivate: false })).rejects.toThrow(/cannot be read from here/);

  const big = Bun.serve({ port: 0, fetch: () => new Response("x".repeat(2_100_000), { headers: { "content-type": "application/json" } }) });
  try {
    await expect(fetchFactsDoc(`http://127.0.0.1:${big.port}/x`)).rejects.toThrow(/larger than/);
  } finally {
    big.stop(true);
  }

  // key pinning on first use
  const f = write("hours.md", "We open at 9.");
  attest(root, f, { by: "agent:bot", result: "confirmed", evidence: "site", source: "https://acme.example" });
  writeFileSync(f, readFileSync(f, "utf8").replace("risk: low", "risk: low\n  public: true"));
  let body = JSON.stringify(buildFactsDoc(root, `127.0.0.1:0`, ON).doc);
  const srv = Bun.serve({ port: 0, fetch: () => new Response(body, { headers: { "content-type": "application/json" } }) });
  try {
    const host = `127.0.0.1:${srv.port}`;
    body = JSON.stringify(buildFactsDoc(root, host, ON).doc);
    const url = `http://${host}/.well-known/stet.json`;
    expect((await fetchVerified(root, url, { agent: "agent:t", receipts: false })).ok).toBe(true);
    // the publisher's key is replaced by an attacker's key
    const other = mkdtempSync(join(tmpdir(), "stet-07-other-"));
    writeDefaultConfig(other);
    ensureKeys(other);
    const g = join(other, "hours.md");
    writeFileSync(g, readFileSync(f, "utf8"));
    attest(other, g, { by: "agent:bot", result: "confirmed", evidence: "site", source: "https://acme.example" });
    body = JSON.stringify(buildFactsDoc(other, host, ON).doc);
    const r = await fetchVerified(root, url, { agent: "agent:t", receipts: false });
    expect(r.ok).toBe(false);
    expect(r.problems.join(" ")).toContain("key_changed");
    expect(r.facts).toHaveLength(0);
    expect((await fetchVerified(root, url, { agent: "agent:t", receipts: false, acceptNewKey: true })).ok).toBe(true);
    rmSync(other, { recursive: true, force: true });
  } finally {
    srv.stop(true);
  }
});

test("F8: STET_TODAY and STET_TRUST_ROOTS count only in test mode", () => {
  const env = process.env.NODE_ENV;
  const pem = join(root, "root.pem");
  writeFileSync(pem, generateEd25519().publicPem);
  try {
    process.env.NODE_ENV = "production";
    delete process.env.STET_TEST;
    expect(today()).toBe(new Date().toISOString().slice(0, 10));
    expect(() => trustRoots(pem)).toThrow(/tests and demos only/);
    process.env.STET_TEST = "1";
    expect(today()).toBe(ON);
    expect(trustRoots(pem).source).toBe("override");
  } finally {
    process.env.NODE_ENV = env;
    delete process.env.STET_TEST;
  }
});

test("F10: one encoding per signature (spare bits or extra text fail)", () => {
  const k = generateEd25519();
  const body = { a: 1 };
  const sig = signWith(privateKeyFromPem(k.privatePem), body);
  expect(verifyWith(k.publicPem, body, sig)).toBe(true);
  const last = sig[85]!;
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const flipped = sig.slice(0, 85) + alphabet[alphabet.indexOf(last) ^ 1] + "==";
  expect(Buffer.from(flipped, "base64").equals(Buffer.from(sig, "base64"))).toBe(true); // same bytes…
  expect(verifyWith(k.publicPem, body, flipped)).toBe(false); // …but not the one encoding
  expect(verifyWith(k.publicPem, body, sig + "AAAA")).toBe(false);
});

test("F12: internal sources and their quotes are not published", () => {
  const f = write("hours.md", "We open at 9.");
  attest(root, f, { by: "agent:bot", result: "confirmed", evidence: "wiki", source: "/Users/anna/wiki/hours.md" });
  writeFileSync(f, readFileSync(f, "utf8").replace("risk: low", "risk: low\n  public: true"));
  const { doc } = buildFactsDoc(root, "acme.example", ON);
  expect(doc.facts[0]!.cert.source).toBe("internal");
  expect(JSON.stringify(doc)).not.toContain("/Users/anna");
});
