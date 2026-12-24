import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { attest } from "../src/attest";
import { writeDefaultConfig } from "../src/config";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
import { addPerson } from "../src/people";
import { ensureKeys } from "../src/receipts";
import { factPath, readFact } from "../src/scan";
import { getFact } from "../src/serve";
import { parseCertificate } from "../src/spec";
import { factValidity } from "../src/validity";

let root: string;
let outside: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "stet-hot-"));
  outside = mkdtempSync(join(tmpdir(), "stet-out-"));
  process.env.STET_TODAY = "2026-12-01";
  writeDefaultConfig(root);
  ensureKeys(root);
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
  rmSync(outside, { recursive: true, force: true });
});

test("F1: get never serves the private key, config, other files or symlinks out of the folder", () => {
  writeFileSync(join(root, "ok.md"), "---\ntitle: ok\n---\nhello\n");
  writeFileSync(join(root, "notes.txt"), "secret");
  writeFileSync(join(outside, "x.md"), "outside");
  symlinkSync(join(outside, "x.md"), join(root, "link.md"));
  mkdirSync(join(root, "sub"));
  symlinkSync(join(root, ".stet", "keys", "private.pem"), join(root, "sub", "key.md"));
  for (const bad of [".stet/keys/private.pem", ".stet/config.yml", ".stet/people.yml", "notes.txt", "link.md", "sub/key.md", "../x.md", join(outside, "x.md"), ".git/x.md", "node_modules/a.md"]) {
    expect(factPath(root, bad)).toBeNull();
    expect(() => getFact(root, bad, { mode: "annotate", receipts: false })).toThrow(/no such fact file/);
  }
  expect(factPath(root, "ok.md")).toBe(join(root, "ok.md"));
  expect(getFact(root, "ok.md", { mode: "annotate", receipts: false }).facts[0]?.content?.trim()).toBe("hello");
});

test("F2: an agent cannot lower a high-risk fact to low risk", () => {
  const abs = join(root, "price.md");
  writeFileSync(abs, "---\ntitle: price\n---\nUSD 49\n");
  attest(root, abs, { by: "agent:bot", result: "confirmed", evidence: "page", source: "https://a.example", risk: "high" });
  expect(() => attest(root, abs, { by: "agent:evil", result: "changed", evidence: "new price", risk: "low" })).toThrow(/only a person/);
  expect(factValidity(readFact(root, abs)).valid).toBe(false);
  // Since 0.24 a typed name is not enough: the person must be listed and use their key.
  const byAnna = { by: "person:anna@a.example", result: "confirmed", evidence: "decided it is low risk", risk: "low" } as const;
  expect(() => attest(root, abs, byAnna)).toThrow(/no .stet\/people.yml/);
  const k = generateEd25519();
  addPerson(root, byAnna.by, k.publicPem);
  const byPerson = attest(root, abs, { ...byAnna, key: privateKeyFromPem(k.privatePem) });
  expect(byPerson.risk).toBe("low");
});

test("F9: only real calendar dates", () => {
  const base = { status: "checked", source: "x", checked_by: "agent:a" };
  expect(parseCertificate({ ...base, expires: "2026-99-99" }).errors).toContain("expires must be a YYYY-MM-DD date");
  expect(parseCertificate({ ...base, expires: "2027-02-30" }).errors.length).toBe(1);
  expect(parseCertificate({ ...base, expires: "2028-02-29" }).cert?.expires).toBe("2028-02-29");
});
