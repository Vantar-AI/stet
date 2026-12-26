import { expect, test } from "bun:test";
import { generateEd25519, generateP256, signWith, verifyWith, publicKeyAlg } from "../src/keys";
import { createPrivateKey } from "node:crypto";

// verifyWith reads each public key once and keeps it. A kept key must never answer for another one.
const pair = (g: () => { privatePem: string; publicPem: string }) => {
  const k = g();
  return { pub: k.publicPem, sig: (b: object) => signWith(createPrivateKey(k.privatePem), b) };
};

test("a kept key answers only for its own text, also when more keys come than are kept", () => {
  const keys = Array.from({ length: 80 }, () => pair(generateEd25519));
  const body = { a: 1 };
  const sigs = keys.map((k) => k.sig(body));
  for (let round = 0; round < 2; round++)
    for (let i = 0; i < keys.length; i++) {
      expect(verifyWith(keys[i]!.pub, body, sigs[i])).toBe(true);
      expect(verifyWith(keys[i]!.pub, body, sigs[(i + 1) % keys.length])).toBe(false);
      expect(verifyWith(keys[i]!.pub, { a: 2 }, sigs[i])).toBe(false);
    }
});

test("the P-256 rule holds for a kept key: allowed once does not mean allowed later", () => {
  const k = pair(generateP256);
  const sig = k.sig({ a: 1 });
  expect(verifyWith(k.pub, { a: 1 }, sig, { allowP256: true })).toBe(true);
  expect(verifyWith(k.pub, { a: 1 }, sig)).toBe(false);
  expect(verifyWith(k.pub, { a: 1 }, sig, { allowP256: true })).toBe(true);
});

test("a text that is no key, or a weak key, stays refused at every call", () => {
  const good = pair(generateEd25519);
  const sig = good.sig({ a: 1 });
  const weak = `-----BEGIN PUBLIC KEY-----\n${Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from([1]), Buffer.alloc(31)]).toString("base64")}\n-----END PUBLIC KEY-----\n`;
  for (let i = 0; i < 3; i++) {
    expect(verifyWith("no key", { a: 1 }, sig)).toBe(false);
    expect(verifyWith(weak, { a: 1 }, sig)).toBe(false);
    expect(publicKeyAlg(weak)).toBeUndefined();
  }
});

test("a very long key text gives the same answer", () => {
  const k = pair(generateEd25519);
  const long = "x".repeat(5000) + "\n" + k.pub;
  const sig = k.sig({ a: 1 });
  for (let i = 0; i < 2; i++) {
    expect(verifyWith(long, { a: 1 }, sig)).toBe(verifyWith(k.pub, { a: 1 }, sig));
    expect(verifyWith(long, { a: 2 }, sig)).toBe(false);
  }
});
