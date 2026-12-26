import { expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

// Review 4, F1. Node reads one P-256 key in four forms and gives back what it read, Bun does not. The released CLI runs
// on Node, so this test does too. One key with two fingerprints comes back under a new name after its revocation.
const SCRIPT = `
import { ECDH, createPublicKey, generateKeyPairSync } from "node:crypto";
import { generateP256, keyFingerprint, publicKeyAlg, samePublicKey, sha } from ${JSON.stringify(resolve(import.meta.dir, "../src/keys"))};
const h = (s: string) => Buffer.from(s, "hex");
const L = (t: number, ...b: Buffer[]) => {
  const c = Buffer.concat(b);
  return Buffer.concat([Buffer.from(c.length < 128 ? [t, c.length] : c.length < 256 ? [t, 0x81, c.length] : [t, 0x82, c.length >> 8, c.length & 255]), c]);
};
const der = createPublicKey(generateP256().publicPem).export({ type: "spki", format: "der" });
const point = der.subarray(26);
const make = (curve: Buffer, p: Buffer) => "-----BEGIN PUBLIC KEY-----\\n" + L(0x30, L(0x30, h("06072a8648ce3d0201"), curve), L(3, h("00"), p)).toString("base64").match(/.{1,64}/g)!.join("\\n") + "\\n-----END PUBLIC KEY-----\\n";
const named = h("06082a8648ce3d030107");
const p = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
const written = L(0x30, h("020101"), L(0x30, h("06072a8648ce3d0101"), L(2, h("00" + p))),
  L(0x30, L(4, h(p.slice(0, -1) + "c")), L(4, h("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"))),
  L(4, h("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")),
  L(2, h("00ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")), h("020101"));
const hybrid = Buffer.from(point);
hybrid[0] = 6 + (point[64]! & 1);
const forms = [make(named, point), make(named, ECDH.convertKey(point, "prime256v1", undefined, undefined, "compressed") as Buffer), make(named, hybrid), make(written, point)];
const other = generateP256().publicPem;
const ed = generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }).toString();
console.log(JSON.stringify({
  algs: forms.map(publicKeyAlg),
  same: forms.map((f) => keyFingerprint(f) === sha(der)),
  pairs: forms.map((f) => samePublicKey(f, forms[0]!)),
  other: samePublicKey(other, forms[1]!),
  ed: keyFingerprint(ed) === sha(createPublicKey(ed).export({ type: "spki", format: "der" })),
}));
`;

test("on Node, one P-256 key has one fingerprint, whatever form its PEM has", async () => {
  const dir = mkdtempSync(join(tmpdir(), "stet-forms-"));
  try {
    writeFileSync(join(dir, "forms.ts"), SCRIPT);
    const built = await Bun.build({ entrypoints: [join(dir, "forms.ts")], target: "node", outdir: dir, naming: "forms.mjs" });
    expect(built.success).toBe(true);
    const all = [true, true, true, true];
    expect(JSON.parse(execFileSync("node", [join(dir, "forms.mjs")], { encoding: "utf8" }))).toEqual({ algs: ["p256", "p256", "p256", "p256"], same: all, pairs: all, other: false, ed: true });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 30_000);
