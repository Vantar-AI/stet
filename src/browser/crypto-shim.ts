// Browser stand-in for the parts of `node:crypto` that the verify path uses (web verifier, LIMITS.md).
// SECURITY CODE (rope 1): the web page runs the SAME verifyCert as the CLI; only these primitives change.
// Rule: when this shim and Node could disagree, the shim must fail closed (reject), never accept more.
// - Public keys: only the two SPKI DER forms Stet writes (Ed25519, P-256 uncompressed). Anything else throws,
//   so verifyWith returns false. Node accepts more inputs (certificates, private keys, compressed points).
// - Ed25519: the cofactorless check of OpenSSL/BoringSSL: S < L, A decodes strictly, then the encoding of
//   [S]B - [k]A must equal R byte for byte. noble's own verify is cofactored ([8](R + kA - SB) == 0), which
//   accepts signatures with a torsion part that Node rejects (review R-001), so it is not used.
// - P-256: SHA-256 prehash, raw r||s; keys.ts strictP256 still decides the low-S rule before this runs.
// Signing, private keys, X.509 and HMAC are not part of verify: they throw.
import { ed25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { Buffer } from "./buffer";

const ED_PREFIX = Buffer.from("302a300506032b6570032100", "hex"); // SPKI header, Ed25519, 32-byte key follows
const P256_PREFIX = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex"); // SPKI, P-256, 65-byte point follows
const PEM_RE = /^-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+?)\r?\n?-----END PUBLIC KEY-----\s*$/;

const unsupported = (what: string) => () => {
  throw new Error(`${what} is not available in the browser verifier`);
};

export class KeyObject {
  readonly type = "public";
  readonly asymmetricKeyType: "ed25519" | "ec";
  readonly asymmetricKeyDetails: { namedCurve?: string };
  /** The full SPKI DER bytes (exactly one of the two accepted forms). */
  readonly der: Buffer;
  /** The raw public key: 32 bytes (Ed25519) or 65 bytes 0x04||x||y (P-256). */
  readonly raw: Uint8Array;

  constructor(der: Buffer) {
    if (der.length === ED_PREFIX.length + 32 && der.subarray(0, ED_PREFIX.length).equals(ED_PREFIX)) {
      this.asymmetricKeyType = "ed25519";
      this.asymmetricKeyDetails = {};
      this.raw = new Uint8Array(der.subarray(ED_PREFIX.length));
      // Must decode to a curve point (strict), like OpenSSL on import.
      ed25519.Point.fromBytes(this.raw, false);
    } else if (der.length === P256_PREFIX.length + 65 && der.subarray(0, P256_PREFIX.length).equals(P256_PREFIX) && der[P256_PREFIX.length] === 0x04) {
      this.asymmetricKeyType = "ec";
      this.asymmetricKeyDetails = { namedCurve: "prime256v1" };
      this.raw = new Uint8Array(der.subarray(P256_PREFIX.length));
      p256.Point.fromBytes(this.raw).assertValidity();
    } else throw new Error("unsupported public key: Ed25519 or P-256 (uncompressed) SPKI only");
    this.der = Buffer.from(der);
  }

  export(o: { type?: string; format?: string } = {}): Buffer | string {
    if (o.type !== "spki") throw new Error("only spki export");
    if (o.format === "der") return Buffer.from(this.der);
    if (o.format === "pem") {
      const b64 = this.der.toString("base64").replace(/.{1,64}/g, "$&\n");
      return `-----BEGIN PUBLIC KEY-----\n${b64}-----END PUBLIC KEY-----\n`;
    }
    throw new Error("only der or pem export");
  }

  equals(other: KeyObject): boolean {
    return other instanceof KeyObject && this.der.equals(other.der);
  }
}

function pemToDer(pem: string): Buffer {
  const m = PEM_RE.exec(pem.trim() + "\n");
  if (!m) throw new Error("not a PUBLIC KEY PEM");
  const b64 = m[1]!.replace(/[\r\n]/g, "");
  const der = Buffer.from(b64, "base64");
  // One encoding only: the base64 must round-trip (no stray bits or junk).
  if (der.toString("base64") !== b64) throw new Error("bad base64 in PEM");
  return der;
}

export function createPublicKey(input: unknown): KeyObject {
  if (input instanceof KeyObject) return input;
  if (typeof input === "string") return new KeyObject(pemToDer(input));
  if (input && typeof input === "object" && "key" in input) return createPublicKey((input as { key: unknown }).key);
  throw new Error("createPublicKey: PEM string or KeyObject only");
}

const ED_L = ed25519.Point.Fn.ORDER;
const leInt = (b: Uint8Array) => {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]!);
  return n;
};

/** Ed25519 verify as OpenSSL does it (cofactorless, encoding compare). Never throws. */
function ed25519Strict(sig: Uint8Array, msg: Uint8Array, pub: Uint8Array): boolean {
  try {
    const rBytes = sig.subarray(0, 32);
    const S = leInt(sig.subarray(32));
    if (S >= ED_L) return false;
    const A = ed25519.Point.fromBytes(pub, false);
    const k = leInt(sha512(Buffer.concat([rBytes, pub, msg]))) % ED_L;
    const check = ed25519.Point.BASE.multiplyUnsafe(S).subtract(A.multiplyUnsafe(k)).toBytes();
    if (check.length !== 32) return false;
    let diff = 0;
    for (let i = 0; i < 32; i++) diff |= check[i]! ^ rBytes[i]!;
    return diff === 0;
  } catch {
    return false;
  }
}

/** node:crypto verify(alg, data, key, sig): Ed25519 (alg null) or ES256 with ieee-p1363 (alg "sha256"). */
export function verify(alg: string | null | undefined, data: Uint8Array, keyArg: unknown, sig: Uint8Array): boolean {
  const opts = keyArg && typeof keyArg === "object" && !(keyArg instanceof KeyObject) ? (keyArg as { key: unknown; dsaEncoding?: string }) : undefined;
  const key = createPublicKey(opts ? opts.key : keyArg);
  const msg = new Uint8Array(data);
  const s = new Uint8Array(sig);
  if (key.asymmetricKeyType === "ed25519") {
    if (alg != null) throw new Error("Ed25519 takes no digest");
    if (s.length !== 64) return false;
    return ed25519Strict(s, msg, key.raw);
  }
  if (alg !== "sha256" || opts?.dsaEncoding !== "ieee-p1363") throw new Error("P-256: sha256 with ieee-p1363 only");
  if (s.length !== 64) return false;
  // lowS: false here on purpose: keys.ts strictP256 is the one place that applies the low-S rule.
  return p256.verify(s, msg, key.raw, { prehash: true, lowS: false, format: "compact" });
}

class Hash {
  private parts: Uint8Array[] = [];
  constructor(alg: string) {
    if (alg !== "sha256") throw new Error(`hash ${alg} is not available in the browser verifier`);
  }
  update(d: string | Uint8Array, enc?: string): this {
    this.parts.push(typeof d === "string" ? Buffer.from(d, (enc ?? "utf8") as BufferEncoding) : new Uint8Array(d));
    return this;
  }
  digest(enc?: string): Buffer | string {
    const out = Buffer.from(sha256(Buffer.concat(this.parts)));
    return enc ? out.toString(enc as BufferEncoding) : out;
  }
}

export const createHash = (alg: string) => new Hash(alg);

export function randomBytes(n: number): Buffer {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return Buffer.from(b);
}

export const randomUUID = () => globalThis.crypto.randomUUID();
export const createPrivateKey = unsupported("createPrivateKey");
export const generateKeyPairSync = unsupported("generateKeyPairSync");
export const sign = unsupported("sign");
export const createHmac = unsupported("createHmac");
export class X509Certificate {
  constructor() {
    throw new Error("X509Certificate is not available in the browser verifier");
  }
}
export default { createPublicKey, verify, createHash, randomBytes, randomUUID, createPrivateKey, generateKeyPairSync, sign, createHmac, X509Certificate, KeyObject };
