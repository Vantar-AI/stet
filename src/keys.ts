// Shared Ed25519 / ECDSA P-256 + canonical JSON signing. Used by receipts, published facts and agent certificates.
// SECURITY CODE (rope 1): changes here affect every signature Stet writes or checks.
// Since 0.13 a signature is Ed25519 or (folder and gateway keys only) ECDSA P-256 with SHA-256 (ES256). The
// algorithm comes from the SPKI public key, never from the signed data. Both give exactly 64 bytes: for P-256
// the raw r||s (IEEE P1363) with low S (s <= n/2), so every signature has one encoding (RECEIPTS.md, Signature).
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign, verify as edVerify, type KeyObject } from "node:crypto";

/** Canonical JSON: keys sorted by code point, undefined fields dropped, no whitespace. See RECEIPTS.md. */
export function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v as object)
      .filter((k) => (v as Record<string, unknown>)[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v);
}

export const sha = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");

/** The two signature algorithms. `p256` is ECDSA P-256 with SHA-256 (COSE ES256, alg -7). */
export type KeyAlg = "ed25519" | "p256";

/** The order n of the P-256 group, for the low-S rule. */
export const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_N = P256_N >> 1n;

/**
 * Ed25519 points of small order (libsodium's blocklist), compared without the sign bit, so each entry also
 * covers its other-sign and non-canonical encodings. A key of small order verifies forged signatures for any
 * message (R = identity, S = 0), so Stet never accepts one (web verifier review S-006).
 */
const SMALL_ORDER_ED25519 = [
  "0000000000000000000000000000000000000000000000000000000000000000", // order 4
  "0100000000000000000000000000000000000000000000000000000000000000", // identity
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2 (p - 1)
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p (= 0, non-canonical)
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p + 1 (= 1, non-canonical)
].map((h) => Buffer.from(h, "hex"));

/** True when 32 raw Ed25519 public key bytes are a point of small order (any sign, any encoding). */
export function isSmallOrderEd25519(raw: Uint8Array): boolean {
  if (raw.length !== 32) return false;
  return SMALL_ORDER_ED25519.some((b) => {
    for (let i = 0; i < 31; i++) if (raw[i] !== b[i]) return false;
    return (raw[31]! & 0x7f) === (b[31]! & 0x7f);
  });
}

/** The 32 raw bytes of an Ed25519 key (public or private KeyObject). */
function ed25519Raw(key: KeyObject): Buffer {
  const pub = key.type === "private" ? createPublicKey(key) : key;
  const der = pub.export({ type: "spki", format: "der" }) as Buffer;
  return der.subarray(der.length - 32);
}

const keyAlgs = new WeakMap<KeyObject, KeyAlg | undefined>();
/** The algorithm of a public or private key, or undefined for any other key type or curve, or a weak key. */
export function keyAlgOf(key: KeyObject): KeyAlg | undefined {
  // A KeyObject never changes, so its answer is kept as long as the object lives.
  if (!keyAlgs.has(key)) keyAlgs.set(key, readKeyAlg(key));
  return keyAlgs.get(key);
}
function readKeyAlg(key: KeyObject): KeyAlg | undefined {
  if (key.asymmetricKeyType === "ed25519") return isSmallOrderEd25519(ed25519Raw(key)) ? undefined : "ed25519";
  if (key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails?.namedCurve === "prime256v1") return "p256";
  return undefined;
}

/** The algorithm of a public key PEM, or undefined when it is not a valid Ed25519 or P-256 SPKI key. */
export function publicKeyAlg(publicPem: string): KeyAlg | undefined {
  try {
    return keyAlgOf(createPublicKey(publicPem));
  } catch {
    return undefined;
  }
}

/**
 * A key that signs without handing out its private part: a Secure Enclave, TPM or PKCS#11 key (hwkeys.ts).
 * `signRaw` returns the 64-byte signature over `data` (P-256: raw r||s, any S; signWith makes it low-S).
 */
export interface Signer {
  readonly alg: KeyAlg;
  readonly kind: string; // "secure-enclave", "tpm", "pkcs11", "test-fake"
  readonly publicPem: string;
  signRaw(data: Buffer): Buffer;
}

/** A private key in memory (file key) or a hardware Signer. */
export type SigningKey = KeyObject | Signer;

export const isSigner = (k: SigningKey): k is Signer => typeof (k as Signer).signRaw === "function";

/** A key file with a password, as secretkey.ts writes it (since 0.25). */
export const LOCKED_BEGIN = "-----BEGIN STET ENCRYPTED PRIVATE KEY-----";
export const isLocked = (text: string): boolean => text.trimStart().startsWith(LOCKED_BEGIN);

/**
 * Why a text is no key that Stet can use, for the kinds that people give by mistake. It looks at the header lines only
 * and never repeats the text. It runs before the parser: Bun keeps the error of a key with a password for the next key.
 */
function wrongKind(pem: string): string | undefined {
  if (!pem.trim()) return "no key arrived: the file is empty, or the program before the pipe gave nothing";
  if (/^-----BEGIN OPENSSH PRIVATE KEY-----/m.test(pem)) return "this is an SSH key, and Stet does not read SSH keys: make a key for Stet with stet person keygen --out <dir>";
  if (/^-----BEGIN ENCRYPTED PRIVATE KEY-----/m.test(pem) || /^Proc-Type: 4,ENCRYPTED/m.test(pem)) return "this key has a password of another program, and Stet cannot open it: open it there, give it on stdin (--key -), and lock it for Stet with stet person lock";
  if (isLocked(pem)) return "this key has a password: only a command that a person runs in a terminal can open it";
  if (/^-----BEGIN PUBLIC KEY-----/m.test(pem) && !/^-----BEGIN [A-Z ]*PRIVATE KEY-----/m.test(pem)) return "this is a public key: give the private key";
  return undefined;
}

/**
 * Parse a private key PEM and make sure it is Ed25519. Throws on anything else.
 * `allowP256`: also accept a P-256 key (only for the folder key and the gateway key, since 0.13).
 */
export function privateKeyFromPem(pem: string, opts: { allowP256?: boolean } = {}): KeyObject {
  const wrong = wrongKind(pem);
  if (wrong) throw new Error(wrong);
  let key: KeyObject;
  try {
    key = createPrivateKey(pem);
  } catch {
    throw new Error("not a valid private key PEM");
  }
  const alg = keyAlgOf(key);
  if (alg === "p256" && opts.allowP256) return key;
  if (alg !== "ed25519") throw new Error(`private key must be Ed25519${opts.allowP256 ? " or ECDSA P-256" : ""}, got ${key.asymmetricKeyType}${key.asymmetricKeyDetails?.namedCurve ? ` ${key.asymmetricKeyDetails.namedCurve}` : ""}`);
  return key;
}

/** SPKI PEM of the public half of a private key (or of a hardware Signer). */
export function publicPemOf(priv: SigningKey): string {
  if (isSigner(priv)) return createPublicKey(priv.publicPem).export({ type: "spki", format: "pem" }).toString();
  return createPublicKey(priv).export({ type: "spki", format: "pem" }).toString();
}

const be32 = (n: bigint) => Buffer.from(n.toString(16).padStart(64, "0"), "hex");

/** Make a raw P-256 signature (r||s, 64 bytes) low-S: s > n/2 becomes n - s. The signature stays valid. */
export function lowS(sig: Buffer): Buffer {
  if (sig.length !== 64) throw new Error("a P-256 signature must be 64 bytes (r||s)");
  const s = BigInt(`0x${sig.subarray(32).toString("hex")}`);
  return s > P256_HALF_N ? Buffer.concat([sig.subarray(0, 32), be32(P256_N - s)]) : Buffer.from(sig);
}

/** True when a raw P-256 signature has 0 < r < n and 0 < s <= n/2 (the one encoding Stet accepts). */
export function strictP256(sig: Buffer): boolean {
  if (sig.length !== 64) return false;
  const r = BigInt(`0x${sig.subarray(0, 32).toString("hex")}`);
  const s = BigInt(`0x${sig.subarray(32).toString("hex")}`);
  return r > 0n && r < P256_N && s > 0n && s <= P256_HALF_N;
}

/** Sign bytes: Ed25519, or ES256 (SHA-256, raw r||s, low S). Always 64 bytes. */
export function signBytes(priv: SigningKey, data: Buffer): Buffer {
  if (isSigner(priv)) {
    const raw = priv.signRaw(data);
    const sig = priv.alg === "p256" ? lowS(raw) : raw;
    // A hardware helper is outside this process: check what it returned before it goes into a log.
    if (!verifyBytes(createPublicKey(priv.publicPem), data, sig)) throw new Error(`the ${priv.kind} signer returned a signature that does not verify`);
    return sig;
  }
  const alg = keyAlgOf(priv);
  if (alg === "ed25519") return edSign(null, data, priv);
  if (alg === "p256") return lowS(edSign("sha256", data, { key: priv, dsaEncoding: "ieee-p1363" }));
  throw new Error(`cannot sign with a ${priv.asymmetricKeyType} key: Ed25519 or P-256 only`);
}

/** Check a 64-byte signature over bytes with the algorithm of `key`. P-256 must be low-S. Never throws. */
export function verifyBytes(key: KeyObject, data: Buffer | Uint8Array, sig: Buffer | Uint8Array): boolean {
  try {
    const s = Buffer.from(sig);
    if (s.length !== 64) return false;
    const alg = keyAlgOf(key);
    if (alg === "ed25519") return edVerify(null, data, key, s);
    if (alg === "p256") return strictP256(s) && edVerify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, s);
    return false;
  } catch {
    return false;
  }
}

/**
 * A public key that somebody hands to Stet, as SPKI PEM (since 0.25). Node also takes a private key where it wants a
 * public one. Then the private key went as it was into .stet/people.yml, a file that people commit.
 */
export function publicPem(text: string): string {
  if (/PRIVATE KEY/.test(text)) throw new Error("this is a private key: give the public one (person.pub.pem). Never put a private key into a file that others can read");
  return createPublicKey(text).export({ type: "spki", format: "pem" }).toString();
}

const P256_SPKI = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex");

/**
 * Stable id of a public key: sha256 (hex) of its SPKI DER bytes. Throws on a bad PEM.
 * SECURITY CODE: one key has one id. Node reads a P-256 key also with a compressed or a hybrid point or with the curve
 * written out, and gives back what it read: the same key, other bytes. So the normal form is made from the point (since 0.29).
 */
export function keyFingerprint(publicPem: string): string {
  const key = createPublicKey(publicPem);
  const der = key.export({ type: "spki", format: "der" }) as Buffer;
  // In the browser (web/) only the normal form can be read, and there is no other export.
  if (keyAlgOf(key) !== "p256" || (der.length === 91 && der[26] === 4)) return sha(der);
  const { x, y } = key.export({ format: "jwk" });
  return sha(Buffer.concat([P256_SPKI, Buffer.from([4]), Buffer.from(x!, "base64url"), Buffer.from(y!, "base64url")]));
}

/** True when two PEM strings hold the same public key (whitespace and line breaks do not matter). */
export function samePublicKey(a: string, b: string): boolean {
  try {
    return keyFingerprint(a) === keyFingerprint(b);
  } catch {
    return false;
  }
}

/** Signature (base64, Ed25519 or ES256) over the canonical JSON of `body`. `body` must not contain `sig`. */
export function signWith(priv: SigningKey, body: object): string {
  return signBytes(priv, Buffer.from(canonical(body))).toString("base64");
}

/** Who may use P-256: only the receipt key and the gateway key, and what they sign (RECEIPTS.md, Signature). */
export interface AlgOpts {
  allowP256?: boolean;
}

const MAX_PUBLIC_KEYS = 32;
const MAX_KEPT_PEM = 2000; // a real public key PEM is under 200 characters; Node also reads one with other text around it
const publicKeys = new Map<string, KeyObject>();
/**
 * The key for a public PEM, read once per text. A log check asks for the same key at every line, and reading it took
 * longer than the signature. The text itself is the map key, so another key can never be returned. Throws on a text that
 * is no key (never kept). Keeps MAX_PUBLIC_KEYS texts, the oldest goes first; a very long text is read every time.
 */
function readPublicKey(publicPem: string): KeyObject {
  const known = publicKeys.get(publicPem);
  if (known) return known;
  const key = createPublicKey(publicPem);
  if (publicPem.length > MAX_KEPT_PEM) return key;
  if (publicKeys.size >= MAX_PUBLIC_KEYS) publicKeys.delete(publicKeys.keys().next().value!);
  publicKeys.set(publicPem, key);
  return key;
}

/**
 * Check a base64 signature over the canonical JSON of `body`. Never throws.
 * Ed25519 only, unless `allowP256` (receipt key, gateway key): then also ES256.
 */
export function verifyWith(publicPem: string, body: object, sig: string | undefined, opts: AlgOpts = {}): boolean {
  // Exactly one encoding per signature: 64 bytes, canonical base64. Spare bits or extra text make it invalid.
  if (typeof sig !== "string" || !/^[A-Za-z0-9+/]{86}==$/.test(sig)) return false;
  if (Buffer.from(sig, "base64").toString("base64") !== sig) return false;
  try {
    const key = readPublicKey(publicPem);
    const alg = keyAlgOf(key);
    if (alg !== "ed25519" && !(alg === "p256" && opts.allowP256)) return false;
    return verifyBytes(key, Buffer.from(canonical(body)), Buffer.from(sig, "base64"));
  } catch {
    return false;
  }
}

/** Sign an object: returns a copy with `sig` set over all other fields. */
export function sealWith<T extends object>(priv: SigningKey, body: T): T & { sig: string } {
  const { sig: _drop, ...rest } = body as T & { sig?: string };
  return { ...(rest as T), sig: signWith(priv, rest) };
}

/** Check the `sig` field of an object against all its other fields. Ed25519 only unless `allowP256`. */
export function verifySealed(publicPem: string, doc: { sig?: unknown }, opts: AlgOpts = {}): boolean {
  if (!doc || typeof doc !== "object") return false;
  const { sig, ...rest } = doc;
  return verifyWith(publicPem, rest, typeof sig === "string" ? sig : undefined, opts);
}

export function generateEd25519(): { privatePem: string; publicPem: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

/** A new ECDSA P-256 key pair (since 0.13: folder and gateway keys only). */
export function generateP256(): { privatePem: string; publicPem: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}
