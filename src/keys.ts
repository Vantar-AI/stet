// Shared Ed25519 + canonical JSON signing. Used by receipts, published facts and agent certificates.
// SECURITY CODE (rope 1): changes here affect every signature Stet writes or checks.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign, verify as edVerify, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";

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

/** Parse a private key PEM and make sure it is Ed25519. Throws on anything else. */
export function privateKeyFromPem(pem: string): KeyObject {
  let key: KeyObject;
  try {
    key = createPrivateKey(pem);
  } catch {
    throw new Error("not a valid private key PEM");
  }
  if (key.asymmetricKeyType !== "ed25519") throw new Error(`private key must be Ed25519, got ${key.asymmetricKeyType}`);
  return key;
}

/**
 * Load a private key from a file path, or from stdin when the path is "-".
 * stdin lets a key go from a password manager to Stet without touching disk:
 *   op read "op://Vault/item/private.pem" | stet issuer issue ... --key -
 */
export function loadPrivateKey(pathOrDash: string): KeyObject {
  const pem = pathOrDash === "-" ? readFileSync(0, "utf8") : readFileSync(pathOrDash, "utf8");
  return privateKeyFromPem(pem);
}

/** SPKI PEM of the public half of a private key. */
export function publicPemOf(priv: KeyObject): string {
  return createPublicKey(priv).export({ type: "spki", format: "pem" }).toString();
}

/** Stable id of a public key: sha256 (hex) of its SPKI DER bytes. Throws on a bad PEM. */
export function keyFingerprint(publicPem: string): string {
  return sha(createPublicKey(publicPem).export({ type: "spki", format: "der" }));
}

/** True when two PEM strings hold the same public key (whitespace and line breaks do not matter). */
export function samePublicKey(a: string, b: string): boolean {
  try {
    return keyFingerprint(a) === keyFingerprint(b);
  } catch {
    return false;
  }
}

/** Ed25519 signature (base64) over the canonical JSON of `body`. `body` must not contain `sig`. */
export function signWith(priv: KeyObject, body: object): string {
  return edSign(null, Buffer.from(canonical(body)), priv).toString("base64");
}

/** Check a base64 Ed25519 signature over the canonical JSON of `body`. Never throws. */
export function verifyWith(publicPem: string, body: object, sig: string | undefined): boolean {
  // Exactly one encoding per signature: 64 bytes, canonical base64. Spare bits or extra text make it invalid.
  if (typeof sig !== "string" || !/^[A-Za-z0-9+/]{86}==$/.test(sig)) return false;
  if (Buffer.from(sig, "base64").toString("base64") !== sig) return false;
  try {
    const key = createPublicKey(publicPem);
    if (key.asymmetricKeyType !== "ed25519") return false;
    return edVerify(null, Buffer.from(canonical(body)), key, Buffer.from(sig, "base64"));
  } catch {
    return false;
  }
}

/** Sign an object: returns a copy with `sig` set over all other fields. */
export function sealWith<T extends object>(priv: KeyObject, body: T): T & { sig: string } {
  const { sig: _drop, ...rest } = body as T & { sig?: string };
  return { ...(rest as T), sig: signWith(priv, rest) };
}

/** Check the `sig` field of an object against all its other fields. */
export function verifySealed(publicPem: string, doc: { sig?: unknown }): boolean {
  if (!doc || typeof doc !== "object") return false;
  const { sig, ...rest } = doc;
  return verifyWith(publicPem, rest, typeof sig === "string" ? sig : undefined);
}

export function generateEd25519(): { privatePem: string; publicPem: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}
