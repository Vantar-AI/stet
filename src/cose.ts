// COSE_Sign1 (RFC 9052 section 4.2) with EdDSA / Ed25519 (alg -8, RFC 9053 section 2.2) or, since 0.13,
// ES256 / ECDSA P-256 with SHA-256 (alg -7, RFC 9053 section 2.1: raw r||s, 64 bytes; Stet also requires low S).
// SECURITY CODE (rope 1): Stet's SCITT signed statements are signed and checked here.
import { createPublicKey, type KeyObject } from "node:crypto";
import { decode, encode, Tagged, type CborValue } from "./cbor";
import { isSigner, keyAlgOf, signBytes, verifyBytes, type KeyAlg, type SigningKey } from "./keys";

export const COSE_SIGN1_TAG = 18;
export const ALG_EDDSA = -8;
export const ALG_ES256 = -7;

/** The COSE alg for a key algorithm: -8 for Ed25519, -7 for P-256. The key decides, never the header. */
export const coseAlgFor = (alg: KeyAlg | undefined) => (alg === "ed25519" ? ALG_EDDSA : alg === "p256" ? ALG_ES256 : undefined);
const signingAlg = (k: SigningKey): KeyAlg | undefined => (isSigner(k) ? k.alg : keyAlgOf(k));
// Header labels (IANA COSE Header Parameters) and CWT claim keys (RFC 8392) used by SCITT (RFC 9943 section 6).
export const H = { alg: 1, content_type: 3, kid: 4, cwt_claims: 15 } as const;
export const CWT = { iss: 1, sub: 2, iat: 6 } as const;

export interface Sign1 {
  protectedBytes: Uint8Array; // the protected header exactly as signed
  protected: Map<CborValue, CborValue>;
  unprotected: Map<CborValue, CborValue>;
  payload: Uint8Array | null;
  signature: Uint8Array;
}

/** Sig_structure for COSE_Sign1 (RFC 9052 section 4.4), external_aad empty. */
export function toBeSigned(protectedBytes: Uint8Array, payload: Uint8Array, externalAad: Uint8Array = new Uint8Array()): Buffer {
  return encode(["Signature1", protectedBytes, externalAad, payload]);
}

/** Sign `payload` with an Ed25519 or P-256 key. Returns the tagged COSE_Sign1 (tag 18) bytes. */
export function signSign1(priv: SigningKey, protectedHeader: Map<CborValue, CborValue>, payload: Uint8Array, unprotected = new Map<CborValue, CborValue>()): Buffer {
  const alg = coseAlgFor(signingAlg(priv));
  if (alg === undefined) throw new Error("COSE: only Ed25519 (alg -8) and P-256 (alg -7) keys");
  if (protectedHeader.get(H.alg) !== alg) throw new Error(`COSE: protected header must have alg ${alg} for this key`);
  const protectedBytes = encode(protectedHeader);
  const signature = signBytes(priv, toBeSigned(protectedBytes, payload));
  return encode(new Tagged(COSE_SIGN1_TAG, [protectedBytes, unprotected, payload, signature]));
}

/** Parse a tagged or untagged COSE_Sign1. Throws on anything that is not one. */
export function parseSign1(bytes: Uint8Array): Sign1 {
  let v = decode(bytes);
  if (v instanceof Tagged) {
    if (v.tag !== COSE_SIGN1_TAG) throw new Error(`COSE: tag ${v.tag} is not COSE_Sign1 (18)`);
    v = v.value;
  }
  if (!Array.isArray(v) || v.length !== 4) throw new Error("COSE: COSE_Sign1 must be an array of 4");
  const [pb, unprotected, payload, signature] = v;
  if (!(pb instanceof Uint8Array) || !(unprotected instanceof Map) || !(signature instanceof Uint8Array)) throw new Error("COSE: bad COSE_Sign1 member types");
  if (payload !== null && !(payload instanceof Uint8Array)) throw new Error("COSE: payload must be a byte string or nil");
  const prot = pb.length === 0 ? new Map() : decode(pb);
  if (!(prot instanceof Map)) throw new Error("COSE: protected header is not a map");
  for (const k of prot.keys()) if (unprotected.has(k)) throw new Error("COSE: a label is in both headers");
  return { protectedBytes: pb, protected: prot, unprotected, payload, signature };
}

/**
 * Check the signature of a COSE_Sign1 with an Ed25519 or P-256 public key (SPKI PEM or KeyObject).
 * The protected alg must be the key's alg (-8 or -7). A detached payload is passed as `detached`. Never throws.
 */
export function verifySign1(s: Sign1, publicKey: string | KeyObject, detached?: Uint8Array): boolean {
  try {
    const key = typeof publicKey === "string" ? createPublicKey(publicKey) : publicKey;
    const alg = coseAlgFor(keyAlgOf(key));
    if (alg === undefined || s.protected.get(H.alg) !== alg) return false;
    const payload = s.payload ?? detached;
    if (!payload || s.signature.length !== 64) return false;
    return verifyBytes(key, toBeSigned(s.protectedBytes, payload), s.signature);
  } catch {
    return false;
  }
}
