// COSE_Sign1 (RFC 9052 section 4.2) with EdDSA / Ed25519 (alg -8, RFC 9053 section 2.2) only.
// SECURITY CODE (rope 1): Stet's SCITT signed statements are signed and checked here.
import { createPublicKey, sign as edSign, verify as edVerify, type KeyObject } from "node:crypto";
import { decode, encode, Tagged, type CborValue } from "./cbor";

export const COSE_SIGN1_TAG = 18;
export const ALG_EDDSA = -8;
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

/** Sign `payload` with an Ed25519 key. Returns the tagged COSE_Sign1 (tag 18) bytes. */
export function signSign1(priv: KeyObject, protectedHeader: Map<CborValue, CborValue>, payload: Uint8Array, unprotected = new Map<CborValue, CborValue>()): Buffer {
  if (priv.asymmetricKeyType !== "ed25519") throw new Error("COSE: only Ed25519 keys (alg EdDSA -8)");
  if (protectedHeader.get(H.alg) !== ALG_EDDSA) throw new Error("COSE: protected header must have alg -8");
  const protectedBytes = encode(protectedHeader);
  const signature = edSign(null, toBeSigned(protectedBytes, payload), priv);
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
 * Check the signature of a COSE_Sign1 with an Ed25519 public key (SPKI PEM or KeyObject).
 * The alg must be -8 in the protected header. A detached payload is passed as `detached`. Never throws.
 */
export function verifySign1(s: Sign1, publicKey: string | KeyObject, detached?: Uint8Array): boolean {
  try {
    const key = typeof publicKey === "string" ? createPublicKey(publicKey) : publicKey;
    if (key.asymmetricKeyType !== "ed25519") return false;
    if (s.protected.get(H.alg) !== ALG_EDDSA) return false;
    const payload = s.payload ?? detached;
    if (!payload || s.signature.length !== 64) return false;
    return edVerify(null, toBeSigned(s.protectedBytes, payload), key, s.signature);
  } catch {
    return false;
  }
}
