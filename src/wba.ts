// Web Bot Auth (IETF webbotauth, used by Cloudflare "signed agents"): an agent signs its HTTP
// requests (RFC 9421) with an Ed25519 key published at
// https://<domain>/.well-known/http-message-signatures-directory (a JWKS), and names the key by its
// RFC 7638 JWK thumbprint (`keyid`). Web Bot Auth proves WHO sends a request. A Stet agent
// certificate that names the same keyid adds WHO OWNS the agent, WHAT it may do (mandate) and
// WHAT it did (receipts). Stet never signs HTTP requests itself.
import { createHash, createPublicKey } from "node:crypto";

export const WBA_DIRECTORY_PATH = ".well-known/http-message-signatures-directory";
export const wbaDirectoryUrl = (domain: string) => `https://${domain}/${WBA_DIRECTORY_PATH}`;
export const KEYID_RE = /^[A-Za-z0-9_-]{43}$/;

export interface OkpJwk {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  kid?: string;
}

/** The public JWK of an Ed25519 SPKI PEM (no private part). */
export function jwkFromPem(pem: string): OkpJwk {
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== "ed25519") throw new Error("Web Bot Auth keys must be Ed25519");
  const j = key.export({ format: "jwk" }) as { kty: string; crv: string; x: string };
  return { kty: "OKP", crv: "Ed25519", x: j.x };
}

/** RFC 7638 thumbprint: base64url(sha256('{"crv":"Ed25519","kty":"OKP","x":"…"}')), as in RFC 8037 A.3. */
export function jwkThumbprint(jwk: Pick<OkpJwk, "crv" | "kty" | "x">): string {
  const json = `{"crv":${JSON.stringify(jwk.crv)},"kty":${JSON.stringify(jwk.kty)},"x":${JSON.stringify(jwk.x)}}`;
  return createHash("sha256").update(json).digest("base64url");
}

/** The JWKS to serve at /.well-known/http-message-signatures-directory (kid = thumbprint). */
export function wbaDirectory(pems: string[]): { keys: OkpJwk[] } {
  return { keys: pems.map((p) => {
    const jwk = jwkFromPem(p);
    return { ...jwk, kid: jwkThumbprint(jwk) };
  }) };
}

/** True when the directory lists an Ed25519 key with this thumbprint (computed, never taken from `kid`). */
export function directoryHasKey(doc: unknown, keyid: string): boolean {
  const keys = (doc as { keys?: unknown })?.keys;
  if (!Array.isArray(keys)) return false;
  return keys.some((k) => {
    const j = k as Partial<OkpJwk>;
    return j?.kty === "OKP" && j.crv === "Ed25519" && typeof j.x === "string" && jwkThumbprint(j as OkpJwk) === keyid;
  });
}
