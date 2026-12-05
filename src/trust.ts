// Which Stet root keys this build of Stet trusts.
// SECURITY CODE (rope 1). Only certificates that chain to a pinned root are "Stet Certified".
import { existsSync, readFileSync } from "node:fs";
import { keyFingerprint } from "./keys";
import { testMode } from "./spec";

/**
 * Pinned Stet root public keys (Ed25519, SPKI PEM), owned by Vantar Group LLC.
 * stet-root-2026, created 2026-12-05. sha256 of SPKI DER:
 * 21bf1a96d5f80b24dd8f026c29887969024863c3bf95d62aff8215885db6ca9f
 */
export const PINNED_ROOTS: readonly string[] = [
  `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA4TDYC7/ucQnHCO+UMwQD3d3fzKYY6TWyaHDSrHt2xUM=
-----END PUBLIC KEY-----
`,
];

/** The public Stet registry. Used when no --registry or STET_REGISTRY is given. */
export const DEFAULT_REGISTRY = "https://stet.vantar.xyz";

export interface TrustRoots {
  roots: string[];
  /** "pinned" = built in; "override" = from STET_TRUST_ROOTS (tests and demos only). */
  source: "pinned" | "override";
}

/**
 * The trust roots to use. STET_TRUST_ROOTS replaces the pinned roots: a comma-separated list of
 * PEM file paths. It exists for tests and demos with a test root; every result made with it says so.
 */
export function trustRoots(env: string | undefined = process.env.STET_TRUST_ROOTS): TrustRoots {
  if (!env?.trim()) return { roots: [...PINNED_ROOTS], source: "pinned" };
  // A replaced root decides every agent check. Never accept it silently in production.
  if (!testMode()) throw new Error("STET_TRUST_ROOTS is for tests and demos only: also set STET_TEST=1");
  const roots = env
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => {
      if (!existsSync(p)) throw new Error(`STET_TRUST_ROOTS: no such file: ${p}`);
      const pem = readFileSync(p, "utf8");
      keyFingerprint(pem); // throws on a bad key
      return pem;
    });
  return { roots, source: "override" };
}
