// Load a private key for a command that a person runs. Apart from keys.ts, because the web verifier has keys.ts in it and
// must not carry the code for passwords, files and the terminal. SECURITY CODE (rope 1).
import type { KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { isLocked, keyFingerprint, privateKeyFromPem } from "./keys";
import { askAndUnlock, lockedPublicKey } from "./secretkey";
import { readStdin } from "./stdin";

/**
 * Load a private key from a file path, or from stdin when the path is "-".
 * stdin lets a key go from a password manager to Stet without touching disk:
 *   op read "op://Vault/item/private.pem" | stet issuer issue ... --key -
 * Since 0.25 a key can have a password: the person types it on the terminal.
 */
export function loadPrivateKey(pathOrDash: string, opts: { allowP256?: boolean } = {}): KeyObject {
  const text = pathOrDash === "-" ? readStdin().toString("utf8") : readFileSync(pathOrDash, "utf8");
  return privateKeyFromPem(isLocked(text) ? askAndUnlock(text, `${keyFingerprint(lockedPublicKey(text)).slice(0, 16)}…`) : text, opts);
}
