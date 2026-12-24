// The public keys of a Stet folder.
import { existsSync } from "node:fs";
import { join } from "node:path";
import { stetDir } from "./config";
import { readKey } from "./safefs";

/** The public key that signs the receipts of this folder. */
export function publicKeyPemOfFolder(root: string): string {
  return readKey(join(stetDir(root), "keys", "public.pem"));
}
/** The gateway's public key in this folder, when stet gateway writes here. */
export function gatewayPemOfFolder(root: string): string | undefined {
  const f = join(stetDir(root), "keys", "gateway.pub.pem");
  return existsSync(f) ? readKey(f) : undefined;
}
