// Keyed hashes for data that should not leave the folder in clear text: search text in receipts,
// and people's ids in published facts. The key is derived from the folder's private key, so only
// the folder owner can recompute a hash (to prove or find a query); nobody else can guess it.
import { createHmac } from "node:crypto";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { stetDir } from "./config";
import { sha } from "./keys";
import { folderPrivateKey } from "./receipts";

const cache = new Map<string, Buffer>();

function secret(root: string, label: string): Buffer {
  const k = `${root}\0${label}`;
  const hit = cache.get(k);
  if (hit) return hit;
  const der = folderPrivateKey(root).export({ type: "pkcs8", format: "der" });
  const s = Buffer.from(sha(Buffer.concat([Buffer.from(`stet-hmac-v1:${label}:`), der])), "hex");
  cache.set(k, s);
  return s;
}

export const hasFolderKey = (root: string) => existsSync(join(stetDir(root), "keys", "private.pem"));

/** `hmac-sha256:<hex>` of a search text. Same text, same folder key → same value. */
export function queryHmac(root: string, text: string): string {
  return `hmac-sha256:${createHmac("sha256", secret(root, "query")).update(text.normalize("NFC")).digest("hex")}`;
}

/** A stable pseudonym for a person id: `person:anon-<16 hex>`. Agents keep their id. */
export function pseudonym(root: string, id: string): string {
  if (!id.startsWith("person:")) return id;
  return `person:anon-${createHmac("sha256", secret(root, "person")).update(id.toLowerCase()).digest("hex").slice(0, 16)}`;
}
