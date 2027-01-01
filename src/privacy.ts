// Keyed hashes for data that should not leave the folder in clear text: search text in receipts,
// and people's ids in published facts. The key is derived from the folder's private key, so only
// the folder owner can recompute a hash (to prove or find a query); nobody else can guess it.
import { createHmac, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { ignoreKeys, stetDir } from "./config";
import { sha } from "./keys";
import { folderPrivateKey } from "./receipts";
import { isSigner } from "./keys";
import { hardwarePath } from "./hwkeys";
import { readKey, writeOnce } from "./safefs";

const cache = new Map<string, Buffer>();

function secret(root: string, label: string): Buffer {
  const k = `${root}\0${label}`;
  const hit = cache.get(k);
  if (hit) return hit;
  const key = folderPrivateKey(root);
  // A hardware key cannot be exported (since 0.13): such a folder keeps a random secret in .stet/keys/hmac.key.
  const der = isSigner(key) ? hmacFile(root) : key.export({ type: "pkcs8", format: "der" });
  const s = Buffer.from(sha(Buffer.concat([Buffer.from(`stet-hmac-v1:${label}:`), der])), "hex");
  cache.set(k, s);
  return s;
}

function hmacFile(root: string, name = "hmac.key"): Buffer {
  const f = join(stetDir(root), "keys", name);
  if (!existsSync(f)) {
    try {
      ignoreKeys(root); // a folder from before 0.28 does not have the line for this file
      writeOnce(root, f, randomBytes(32).toString("base64") + "\n");
    } catch (e) {
      if (!["EEXIST", "ENOENT"].includes((e as NodeJS.ErrnoException).code ?? "")) throw e; // another process makes it just now; a folder that is gone fails below
    }
  }
  let text: string | undefined;
  for (let i = 0; text === undefined; i++) {
    try {
      text = readKey(f);
    } catch (e) {
      if (i === 40 || (e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5); // many processes start at once, and one links the file just now
    }
  }
  const b = Buffer.from(text.trim(), "base64");
  if (b.length !== 32) throw new Error(`${f} must hold 32 random bytes, base64`);
  return b;
}

export const hasFolderKey = (root: string) => existsSync(join(stetDir(root), "keys", "private.pem")) || existsSync(hardwarePath(join(stetDir(root), "keys")));

/** `hmac-sha256:<hex>` of a search text. Same text, same folder key → same value. */
export function queryHmac(root: string, text: string): string {
  return `hmac-sha256:${createHmac("sha256", secret(root, "query")).update(text.normalize("NFC")).digest("hex")}`;
}

/** Did this folder make keyed values already (sumKey makes the secret when it is missing)? */
export const hasSumKey = (root: string): boolean => existsSync(join(stetDir(root), "keys", "sum.key"));

/** A value without what people write in different ways: spaces, signs, letter case. */
export function plainValue(value: string): string {
  // Letters that nobody sees (U+3164 and others) do not make another value.
  const text = value.normalize("NFKC").replace(/\p{Default_Ignorable_Code_Point}/gu, "").toLowerCase();
  return text.replace(/[^\p{L}\p{N}]/gu, "") || text;
}

/**
 * Since 0.28, receipts `sum_keys`: which calls have the same value of an argument (approval_sum_by), without the value.
 * once_by has several values under one name: a call is the same when all of them are. Spaces, signs and letter case do not make another value: "DE12 3456" is "de123456". The secret is a file of its own, so
 * a gateway key and the folder key of one folder give the same result.
 */
export function sumKey(root: string, name: string, ...values: string[]): string {
  const plain = values.map(plainValue);
  return `hmac-sha256:${createHmac("sha256", hmacFile(root, "sum.key")).update(JSON.stringify([name, ...plain])).digest("hex")}`;
}

/** Since 0.32, first_time_by: the same with the values as they are. There "equal" lets a payment through, so the caller makes the form, and it is strict. */
export function sumKeyExact(root: string, name: string, ...values: string[]): string {
  return `hmac-sha256:${createHmac("sha256", hmacFile(root, "sum.key")).update(JSON.stringify([name, ...values])).digest("hex")}`;
}

/** A stable pseudonym for a person id: `person:anon-<16 hex>`. Agents keep their id. */
export function pseudonym(root: string, id: string): string {
  if (!id.startsWith("person:")) return id;
  return `person:anon-${createHmac("sha256", secret(root, "person")).update(id.toLowerCase()).digest("hex").slice(0, 16)}`;
}
