// Personal signing keys. Without `.stet/people.yml`, `stet sign --by person:<id>` is a claim:
// anyone with write access to the folder can type any name. With the file, a high-risk fact is
// valid only when its `signature` verifies with the key listed for `checked_by`.
// Review changes to people.yml like code: adding a person there is what gives them the right to sign.
import { command, failure, say, shellWord } from "./show";
import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import type { KeyObject } from "node:crypto";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import { policyProblem, writePin } from "./anchor";
import { stetDir } from "./config";
import { keyFingerprint, publicKeyAlg, samePublicKey, signWith, verifyWith } from "./keys";
import { refuseLinks, writeInside } from "./safefs";
import type { Certificate } from "./spec";

export interface Person {
  id: string; // person:<email or id>
  key: string; // Ed25519 SPKI PEM
}

export const peoplePath = (root: string) => join(stetDir(root), "people.yml");

const cache = new Map<string, { mtime: string; people: Map<string, string> }>();

/** The people file as id → public key, or null when the folder has no people file. */
export function loadPeople(root: string): Map<string, string> | null {
  const p = peoplePath(root);
  if (!existsSync(p)) return null;
  const st = statSync(p);
  const mtime = `${st.mtimeMs}:${st.ctimeMs}:${st.size}:${st.ino}`;
  const hit = cache.get(p);
  if (hit && hit.mtime === mtime) return hit.people;
  const raw = (parseYaml(readFileSync(p, "utf8")) ?? {}) as { people?: { id?: unknown; key?: unknown }[] };
  const people = new Map<string, string>();
  for (const x of raw.people ?? []) {
    if (typeof x?.id !== "string" || typeof x?.key !== "string") throw new Error(`${p}: each entry needs id and key`);
    if (!x.id.startsWith("person:")) throw new Error(`${p}: id must start with person: (${x.id})`);
    keyFingerprint(x.key); // throws on a bad key
    if (publicKeyAlg(x.key) !== "ed25519") throw new Error(`${p}: the key of ${x.id} must be Ed25519`);
    people.set(x.id.toLowerCase(), x.key);
  }
  cache.set(p, { mtime, people });
  return people;
}

export function addPerson(root: string, id: string, publicPem: string): { path: string; fingerprint: string } {
  if (!id.startsWith("person:")) throw new Error("id must start with person:");
  const fingerprint = keyFingerprint(publicPem);
  if (publicKeyAlg(publicPem) !== "ed25519") throw new Error("a person's key must be Ed25519");
  const p = peoplePath(root);
  // The new pin would cover every edit that is in the file now, not only this person.
  const changed = policyProblem(root);
  if (changed) throw failure(changed);
  refuseLinks(root, p);
  const raw = existsSync(p) ? ((parseYaml(readFileSync(p, "utf8")) ?? {}) as { people?: Person[] }) : {};
  const list = (raw.people ?? []).filter((x) => x.id.toLowerCase() !== id.toLowerCase());
  list.push({ id, key: publicPem.trim() + "\n" });
  list.sort((a, b) => a.id.localeCompare(b.id));
  const header = "# People who may sign high-risk facts (stet sign). Review every change to this file like code.\n";
  writeInside(root, p, header + stringifyYaml({ people: list }, { lineWidth: 0 }));
  cache.delete(p);
  writePin(root); // a person changed the signing policy: pin it outside the folder
  return { path: p, fingerprint };
}

/** What a person's signature covers: the fact file, its text hash, and the certificate fields that make it valid. */
export function signedPayload(file: string, c: Pick<Certificate, "checked_by" | "checked_on" | "expires" | "risk" | "source" | "content_sha256" | "subject" | "value">) {
  return {
    v: 1,
    type: "stet-sign",
    file,
    by: c.checked_by,
    on: c.checked_on,
    expires: c.expires,
    risk: c.risk,
    source: c.source,
    content_sha256: c.content_sha256,
    subject: c.subject,
    value: c.value,
  };
}

export function personSignature(priv: KeyObject, file: string, c: Parameters<typeof signedPayload>[1]): string {
  return signWith(priv, signedPayload(file, c));
}

/** The key listed for `id`, checked against the private key the person holds. Throws when they do not match. */
export function requireOwnKey(people: Map<string, string>, id: string, publicOfPriv: string): void {
  const listed = people.get(id.toLowerCase());
  if (!listed) throw failure(say`${id} is not in .stet/people.yml: add the person first (${command(`stet person add ${shellWord(id, "person")} --pub <public.pem>`)})`);
  if (!samePublicKey(listed, publicOfPriv)) throw new Error(`--key is not the key listed for ${id} in .stet/people.yml`);
}

/**
 * Only when the folder has a people file: a high-risk fact checked by a person must carry a
 * signature by that person's listed key. Returns true when the signature is missing or wrong.
 */
export function badSigner(root: string, file: string, c: Certificate | undefined): boolean {
  if (!c || c.risk !== "high" || !c.checked_by?.startsWith("person:") || c.status !== "checked") return false;
  const people = loadPeople(root);
  if (!people) return false;
  const key = people.get(c.checked_by.toLowerCase());
  if (!key) return true;
  return !verifyWith(key, signedPayload(file, c), c.signature);
}
