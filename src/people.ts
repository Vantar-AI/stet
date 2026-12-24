// Personal signing keys. Without `.stet/people.yml`, `stet sign --by person:<id>` is a claim:
// anyone with write access to the folder can type any name. With the file, a high-risk fact is
// valid only when its `signature` verifies with the key listed for `checked_by`.
// Review changes to people.yml like code: adding a person there is what gives them the right to sign.
import { command, failure, say, shellWord } from "./show";
import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import { policyProblem, writePin } from "./anchor";
import { stetDir } from "./config";
import { keyFingerprint, publicKeyAlg, samePublicKey, sha, signWith, verifyWith, type SigningKey } from "./keys";
import { refuseLinks, writeInside } from "./safefs";
import { scan } from "./scan";
import { today, type Certificate } from "./spec";

export interface Person {
  id: string; // person:<email or id>
  key: string; // Ed25519 SPKI PEM
}

export const peoplePath = (root: string) => join(stetDir(root), "people.yml");

/** Someone who left, or a key that was replaced (since 0.25): the key signs nothing new, and only the listed signatures still count. */
export interface Former extends Person {
  since: string; // YYYY-MM-DD, for people. It decides nothing: the holder of a key writes the dates in its signatures.
  why: "left" | "new_key";
  signatures: string[]; // signatureId() of each fact that was valid on that day
}
/** A key that was stolen (since 0.25): it never counts, also when someone lists it again. */
export interface Revoked {
  id: string;
  key_sha256: string;
  since: string;
}
export interface PeopleFile {
  people: Map<string, string>; // id → public key: who may sign now
  former: Former[];
  revoked: Revoked[];
}

const cache = new Map<string, { mtime: string; file: PeopleFile }>();

const DAY = /^\d{4}-\d{2}-\d{2}$/;
const HEX64 = /^[0-9a-f]{64}$/;

/** The people file, or null when the folder has none. Stet before 0.25 reads only `people`: for it, former signatures do not count. */
export function loadPeopleFile(root: string): PeopleFile | null {
  const p = peoplePath(root);
  if (!existsSync(p)) return null;
  const st = statSync(p);
  const mtime = `${st.mtimeMs}:${st.ctimeMs}:${st.size}:${st.ino}`;
  const hit = cache.get(p);
  if (hit && hit.mtime === mtime) return hit.file;
  const raw = (parseYaml(readFileSync(p, "utf8")) ?? {}) as { people?: unknown; former?: unknown; revoked?: unknown };
  const list = (name: "people" | "former" | "revoked"): Record<string, unknown>[] => {
    const v = raw[name] ?? [];
    if (!Array.isArray(v) || v.some((x) => !x || typeof x !== "object" || Array.isArray(x))) throw new Error(`${p}: ${name} must be a list of entries`);
    return v as Record<string, unknown>[];
  };
  const person = (x: Record<string, unknown>): Person => {
    if (typeof x.id !== "string" || typeof x.key !== "string") throw new Error(`${p}: each entry needs id and key`);
    if (!x.id.startsWith("person:")) throw new Error(`${p}: id must start with person: (${x.id})`);
    keyFingerprint(x.key); // throws on a bad key
    if (publicKeyAlg(x.key) !== "ed25519") throw new Error(`${p}: the key of ${x.id} must be Ed25519`);
    return { id: x.id.toLowerCase(), key: x.key };
  };
  const revoked = list("revoked").map((x): Revoked => {
    if (typeof x.id !== "string" || typeof x.key_sha256 !== "string" || !HEX64.test(x.key_sha256) || typeof x.since !== "string") throw new Error(`${p}: each entry of revoked needs id, key_sha256 and since`);
    return { id: x.id.toLowerCase(), key_sha256: x.key_sha256, since: x.since };
  });
  const dead = new Set(revoked.map((r) => r.key_sha256));
  const alive = (x: Person) => !dead.has(keyFingerprint(x.key));
  const people = new Map<string, string>();
  for (const x of list("people").map(person).filter(alive)) people.set(x.id, x.key);
  const former = list("former")
    .map((x): Former => {
      const who = person(x);
      if (typeof x.since !== "string" || !DAY.test(x.since) || (x.why !== "left" && x.why !== "new_key") || !Array.isArray(x.signatures) || x.signatures.some((h) => typeof h !== "string" || !HEX64.test(h)))
        throw new Error(`${p}: the entry of ${who.id} in former needs since, why and signatures`);
      return { ...who, since: x.since, why: x.why, signatures: x.signatures as string[] };
    })
    .filter(alive);
  const file = { people, former, revoked };
  cache.set(p, { mtime, file });
  return file;
}

/** Who may sign now: id → public key, or null when the folder has no people file. */
export const loadPeople = (root: string): Map<string, string> | null => loadPeopleFile(root)?.people ?? null;

/** Write the file as Stet keeps it, then pin it outside the folder: a person changed the signing policy. */
function savePeople(root: string, f: PeopleFile): string {
  const p = peoplePath(root);
  refuseLinks(root, p);
  const header = "# People who may sign high-risk facts (stet sign). Review every change to this file like code.\n";
  const people = [...f.people].map(([id, key]) => ({ id, key: key.trim() + "\n" })).sort((a, b) => a.id.localeCompare(b.id));
  const former = f.former.map((x) => ({ ...x, key: x.key.trim() + "\n" }));
  writeInside(root, p, header + stringifyYaml({ people, ...(former.length ? { former } : {}), ...(f.revoked.length ? { revoked: f.revoked } : {}) }, { lineWidth: 0 }));
  cache.delete(p);
  writePin(root);
  return p;
}

/** The file for a change. The new pin would cover every edit that is in the file now, so nothing may have changed since the last one. */
function openPeople(root: string): PeopleFile {
  const changed = policyProblem(root);
  if (changed) throw failure(changed);
  refuseLinks(root, peoplePath(root));
  const f = loadPeopleFile(root);
  return f ? { people: new Map(f.people), former: [...f.former], revoked: [...f.revoked] } : { people: new Map(), former: [], revoked: [] };
}

function goodKey(f: PeopleFile, id: string, publicPem: string): string {
  if (!id.startsWith("person:")) throw new Error("id must start with person:");
  const fingerprint = keyFingerprint(publicPem);
  if (publicKeyAlg(publicPem) !== "ed25519") throw new Error("a person's key must be Ed25519");
  if (f.revoked.some((r) => r.key_sha256 === fingerprint)) throw new Error("this key was revoked in this folder: make a new one with stet person keygen");
  return fingerprint;
}

export function addPerson(root: string, id: string, publicPem: string): { path: string; fingerprint: string } {
  const f = openPeople(root);
  const fingerprint = goodKey(f, id, publicPem);
  const old = f.people.get(id.toLowerCase());
  // Since 0.25: up to then the new key took the place of the old one, and every fact of this person failed at once.
  if (old && !samePublicKey(old, publicPem))
    throw failure(say`${id} is listed with another key. A new key for the same person: ${command(`stet person replace ${shellWord(id, "person")} --pub <public.pem>`)} (what they signed stays valid). The old key was stolen: ${command(`stet person revoke ${shellWord(id, "person")}`)} first`);
  f.people.set(id.toLowerCase(), publicPem);
  return { path: savePeople(root, f), fingerprint };
}

/** Names one signed fact. Both signatures: a former key must not sign another title for a fact that stays valid. */
export const signatureId = (c: Pick<Certificate, "signature" | "meta_signature">): string => sha(`${c.signature ?? ""}\n${c.meta_signature ?? ""}`);

/** The key that makes the signature of a high-risk fact count: the listed one, or a former one that has this signature in its list. */
export function signerKey(root: string, file: string, c: Certificate): string | undefined {
  const f = loadPeopleFile(root);
  const id = c.checked_by?.toLowerCase();
  if (!f || !id) return undefined;
  const now = f.people.get(id);
  const keys = [...(now ? [now] : []), ...f.former.filter((x) => x.id === id && x.signatures.includes(signatureId(c))).map((x) => x.key)];
  return keys.find((k) => verifyWith(k, signedPayload(file, c), c.signature));
}

export interface SignedFact {
  file: string;
  signed: string;
  expires: string;
}
/** The facts that count today because of the key of this person. */
function factsOf(root: string, id: string, key: string): (SignedFact & { signature: string })[] {
  return scan(root).flatMap((f) => {
    const c = f.cert;
    if (!c || c.risk !== "high" || c.status !== "checked" || c.checked_by?.toLowerCase() !== id || !c.expires || c.expires < today()) return [];
    const k = signerKey(root, f.path, c);
    return k && samePublicKey(k, key) ? [{ file: f.path, signed: c.checked_on ?? "", expires: c.expires, signature: signatureId(c) }] : [];
  });
}

export interface LeavePlan {
  id: string;
  key_sha256: string;
  why: Former["why"];
  keeps: SignedFact[];
  signers_left: string[];
  confirm: string; // names exactly this change: another list of facts or another people file has another one
}

function prepare(root: string, who: string, newPem?: string) {
  const f = openPeople(root);
  const id = who.toLowerCase();
  const key = f.people.get(id);
  if (!key) throw new Error(`${who} is not in .stet/people.yml: stet person list shows who is`);
  if (newPem !== undefined) {
    goodKey(f, id, newPem);
    if (samePublicKey(newPem, key)) throw new Error("--pub is the key that is listed already");
  }
  const facts = factsOf(root, id, key);
  const why = newPem === undefined ? "left" : "new_key";
  const left = [...f.people.keys()].filter((x) => x !== id || newPem !== undefined).sort();
  const text = JSON.stringify([id, why, newPem === undefined ? "" : keyFingerprint(newPem), sha(readFileSync(peoplePath(root), "utf8")), facts]);
  const plan: LeavePlan = { id, key_sha256: keyFingerprint(key), why, keeps: facts.map(({ signature: _s, ...x }) => x), signers_left: left, confirm: sha(text).slice(0, 16) };
  return { plan, f, key, signatures: facts.map((x) => x.signature) };
}

/** What `person leave` or `person replace` would do. Nothing is written. */
export const planLeave = (root: string, who: string, newPem?: string): LeavePlan => prepare(root, who, newPem).plan;

/** A person leaves, or gets a new key: the old key signs nothing new, and what it signed counts until it expires. */
export function leavePerson(root: string, who: string, confirm: string, newPem?: string): LeavePlan & { path: string } {
  const { plan, f, key, signatures } = prepare(root, who, newPem); // one reading for the question and for what is written
  if (confirm !== plan.confirm) throw new Error("something changed since you looked at this change, or --confirm is of another one: run the command without --confirm and look again. Nothing was written");
  f.people.delete(plan.id);
  if (newPem !== undefined) f.people.set(plan.id, newPem);
  if (signatures.length) f.former.push({ id: plan.id, key, since: today(), why: plan.why, signatures });
  return { ...plan, path: savePeople(root, f) };
}

/** The key was stolen: every key of this person stops at once, also for what it signed before. */
export function revokePerson(root: string, who: string): { path: string; id: string; keys: string[]; stops: SignedFact[] } {
  const f = openPeople(root);
  const id = who.toLowerCase();
  const keys = [...new Map([f.people.get(id), ...f.former.filter((x) => x.id === id).map((x) => x.key)].filter((k) => k !== undefined).map((k) => [keyFingerprint(k), k])).entries()];
  if (!keys.length) throw new Error(`${who} has no key in .stet/people.yml: stet person list shows who has`);
  const stops = keys.flatMap(([, k]) => factsOf(root, id, k)).map(({ signature: _s, ...x }) => x);
  f.people.delete(id);
  f.former = f.former.filter((x) => x.id !== id);
  f.revoked.push(...keys.map(([key_sha256]) => ({ id, key_sha256, since: today() })));
  return { path: savePeople(root, f), id, keys: keys.map(([k]) => k), stops };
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

export function personSignature(priv: SigningKey, file: string, c: Parameters<typeof signedPayload>[1]): string {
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
 * signature by that person's listed key, or one that was kept when the person left. Returns true when the signature is missing or wrong.
 */
export function badSigner(root: string, file: string, c: Certificate | undefined): boolean {
  if (!c || c.risk !== "high" || !c.checked_by?.startsWith("person:") || c.status !== "checked") return false;
  return loadPeopleFile(root) !== null && signerKey(root, file, c) === undefined;
}
