// Personal signing keys. Without `.stet/people.yml`, `stet sign --by person:<id>` is a claim:
// anyone with write access to the folder can type any name. With the file, a high-risk fact is
// valid only when its `signature` verifies with the key listed for `checked_by`.
// Review changes to people.yml like code: adding a person there is what gives them the right to sign.
import { command, failure, say, shellWord } from "./show";
import { accessSync, constants, existsSync, mkdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { join } from "node:path";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import { policyHashOf, policyProblem, stateDir, writePin } from "./anchor";
import { loadConfig, stetDir } from "./config";
import { keyFingerprint, publicKeyAlg, publicPem, samePublicKey, sha, signWith, verifyWith, type SigningKey } from "./keys";
import { makeDir, refuseLinks, writeInside } from "./safefs";
import { scan } from "./scan";
import { today, type Certificate } from "./spec";
import { releaseLock, takeLock } from "./witness";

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
  notes: Map<string, Record<string, unknown>>; // other fields of a person, as people wrote them
  other: Record<string, unknown>; // other parts of the file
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
  const file = parsePeople(p, readFileSync(p, "utf8"));
  cache.set(p, { mtime, file });
  return file;
}

function parsePeople(p: string, text: string): PeopleFile {
  const { people: _p, former: _f, revoked: _r, ...other } = (parseYaml(text) ?? {}) as Record<string, unknown>;
  const list = (v: unknown, name: string): Record<string, unknown>[] => {
    if (!Array.isArray(v ?? []) || ((v ?? []) as unknown[]).some((x) => !x || typeof x !== "object" || Array.isArray(x))) throw new Error(`${p}: ${name} must be a list of entries`);
    return (v ?? []) as Record<string, unknown>[];
  };
  const person = (x: Record<string, unknown>): Person => {
    if (typeof x.id !== "string" || typeof x.key !== "string") throw new Error(`${p}: each entry needs id and key`);
    if (!x.id.startsWith("person:")) throw new Error(`${p}: id must start with person: (${x.id})`);
    // Up to 0.24 stet person add wrote it like this when the wrong file was given.
    if (/PRIVATE KEY/.test(x.key)) throw new Error(`${p} has the private key of ${x.id} in it, so anyone who can read this file can sign. A person takes the entry out, runs stet pin, and lists a new key`);
    keyFingerprint(x.key); // throws on a bad key
    if (publicKeyAlg(x.key) !== "ed25519") throw new Error(`${p}: the key of ${x.id} must be Ed25519`);
    return { id: x.id.toLowerCase(), key: x.key };
  };
  const revoked = list(_r, "revoked").map((x): Revoked => {
    if (typeof x.id !== "string" || typeof x.key_sha256 !== "string" || !HEX64.test(x.key_sha256) || typeof x.since !== "string") throw new Error(`${p}: each entry of revoked needs id, key_sha256 and since`);
    return { id: x.id.toLowerCase(), key_sha256: x.key_sha256, since: x.since };
  });
  const dead = new Set(revoked.map((r) => r.key_sha256));
  const alive = (x: Person) => !dead.has(keyFingerprint(x.key));
  const people = new Map<string, string>();
  const notes = new Map<string, Record<string, unknown>>();
  for (const x of list(_p, "people")) {
    const who = person(x);
    if (!alive(who)) continue;
    people.set(who.id, who.key);
    const { id: _id, key: _key, ...note } = x;
    notes.set(who.id, note);
  }
  const former = list(_f, "former")
    .map((x): Former => {
      const who = person(x);
      if (typeof x.since !== "string" || !DAY.test(x.since) || (x.why !== "left" && x.why !== "new_key") || !Array.isArray(x.signatures) || x.signatures.some((h) => typeof h !== "string" || !HEX64.test(h)))
        throw new Error(`${p}: the entry of ${who.id} in former needs since, why and signatures`);
      return { ...who, since: x.since, why: x.why, signatures: x.signatures as string[] };
    })
    .filter(alive);
  return { people, former, revoked, notes, other };
}

/** Who may sign now: id → public key, or null when the folder has no people file. */
export const loadPeople = (root: string): Map<string, string> | null => loadPeopleFile(root)?.people ?? null;

/** The people file as a person reviewed it, with the policy that it belongs to. */
interface Opened {
  file: PeopleFile;
  text: string;
  policy: string;
}

/** The file for a change. The new pin covers the whole policy, so nothing may have changed since the last one. */
function openPeople(root: string): Opened {
  const p = peoplePath(root);
  refuseLinks(root, p);
  // One reading: this text is checked against the pin, changed, and compared with the disk again before it is replaced.
  const text = existsSync(p) ? readFileSync(p, "utf8") : "";
  const policy = policyHashOf(text, loadConfig(root));
  const changed = policyProblem(root, policy);
  if (changed) throw failure(changed);
  return { file: parsePeople(p, text), text, policy };
}

/** One change at a time: two at once would each write their own list, and a revoked key would come back. */
function changePeople<T>(root: string, change: (o: Opened) => T): T {
  const dir = join(stateDir(), "people-locks");
  // Both places before anything is written: else the file would change and its pin would not.
  for (const d of [dir, join(stateDir(), "pins")])
    try {
      mkdirSync(d, { recursive: true, mode: d === dir ? 0o700 : undefined });
      accessSync(d, constants.W_OK | constants.X_OK);
    } catch (e) {
      throw new Error(`Stet cannot write in the state folder ${stateDir()} (${(e as NodeJS.ErrnoException).code ?? "error"}), where it keeps the pin of this folder: nothing was changed. Run it as the user who owns that folder`);
    }
  const lock = join(dir, `${sha(realpathSync.native(root)).slice(0, 32)}.lock`);
  const busy = "another stet is changing the people of this folder now: nothing was written. Try again in a moment";
  const mine = takeLock(lock, busy);
  try {
    // A second one in the folder, for a stet with another state folder. Whoever can write here can remove it, so it is not the only one.
    const near = join(stetDir(root), "people.lock");
    makeDir(root, stetDir(root));
    refuseLinks(root, near);
    const mineNear = takeLock(near, `${busy}. If that lasts, look who made ${near} or ${near}.break`);
    try {
      return change(openPeople(root));
    } finally {
      releaseLock(near, mineNear);
    }
  } finally {
    releaseLock(lock, mine);
  }
}

/** Write the file as Stet keeps it, and pin exactly this text with the config that was checked: never what stands on the disk by then. */
function savePeople(root: string, o: Opened): string {
  const p = peoplePath(root);
  refuseLinks(root, p);
  const f = o.file;
  const header = "# People who may sign high-risk facts (stet sign). Review every change to this file like code.\n";
  const pem = (key: string) => key.trim() + "\n";
  const people = [...f.people].map(([id, key]) => ({ id, key: pem(key), ...f.notes.get(id) })).sort((a, b) => a.id.localeCompare(b.id));
  const former = f.former.map((x) => ({ ...x, key: pem(x.key) }));
  const text = header + stringifyYaml({ ...f.other, people, ...(former.length ? { former } : {}), ...(f.revoked.length ? { revoked: f.revoked } : {}) }, { lineWidth: 0 });
  const cfg = loadConfig(root);
  if (policyHashOf(existsSync(p) ? readFileSync(p, "utf8") : "", cfg) !== o.policy) throw new Error("the signing policy (.stet/people.yml or .stet/config.yml) changed while this command ran: nothing was written. Look at the change, then run it again");
  writeInside(root, p, text);
  cache.delete(p);
  writePin(root, policyHashOf(text, cfg));
  // A program that is not Stet knows no lock.
  if (!existsSync(p) || readFileSync(p, "utf8") !== text) throw new Error("another program wrote .stet/people.yml at the same moment, so this change is not in the file. Stet serves nothing until a person has looked at the file and run stet pin. Then run this command again");
  return p;
}

/** The key of a person as Stet lists it. One key stands for one person: else it goes on under the other name when one leaves. */
function goodKey(f: PeopleFile, who: string, given: string): { pem: string; fingerprint: string } {
  if (!who.startsWith("person:")) throw new Error("id must start with person:");
  const pem = publicPem(given);
  const fingerprint = keyFingerprint(pem);
  if (publicKeyAlg(pem) !== "ed25519") throw new Error("a person's key must be Ed25519");
  if (f.revoked.some((r) => r.key_sha256 === fingerprint)) throw new Error("this key was revoked in this folder: make a new one with stet person keygen");
  const other = [...[...f.people].map(([id, key]) => ({ id, key })), ...f.former].find((x) => x.id !== who.toLowerCase() && samePublicKey(x.key, pem));
  if (other) throw new Error(`this is the key of ${other.id}: each person has a key of their own (stet person keygen)`);
  return { pem, fingerprint };
}

export function addPerson(root: string, id: string, given: string): { path: string; fingerprint: string } {
  return changePeople(root, (o) => {
    const { pem, fingerprint } = goodKey(o.file, id, given);
    const old = o.file.people.get(id.toLowerCase());
    // Since 0.25: up to then the new key took the place of the old one, and every fact of this person failed at once.
    if (old && !samePublicKey(old, pem))
      throw failure(say`${id} is listed with another key. A new key for the same person: ${command(`stet person replace ${shellWord(id, "person")} --pub <public.pem>`)} (the facts that they signed stay valid). The old key was stolen: ${command(`stet person revoke ${shellWord(id, "person")}`)} first`);
    o.file.people.set(id.toLowerCase(), pem);
    return { path: savePeople(root, o), fingerprint };
  });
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
/** The facts that count today because of a key of this person: the listed one, or a former one. */
function factsOf(root: string, id: string): (SignedFact & { signature: string; key: string })[] {
  return scan(root).flatMap((f) => {
    const c = f.cert;
    if (!c || c.risk !== "high" || c.status !== "checked" || c.checked_by?.toLowerCase() !== id || !c.expires || c.expires < today()) return [];
    const key = signerKey(root, f.path, c);
    return key ? [{ file: f.path, signed: c.checked_on ?? "", expires: c.expires, signature: signatureId(c), key: keyFingerprint(key) }] : [];
  });
}
const listed = (facts: ReturnType<typeof factsOf>): SignedFact[] => facts.map(({ file, signed, expires }) => ({ file, signed, expires }));

export interface LeavePlan {
  id: string;
  key_sha256: string;
  why: Former["why"];
  keeps: SignedFact[];
  signers_left: string[];
  confirm: string; // names exactly this change: another list of facts or another people file has another one
}

function prepare(root: string, o: Opened, who: string, given?: string) {
  const f = o.file;
  const id = who.toLowerCase();
  const key = f.people.get(id);
  if (!key) throw new Error(`${who} is not in .stet/people.yml: stet person list shows who is`);
  const next = given === undefined ? undefined : goodKey(f, id, given).pem;
  if (next !== undefined && samePublicKey(next, key)) throw new Error("--pub is the key that is listed already");
  const facts = factsOf(root, id);
  const why: Former["why"] = next === undefined ? "left" : "new_key";
  const left = [...f.people.keys()].filter((x) => x !== id || next !== undefined).sort();
  const text = JSON.stringify([id, why, next === undefined ? "" : keyFingerprint(next), sha(o.text), facts]);
  const plan: LeavePlan = { id, key_sha256: keyFingerprint(key), why, keeps: listed(facts), signers_left: left, confirm: sha(text).slice(0, 16) };
  return { plan, key, next, signatures: facts.filter((x) => x.key === plan.key_sha256).map((x) => x.signature) };
}

/** What `person leave` or `person replace` would do. Nothing is written. */
export const planLeave = (root: string, who: string, newPem?: string): LeavePlan => prepare(root, openPeople(root), who, newPem).plan;

/** A person leaves, or gets a new key: the old key signs nothing new, and what it signed counts until it expires. */
export function leavePerson(root: string, who: string, confirm: string, newPem?: string): LeavePlan & { path: string } {
  return changePeople(root, (o) => {
    const { plan, key, next, signatures } = prepare(root, o, who, newPem);
    if (confirm !== plan.confirm) throw new Error("something changed since you looked at this change, or --confirm is of another one: run the command without --confirm and look again. Nothing was written");
    if (next === undefined) o.file.people.delete(plan.id);
    else o.file.people.set(plan.id, next);
    // Also without a signature: so the key can still be revoked later, and nobody lists it for another person.
    o.file.former.push({ id: plan.id, key, since: today(), why: plan.why, signatures });
    return { ...plan, path: savePeople(root, o) };
  });
}

/** The key was stolen: every key of this person stops at once, also for what it signed before. */
export function revokePerson(root: string, who: string): { path: string; id: string; keys: string[]; stops: SignedFact[] } {
  return changePeople(root, (o) => {
    const f = o.file;
    const id = who.toLowerCase();
    const now = f.people.get(id);
    const keys = [...new Set([...(now ? [now] : []), ...f.former.filter((x) => x.id === id).map((x) => x.key)].map(keyFingerprint))];
    if (!keys.length) throw new Error(`${who} has no key in .stet/people.yml: stet person list shows who has`);
    const stops = listed(factsOf(root, id));
    f.people.delete(id);
    f.former = f.former.filter((x) => x.id !== id);
    f.revoked.push(...keys.map((key_sha256) => ({ id, key_sha256, since: today() })));
    return { path: savePeople(root, o), id, keys, stops };
  });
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
