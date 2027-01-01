// Payee lists (since 0.32, RECEIPTS.md, "Payee lists"): who may be paid, in a file of its own that a person signs. A
// mandate names the list (arg_rules, payee_list), so a new supplier needs no new mandate and no new certificate.
// .stet/lists/<name>.json         the list, and <name>.json.sig.json the signature of a person from .stet/people.yml
// .stet/lists/<name>.blocks.json  blocks without a signature: they work at once, and they can only stop a payment
// SECURITY CODE: a list that is missing, not signed, over, older than one seen before or not readable allows nobody.
import { constants, fstatSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { listStateDir, policyProblem, hasKeptList, readKeptBlocks, readKeptList, readListSeen, writeKeptBlocks, writeKeptList, writeListSeen, type KeptBlock } from "./anchor";
import { stetDir } from "./config";
import { withStateLock } from "./issuer";
import { keyFingerprint, publicPemOf, sealWith, sha, verifySealed, type SigningKey } from "./keys";
import { loadPeople, requireOwnKey } from "./people";
import { plainValue } from "./privacy";
import { makeDir, refuseLinks, withFile, writeInside } from "./safefs";
import { failure, said } from "./show";
import { today } from "./spec";
import { isRealDate } from "./mandate";
import { parseSigned } from "./strict-json";

export interface PayeeEntry {
  value: string;
  state: "allow" | "block";
  until?: string; // the last day it counts, YYYY-MM-DD
  note?: string; // for people. Never in an answer to an agent
}
export interface PayeeList {
  v: 1;
  type: "stet-payee-list";
  name: string;
  seq: number; // one more with each signature: an older list does not come back
  expires: string;
  entries: PayeeEntry[];
}
interface PayeeListSig {
  v: 1;
  type: "stet-payee-list-sig";
  list_sha256: string;
  signed_by: string;
  signed_at: string;
  key_sha256: string;
  sig: string;
}
export interface PayeeBlock {
  value: string;
  at: string; // ISO time in UTC
  note?: string;
}

/** What the rules know about one list: its entries ready to compare, or why it allows nobody. */
export type LoadedList = { sha256: string; allow: ReadonlySet<string>; block: ReadonlySet<string> } | { problem: string; block?: ReadonlySet<string> };
export type Payees = ReadonlyMap<string, LoadedList>;

export const LIST_NAME = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const MAX_FILE = 4 << 20;
const MAX_ENTRIES = 10_000;
const MAX_VALUE = 1024;
const MAX_NOTE = 500;
/** A list that nobody signed can hold any number. One over this is not counted on: else no number would be left for the next list. */
const MAX_FREE_SEQ = 1e12;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;

export const listsDir = (root: string) => join(stetDir(root), "lists");
export const listPath = (root: string, name: string) => join(listsDir(root), `${name}.json`);
export const listSigPath = (root: string, name: string) => `${listPath(root, name)}.sig.json`;
export const blocksPath = (root: string, name: string) => join(listsDir(root), `${name}.blocks.json`);

/** An account number as people write it: two letters, two digits, then letters and digits in groups, and the check digits are right: another id can have the same form. */
const IBAN = /^[a-z]{2}\d{2}[a-z0-9]{11,30}$/i;
function isIban(v: string): boolean {
  if (!IBAN.test(v)) return false;
  let rest = 0;
  for (const c of v.slice(4) + v.slice(0, 4)) {
    const n = parseInt(c, 36);
    rest = (rest * (n > 9 ? 100 : 10) + n) % 97;
  }
  return rest === 1;
}
/**
 * The form for an allow: strict, because a wrong match pays somebody. Only spaces make no difference, and the letter
 * case of an IBAN. jane.doe@x.com and janedoe@x.com are two payees, and so are two wallets that differ in one capital.
 */
export function allowKey(value: string): string {
  const v = value.normalize("NFC").replace(/ /g, "");
  return isIban(v) ? v.toUpperCase() : v;
}
/** The form for a block: broad, because a wrong match only stops a payment. The same as for approval_sum_by (privacy.ts). */
export const blockKey = (value: string): string => plainValue(value);

const day = (v: unknown): v is string => typeof v === "string" && isRealDate(v);
const obj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
function only(x: Record<string, unknown>, keys: string[], at: string): void {
  const odd = Object.keys(x).find((k) => !keys.includes(k));
  if (odd !== undefined) throw new Error(`${at}: unknown field ${JSON.stringify(odd.slice(0, 80))}`);
}
function value(v: unknown, at: string): string {
  if (typeof v !== "string" || !v.trim() || v.length > MAX_VALUE) throw new Error(`${at}.value must be a text of 1 to ${MAX_VALUE} characters`);
  // A person signs what the screen shows: no character that is not seen.
  if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u.test(v)) throw new Error(`${at}.value has a control character or one that nobody sees`);
  return v;
}
function note(v: unknown, at: string): { note?: string } {
  if (v === undefined) return {};
  if (typeof v !== "string" || !v || v.length > MAX_NOTE || /[\p{Cc}\p{Zl}\p{Zp}]/u.test(v)) throw new Error(`${at}.note must be one line of 1 to ${MAX_NOTE} characters`);
  return { note: v };
}

/** The strict reader: a key twice, an unknown field or a value of the wrong type throws. */
export function parsePayeeList(text: string, name: string): PayeeList {
  const x = parseSigned(text);
  if (!obj(x)) throw new Error("must be a JSON object");
  only(x, ["v", "type", "name", "seq", "expires", "entries"], "the list");
  if (x.v !== 1 || x.type !== "stet-payee-list") throw new Error('needs "v": 1 and "type": "stet-payee-list"');
  if (x.name !== name) throw new Error(`name must be ${JSON.stringify(name)}, as the file`);
  if (!Number.isSafeInteger(x.seq) || (x.seq as number) < 1) throw new Error("seq must be a whole number of at least 1");
  if (!day(x.expires)) throw new Error("expires must be a day, YYYY-MM-DD");
  if (!Array.isArray(x.entries) || x.entries.length > MAX_ENTRIES) throw new Error(`entries must be a list of at most ${MAX_ENTRIES}`);
  const entries = x.entries.map((e: unknown, i): PayeeEntry => {
    const at = `entries[${i}]`;
    if (!obj(e)) throw new Error(`${at} must be an object`);
    only(e, ["value", "state", "until", "note"], at);
    if (e.state !== "allow" && e.state !== "block") throw new Error(`${at}.state must be allow or block`);
    if (e.until !== undefined && !day(e.until)) throw new Error(`${at}.until must be a day, YYYY-MM-DD`);
    return { value: value(e.value, at), state: e.state, ...(e.until !== undefined ? { until: e.until as string } : {}), ...note(e.note, at) };
  });
  return { v: 1, type: "stet-payee-list", name, seq: x.seq as number, expires: x.expires as string, entries };
}

function parseBlocks(text: string, name: string): PayeeBlock[] {
  const x = parseSigned(text);
  if (!obj(x)) throw new Error("must be a JSON object");
  only(x, ["v", "type", "name", "blocks"], "the file");
  if (x.v !== 1 || x.type !== "stet-payee-blocks" || x.name !== name || !Array.isArray(x.blocks) || x.blocks.length > MAX_ENTRIES) throw new Error("has the wrong shape");
  return x.blocks.map((b: unknown, i): PayeeBlock => {
    const at = `blocks[${i}]`;
    if (!obj(b)) throw new Error(`${at} must be an object`);
    only(b, ["value", "at", "note"], at);
    if (typeof b.at !== "string" || !ISO.test(b.at)) throw new Error(`${at}.at must be an ISO time in UTC`);
    return { value: value(b.value, at), at: b.at, ...note(b.note, at) };
  });
}

/** The bytes of a file below the folder, or undefined when there is none. A link on the way is an error. */
function bytesOf(root: string, file: string): Buffer | undefined {
  try {
    return withFile(root, file, constants.O_RDONLY, (fd) => {
      const s = fstatSync(fd);
      if (!s.isFile()) throw new Error("is not a file");
      if (s.size > MAX_FILE) throw new Error(`is larger than ${MAX_FILE} bytes`);
      return readFileSync(fd);
    });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw e;
  }
}
const utf8 = (b: Buffer) => new TextDecoder("utf-8", { fatal: true }).decode(b);

/** When a person signed these bytes, or why the signature does not count. */
function signatureOf(root: string, name: string, bytes: Buffer, text = bytesOf(root, listSigPath(root, name))): { problem: string } | { at: string } {
  const no = (problem: string) => ({ problem });
  if (!text) return no("nobody signed it (a person runs stet payee sign)");
  const s = parseSigned(utf8(text)) as Partial<PayeeListSig>;
  if (!obj(s) || s.v !== 1 || s.type !== "stet-payee-list-sig" || [s.list_sha256, s.signed_by, s.signed_at, s.key_sha256, s.sig].some((x) => typeof x !== "string")) return no("its signature file has the wrong shape");
  if (s.list_sha256 !== sha(bytes)) return no("it changed after it was signed");
  const changed = policyProblem(root);
  if (changed) return no(said("why", changed).why);
  const key = loadPeople(root)?.get(s.signed_by!.toLowerCase());
  if (!key) return no("who signed it is not in .stet/people.yml"); // no name: it is a text that anybody can write there
  if (keyFingerprint(key) !== s.key_sha256 || !verifySealed(key, s)) return no("the signature is not one of the key that is listed for this person");
  return ISO.test(s.signed_at!) ? { at: s.signed_at! } : no("its signature has no time in UTC");
}

/** The signature that counts now: it decides again about each payee that was blocked before it. */
interface Good {
  seq: number;
  at: string; // when the person signed
}
/** The list in the folder is the newest one that a person signed (`good`), or why not. `seen` is what this computer saw last. */
function trustOf(root: string, name: string, bytes: Buffer, seen = readListSeen(root, name)): { wrong: string; rival?: true; good?: undefined } | { good: Good; wrong?: undefined; rival?: undefined } {
  const signed = signatureOf(root, name, bytes);
  if ("problem" in signed) return { wrong: signed.problem };
  const { seq } = parsePayeeList(utf8(bytes), name);
  if (seen && seq === seen.seq && seen.sha256 !== sha(bytes)) return { rival: true, wrong: `two different lists with the number ${seq} are signed. This computer saw the other one before` };
  if (seen && seq < seen.seq) return { wrong: `it has the number ${seq}, and this computer saw the list ${seen.seq} before: somebody put an older list there` };
  return { good: { seq, at: signed.at } };
}

/** The record of the newest list only goes up, also when two commands read at the same moment. */
function sawList(root: string, name: string, s: { seq: number; sha256: string }, bytes: Buffer): void {
  const sig = bytesOf(root, listSigPath(root, name));
  withStateLock(listStateDir(), () => {
    const now = readListSeen(root, name);
    const same = now?.seq === s.seq && now.sha256 === s.sha256; // then only the copy can be missing
    if (now && s.seq <= now.seq && !same) return;
    // Only a pair that belongs together: a signature can change between the two reads.
    if (sig && "at" in signatureOf(root, name, bytes, sig)) writeKeptList(root, name, { list: utf8(bytes), sig: utf8(sig) });
    if (!same) writeListSeen(root, name, s);
  }, { what: "payee lists" });
}

/** The blocks of the file in the folder. The error names the file: a person has to look at it. */
function fileBlocks(root: string, name: string): { bytes?: Buffer; blocks: PayeeBlock[] } {
  const bytes = bytesOf(root, blocksPath(root, name));
  try {
    return { bytes, blocks: bytes ? parseBlocks(utf8(bytes), name) : [] };
  } catch (e) {
    throw new Error(`${blocksPath(root, name)} is damaged (${(e as Error).message}): nobody in the list ${name} is paid until a person moves it away. The blocks that this computer saw stay`);
  }
}
/**
 * Every block without a signature that counts: of the file, and the ones that this computer keeps (anchor.ts). A kept one ends
 * with a list that a person signed after it (`good`): a higher number, and not an earlier time. A list that was signed
 * before the block does not end it, also when this computer sees that list only now.
 */
function openBlocks(root: string, name: string, good?: Good): { blocks: PayeeBlock[]; lost: PayeeBlock[]; fresh: PayeeBlock[]; bytes?: Buffer; kept: KeptBlock[] } {
  const { bytes, blocks } = fileBlocks(root, name);
  const kept = readKeptBlocks(root, name).filter((b) => !good || b.after >= good.seq || Date.parse(b.at) > Date.parse(good.at));
  const [inFile, inState] = [blocks, kept].map((xs) => new Set(xs.map((b) => blockKey(b.value))));
  const lost = kept.filter((b) => !inFile!.has(blockKey(b.value))).map(({ after: _, ...b }): PayeeBlock => b);
  return { blocks: [...blocks, ...lost], lost, fresh: blocks.filter((b) => !inState!.has(blockKey(b.value))), bytes, kept };
}
/** Blocks of the folder (and `add`, before they are in it) also in the state folder, so that they stay when somebody takes the file away. */
function keep(root: string, name: string, good: Good | undefined, add: PayeeBlock[] = []): void {
  const now = new Date().toISOString();
  withStateLock(listStateDir(), () => {
    const { kept, fresh } = openBlocks(root, name, good); // read here: a person can have signed a moment ago
    // The time is the one of this computer: anybody can write another one in the file. Who blocks again makes a new block.
    const have = new Set<string>();
    const more = [...add, ...fresh].filter((b) => !have.has(blockKey(b.value)) && have.add(blockKey(b.value)));
    if (!more.length) return;
    const old = kept.filter((b) => !have.has(blockKey(b.value)));
    if (old.length + more.length > MAX_ENTRIES) throw new Error(TOO_MANY);
    writeKeptBlocks(root, name, [...old, ...more.map((b) => ({ ...b, at: now, after: good?.seq ?? readListSeen(root, name)?.seq ?? 0 }))]);
  }, { what: "payee lists" });
}

/**
 * The list as the rules use it. Never throws: what cannot be read allows nobody. The blocks count also when the list itself
 * does not, so that the reason for a blocked payee stays the same. The reason goes to an agent: it has no text of a file.
 */
export function loadPayeeList(root: string, name: string, on = today()): LoadedList {
  let block: Set<string> | undefined;
  const bad = (problem: string): LoadedList => ({ problem: `the payee list ${name} allows nobody: ${problem}`, ...(block ? { block } : {}) });
  try {
    if (!LIST_NAME.test(name)) return bad("its name is not valid");
    block = new Set(openBlocks(root, name).blocks.map((b) => blockKey(b.value)));
    const bytes = bytesOf(root, listPath(root, name));
    if (!bytes) return bad("there is no such list in .stet/lists");
    const seen = readListSeen(root, name);
    const { wrong, good } = trustOf(root, name, bytes, seen);
    if (wrong !== undefined) return bad(wrong);
    const list = parsePayeeList(utf8(bytes), name);
    const sha256 = sha(bytes);
    if (!seen || list.seq > seen.seq) sawList(root, name, { seq: list.seq, sha256 }, bytes);
    else if (!hasKeptList(root, name)) {
      try {
        sawList(root, name, { seq: list.seq, sha256 }, bytes);
      } catch {} // the list counts without the copy
    }
    const open = openBlocks(root, name, good);
    if (open.fresh.length) keep(root, name, good);
    block = new Set(open.blocks.map((b) => blockKey(b.value)));
    const now = list.entries.filter((e) => !(e.until !== undefined && e.until < on));
    for (const e of now) if (e.state === "block") block.add(blockKey(e.value));
    if (list.expires < on) return bad(`it is over since ${list.expires}. A person looks at it and signs it again`);
    return { sha256, allow: new Set(now.filter((e) => e.state === "allow").map((e) => allowKey(e.value))), block };
  } catch {
    return bad("it, its signature, its blocks or the record of this computer cannot be read. A person runs stet payee show");
  }
}

/** The lists that the rules of an action name, each read once. Undefined: no rule names one. */
export function payeesFor(root: string, rules: ReadonlyMap<string, { payee_list?: string }> | undefined, on = today()): Payees | undefined {
  const names = [...new Set([...(rules?.values() ?? [])].flatMap((r) => (r.payee_list === undefined ? [] : [r.payee_list])))];
  return names.length ? new Map(names.map((n) => [n, loadPayeeList(root, n, on)])) : undefined;
}

/** For the receipt: the list that the decision used, as name -> sha256 of the file. A list that allows nobody is not in it. */
export function listHashes(payees: Payees | undefined): Record<string, string> | undefined {
  const used = [...(payees ?? [])].flatMap(([name, l]) => ("sha256" in l ? [[name, l.sha256] as const] : []));
  return used.length ? Object.fromEntries(used.sort(([a], [b]) => (a < b ? -1 : 1))) : undefined;
}
/** The form of `payee_lists` in a receipt. */
export const listHashesOk = (v: unknown): v is Record<string, string> => obj(v) && Object.keys(v).length > 0 && Object.entries(v).every(([k, x]) => LIST_NAME.test(k) && typeof x === "string" && /^[0-9a-f]{64}$/.test(x));

/** Why this list allows nobody, or undefined: it counts. */
export function listProblem(name: string, payees?: Payees): string | undefined {
  const list = payees?.get(name);
  return !list ? `nobody read the payee list ${name}` : "problem" in list ? list.problem : undefined;
}

export type PayeeRule = "payee_blocked" | "payee_not_listed" | "payee_list_invalid";
/** Why this payee does not pass, or undefined. Only payee_not_listed may become an ask: the others are always a deny. */
export function payeeProblem(v: string, name: string, payees?: Payees): { rule: PayeeRule; why: string } | undefined {
  const list = payees?.get(name);
  if (list?.block?.has(blockKey(v))) return { rule: "payee_blocked", why: `a person blocked this payee (payee list ${name})` };
  const problem = listProblem(name, payees);
  if (!list || "problem" in list || problem) return { rule: "payee_list_invalid", why: problem! };
  return list.allow.has(allowKey(v)) ? undefined : { rule: "payee_not_listed", why: `not in the payee list ${name}` };
}

const TOO_MANY = `more than ${MAX_ENTRIES} blocks without a signature. A person signs them into the list (stet payee sign), or takes wrong ones off (stet payee remove --from <file>)`;
const BAD_NAME = "the name of a payee list is small letters, digits, - and _ (at most 64)";
interface PayeeFiles {
  bytes?: Buffer;
  list?: PayeeList;
  blocks: PayeeBlock[]; // all that count, also the ones that are no longer in the file
  lost: PayeeBlock[]; // of them: somebody took them out of the file
  blockBytes?: Buffer;
  wrong?: string; // why the list is not the newest one that a person signed
  newest?: PayeeList; // with `wrong`: the newest one, from the state folder
  signed?: boolean; // its signature still counts, and no other signed list has the same number
  good?: Good; // the list in the folder counts
}
/** What counts now, for the commands. Throws when a file is there and cannot be read. */
export function readPayeeFiles(root: string, name: string): PayeeFiles {
  if (!LIST_NAME.test(name)) throw new Error(BAD_NAME);
  const bytes = bytesOf(root, listPath(root, name));
  let list: PayeeList | undefined;
  try {
    list = bytes && parsePayeeList(utf8(bytes), name);
  } catch (e) {
    throw new Error(`${listPath(root, name)} is damaged: ${(e as Error).message}. A person puts a good copy back, or moves it away and makes a new list`);
  }
  const seen = readListSeen(root, name);
  const { wrong, rival, good } = bytes ? trustOf(root, name, bytes, seen) : { wrong: seen && `it is gone, and this computer saw the list ${seen.seq} before`, rival: undefined, good: undefined };
  const copy = wrong === undefined ? undefined : readKeptList(root, name);
  const own = copy && copy.list && sha(copy.list) === seen?.sha256 ? { newest: parsePayeeList(copy.list, name), signed: !rival && "at" in signatureOf(root, name, Buffer.from(copy.list), Buffer.from(copy.sig)) } : {};
  const open = openBlocks(root, name, good);
  return { bytes, list, blocks: open.blocks, lost: open.lost, blockBytes: open.bytes, good, ...(wrong ? { wrong, ...own } : {}) };
}

/** Two commands at once: no block is lost. The folder is made first, and never through a link. */
function locked<T>(root: string, fn: () => T): T {
  makeDir(root, listsDir(root));
  return withStateLock(listsDir(root), fn, { what: "payee lists" });
}

function write(root: string, file: string, doc: object): void {
  refuseLinks(root, file);
  writeInside(root, file, JSON.stringify(doc, null, 2) + "\n");
}

/** The names of the lists in the folder: each that has a list or a file with blocks. */
export function payeeListNames(root: string): string[] {
  let files: string[];
  try {
    files = readdirSync(listsDir(root));
  } catch {
    return [];
  }
  return [...new Set(files.flatMap((f) => /^([a-z0-9][a-z0-9_-]{0,63})(?:\.blocks)?\.json$/.exec(f)?.[1] ?? []))].sort();
}

/** Block at once, without a signature. It can only stop a payment; a person takes it back with a new signed list. */
export function blockPayees(root: string, name: string, values: string[], why?: string, now = new Date()): { file: string; blocked: number; already: number } {
  if (!LIST_NAME.test(name)) throw new Error(BAD_NAME);
  const fresh = values.map((v): PayeeBlock => ({ value: value(v, "the payee"), at: now.toISOString(), ...note(why, "the payee") }));
  const file = blocksPath(root, name);
  return locked(root, () => {
    // A list that is damaged must not keep a person from a block: then nobody knows its number, and the block stays until a person signs a list after it.
    let good: Good | undefined;
    try {
      good = readPayeeFiles(root, name).good;
    } catch {}
    const counted = new Set(openBlocks(root, name, good).blocks.map((b) => blockKey(b.value)));
    const blocked = new Set(fresh.map((b) => blockKey(b.value)).filter((k) => !counted.has(k))).size;
    keep(root, name, good, fresh); // first: from here on it counts on this computer
    // And in the file, for another user or computer with the same folder: also a block that somebody took out of it.
    const { blocks } = fileBlocks(root, name);
    const known = new Set(blocks.map((x) => blockKey(x.value)));
    const more = fresh.filter((b) => !known.has(blockKey(b.value)) && known.add(blockKey(b.value)));
    if (!more.length) return { file, blocked, already: values.length - blocked };
    if (blocks.length + more.length > MAX_ENTRIES) throw new Error(`${file} would have more than ${MAX_ENTRIES} blocks: a person signs them into the list first (stet payee sign)`);
    write(root, file, { v: 1, type: "stet-payee-blocks", name, blocks: [...blocks, ...more] });
    return { file, blocked, already: values.length - blocked };
  });
}

export interface PayeePlan {
  list: PayeeList;
  from: { bytes?: Buffer; blockBytes?: Buffer };
  /** The list in the folder is not one that a person signed: anybody can have written its entries. The person must see each one. */
  unsigned?: string;
  /** Somebody changed, replaced or deleted the list in the folder. This plan starts from the newest signed one, which this computer kept. */
  restored?: string;
  // What the signature changes, for the person who signs: against the last signed list, when this computer has it
  added: string[];
  removed: string[];
  unblocked: string[];
  blocked: string[]; // blocks without a signature that the list takes over
  missing: string[]; // `remove` named them, and they are in neither file
  lost: string[]; // somebody took these blocks out of the file. They still count
  theirs: string[]; // with `restored`: only the list in the folder blocks these. This list takes the blocks over
  seen: string; // the blocks that were shown
}
/**
 * The next list a person would sign: the changes, and every block without a signature as a signed one. Nothing is written.
 * `folder`: the person looked at each entry of the list in the folder and wants that one, also when nobody signed it.
 */
export function planPayeeList(root: string, name: string, change: { add?: PayeeEntry[]; remove?: string[]; expires?: string; folder?: boolean }): PayeePlan {
  const at = readPayeeFiles(root, name);
  const { bytes, blockBytes, newest, wrong } = at;
  // The list in the folder is not the one that a person signed last, and this computer has that one: the next list starts
  // from it, and only blocks of the folder get in. Without it, or when its signature counts no more, the person looks at every entry.
  const own = wrong !== undefined && at.signed && !change.folder ? newest : undefined;
  const unsigned = own ? undefined : wrong;
  const list = own ?? at.list ?? newest;
  // A signed block that is not in this list any more stays a block.
  const on = today();
  const counted = new Set([...(list?.entries ?? []).filter((e) => e.state === "block"), ...at.blocks].map((e) => blockKey(e.value)));
  const also = (l?: PayeeList) => (l?.entries ?? []).filter((e) => e.state === "block" && !(e.until !== undefined && e.until < on) && !counted.has(blockKey(e.value)));
  const [gone, theirs] = [also(newest), own ? also(at.list) : []];
  const blocks: { value: string; note?: string; until?: string }[] = [...at.blocks, ...gone, ...theirs];
  const lost = [...at.lost, ...gone];
  // The change names an entry as the rules would match it: an allow strictly, a block broadly.
  const named = [...(change.remove ?? []), ...(change.add ?? []).map((e) => e.value)];
  const [strict, broad] = [new Set(named.map(allowKey)), new Set(named.map(blockKey))];
  const hit = (e: { value: string; state: string }) => (e.state === "allow" ? strict.has(allowKey(e.value)) : broad.has(blockKey(e.value)));
  const entries = (list?.entries ?? []).filter((e) => !hit(e));
  const known = new Set(entries.filter((e) => e.state === "block" && e.until === undefined).map((e) => blockKey(e.value)));
  const more = blocks.filter((b) => !broad.has(blockKey(b.value)) && !known.has(blockKey(b.value))).map((b): PayeeEntry => ({ value: b.value, state: "block", ...(b.until !== undefined ? { until: b.until } : {}), ...(b.note !== undefined ? { note: b.note } : {}) }));
  const expires = change.expires ?? list?.expires;
  if (expires === undefined) throw new Error("a new list needs the day on which it ends: --expires YYYY-MM-DD");
  const next: PayeeList = { v: 1, type: "stet-payee-list", name, seq: Math.max(unsigned !== undefined && (list?.seq ?? 0) > MAX_FREE_SEQ ? 0 : (list?.seq ?? 0), readListSeen(root, name)?.seq ?? 0) + 1, expires, entries: [...entries, ...more, ...(change.add ?? [])] };
  if (next.entries.length > MAX_ENTRIES) throw new Error(`the list would have ${next.entries.length} entries with the blocks, and ${MAX_ENTRIES} is the most: take some off first (stet payee remove --from <file>)`);
  // What changes is told against the last signed list, when this computer has it: also with `folder`.
  const base = unsigned === undefined || !newest ? list : newest;
  const was = [...(base?.entries ?? []), ...(list?.entries ?? []).filter((e) => e.state === "block"), ...blocks.map((b) => ({ value: b.value, state: "block" as const }))];
  const keys = (xs: { value: string; state: string }[], state: "allow" | "block") => new Set(xs.filter((e) => e.state === state).map((e) => (state === "allow" ? allowKey : blockKey)(e.value)));
  const [allowedWas, blockedWas, allowed, blocked] = [keys(was, "allow"), keys(was, "block"), keys(next.entries, "allow"), keys(next.entries, "block")];
  return {
    list: parsePayeeList(JSON.stringify(next), name),
    from: { bytes, blockBytes },
    ...(unsigned ? { unsigned } : {}),
    ...(own ? { restored: wrong! } : {}),
    added: next.entries.filter((e) => e.state === "allow" && !allowedWas.has(allowKey(e.value))).map((e) => e.value),
    removed: was.filter((e) => e.state === "allow" && !allowed.has(allowKey(e.value))).map((e) => e.value),
    unblocked: [...new Set(was.filter((e) => e.state === "block" && !blocked.has(blockKey(e.value))).map((e) => e.value))],
    blocked: more.map((e) => e.value),
    missing: (change.remove ?? []).filter((v) => !blockedWas.has(blockKey(v)) && !(list?.entries ?? []).some((e) => e.state === "allow" && allowKey(e.value) === allowKey(v))),
    lost: lost.map((b) => b.value),
    theirs: theirs.map((b) => b.value),
    seen: JSON.stringify(at.blocks),
  };
}

/** A person signs what they were shown (`plan`). When a file changed after that, nothing is signed. */
export function signPayeeList(root: string, plan: PayeePlan, by: string, priv: SigningKey, now = new Date()): { file: string; sha256: string } {
  const { list, from } = plan;
  const same = () => {
    const at = readPayeeFiles(root, list.name);
    const eq = (a?: Buffer, b?: Buffer) => (a === undefined ? b === undefined : b !== undefined && a.equals(b));
    if (!eq(at.bytes, from.bytes) || !eq(at.blockBytes, from.blockBytes) || JSON.stringify(at.blocks) !== plan.seen || (readListSeen(root, list.name)?.seq ?? 0) >= list.seq) throw new Error("the list or its blocks changed after they were shown: look at them and sign again. Nothing was signed");
  };
  if (!by.startsWith("person:")) throw new Error("--by must be person:<email>");
  const changed = policyProblem(root);
  if (changed) throw failure(changed);
  const people = loadPeople(root);
  if (!people) throw new Error("this folder has no .stet/people.yml: list who may sign first (stet person add <id> --pub <public.pem>)");
  const pub = publicPemOf(priv);
  requireOwnKey(people, by, pub);
  const text = JSON.stringify(list, null, 2) + "\n";
  if (Buffer.byteLength(text) > MAX_FILE) throw new Error(`the list would be larger than ${MAX_FILE} bytes, and nothing would read it: use shorter notes, or a second list. Nothing was signed`);
  const sig = sealWith(priv, { v: 1 as const, type: "stet-payee-list-sig" as const, list_sha256: sha(text), signed_by: by, signed_at: now.toISOString(), key_sha256: keyFingerprint(pub) });
  const file = listPath(root, list.name);
  return locked(root, () => {
    same(); // a device can take a minute
    // Between the two writes the list does not fit its signature, and allows nobody. The blocks go last.
    refuseLinks(root, file);
    writeInside(root, file, text);
    write(root, listSigPath(root, list.name), sig);
    if (from.blockBytes) write(root, blocksPath(root, list.name), { v: 1, type: "stet-payee-blocks", name: list.name, blocks: [] });
    // At once, not at the next payment: from here on the list before this one does not come back.
    sawList(root, list.name, { seq: list.seq, sha256: sha(text) }, Buffer.from(text));
    withStateLock(listStateDir(), () => writeKeptBlocks(root, list.name, []), { what: "payee lists" });
    return { file, sha256: sha(text) };
  });
}
