// State that must live OUTSIDE the fact folder, so that someone who can write to the folder
// (a teammate, a script, a compromised agent) cannot undo it:
//   - the pin of the folder's signing policy (.stet/people.yml + config risk.high_paths)
//   - the head of the receipt chain (count + hash of the last line), to detect deleted tail lines
// Location: STET_STATE_DIR, else $XDG_STATE_HOME/stet, else ~/.local/state/stet.
// A record is filed under the folder's real path, which the caller chooses, never under what the folder says about
// itself: when a record for the path exists, nothing in the folder can turn it off.
import { createPublicKey, randomBytes } from "node:crypto";
import { accessSync, constants, existsSync, linkSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { loadConfig, stetDir } from "./config";
import { hardwarePath, readHardwareKeyFile } from "./hwkeys";
import { keyFingerprint, privateKeyFromPem, publicPemOf, sha } from "./keys";
import { readKey } from "./safefs";
import { command, ours, said, say, shellFlag, warn, type Shown } from "./show";
import { testMode } from "./spec";

export function stateDir(): string {
  if (process.env.STET_STATE_DIR) return process.env.STET_STATE_DIR;
  if (testMode()) return join(tmpdir(), `stet-state-test-${process.pid}`);
  return join(process.env.XDG_STATE_HOME || join(homedir(), ".local", "state"), "stet");
}

// Cache key of a file: times and size (two writes in the same millisecond still differ by size, mostly). The mtime can
// be set back by whoever writes the file, the ctime cannot.
function mtime(p: string): string {
  if (!existsSync(p)) return "none";
  const s = statSync(p);
  return `${s.mtimeMs}:${s.ctimeMs}:${s.size}:${s.ino}`;
}

// ---------- which folder ----------

interface FolderKey {
  pem?: string; // as Stet exports it, so other line ends or text around the key do not change it
  sha256?: string;
  proven: boolean; // private.pem is here too: a copied public key alone does not prove which folder this is
}

const keyCache = new Map<string, { key: string; found: FolderKey }>();

/** The folder key. A missing or unreadable public.pem is derived from the private key (as ensureKeys does). */
function folderKey(root: string): FolderKey {
  const dir = join(stetDir(root), "keys");
  const pub = join(dir, "public.pem");
  const priv = join(dir, "private.pem");
  // The folder itself too: moved behind a link, its files keep their times.
  const key = [pub, priv, hardwarePath(dir)].map(mtime).concat([stetDir(root), dir].map((d) => String(lstatSync(d, { throwIfNoEntry: false })?.ino))).join("|");
  const hit = keyCache.get(root);
  if (hit?.key === key) return hit.found;
  const pemOf = (read: () => string) => {
    try {
      return createPublicKey(read()).export({ type: "spki", format: "pem" }).toString();
    } catch {
      return undefined;
    }
  };
  const text = existsSync(pub) ? readKey(pub) : undefined; // a link is an error, never "no key"
  const own = existsSync(priv) ? pemOf(() => publicPemOf(privateKeyFromPem(readKey(priv), { allowP256: true }))) : undefined;
  const pem = (text !== undefined ? pemOf(() => text) : undefined) ?? own ?? (existsSync(hardwarePath(dir)) ? pemOf(() => readHardwareKeyFile(dir).public_key) : undefined);
  const found: FolderKey = { pem, sha256: pem && keyFingerprint(pem), proven: pem !== undefined && pem === own };
  keyCache.set(root, { key, found });
  return found;
}

/** The id of the version 1 records: the hash of the public key. */
export function folderId(root: string): string | undefined {
  const { pem } = folderKey(root);
  return pem && sha(pem.trim()).slice(0, 32);
}

export const folderKeySha = (root: string): string | undefined => folderKey(root).sha256;

/** The real path with the letter case of the disk. Bun cannot resolve a path with a backslash in it. */
function realRoot(root: string): string {
  try {
    return realpathSync.native(root);
  } catch {
    return resolve(root);
  }
}

type Kind = "pins" | "heads";
interface StateRecord {
  v: 1 | 2;
  path: string;
  key_sha256: string;
  proven?: boolean; // the folder had the private key when this was written: only then another path may use it
}
type Kept<T> = StateRecord & T;
/** `rec` undefined: the file is there but cannot be read. `key`: the folder's key is the one of the record. */
type Found<T> = { via: "path" | "moved" | "v1" | "copy"; file: string; rec?: Kept<T>; key: boolean; copyOf?: string };

const recordPath = (kind: Kind, root: string) => join(stateDir(), kind, `${sha(realRoot(root)).slice(0, 32)}.json`);

function readRecord<T>(file: string): Kept<T> | undefined {
  try {
    const r = JSON.parse(readFileSync(file, "utf8")) as Kept<T>;
    return r && typeof r === "object" ? r : undefined;
  } catch {
    return undefined;
  }
}

/** Temp file and rename: a crash never leaves half a record. `fresh`: false when there is one already. */
export function writeRecord(file: string, rec: object, fresh = false): boolean {
  mkdirSync(join(file, ".."), { recursive: true });
  const tmp = `${file}.${randomBytes(6).toString("hex")}.tmp`;
  const text = JSON.stringify(rec, null, 2) + "\n";
  writeFileSync(tmp, text, { mode: 0o600, flag: "wx" });
  try {
    if (!fresh) renameSync(tmp, file);
    else {
      try {
        linkSync(tmp, file);
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code === "EEXIST") return false;
        writeFileSync(file, text, { mode: 0o600, flag: "wx" }); // a file system without hard links
      }
    }
    return true;
  } catch (e) {
    if (fresh && (e as NodeJS.ErrnoException).code === "EEXIST") return false;
    throw e;
  } finally {
    rmSync(tmp, { force: true });
    pinCache.clear();
    others.clear();
  }
}

const others = new Map<string, { key: string; recs: { file: string; rec: Kept<{ ts?: string; pinned_at?: string }> }[] }>();

/** Records of other paths whose folder had this key, newest first. */
function otherRecords(kind: Kind, own: string, keySha: string) {
  const dir = join(stateDir(), kind);
  const key = mtime(dir);
  let hit = others.get(dir);
  if (hit?.key !== key) {
    const recs: NonNullable<typeof hit>["recs"] = [];
    for (const f of existsSync(dir) ? readdirSync(dir) : []) {
      if (!f.endsWith(".json")) continue;
      const rec = readRecord<{ ts?: string; pinned_at?: string }>(join(dir, f));
      if (rec?.v === 2 && rec.proven === true && typeof rec.path === "string") recs.push({ file: join(dir, f), rec });
    }
    const at = (r: (typeof recs)[number]) => String(r.rec.ts ?? r.rec.pinned_at ?? "");
    hit = { key, recs: recs.sort((a, b) => at(b).localeCompare(at(a))) };
    others.set(dir, hit);
  }
  return hit.recs.filter((r) => r.rec.key_sha256 === keySha && r.file !== own);
}

/**
 * What is kept for this folder: the record of its path; else, by key, the one of a path that is gone (the folder was
 * moved), the version 1 file, or the one of a path that is still there (this is a copy).
 */
function lookup<T>(kind: Kind, root: string): Found<T> | undefined {
  const file = recordPath(kind, root);
  const k = folderKey(root);
  if (existsSync(file)) {
    const rec = readRecord<T>(file);
    return { via: "path", file, rec, key: rec !== undefined && rec.key_sha256 === k.sha256 };
  }
  if (!k.pem || !k.sha256) return undefined;
  const recs = otherRecords(kind, file, k.sha256) as { file: string; rec: Kept<T> }[];
  const moved = recs.find((r) => !existsSync(stetDir(r.rec.path)));
  if (moved) return { via: "moved", ...moved, key: true };
  const copyOf = recs[0]?.rec.path;
  const v1 = join(stateDir(), kind, `${folderId(root)}.json`);
  if (existsSync(v1)) return { via: "v1", file: v1, rec: readRecord<T>(v1), key: true, copyOf };
  return recs[0] && { via: "copy", ...recs[0], key: true, copyOf };
}

/** `root` as an argument of a command that a person can paste. */
export function rootArg(root: string): string {
  return shellFlag("root", resolve(root)) ?? "--root <this folder: its path has control or invisible characters>";
}

// ---------- policy pin ----------

/**
 * sha256 over what decides who may sign: the people file, the high-risk paths and (since 0.20, only when on, so
 * older pins stay valid) mandate.require_signature. Turning that off then changes the policy like editing people.yml.
 */
export function policyHash(root: string): string {
  const people = join(stetDir(root), "people.yml");
  return policyHashOf(existsSync(people) ? readFileSync(people, "utf8") : "", loadConfig(root));
}
/** The same for a people file and a config that the caller has read. */
export function policyHashOf(text: string, cfg: ReturnType<typeof loadConfig>): string {
  return sha(`stet-policy-v1\n${text}\n${JSON.stringify(cfg.risk.high_paths)}${cfg.mandate.require_signature ? "\nmandate.require_signature" : ""}`);
}

interface Pin {
  policy_sha256: string;
  pinned_at: string;
  inherited?: boolean; // taken over by key only: it can stop this folder, but it is no sign that a person reviewed it
}

/** Record the current policy as the trusted one. Run by `stet person add` and `stet pin` (a person, not an agent). */
export function writePin(root: string, policy = policyHash(root)): { path: string; policy_sha256: string } | undefined {
  const k = folderKey(root);
  const id = folderId(root);
  if (!id) return undefined;
  const p = recordPath("pins", root);
  const pin = { policy_sha256: policy, pinned_at: new Date().toISOString() };
  writeRecord(p, { v: 2, path: realRoot(root), key_sha256: k.sha256, proven: k.proven, ...pin });
  // Stet up to 0.23 on this machine reads the version 1 file. Only the folder that holds the private key may write it.
  if (k.proven) writeRecord(join(stateDir(), "pins", `${id}.json`), { v: 1, folder: id, ...pin });
  return { path: p, policy_sha256: pin.policy_sha256 };
}

/**
 * filePinNow() after a receipt: a read must not fail for it. The pin that was found by key keeps its effect. (The head
 * is another case: a receipt whose head cannot be kept is an error, as it was before.)
 */
export function filePin(root: string, proven = false): void {
  try {
    filePinNow(root, proven);
  } catch (e) {
    if (!pinWarned) warn(say`stet: warning: the pin of this folder could not be written: ${(e as Error).message}`);
    pinWarned = true;
  }
}
let pinWarned = false; // once per process

/** File a pin that was found by key under the path of this folder. `proven`: the folder key signed something just now. */
function filePinNow(root: string, proven: boolean): void {
  const f = lookup<Pin>("pins", root);
  const k = folderKey(root);
  proven ||= k.proven;
  if (!f?.rec?.policy_sha256) return;
  if (f.via === "path") {
    if (proven && f.key && f.rec.proven !== true) writeRecord(f.file, { ...f.rec, proven });
    return;
  }
  const { policy_sha256, pinned_at, inherited } = f.rec;
  writeRecord(recordPath("pins", root), { v: 2, path: realRoot(root), key_sha256: k.sha256, proven, policy_sha256, pinned_at, ...(proven && !inherited ? {} : { inherited: true }) }, true);
}

/** Make a new folder key with `make` and keep the pin of the old key for the new one. */
export function keepPin(root: string, make: () => void): void {
  const f = lookup<Pin>("pins", root);
  const had = folderKey(root).proven;
  make();
  if (!f?.rec?.policy_sha256 || !f.key) return;
  const k = folderKey(root);
  const { policy_sha256, pinned_at } = f.rec;
  const inherited = f.rec.inherited || (f.via !== "path" && !had);
  writeRecord(recordPath("pins", root), { v: 2, path: realRoot(root), key_sha256: k.sha256, proven: k.proven, policy_sha256, pinned_at, ...(inherited ? { inherited: true } : {}) });
}

/** True when a policy was pinned for this path: its key is then never replaced without a person. */
export const pathPinned = (root: string): boolean => !process.env.STET_POLICY_SHA256?.trim() && existsSync(recordPath("pins", root));

export type PinStatus = { state: "none"; other?: string } | { state: "ok" } | { state: "changed"; expected: string; actual: string; why?: "key" | "unreadable" | "unpinned" };

const pinCache = new Map<string, { key: string; status: PinStatus }>();

/** `policy`: judge this one, which the caller has read, and not what stands on the disk by now. STET_POLICY_SHA256 (e.g. a CI secret) wins over the pin file. No pin and no env: nothing is enforced, or with STET_REQUIRE_PIN=1 nothing is served. */
export function pinStatus(root: string, policy?: string): PinStatus {
  const env = process.env.STET_POLICY_SHA256?.trim();
  const f = env ? undefined : lookup<Pin>("pins", root);
  const k = env ? undefined : folderKey(root);
  const required = process.env.STET_REQUIRE_PIN === "1"; // set outside the folder, like STET_POLICY_SHA256
  const key = [env, required, f?.via, f?.file, f && mtime(f.file), k?.sha256, k?.proven, mtime(join(stetDir(root), "people.yml")), mtime(join(stetDir(root), "config.yml"))].join("|");
  const hit = policy === undefined ? pinCache.get(root) : undefined;
  if (hit && hit.key === key) return hit.status;
  const none = (other?: string): PinStatus => (required ? { state: "changed", expected: "a pin", actual: policy ?? policyHash(root), why: "unpinned" } : other ? { state: "none", other } : { state: "none" });
  const status = ((): PinStatus => {
    if (!env && !f) return none();
    // A pin file without its hash was overwritten by something: that is a changed policy, not "no pin".
    const expected = env || f!.rec?.policy_sha256;
    const actual = policy ?? policyHash(root);
    if (!expected) return { state: "changed", expected: "unreadable pin", actual, why: "unreadable" };
    if (f && !f.key) return { state: "changed", expected, actual, why: "key" };
    if (expected !== actual) return { state: "changed", expected, actual };
    // Found only by the public key, which anyone can copy: a match says nothing about this folder.
    if (f && (f.rec!.inherited || (f.via !== "path" && !k!.proven))) return none(f.rec!.path ?? f.copyOf);
    return { state: "ok" };
  })();
  if (policy === undefined) pinCache.set(root, { key, status });
  return status;
}

export const REPIN = "This is for a person, not for an agent: ask the person to review .stet/people.yml and .stet/config.yml, then to run:";
const repin = (root: string): Shown => say`${ours(REPIN)} ${command(`stet pin ${rootArg(root)}`)}`;

// ---------- payee lists (since 0.32): the newest number of a list that this computer saw ----------

export interface ListSeen {
  seq: number;
  sha256: string;
}
const seenPath = (root: string, name: string) => join(stateDir(), "lists", `${sha(realRoot(root)).slice(0, 32)}-${name}.json`);

/** Undefined: never seen here. A record that cannot be read throws: nobody can tell then if the list is an older one. */
export function readListSeen(root: string, name: string): ListSeen | undefined {
  const file = seenPath(root, name);
  if (!existsSync(file)) return undefined;
  const r = readRecord<ListSeen>(file);
  if (!r || !Number.isSafeInteger(r.seq) || r.seq < 1 || typeof r.sha256 !== "string") throw new Error(`${file} cannot be read: it holds the number of the last list. A person looks at who changed it`);
  return { seq: r.seq, sha256: r.sha256 };
}
export const writeListSeen = (root: string, name: string, s: ListSeen): boolean => writeRecord(seenPath(root, name), { v: 1, path: realRoot(root), name, ...s });

/** The newest signed list itself, outside the folder: the next one starts from it, also when the files in the folder were changed or taken away. */
export interface KeptList {
  list: string; // the bytes as text
  sig: string;
}
const copyPath = (root: string, name: string) => join(stateDir(), "lists", `${sha(realRoot(root)).slice(0, 32)}-${name}.copy.json`);
export const readKeptList = (root: string, name: string): KeptList | undefined => {
  const r = readRecord<KeptList>(copyPath(root, name));
  return r && typeof r.list === "string" && typeof r.sig === "string" ? { list: r.list, sig: r.sig } : undefined;
};
export const hasKeptList = (root: string, name: string): boolean => existsSync(copyPath(root, name));
export const writeKeptList = (root: string, name: string, c: KeptList): boolean => writeRecord(copyPath(root, name), { v: 1, path: realRoot(root), name, ...c });

/**
 * The blocks without a signature, also outside the folder: who deletes the file in the folder takes no block off.
 * `after`: the number of the signed list at that time. A list with a higher number decides about these payees again.
 */
export interface KeptBlock {
  value: string;
  at: string;
  note?: string;
  after: number;
}
const keptPath = (root: string, name: string) => join(stateDir(), "lists", `${sha(realRoot(root)).slice(0, 32)}-${name}.blocks.json`);
export const listStateDir = (): string => join(stateDir(), "lists");
export function readKeptBlocks(root: string, name: string): KeptBlock[] {
  const file = keptPath(root, name);
  if (!existsSync(file)) return [];
  const r = readRecord<{ blocks: KeptBlock[] }>(file);
  if (!r || !Array.isArray(r.blocks) || !r.blocks.every((b) => b && typeof b.value === "string" && typeof b.at === "string" && typeof b.after === "number")) throw new Error(`${file} cannot be read: it holds the payees that somebody blocked. A person looks at who changed it`);
  return r.blocks;
}
export const writeKeptBlocks = (root: string, name: string, blocks: KeptBlock[]): boolean => writeRecord(keptPath(root, name), { v: 1, path: realRoot(root), name, blocks });

/** The folder key is not the one this path was pinned with: made new, restored without its key, or replaced. */
export const keyProblem = (root: string): Shown =>
  say`policy_changed (key_changed): this path was pinned with another folder key than the one in .stet/keys now (deleted and made new, restored without private.pem, or replaced). Put the old key files back, or accept the folder as it is: ${repin(root)}`;

/** Why the signing policy cannot be trusted now, with the command that repairs it. Undefined: nothing is wrong. */
export function policyProblem(root: string, policy?: string): Shown | undefined {
  const s = pinStatus(root, policy);
  if (s.state !== "changed") return undefined;
  if (s.why === "key") return keyProblem(root);
  if (process.env.STET_POLICY_SHA256?.trim()) return say`policy_changed: .stet/people.yml or the signing policy is not the one of STET_POLICY_SHA256. A person reviews it, then sets STET_POLICY_SHA256=${s.actual}`;
  if (s.why === "unpinned") return say`policy_changed (unpinned): STET_REQUIRE_PIN=1 is set and nobody pinned the signing policy of this folder on this machine. ${repin(root)}`;
  return say`policy_changed: ${s.why === "unreadable" ? say`the pin file kept outside the folder cannot be read` : say`.stet/people.yml or the signing policy changed since it was pinned`}. ${repin(root)}`;
}

/** A folder with signing rules that nobody pinned here: an edit of them is not seen. For stet check, the report and a server start. */
export function pinWarning(root: string): Shown | undefined {
  const s = pinStatus(root);
  if (s.state !== "none" || !(existsSync(join(stetDir(root), "people.yml")) || loadConfig(root).mandate.require_signature)) return undefined;
  const other = s.other ? say` (${s.other} is pinned with the same policy, but a copied public key does not prove that this is the same folder)` : "";
  return say`unpinned: nobody pinned the signing policy of this folder on this machine${other}, so an edit of .stet/people.yml is not seen. ${repin(root)}. On CI set STET_POLICY_SHA256; STET_REQUIRE_PIN=1 serves nothing without a pin`;
}

// ---------- receipt head ----------

type HeadProblem = "truncated" | "key_changed";

export interface ReceiptHead {
  key_sha256?: string;
  count: number;
  last_sha256: string;
  ts: string;
  accepted?: { count: number; sha256: string }; // the first lines, which a person accepted as they are, and their hash
  /** The head only moves forward. When the log lost it, the lost head stays here until a person accepts the log. */
  broken?: { problem: HeadProblem; count: number; last_sha256?: string; seen_at: string };
}

const goodHead = (h: ReceiptHead | undefined): h is Kept<ReceiptHead> => h !== undefined && Number.isSafeInteger(h.count) && h.count > 0 && typeof h.last_sha256 === "string";
/** One hash over the first `n` lines. */
const prefixSha = (n: number, hashOf: (i: number) => string) => sha(Array.from({ length: n }, (_, i) => hashOf(i)).join("\n"));
const holds = (lines: string[], h: ReceiptHead) => lines.length >= h.count && sha(lines[h.count - 1]!) === h.last_sha256;

/** The kept head of this folder. A copy has none of its own yet: the first folder goes on with that one. */
export function readHead(root: string): ReceiptHead | undefined {
  const f = lookup<ReceiptHead>("heads", root);
  return f && f.via !== "copy" && goodHead(f.rec) ? f.rec : undefined;
}

export const acceptHint = (root: string): Shown => say`This is for a person, not for an agent: ask the person to look at the log, then to run: ${command(`stet receipts accept-head --reason "<why>" ${rootArg(root)}`)}`;

/**
 * Compare the log with the kept head: lines at the end cannot be deleted or rewritten unnoticed.
 * The head is read before `lines` (a writer may add a line in between). `hashOf`: the sha256 of line i, when the caller
 * keeps them. `from`: the lines before this one are covered by what a person accepted.
 */
export function checkHead(root: string, lines: () => string[], hashOf?: (i: number) => string): { problem?: { id: string; problem: HeadProblem; detail: string }; warning?: string; from?: number } {
  const f = lookup<ReceiptHead>("heads", root);
  const h = f?.rec;
  if (!f || f.via === "copy") {
    if (!lines().length) return {};
    if (f) return { warning: `head_from_copy: this log was copied from ${f.copyOf}, which keeps its own head: lines deleted before the first new receipt here are not seen` };
    return { warning: "head_unknown: no head of this log is kept on this machine, so deleted lines at the end are not seen (new machine, or empty state folder). The next receipt starts one" };
  }
  const bad = (problem: HeadProblem, count: number | string, what: string) => {
    lines();
    return { problem: { id: `head ${count}`, problem, ...said("detail", say`${what}. ${acceptHint(root)}`) } };
  };
  // count 0: advanceHead() found no key that could be read, and no head of this path
  const other = (n: number) => (n ? `this path had a log of ${n} receipts with another folder key (the folder was deleted and made new, or its key was replaced)` : "the folder key could not be read when a receipt was written");
  // count 0: advanceHead() found a head that could not be read
  const cut = (n: number) => (n ? `the log does not hold line ${n} as Stet wrote it (cut, rewritten, or restored from a backup)` : "the head kept outside the folder could not be read, so deleted lines before that are not seen");
  if (!goodHead(h)) return bad("truncated", "unknown", `the head kept outside the folder cannot be read (${f.file})`);
  if (h.broken) return bad(h.broken.problem, h.broken.count, `${h.broken.problem === "key_changed" ? other(h.broken.count) : cut(h.broken.count)}, seen ${h.broken.seen_at}`);
  if (!f.key) return bad("key_changed", h.count, other(h.count));
  const all = lines();
  if (!holds(all, h)) return bad("truncated", h.count, cut(h.count));
  const a = h.accepted;
  if (a && (!(a.count <= h.count) || prefixSha(a.count, hashOf ?? ((i) => sha(all[i]!))) !== a.sha256)) return bad("truncated", h.count, `one of the first ${a.count} lines changed after a person accepted them`);
  return { from: a?.count ?? 0, ...(f.copyOf ? { warning: `head_from_copy: ${f.copyOf} has the same folder key and its own head` } : {}) };
}

/** Throws when the kept head of this folder could not be written (advanceHead would fail after the line is in the log). */
export function headWritable(root: string): void {
  let dir = join(recordPath("heads", root), "..");
  while (!existsSync(dir) && join(dir, "..") !== dir) dir = join(dir, "..");
  accessSync(dir, constants.W_OK | constants.X_OK);
}

/** After each new receipt line, under the log lock. `lines` reads the whole log: only when the head is not at `prev`. */
export function advanceHead(root: string, prev: string | null, line: string, lines: () => string[], signedByFolder = false): void {
  const k = folderKey(root);
  const f = lookup<ReceiptHead>("heads", root);
  const h = f?.via === "copy" ? undefined : f?.rec;
  // No key can be read (someone wrote into .stet/keys while a call ran; the gateway signs with its own key): the
  // record of this path goes on. Without one, the new record says so.
  const noKey = !k.sha256;
  const now = new Date().toISOString();
  let count: number;
  let broken = h?.broken ?? (noKey && !f ? ({ problem: "key_changed", count: 0, seen_at: now } as const) : undefined);
  if ((f?.key || noKey) && goodHead(h) && prev === h.last_sha256) count = h.count + 1;
  else {
    const all = lines();
    count = all.length;
    if (f && f.via !== "copy" && !broken) {
      if (!goodHead(h)) broken = { problem: "truncated", count: 0, seen_at: now };
      else if (!(f.key || noKey) || !holds(all, h)) broken = { problem: f.key || noKey ? "truncated" : "key_changed", count: h.count, last_sha256: h.last_sha256, seen_at: now };
    }
  }
  const head: ReceiptHead = { key_sha256: k.sha256 ?? h?.key_sha256, count, last_sha256: sha(line), ts: now, ...(f?.via !== "copy" && h?.accepted ? { accepted: h.accepted } : {}), ...(broken ? { broken } : {}) };
  writeRecord(recordPath("heads", root), { v: 2, path: realRoot(root), proven: noKey ? f?.rec?.proven === true : k.proven || signedByFolder, ...head });
}

/** A person accepted the log as it is (stet receipts accept-head): the head is its last line. Under the log lock. */
export function acceptHead(root: string, lines: string[]): void {
  const f = lookup<ReceiptHead>("heads", root);
  if (f?.via !== "path" || !f.rec || !lines.length) return;
  const { broken: _, ...rec } = f.rec;
  writeRecord(f.file, { ...rec, count: lines.length, accepted: { count: lines.length, sha256: prefixSha(lines.length, (i) => sha(lines[i]!)) }, last_sha256: sha(lines.at(-1)!) });
}

// ---------- risk policy ----------

const globCache = new Map<string, RegExp>();
function globRe(g: string): RegExp {
  let re = globCache.get(g);
  if (!re) {
    const body = g
      .split("**/")
      .map((part) => part.split("**").map((p) => p.split("*").map((x) => x.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join("[^/]*")).join(".*"))
      .join("(?:.*/)?");
    re = new RegExp(`^${body}$`, "s");
    globCache.set(g, re);
  }
  return re;
}

/** True when the folder's config says a fact with one of these names is high risk (risk.high_paths globs). */
export function highRiskPath(root: string, ...names: (string | undefined)[]): boolean {
  return loadConfig(root).risk.high_paths.some((g) => names.some((n) => n !== undefined && globRe(g).test(n)));
}
