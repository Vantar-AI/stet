// The Stet issuer side: root and issuing keys, key documents, the issuance log and the revocation list.
// SECURITY CODE (rope 1). Format: AGENT-CERT.md. The code is public; it is useless without the Stet keys.
import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import { hostname } from "node:os";
import { join } from "node:path";
import { randomBytes, type KeyObject } from "node:crypto";
import { canonical, generateEd25519, keyFingerprint, publicKeyAlg, publicPemOf, samePublicKey, sealWith, sha, verifySealed, type SigningKey } from "./keys";
import { today } from "./spec";

export const STET_ISSUER_NAME = "Vantar Group LLC (Stet)";
// "status" (since 0.20, plan-status-key.md): may sign only the revocation list, never a certificate or a log line.
export type KeyRole = "issuing" | "auditor" | "status";
export const KEY_ROLES: KeyRole[] = ["issuing", "auditor", "status"];
/** The roles whose signature makes a certificate or a log line. Never "status". */
export const CERT_ROLES: KeyRole[] = ["issuing", "auditor"];
export const KEY_REVOKE_REASONS = ["key_compromise", "license_end", "retired"] as const;
export const CERT_REVOKE_REASONS = ["key_compromise", "mandate_breach", "operator_request", "non_payment", "misstatement"] as const;
export type CertRevokeReason = (typeof CERT_REVOKE_REASONS)[number];

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/** Now as ISO time; with STET_TODAY set (tests, CI) it is that day at 00:00 UTC. */
export const nowIso = () => (process.env.STET_TODAY ? `${today()}T00:00:00.000Z` : new Date().toISOString());
const KEY_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
export const SERIAL_RE = /^sac_\d{4}_\d{6}$/;

/** A key the root delegates to: signed by the root. */
export interface KeyDoc {
  v: 1;
  type: "stet-key";
  key_id: string;
  role: KeyRole;
  public_key: string; // Ed25519 SPKI PEM
  not_before: string; // YYYY-MM-DD
  not_after: string; // YYYY-MM-DD
  auditor?: string; // auditor:<id>, only for role auditor
  root_sha256: string; // fingerprint of the root that signed this
  sig: string;
}

export interface KeyRevocation {
  v: 1;
  type: "stet-key-revocation";
  key_id: string;
  revoked_on: string;
  reason: (typeof KEY_REVOKE_REASONS)[number];
  root_sha256: string;
  sig: string;
}

/** /.well-known/stet-issuer.json. The container is not signed; every key document and key revocation in it is. */
export interface IssuerDoc {
  v: 1;
  type: "stet-issuer";
  name: string;
  root: string; // root public key, SPKI PEM
  keys: KeyDoc[];
  revoked_keys: KeyRevocation[];
  accredited_testers?: TesterDoc[]; // since 0.13: testers whose evidence counts for audited (EVIDENCE.md)
}

/** An accredited tester (since 0.13): the root says whose red-team (or other) evidence counts for audited. */
export interface TesterDoc {
  v: 1;
  type: "stet-tester";
  domain: string;
  kinds: string[];
  not_after: string; // YYYY-MM-DD
  root_sha256: string;
  sig: string;
}

export interface RevocationEntry {
  serial: string;
  reason: CertRevokeReason;
  revoked_at: string; // ISO time
}

export interface RevocationList {
  v: 1;
  type: "stet-revocations";
  updated: string;
  next_update?: string; // since 0.13: ISO time; after it the list is stale and must not be trusted for a kill switch
  key_id: string; // issuing or (since 0.20) status key that signed the list
  entries: RevocationEntry[];
  /** Since 0.20: the log when the list was signed (lines, sha256 of the last line). A verifier with the log checks it. */
  log_head?: LogHead;
  sig: string;
}

/** Default time from `updated` to `next_update`: the issuer re-signs the list at least this often (stet issuer refresh-status). */
export const DEFAULT_NEXT_UPDATE_HOURS = 24;

/** The longest time from `updated` to `next_update`. The issuer refuses more, and so does every verifier (verifyRevocations). */
export const MAX_NEXT_UPDATE_HOURS = 31 * 24;
/** Clock skew a verifier allows around `updated` and `next_update`. */
export const NEXT_UPDATE_SKEW_MS = 5 * 60 * 1000;

const ISO_UTC_RE = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/;
/** The time of an ISO UTC string with Z ("2026-12-01T00:00:00.000Z"), else undefined. Nothing else counts as a time. */
export function isoUtcMs(v: unknown): number | undefined {
  if (typeof v !== "string" || !ISO_UTC_RE.test(v)) return undefined;
  const t = Date.parse(v);
  return Number.isNaN(t) ? undefined : t;
}

/** "24h" / "7d" → hours. Between 1 hour and 31 days. */
export function parseNextUpdate(v: string | undefined): number {
  if (v === undefined) return DEFAULT_NEXT_UPDATE_HOURS;
  const m = /^(\d{1,4})(h|d)$/.exec(v.trim());
  const h = m ? Number(m[1]) * (m[2] === "d" ? 24 : 1) : NaN;
  if (!m || h < 1 || h > MAX_NEXT_UPDATE_HOURS) throw new Error("--next-update must look like 24h or 7d (1 hour to 31 days)");
  return h;
}

export const nextUpdateAfter = (ts: string, hours = DEFAULT_NEXT_UPDATE_HOURS) => new Date(Date.parse(ts) + hours * 3_600_000).toISOString();

/** A signed revocation list with `updated` and `next_update`. */
export function signRevocations(priv: KeyObject, keyId: string, entries: RevocationEntry[], ts: string, hours = DEFAULT_NEXT_UPDATE_HOURS, logHead?: LogHead): RevocationList {
  return sealWith(priv, { v: 1 as const, type: "stet-revocations" as const, updated: ts, next_update: nextUpdateAfter(ts, hours), key_id: keyId, entries, ...(logHead ? { log_head: logHead } : {}) });
}

export interface LogHead {
  count: number;
  sha256: string;
}

/** The head of a log: number of lines and sha256 of the last raw line (the same hash as the next line's prev). */
export function logHeadOf(lines: string[]): LogHead | undefined {
  return lines.length ? { count: lines.length, sha256: sha(lines[lines.length - 1]!) } : undefined;
}

/**
 * Since 0.20: a list with log_head must come with a log at least that long whose line `count` has that hash. Else the
 * registry serves an older log than the list was signed for, and a newer revoke line may be missing.
 */
export function logHeadProblem(list: RevocationList | undefined, lines: string[] | undefined): string | undefined {
  const h = list?.log_head;
  if (h === undefined || !lines) return undefined;
  if (typeof h !== "object" || !Number.isInteger(h.count) || h.count < 1 || typeof h.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(h.sha256)) return "the revocation list has a bad log_head";
  if (lines.length < h.count) return `the log has ${lines.length} lines, the revocation list was signed for ${h.count}: the log is older than the list`;
  if (sha(lines[h.count - 1]!) !== h.sha256) return `log line ${h.count - 1} is not the one the revocation list was signed for`;
  return undefined;
}

export type LogEvent = "issue" | "renew" | "revoke" | "key" | "tester";

export interface LogEntry {
  v: 1;
  seq: number;
  ts: string;
  event: LogEvent;
  serial?: string; // issue, renew, revoke
  cert_sha256?: string; // issue, renew: sha256 of the canonical JSON of the full certificate
  reason?: string; // revoke, key revocation; renew: build_change or scheduled
  renews?: string; // renew: the serial this certificate replaces
  key_ref?: string; // key: the key_id that was delegated or revoked; tester: the tester's domain
  tester_sha256?: string; // tester: sha256 of the canonical JSON of the root-signed tester entry (absent on removal)
  evidence_sha256?: string; // issue, renew with hardware (since 0.13): the attestation evidence, used once
  attest_nonce?: string; // issue, renew with hardware: the issuer nonce in the binding, used once
  min_tcb?: "none"; // issue, renew with sev-snp hardware: the policy had no min_tcb (any firmware passed)
  extra_root_sha256?: string; // issue, renew with hardware (since 0.14): the chain ended in this --trust-extra-root key, not a pinned root
  // issue, renew with inference (since 0.15): one item per provider; evidence_sha256 and nonce are used once in the state
  inference?: { provider: string; evidence_sha256?: string; nonce?: string; min_tcb?: "none"; extra_root_sha256?: string; host_data?: string }[];
  key_id: string; // key that signed this line ("root" for key events)
  prev: string | null; // sha256 of the previous raw line
  sig: string;
}

export type KeyCheck = { ok: true; key: KeyDoc } | { ok: false; why: string; key?: KeyDoc };

const rootTrusted = (issuer: IssuerDoc, roots: string[]) => roots.some((r) => samePublicKey(r, issuer.root));

function rootFp(issuer: IssuerDoc): string | undefined {
  try {
    return keyFingerprint(issuer.root);
  } catch {
    return undefined;
  }
}

/** Is this key revoked by a valid root signature? */
export function keyRevoked(issuer: IssuerDoc, keyId: string): KeyRevocation | undefined {
  const fp = rootFp(issuer);
  return (issuer.revoked_keys ?? []).find((r) => r.key_id === keyId && r.root_sha256 === fp && verifySealed(issuer.root, r));
}

/**
 * Find a key in the issuer document and check that it chains to a trusted root:
 * the issuer root is pinned, the key document is signed by it, the key is not revoked,
 * and (when `on` is given) the date is inside the key's validity.
 */
export function trustedKey(issuer: IssuerDoc | undefined, keyId: string, roots: string[], opts: { on?: string; roles?: KeyRole[] } = {}): KeyCheck {
  if (!issuer || issuer.type !== "stet-issuer" || typeof issuer.root !== "string" || !Array.isArray(issuer.keys)) return { ok: false, why: "no valid issuer document" };
  if (!roots.length) return { ok: false, why: "no trusted Stet root is configured in this version of stet" };
  if (!rootTrusted(issuer, roots)) return { ok: false, why: "the issuer root is not a trusted Stet root" };
  const matches = issuer.keys.filter((k) => k?.key_id === keyId);
  if (!matches.length) return { ok: false, why: `unknown key ${keyId}` };
  if (matches.length > 1) return { ok: false, why: `key id ${keyId} appears more than once` };
  const key = matches[0]!;
  if (key.type !== "stet-key" || key.root_sha256 !== rootFp(issuer) || !verifySealed(issuer.root, key)) return { ok: false, why: `key ${keyId} is not signed by the issuer root`, key };
  if (!KEY_ROLES.includes(key.role)) return { ok: false, why: `key ${keyId} has an unknown role`, key };
  // Issuer and auditor keys are Ed25519 only (P-256 is for receipt and gateway keys, since 0.13).
  if (publicKeyAlg(key.public_key) !== "ed25519") return { ok: false, why: `key ${keyId} is not an Ed25519 key`, key };
  if (opts.roles && !opts.roles.includes(key.role)) return { ok: false, why: `key ${keyId} has role ${key.role}`, key };
  const rev = keyRevoked(issuer, keyId);
  if (rev) return { ok: false, why: `key ${keyId} was revoked on ${rev.revoked_on} (${rev.reason})`, key };
  if (opts.on && (opts.on < key.not_before || opts.on > key.not_after)) return { ok: false, why: `key ${keyId} is valid ${key.not_before} to ${key.not_after}, not on ${opts.on}`, key };
  return { ok: true, key };
}

/** Check a signed object made by `keyId`: "root" means the issuer root itself. */
export function signedByTrusted(doc: { sig?: unknown }, keyId: string, issuer: IssuerDoc | undefined, roots: string[], opts: { on?: string; roles?: KeyRole[] }): string | undefined {
  if (keyId === "root") {
    if (!issuer || !roots.length || !rootTrusted(issuer, roots)) return "the issuer root is not a trusted Stet root";
    return verifySealed(issuer.root, doc) ? undefined : "bad signature by the root";
  }
  const k = trustedKey(issuer, keyId, roots, opts);
  if (!k.ok) return k.why;
  return verifySealed(k.key.public_key, doc) ? undefined : `bad signature by ${keyId}`;
}

export function verifyRevocations(list: RevocationList | undefined, issuer: IssuerDoc | undefined, roots: string[]): { ok: boolean; why?: string } {
  if (!list || list.type !== "stet-revocations" || !Array.isArray(list.entries) || typeof list.key_id !== "string") return { ok: false, why: "not a stet revocation list" };
  const why = signedByTrusted(list, list.key_id, issuer, roots, { roles: ["issuing", "status"] });
  if (why) return { ok: false, why };
  // Review R-004: a status key always writes log_head (since 0.20), so a status-signed list without it is refused.
  if (list.log_head === undefined && issuer?.keys.find((k) => k?.key_id === list.key_id)?.role === "status") return { ok: false, why: `the revocation list is signed by status key ${list.key_id} but has no log_head` };
  // The times are what every freshness rule stands on, so their form is fixed: ISO UTC with Z, as every Stet issuer
  // writes them (toISOString). Anything else (missing, a number, no time zone, a date only) is refused here, for
  // every verifier at once, and never reaches a comparison that a NaN would pass.
  const up = isoUtcMs(list.updated);
  if (up === undefined) return { ok: false, why: `the revocation list has no valid updated time (${JSON.stringify(list.updated) ?? "missing"}): it must be ISO UTC, like 2026-12-01T00:00:00.000Z` };
  if (list.next_update === undefined) {
    // Issuers before 0.13 wrote no next_update; such a list still verifies (its age is the reader's problem: a
    // warning in verifyCert, --status-max-age in the kill switch). A status key (since 0.20) always writes one.
    if (issuer?.keys.find((k) => k?.key_id === list.key_id)?.role === "status") return { ok: false, why: `the revocation list is signed by status key ${list.key_id} but has no next_update` };
    return { ok: true };
  }
  const nu = isoUtcMs(list.next_update);
  if (nu === undefined) return { ok: false, why: `the revocation list has a next_update that is not an ISO UTC time (${JSON.stringify(list.next_update)})` };
  if (nu <= up) return { ok: false, why: `next_update ${String(list.next_update)} is not later than updated ${String(list.updated)}` };
  // No issuer signs a list for longer than MAX_NEXT_UPDATE_HOURS (parseNextUpdate). A list that claims more would
  // pass for years and hide every later revocation, so it is refused whoever signed it. No clock is needed.
  if (nu - up > MAX_NEXT_UPDATE_HOURS * 3_600_000) return { ok: false, why: `next_update ${String(list.next_update)} is more than 31 days after updated ${String(list.updated)}` };
  return { ok: true };
}

export interface LogCheck {
  ok: boolean;
  count: number;
  problems: { seq: number; problem: string }[];
  entries: LogEntry[];
}

/** Verify the issuance log: JSON, sequence numbers, hash chain, and each line's signature by a trusted key. */
export function verifyLog(lines: string[], issuer: IssuerDoc | undefined, roots: string[]): LogCheck {
  const problems: LogCheck["problems"] = [];
  const entries: LogEntry[] = [];
  let prev: string | null = null;
  for (const [i, line] of lines.entries()) {
    let e: LogEntry;
    try {
      e = JSON.parse(line) as LogEntry;
    } catch {
      problems.push({ seq: i, problem: "bad_json" });
      prev = line;
      continue;
    }
    if (e.seq !== i) problems.push({ seq: i, problem: "bad_seq" });
    if (e.prev !== (prev === null ? null : sha(prev))) problems.push({ seq: i, problem: "broken_chain" });
    const why = typeof e.key_id === "string" ? signedByTrusted(e, e.key_id, issuer, roots, { on: typeof e.ts === "string" ? e.ts.slice(0, 10) : undefined, roles: CERT_ROLES }) : "no key_id";
    if (why) problems.push({ seq: i, problem: `bad_signature: ${why}` });
    // Key and tester events are root decisions: an issuing or auditor key must not write them.
    else if ((e.event === "key" || e.event === "tester") && e.key_id !== "root") problems.push({ seq: i, problem: `bad_signature: a ${e.event} event must be signed by the root, not ${e.key_id}` });
    entries.push(e);
    prev = line;
  }
  return { ok: problems.length === 0, count: lines.length, problems, entries };
}

// ---------- issuer state folder (offline, on the key owner's machine) ----------

export function statePaths(state: string) {
  return {
    issuer: join(state, "issuer.json"),
    certs: join(state, "certs"),
    revoked: join(state, "revoked.json"),
    log: join(state, "log.jsonl"),
  };
}

const readJson = <T>(p: string): T => JSON.parse(readFileSync(p, "utf8")) as T;
const writeJson = (p: string, v: unknown) => writeFileSync(p, JSON.stringify(v, null, 2) + "\n");

export function loadIssuer(state: string): IssuerDoc {
  const p = statePaths(state).issuer;
  if (!existsSync(p)) throw new Error(`no issuer.json in ${state}: run stet issuer delegate first`);
  return readJson<IssuerDoc>(p);
}

export function loadRevocations(state: string): RevocationList | undefined {
  const p = statePaths(state).revoked;
  return existsSync(p) ? readJson<RevocationList>(p) : undefined;
}

export function readLogLines(state: string): string[] {
  const p = statePaths(state).log;
  return existsSync(p) ? readFileSync(p, "utf8").split("\n").filter(Boolean) : [];
}

/** Append one signed, hash-chained line to the issuance log. */
export function appendLog(state: string, priv: SigningKey, keyId: string, e: Omit<LogEntry, "v" | "seq" | "ts" | "prev" | "sig" | "key_id">, ts = nowIso(), beforeWrite?: () => void): LogEntry {
  // Under the state lock: two writers must not read the same last line and both append a line with the same seq.
  return withStateLock(state, () => {
    const lines = readLogLines(state);
    const last = lines[lines.length - 1];
    // Sign first: an external signer can fail (timeout, wrong PIN). Then nothing is written.
    const entry = sealWith(priv, { v: 1 as const, seq: lines.length, ts, ...e, key_id: keyId, prev: last === undefined ? null : sha(last) });
    mkdirSync(state, { recursive: true });
    beforeWrite?.();
    appendFileSync(statePaths(state).log, JSON.stringify(entry) + "\n");
    return entry;
  });
}

/**
 * A root change (since 0.20): `change` checks the issuer document and returns the new one (it must not write). Under
 * the state lock: check, sign the log line, then write issuer.json and the line. A signature that fails (an external
 * root signer: timeout, wrong PIN, no touch) leaves the state as it was.
 */
function rootChange(state: string, root: SigningKey, change: (issuer: IssuerDoc | undefined) => IssuerDoc, e: Omit<LogEntry, "v" | "seq" | "ts" | "prev" | "sig" | "key_id">, ts?: string): void {
  withStateLock(state, () => {
    const p = statePaths(state);
    const next = change(existsSync(p.issuer) ? loadIssuer(state) : undefined);
    if (!samePublicKey(next.root, publicPemOf(root))) throw new Error("this root key is not the root of the issuer.json in --state");
    // Review X-001: issuer.json goes to a temp file first and replaces the old one only after the log line is
    // appended. A crash in between leaves a log line for a change that is not in issuer.json (harmless: the key is
    // not trusted, the step can run again), never a key or revocation in issuer.json without its log line.
    const tmp = `${p.issuer}.tmp-${randomBytes(6).toString("hex")}`;
    try {
      appendLog(state, root, "root", e, ts, () => writeJson(tmp, next));
      renameSync(tmp, p.issuer);
    } finally {
      if (existsSync(tmp)) unlinkSync(tmp);
    }
  });
}

// ---------- state lock (review M-3, L-1, L-2) ----------

export const LOCK_FILE = ".lock";
const BREAK_FILE = ".lock.break"; // short guard: every removal of .lock happens under it, after an identity check
const LOCK_TIMEOUT_MS = 15_000;
const LOCK_STALE_MS = 120_000;
const BREAK_STALE_MS = 10_000;
const held = new Map<string, { token: string; ino: number; depth: number }>();

interface LockDoc {
  pid: number;
  host: string;
  ts: number; // ms since 1970
  token: string;
}

const sleepMs = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}

/** The lock file's identity and content: inode plus the parsed document (undefined when unreadable). */
function readLockAt(path: string): { ino: number; mtimeMs: number; doc?: LockDoc } | undefined {
  let st;
  try {
    st = statSync(path);
  } catch {
    return undefined;
  }
  let doc: LockDoc | undefined;
  try {
    const d = JSON.parse(readFileSync(path, "utf8")) as LockDoc;
    if (typeof d?.token === "string" && Number.isInteger(d.pid) && typeof d.ts === "number" && typeof d.host === "string") doc = d;
  } catch {}
  return { ino: st.ino, mtimeMs: st.mtimeMs, doc };
}

/**
 * Why a lock is stale, or undefined while its holder may still run (review L-1). On this host only a gone process
 * makes it stale: a slow live holder keeps its lock however old. The age counts only for a lock from another host
 * (its process cannot be checked) or an unreadable one (a holder that died while writing it).
 */
function staleWhy(l: { mtimeMs: number; doc?: LockDoc }, staleMs: number, now: number): string | undefined {
  const d = l.doc;
  if (!d) return now - l.mtimeMs > staleMs ? "unreadable and old" : undefined;
  if (d.host === hostname()) return d.pid !== process.pid && !pidAlive(d.pid) ? `process ${d.pid} is gone` : undefined;
  return now - d.ts > staleMs ? `from ${d.host}, older than ${staleMs} ms` : undefined;
}

function createExclusive(path: string, doc: LockDoc): boolean {
  let fd: number;
  try {
    fd = openSync(path, "wx", 0o600);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "EEXIST") return false;
    throw e;
  }
  try {
    writeSync(fd, JSON.stringify(doc));
  } finally {
    closeSync(fd);
  }
  return true;
}

/**
 * Run `remove` under the break guard (<state>/.lock.break, O_EXCL). Only code under the guard ever unlinks .lock,
 * and only after it checked that .lock is still the file it means (same inode and token): so a lock that another
 * process made in the meantime is never removed or replaced (review L-2). The guard is held for microseconds; a
 * guard whose process is gone (or, from another host, older than 10 s) is removed.
 */
function underBreakGuard(state: string, timeoutMs: number, remove: () => void): void {
  const guard = join(state, BREAK_FILE);
  const me: LockDoc = { pid: process.pid, host: hostname(), ts: Date.now(), token: randomBytes(16).toString("hex") };
  const start = Date.now();
  while (!createExclusive(guard, me)) {
    const g = readLockAt(guard);
    if (g && staleWhy(g, BREAK_STALE_MS, Date.now())) {
      try {
        if (readLockAt(guard)?.ino === g.ino) unlinkSync(guard);
      } catch {}
      continue;
    }
    if (Date.now() - start > timeoutMs) throw new Error(`the issuer state ${state} is busy (${guard}): try again; if no stet issuer command runs, remove ${guard}`);
    sleepMs(5);
  }
  try {
    remove();
  } finally {
    if (readLockAt(guard)?.doc?.token === me.token) unlinkSync(guard);
  }
}

/** Remove .lock only if it is still exactly `seen` (inode and token), under the break guard. */
function removeIfSame(state: string, path: string, seen: { ino: number; doc?: LockDoc }, timeoutMs: number): void {
  underBreakGuard(state, timeoutMs, () => {
    const now = readLockAt(path);
    if (now && now.ino === seen.ino && (now.doc?.token ?? null) === (seen.doc?.token ?? null)) unlinkSync(path);
  });
}

/**
 * Run `fn` holding the issuer state lock (<state>/.lock, created with O_EXCL). Reentrant in one process. Waits up to
 * timeoutMs for another holder. A lock is broken only when stale (see staleWhy) and only if it is still the same
 * file. Issue and renew hold it from the reuse checks to the log line (review M-3), appendLog always.
 * `what` names the locked thing in the timeout error (default "issuer state"; writeReceipt uses "receipt log").
 */
export function withStateLock<T>(state: string, fn: () => T, o: { timeoutMs?: number; staleMs?: number; what?: string } = {}): T {
  mkdirSync(state, { recursive: true });
  const path = join(state, LOCK_FILE);
  const mine = held.get(path);
  if (mine) {
    mine.depth++;
    try {
      return fn();
    } finally {
      mine.depth--;
    }
  }
  const timeoutMs = o.timeoutMs ?? LOCK_TIMEOUT_MS;
  const staleMs = o.staleMs ?? LOCK_STALE_MS;
  const token = randomBytes(16).toString("hex");
  const start = Date.now();
  for (;;) {
    if (createExclusive(path, { pid: process.pid, host: hostname(), ts: Date.now(), token })) break;
    const l = readLockAt(path);
    if (l && staleWhy(l, staleMs, Date.now())) {
      removeIfSame(state, path, l, timeoutMs);
      continue;
    }
    if (Date.now() - start > timeoutMs) throw new Error(`the ${o.what ?? "issuer state"} ${state} is locked by another stet process${l?.doc ? ` (pid ${l.doc.pid} on ${l.doc.host})` : ""}: try again; if no stet ${o.what ? "" : "issuer "}command runs, remove ${path}`);
    sleepMs(25 + Math.floor(Math.random() * 25));
  }
  const ino = readLockAt(path)!.ino;
  held.set(path, { token, ino, depth: 1 });
  try {
    return fn();
  } finally {
    held.delete(path);
    removeIfSame(state, path, { ino, doc: { pid: process.pid, host: hostname(), ts: 0, token } }, timeoutMs);
  }
}

/** Write a new key pair. The private key file is mode 0600; move it into a password manager and delete it. */
export function keygen(role: "root" | KeyRole, outDir: string): { private: string; public: string; sha256: string } {
  mkdirSync(outDir, { recursive: true });
  const priv = join(outDir, `${role}.private.pem`);
  const pub = join(outDir, `${role}.pub.pem`);
  if (existsSync(priv) || existsSync(pub)) throw new Error(`${priv} or ${pub} exists already: refusing to overwrite a key`);
  const k = generateEd25519();
  writeFileSync(priv, k.privatePem, { mode: 0o600 });
  writeFileSync(pub, k.publicPem);
  return { private: priv, public: pub, sha256: keyFingerprint(k.publicPem) };
}

export interface DelegateInput {
  publicPem: string;
  role: KeyRole;
  keyId: string;
  validFrom?: string;
  validUntil: string;
  auditor?: string;
  name?: string; // issuer name, used only when issuer.json is created
  ts?: string;
}

/** The root signs a key document and adds it to the issuer document. Creates issuer.json on first use. */
export function delegate(state: string, rootPriv: SigningKey, input: DelegateInput): KeyDoc {
  if (!KEY_ID_RE.test(input.keyId) || input.keyId === "root" || input.keyId === "self") throw new Error("--key-id must be lowercase letters, digits, '.', '_' or '-' (not 'root' or 'self')");
  if (!KEY_ROLES.includes(input.role)) throw new Error("--role must be issuing, auditor or status");
  const from = input.validFrom ?? today();
  if (!DATE_RE.test(from) || !DATE_RE.test(input.validUntil) || input.validUntil < from) throw new Error("--valid-from / --valid-until must be YYYY-MM-DD, until after from");
  if (input.role === "auditor" && !/^auditor:[a-z0-9][a-z0-9._-]*$/.test(input.auditor ?? "")) throw new Error("an auditor key needs --auditor auditor:<id>");
  keyFingerprint(input.publicPem); // throws on a bad key
  if (publicKeyAlg(input.publicPem) !== "ed25519") throw new Error("issuing and auditor keys must be Ed25519");
  const rootPub = publicPemOf(rootPriv);
  if (publicKeyAlg(rootPub) !== "ed25519") throw new Error("the root key must be Ed25519");
  mkdirSync(state, { recursive: true });
  // The checks run before the root signs (no PIN or touch for a request that fails) and again under the lock.
  const check = (existing: IssuerDoc | undefined): IssuerDoc => {
    const issuer: IssuerDoc = existing ?? { v: 1, type: "stet-issuer", name: input.name ?? STET_ISSUER_NAME, root: rootPub, keys: [], revoked_keys: [] };
    if (!samePublicKey(issuer.root, rootPub)) throw new Error("this root key is not the root of the issuer.json in --state");
    if (issuer.keys.some((k) => k.key_id === input.keyId)) throw new Error(`key id ${input.keyId} exists already`);
    // One key, one role (since 0.20): a status key that is also an issuing key would put a certificate key on the server.
    if (issuer.keys.some((k) => samePublicKey(k.public_key, input.publicPem))) throw new Error("this public key is delegated already: use a new key for each role");
    if (samePublicKey(input.publicPem, rootPub)) throw new Error("never delegate the root key to itself: make a separate issuing key");
    return issuer;
  };
  check(existsSync(statePaths(state).issuer) ? loadIssuer(state) : undefined);
  const doc = sealWith(rootPriv, {
    v: 1 as const,
    type: "stet-key" as const,
    key_id: input.keyId,
    role: input.role,
    public_key: input.publicPem,
    not_before: from,
    not_after: input.validUntil,
    auditor: input.role === "auditor" ? input.auditor : undefined,
    root_sha256: keyFingerprint(rootPub),
  });
  rootChange(state, rootPriv, (existing) => {
    const issuer = check(existing);
    return { ...issuer, keys: [...issuer.keys, doc] };
  }, { event: "key", key_ref: input.keyId }, input.ts);
  return doc;
}

/** sha256 of the canonical JSON of a tester entry (sig included): the root's log line names it. */
export const testerSha = (t: TesterDoc) => sha(canonical(t));

/**
 * Is `domain` an accredited tester for `kind` on day `on`? The entry must be signed by a trusted root. With a
 * verified issuance log (pass its entries only when it verifies), the newest root-signed `tester` line for the
 * domain decides: a removal ends the accreditation, and an accreditation counts only when the issuer document's
 * entry is exactly the one that line names (tester_sha256). So an older issuer document cannot bring back a
 * removed tester or a wider entry, as long as the verifier sees the newer log. Without a signed log head, an old
 * issuer document served together with an older valid log prefix is still accepted (AGENT-CERT.md).
 */
export function testerAccredited(issuer: IssuerDoc | undefined, roots: string[], domain: string, kind: string, on: string, logEntries?: LogEntry[]): { ok: boolean; why?: string } {
  if (!issuer || !roots.length || !rootTrusted(issuer, roots)) return { ok: false, why: "no trusted issuer document" };
  const fp = rootFp(issuer);
  const t = (issuer.accredited_testers ?? []).find((x) => x?.domain === domain && x.type === "stet-tester" && x.root_sha256 === fp && verifySealed(issuer.root, x));
  if (!t) return { ok: false, why: `${domain} is not an accredited tester` };
  if (!Array.isArray(t.kinds) || !t.kinds.includes(kind)) return { ok: false, why: `${domain} is accredited for ${(t.kinds ?? []).join(", ")}, not ${kind}` };
  if (on > t.not_after) return { ok: false, why: `${domain} was accredited until ${t.not_after}` };
  const last = [...(logEntries ?? [])].reverse().find((e) => e.event === "tester" && e.key_ref === domain && e.key_id === "root");
  if (last && last.reason === "removed") return { ok: false, why: `${domain} was removed from the accredited testers on ${last.ts.slice(0, 10)}` };
  if (last && last.tester_sha256 !== testerSha(t)) return { ok: false, why: `the issuer document's entry for ${domain} is not the root's latest (log line ${last.seq}): the issuer document is out of date` };
  return { ok: true };
}

const TESTER_DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
export const TESTER_KINDS = ["redteam", "guardrail", "sandbox", "monitoring", "other"];

/** The root accredits a tester (or replaces its entry): signed entry in issuer.json and a `tester` log line. */
export function addTester(state: string, rootPriv: SigningKey, input: { domain: string; kinds: string[]; notAfter: string; ts?: string }): TesterDoc {
  if (!TESTER_DOMAIN_RE.test(input.domain)) throw new Error("the tester domain must be a lowercase DNS name like redteam.example");
  if (!input.kinds.length || input.kinds.some((k) => !TESTER_KINDS.includes(k))) throw new Error(`--kinds must be a list of ${TESTER_KINDS.join(", ")}`);
  if (!DATE_RE.test(input.notAfter)) throw new Error("--not-after must be YYYY-MM-DD");
  const issuer = loadIssuer(state);
  if (!samePublicKey(issuer.root, publicPemOf(rootPriv))) throw new Error("this root key is not the root of the issuer.json in --state");
  const doc = sealWith(rootPriv, { v: 1 as const, type: "stet-tester" as const, domain: input.domain, kinds: [...new Set(input.kinds)].sort(), not_after: input.notAfter, root_sha256: keyFingerprint(issuer.root) });
  rootChange(state, rootPriv, (cur) => {
    if (!cur) throw new Error(`no issuer.json in ${state}`);
    return { ...cur, accredited_testers: [...(cur.accredited_testers ?? []).filter((t) => t.domain !== input.domain), doc].sort((a, b) => (a.domain < b.domain ? -1 : 1)) };
  }, { event: "tester", key_ref: input.domain, tester_sha256: testerSha(doc), reason: `accredited: ${doc.kinds.join(",")} until ${doc.not_after}` }, input.ts);
  return doc;
}

/** The root removes a tester: the entry leaves issuer.json and a `tester` log line with reason `removed` stays. */
export function removeTester(state: string, rootPriv: SigningKey, domain: string, ts?: string): void {
  const check = (cur: IssuerDoc | undefined): IssuerDoc => {
    if (!cur) throw new Error(`no issuer.json in ${state}: run stet issuer delegate first`);
    if (!samePublicKey(cur.root, publicPemOf(rootPriv))) throw new Error("this root key is not the root of the issuer.json in --state");
    if (!(cur.accredited_testers ?? []).some((t) => t.domain === domain)) throw new Error(`${domain} is not an accredited tester`);
    return { ...cur, accredited_testers: (cur.accredited_testers ?? []).filter((t) => t.domain !== domain) };
  };
  check(loadIssuer(state));
  rootChange(state, rootPriv, check, { event: "tester", key_ref: domain, reason: "removed" }, ts);
}

/** The root revokes an issuing, auditor or status key (compromise, license end, retired). */
export function revokeKey(state: string, rootPriv: SigningKey, keyId: string, reason: KeyRevocation["reason"], ts?: string): KeyRevocation {
  if (!KEY_REVOKE_REASONS.includes(reason)) throw new Error(`--reason must be one of ${KEY_REVOKE_REASONS.join(", ")}`);
  const check = (cur: IssuerDoc | undefined): IssuerDoc => {
    if (!cur) throw new Error(`no issuer.json in ${state}: run stet issuer delegate first`);
    if (!samePublicKey(cur.root, publicPemOf(rootPriv))) throw new Error("this root key is not the root of the issuer.json in --state");
    if (!cur.keys.some((k) => k.key_id === keyId)) throw new Error(`unknown key ${keyId}`);
    if (keyRevoked(cur, keyId)) throw new Error(`key ${keyId} is revoked already`);
    return cur;
  };
  const issuer = check(loadIssuer(state));
  const rev = sealWith(rootPriv, { v: 1 as const, type: "stet-key-revocation" as const, key_id: keyId, revoked_on: today(), reason, root_sha256: keyFingerprint(issuer.root) });
  rootChange(state, rootPriv, (cur) => {
    const c = check(cur);
    return { ...c, revoked_keys: [...(c.revoked_keys ?? []), rev] };
  }, { event: "key", key_ref: keyId, reason: `revoked: ${reason}` }, ts);
  return rev;
}

/** The key document in issuer.json that belongs to this private key. It must be trusted under the state's own root today. */
export function signerFor(state: string, priv: KeyObject, roles: KeyRole[] = CERT_ROLES): KeyDoc {
  const issuer = loadIssuer(state);
  const pub = publicPemOf(priv);
  if (samePublicKey(pub, issuer.root)) throw new Error("this is the root key: sign certificates with an issuing key, never the root");
  const doc = issuer.keys.find((k) => samePublicKey(k.public_key, pub));
  if (!doc) throw new Error("this key is not delegated in issuer.json: run stet issuer delegate first");
  const k = trustedKey(issuer, doc.key_id, [issuer.root], { on: today(), roles });
  if (!k.ok) throw new Error(`cannot sign with ${doc.key_id}: ${k.why}`);
  return k.key;
}

/** The log's sequence numbers and hash chain, without the line signatures. */
function logChainProblem(lines: string[]): string | undefined {
  let prev: string | null = null;
  for (const [i, line] of lines.entries()) {
    let e: LogEntry;
    try {
      e = JSON.parse(line) as LogEntry;
    } catch {
      return `line ${i} is not JSON`;
    }
    if (e.seq !== i) return `line ${i} has seq ${e.seq}`;
    if (e.prev !== prev) return `line ${i} does not chain to line ${i - 1}`;
    prev = sha(line);
  }
  return undefined;
}

/**
 * Checks before a key signs the revocation list of a state folder (refresh: S-001, S-006; revoke: review R-002):
 * the list there is signed by a delegated issuing or status key (a retired key counts, a key revoked as compromised
 * does not); the log chain holds (only seq and chain, not the line keys, so a retired issuing key does not stop the
 * refresh); and the log is not shorter than the log the old list was signed for (lines cut off the end keep the
 * chain valid, the log_head of the last list catches it).
 */
function stateProblemBeforeSigning(state: string, old: RevocationList | undefined, issuer: IssuerDoc, lines: string[]): void {
  if (old && !listSignedByDelegated(old, issuer)) throw new Error(`the revocation list in ${state} is not signed by a delegated key: restore it from the issuer, or run stet issuer revoke there (it rebuilds the list from the log)`);
  logProblemBeforeSigning(state, old, lines);
}

/** The log chain holds and the log is not behind the log_head of `old` (pass `old` only when it is trusted). */
function logProblemBeforeSigning(state: string, old: RevocationList | undefined, lines: string[]): void {
  const chain = logChainProblem(lines);
  if (chain) throw new Error(`the log in ${state} is broken: ${chain}`);
  const head = logHeadProblem(old, lines);
  if (head) throw new Error(`the log in ${state} does not match the last revocation list (${head}): restore the log from the issuer`);
}

/**
 * Review P-002: a `revoke` line that may go into the list. It must be signed by a key the root delegated as issuing
 * (a retired key counts; a key revoked as compromised counts only for lines before its revoked_on day), name a
 * well-formed serial, and carry a known reason. Other lines are left out of the list.
 */
function trustedRevokeLine(state: string, issuer: IssuerDoc, e: LogEntry): RevocationEntry | undefined {
  if (e?.event !== "revoke" || typeof e.serial !== "string" || !SERIAL_RE.test(e.serial) || typeof e.ts !== "string") return undefined;
  if (!CERT_REVOKE_REASONS.includes(e.reason as CertRevokeReason)) return undefined;
  // No certificate-file requirement (review N-001): the issuing key's signature on the line is enough.
  void state;
  const k = trustedKey(issuer, e.key_id, [issuer.root], { roles: ["issuing"] });
  let key = k.ok ? k.key : undefined;
  if (!key && k.key && k.key.role === "issuing") {
    const rev = keyRevoked(issuer, e.key_id);
    // A compromised key sets its own e.ts, so a thief could backdate a line (review N-002). Such a line only adds a
    // revocation, which fails safe.
    if (rev && (rev.reason !== "key_compromise" || e.ts.slice(0, 10) < rev.revoked_on)) key = k.key;
  }
  if (!key || !verifySealed(key.public_key, e)) return undefined;
  return { serial: e.serial, reason: e.reason as CertRevokeReason, revoked_at: e.ts };
}

/**
 * Review N-001: the list's signature verifies under a key document the root signed (role issuing or status), whatever
 * that key's status is now (also retired or revoked as compromised). Such a list is kept and its log_head checked;
 * only a list whose signature does not verify at all may be dropped, and only with --rebuild-from-log.
 */
function listSignatureValid(list: RevocationList, issuer: IssuerDoc): boolean {
  const fp = rootFp(issuer);
  const docs = (issuer.keys ?? []).filter((k) => k?.key_id === list?.key_id);
  if (docs.length !== 1) return false;
  const k = docs[0]!;
  return k.type === "stet-key" && k.root_sha256 === fp && verifySealed(issuer.root, k) && (k.role === "issuing" || k.role === "status") && verifySealed(k.public_key, list);
}

/** A list signed by a key the root delegated as issuing or status, unless that key was revoked as compromised. */
function listSignedByDelegated(list: RevocationList, issuer: IssuerDoc): boolean {
  const k = trustedKey(issuer, list.key_id, [issuer.root], { roles: ["issuing", "status"] });
  if (k.ok) return verifySealed(k.key.public_key, list);
  const rev = keyRevoked(issuer, list.key_id);
  return !!k.key && !!rev && rev.reason !== "key_compromise" && (k.key.role === "issuing" || k.key.role === "status") && verifySealed(k.key.public_key, list);
}

/** Revoke a certificate: add it to the signed revocation list and the log. */
export function revokeCert(state: string, priv: KeyObject, serial: string, reason: CertRevokeReason, ts = nowIso(), nextUpdateHours = DEFAULT_NEXT_UPDATE_HOURS, o: { rebuildFromLog?: boolean } = {}): RevocationList {
  if (!CERT_REVOKE_REASONS.includes(reason)) throw new Error(`--reason must be one of ${CERT_REVOKE_REASONS.join(", ")}`);
  if (!SERIAL_RE.test(serial) || !existsSync(join(statePaths(state).certs, `${serial}.json`))) throw new Error(`no certificate ${serial} in ${state}`);
  const signer = signerFor(state, priv, ["issuing"]);
  const issuer = loadIssuer(state);
  const stored = loadRevocations(state);
  // Review P-001, N-001, M-001: a list signed by a delegated key that is not revoked as compromised is trusted: its
  // entries stay and its log_head is checked. A list with no valid signature, or signed by a key revoked as
  // compromised (a thief could have signed it for a log cut back to match), is refused. With --rebuild-from-log
  // (the operator compared the log with their own copy) the entries are built again from the log, plus the entries
  // of a compromised-key list (extra revocations fail safe); its log_head is ignored.
  let old: RevocationList | undefined = stored;
  let keep: RevocationEntry[] = [];
  if (stored) {
    const sigOk = listSignatureValid(stored, issuer);
    const compromised = sigOk && keyRevoked(issuer, stored.key_id)?.reason === "key_compromise";
    if (!sigOk || compromised) {
      const why = sigOk ? `is signed by ${stored.key_id}, which was revoked as compromised` : "has no valid signature by a delegated key";
      if (!o.rebuildFromLog) throw new Error(`the revocation list in ${state} ${why}: restore it from your own copy, or check the log against your own copy and run again with --rebuild-from-log`);
      process.stderr.write(`warning: the revocation list in ${state} ${why}: building it again from the log\n`);
      keep = sigOk ? stored.entries.filter((e) => SERIAL_RE.test(e?.serial) && CERT_REVOKE_REASONS.includes(e.reason) && typeof e.revoked_at === "string") : [];
      old = undefined;
    }
  }
  // Review K-001: a serial only in a rebuilt compromised list is not "revoked already": the list is signed again.
  if (old?.entries.some((e) => e.serial === serial)) throw new Error(`${serial} is revoked already`);
  const before = readLogLines(state);
  logProblemBeforeSigning(state, old, before);
  // Review R-002, P-002: every trusted revoke line of the log goes into the list.
  const fromLog = before.map((l) => trustedRevokeLine(state, issuer, JSON.parse(l) as LogEntry)).filter((x): x is RevocationEntry => !!x);
  // A crash after the log line and before the list (review S-005): the log revokes it already, so only the list is
  // signed again, with the reason and time of that line.
  const logged = fromLog.find((e) => e.serial === serial);
  const entry = logged ?? { serial, reason, revoked_at: ts };
  const bySerial = new Map([...keep, ...(old?.entries ?? [])].map((e) => [e.serial, e]));
  for (const e of fromLog) if (!bySerial.has(e.serial)) bySerial.set(e.serial, e);
  bySerial.set(serial, entry);
  const entries = [...bySerial.values()].sort((a, b) => a.serial.localeCompare(b.serial));
  // The log line first, so the list's log_head includes it (since 0.20).
  if (!logged) appendLog(state, priv, signer.key_id, { event: "revoke", serial, reason }, ts);
  const list = signRevocations(priv, signer.key_id, entries, ts, nextUpdateHours, logHeadOf(readLogLines(state)));
  writeJson(statePaths(state).revoked, list);
  return list;
}

/**
 * Sign the revocation list again with the same entries and a new `updated` and `next_update`. Run it (and publish
 * the registry) before `next_update`, else every kill switch that uses this registry denies (status_stale).
 */
export function refreshRevocations(state: string, priv: KeyObject, ts = nowIso(), nextUpdateHours = DEFAULT_NEXT_UPDATE_HOURS): RevocationList {
  // Since 0.20 a status key may do this: it re-signs the entries in the state folder, it never adds or drops one.
  const signer = signerFor(state, priv, ["issuing", "status"]);
  const old = loadRevocations(state);
  const lines = readLogLines(state);
  stateProblemBeforeSigning(state, old, loadIssuer(state), lines);
  // Review P-004: a status-key list needs log_head, and an empty log has none.
  if (signer.role === "status" && !lines.length) throw new Error(`the log in ${state} is empty: a status key cannot sign a list without a log head`);
  // Every revoke line must be in the list, else refuse to vouch for it.
  const listed = new Set((old?.entries ?? []).map((e) => e.serial));
  const missing = lines.map((l) => JSON.parse(l) as LogEntry).filter((e) => e.event === "revoke" && e.serial && !listed.has(e.serial)).map((e) => e.serial);
  if (missing.length) throw new Error(`the log revokes ${missing.join(", ")} but the revocation list does not: run stet issuer revoke for it again on the issuer (it only re-signs the list) and sync the state`);
  const list = signRevocations(priv, signer.key_id, old?.entries ?? [], ts, nextUpdateHours, logHeadOf(lines));
  writeJson(statePaths(state).revoked, list);
  return list;
}

export { readJson, writeJson };
