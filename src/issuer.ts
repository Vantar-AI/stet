// The Stet issuer side: root and issuing keys, key documents, the issuance log and the revocation list.
// SECURITY CODE (rope 1). Format: AGENT-CERT.md. The code is public; it is useless without the Stet keys.
import { appendFileSync, closeSync, existsSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import { hostname } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { randomBytes, type KeyObject } from "node:crypto";
import { canonical, generateEd25519, keyFingerprint, publicKeyAlg, publicPemOf, samePublicKey, sealWith, sha, verifySealed, type SigningKey } from "./keys";
import { ambiguous, AmbiguousJson, parseSigned } from "./strict-json";
import { today } from "./spec";
import { clean, command, failure, ours, raw, say, type Shown, shellFlag, warn } from "./show";

export const STET_ISSUER_NAME = "Vantar Group LLC (Stet)";
// "status" (since 0.20, plan-status-key.md): may sign only the revocation list, never a certificate or a log line.
export type KeyRole = "issuing" | "auditor" | "status";
export const KEY_ROLES: KeyRole[] = ["issuing", "auditor", "status"];
/** The roles whose signature makes a certificate or a log line. Never "status". */
export const CERT_ROLES: KeyRole[] = ["issuing", "auditor"];
export const KEY_REVOKE_REASONS = ["key_compromise", "license_end", "retired"] as const;
export const CERT_REVOKE_REASONS = ["key_compromise", "mandate_breach", "operator_request", "non_payment", "misstatement"] as const;
/** Reasons that say nothing against the keys. After `key_compromise`, or a reason nobody knows, a signature proves nothing. */
export const KEY_STILL_GOOD: ReadonlySet<string> = new Set(["mandate_breach", "operator_request", "non_payment", "misstatement"]);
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
/** Since 0.24: how long after `next_update` a plain online check still accepts a list, with a warning. */
export const STALE_GRACE_MS = 24 * 3_600_000;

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

/**
 * What a log line says, whatever its bytes look like: the hash of what its signature covers. The bytes of a line are
 * fixed only by the `prev` of the next line, so a space, an escape or the order of the keys in the first or the last
 * line can change under a good signature. Compare lines that you saw at two times with this, never as text.
 */
export function lineId(line: string): string {
  try {
    const { sig: _sig, ...body } = JSON.parse(line) as { sig?: unknown };
    return sha(canonical(body));
  } catch {
    return sha(line);
  }
}
export const sameLine = (a: string | undefined, b: string | undefined): boolean => a === b || (a !== undefined && b !== undefined && lineId(a) === lineId(b));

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

/**
 * How many lines of this log the signed list vouches for: up to its log_head. All of them for a list without one (an
 * issuer before 0.20). Whoever can sign a line, but no list, adds nothing to what a verifier keeps.
 */
export const coveredLines = (list: RevocationList | undefined, lines: string[]): number => (list?.log_head && !logHeadProblem(list, lines) ? list.log_head.count : lines.length);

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
  launch_tcb?: "not_checked"; // since 0.24, with min_tcb: the policy had allow_live_update (firmware at the start of the guest not compared)
  min_tcb?: "none"; // issue, renew with sev-snp hardware: the policy had no min_tcb (any firmware passed)
  extra_root_sha256?: string; // issue, renew with hardware (since 0.14): the chain ended in this --trust-extra-root key, not a pinned root
  // issue, renew with inference (since 0.15): one item per provider; evidence_sha256 and nonce are used once in the state
  inference?: { provider: string; evidence_sha256?: string; nonce?: string; min_tcb?: "none"; launch_tcb?: "not_checked"; extra_root_sha256?: string; host_data?: string }[];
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

/** A key that the root stopped, as the log shows it: `seq` is the log line, `on` its day, `reason` as the root wrote it. */
export interface KeyStop {
  seq: number;
  on: string;
  reason: string;
}
export type KeyStops = ReadonlyMap<string, KeyStop>;

/** Did the root revoke this key, in the log or in the issuer document? */
export const isStopped = (keyId: string, issuer: IssuerDoc | undefined, stops: KeyStops): boolean => stops.has(keyId) || (!!issuer && !!keyRevoked(issuer, keyId));

const stopWhy = (keyId: string, s: KeyStop) => `key ${keyId} was revoked by the root on ${s.on} (${s.reason}, log line ${s.seq})`;

/** The three files of one reading of a registry. */
export interface RegistryReading {
  issuer: IssuerDoc;
  revoked: RevocationList;
  log: string[];
}
const JUDGED_MS = 60_000; // for a verdict that the clock can still change
const READINGS = new WeakMap<string[], { issuer: IssuerDoc; revoked: RevocationList; kept: Map<string, { at: number; until: number; v: unknown }> }>();
const freeze = <T>(v: T): T => {
  if (v && typeof v === "object" && !Object.isFrozen(v)) Object.values(Object.freeze(v)).forEach(freeze);
  return v;
};
/**
 * Since 0.27, for a server that checks many certificates against the same reading: the log is judged once and not
 * once per certificate. The clock is in a verdict only while a line or the list is dated later than now: such a verdict
 * holds for a minute. Only for these three objects together, which nobody can change any more. Everything else is
 * judged each time, as before.
 */
export function oneReading<T extends RegistryReading>(d: T): T {
  freeze(d.issuer), freeze(d.revoked), Object.freeze(d.log);
  if (!READINGS.has(d.log)) READINGS.set(d.log, { issuer: d.issuer, revoked: d.revoked, kept: new Map() });
  return d;
}
const datedLater = (lines: string[], list: RevocationList | undefined, now: number): boolean => Date.parse(String(list?.updated)) > now || lines.some((l) => Date.parse(String(parsed(l)?.ts)) > now);
function judgedOnce<T>(what: string, of: { lines?: string[]; issuer?: IssuerDoc; list?: RevocationList; plain: boolean }, roots: string[], judge: () => T): T {
  const r = of.plain && Array.isArray(of.lines) ? READINGS.get(of.lines) : undefined;
  if (!r || r.issuer !== of.issuer || (of.list && of.list !== r.revoked)) return judge();
  const key = JSON.stringify([what, roots]);
  const now = Date.now();
  const old = r.kept.get(key);
  if (old && now >= old.at && now < old.until) return old.v as T;
  const v = judge();
  if (r.kept.size > 20) r.kept.clear();
  r.kept.set(key, { at: now, until: datedLater(of.lines!, r.revoked, now) ? now + JUDGED_MS : Infinity, v });
  return v;
}

/**
 * Since 0.24: the key revocations in the log. Every one has a line that the root signed (event `key`, reason
 * `revoked: ...`), so an older issuer document, which nobody signs as a whole, cannot bring a revoked key back.
 * The root's signature on the line is enough: the rest of the log may be broken. `remembered`: such lines from an
 * earlier look at the same log (seen.ts); each says its own place.
 */
export function logKeyStops(lines: string[] | undefined, issuer: IssuerDoc | undefined, roots: string[], remembered: string[] = []): Map<string, KeyStop> {
  return judgedOnce("stops", { lines, issuer, plain: !remembered.length }, roots, () => findKeyStops(lines, issuer, roots, remembered));
}
function findKeyStops(lines: string[] | undefined, issuer: IssuerDoc | undefined, roots: string[], remembered: string[]): Map<string, KeyStop> {
  const out = new Map<string, KeyStop>();
  if (!Array.isArray(lines) || !issuer || typeof issuer.root !== "string" || !roots.length || !rootTrusted(issuer, roots)) return out;
  for (const [i, line] of [...lines, ...remembered].entries()) {
    let e: LogEntry;
    try {
      e = JSON.parse(line) as LogEntry; // also with a key twice: a line that stops a key is never left out. The log check refuses it
    } catch {
      continue;
    }
    if (e?.event !== "key" || e.key_id !== "root" || typeof e.key_ref !== "string" || typeof e.reason !== "string" || !e.reason.startsWith("revoked")) continue;
    if (out.has(e.key_ref) || !verifySealed(issuer.root, e)) continue;
    const seq = i < lines.length ? i : e.seq;
    if (!Number.isInteger(seq)) continue;
    out.set(e.key_ref, { seq, on: String(e.ts).slice(0, 10), reason: e.reason.replace(/^revoked:? */, "") });
  }
  return out;
}

export interface KeyOptions {
  on?: string;
  roles?: KeyRole[];
  stops?: KeyStops; // keys that the root stopped, besides issuer.revoked_keys (logKeyStops)
  evenRevoked?: boolean; // the key as the root delegated it, whatever its revocation: the caller judges that itself
}

/**
 * Find a key in the issuer document and check that it chains to a trusted root:
 * the issuer root is pinned, the key document is signed by it, the key is not revoked (in the document, or in
 * `stops`), and (when `on` is given) the date is inside the key's validity.
 */
export function trustedKey(issuer: IssuerDoc | undefined, keyId: string, roots: string[], opts: KeyOptions = {}): KeyCheck {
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
  const rev = opts.evenRevoked ? undefined : keyRevoked(issuer, keyId);
  if (rev) return { ok: false, why: `key ${keyId} was revoked on ${rev.revoked_on} (${rev.reason})`, key };
  const stop = opts.evenRevoked ? undefined : opts.stops?.get(keyId);
  if (stop) return { ok: false, why: stopWhy(keyId, stop), key };
  if (opts.on && (opts.on < key.not_before || opts.on > key.not_after)) return { ok: false, why: `key ${keyId} is valid ${key.not_before} to ${key.not_after}, not on ${opts.on}`, key };
  return { ok: true, key };
}

/** Check a signed object made by `keyId`: "root" means the issuer root itself. */
export function signedByTrusted(doc: { sig?: unknown }, keyId: string, issuer: IssuerDoc | undefined, roots: string[], opts: KeyOptions): string | undefined {
  if (keyId === "root") {
    if (!issuer || !roots.length || !rootTrusted(issuer, roots)) return "the issuer root is not a trusted Stet root";
    return verifySealed(issuer.root, doc) ? undefined : "bad signature by the root";
  }
  const k = trustedKey(issuer, keyId, roots, opts);
  if (!k.ok) return k.why;
  return verifySealed(k.key.public_key, doc) ? undefined : `bad signature by ${keyId}`;
}

/** `stops`: the key revocations in the log that belongs to the list (logKeyStops). Pass them whenever the log is there. */
export function verifyRevocations(list: RevocationList | undefined, issuer: IssuerDoc | undefined, roots: string[], stops?: KeyStops): { ok: boolean; why?: string } {
  if (!list || list.type !== "stet-revocations" || !Array.isArray(list.entries) || typeof list.key_id !== "string") return { ok: false, why: "not a stet revocation list" };
  // Since 0.24 a key signs no list after its last day. A day before its first one is not a problem of its own: such a
  // list is older, and next_update ends it.
  const signedOn = isoUtcMs(list.updated) === undefined ? undefined : list.updated.slice(0, 10);
  const lastDay = issuer?.keys?.find((k) => k?.key_id === list.key_id)?.not_after;
  const why = signedByTrusted(list, list.key_id, issuer, roots, { roles: ["issuing", "status"], stops, ...(signedOn && lastDay && signedOn > lastDay ? { on: signedOn } : {}) });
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
  stops: KeyStops; // the key revocations in this log
}

const parsed = (line: string): LogEntry | undefined => {
  try {
    const e = JSON.parse(line) as LogEntry;
    return e && typeof e === "object" ? e : undefined;
  } catch {
    return undefined;
  }
};

/** The time each line stands for: its own, or an earlier one that a later line of the root names. NaN: none. */
function lineTimes(entries: (LogEntry | undefined)[]): number[] {
  let root = Infinity;
  return entries
    .toReversed()
    .map((e) => {
      const own = typeof e?.ts === "string" ? Date.parse(e.ts) : NaN;
      const t = Math.min(own, root);
      if (e?.key_id === "root" && !Number.isNaN(own)) root = t;
      return t;
    })
    .toReversed();
}

/** Lines dated later than now that no later line of the root puts right: a clock was wrong when they were signed. */
export function futureLines(entries: LogEntry[], now = Date.now()): LogEntry[] {
  const times = lineTimes(entries);
  return entries.filter((_, i) => times[i]! > now + NEXT_UPDATE_SKEW_MS);
}

/**
 * Verify the issuance log: JSON, sequence numbers, hash chain, and each line's signature by a trusted key.
 * Since 0.24 a line is judged by the state of its key at that place in the chain: the lines before the root's
 * revocation line of a key stay good, a later line of that key is bad. So the root can revoke a key that has signed
 * lines, and the other certificates in the log go on. A revocation that only the issuer document has (the log is
 * older, or was cut) gives no place: then every line of the key is bad.
 * `list`: the revocation list that is served with this log. Pass it whenever it is there: see `coveredLines`.
 */
export function verifyLog(lines: string[], issuer: IssuerDoc | undefined, roots: string[], remembered?: string[], list?: RevocationList): LogCheck {
  return judgedOnce(list ? "log and list" : "log", { lines, issuer, list, plain: !remembered?.length }, roots, () => checkLog(lines, issuer, roots, remembered, list));
}
function checkLog(lines: string[], issuer: IssuerDoc | undefined, roots: string[], remembered?: string[], list?: RevocationList): LogCheck {
  const problems: LogCheck["problems"] = [];
  const entries: LogEntry[] = [];
  const stops = logKeyStops(lines, issuer, roots, remembered);
  /** Why the root's revocation makes this line bad, or undefined. */
  const stopped = (keyId: string, seq: number): string | undefined => {
    const s = stops.get(keyId);
    if (s) return seq > s.seq ? stopWhy(keyId, s) : undefined;
    const rev = issuer?.revoked_keys?.length ? keyRevoked(issuer, keyId) : undefined;
    return rev ? `key ${keyId} was revoked on ${rev.revoked_on} (${rev.reason})` : undefined;
  };
  // The day a line's key must be valid on: the line's own day, or the day of the root's last line before it if that is
  // later. A line's time is written by its signer, so a key that ended could else go on with earlier days for ever.
  // Only the root moves that day: with any other key one wrong clock (or one auditor) could end the keys of all
  // others, in a log where no line can be taken back. The root's own wrong clock is put right by its next line: an
  // earlier root line counts for no later day than a later one. A day that is not here yet counts for nothing.
  // The lines after the ones that a signed list covers were not there on the day of that list, so their key must be
  // valid on it too. Without this an ended key could go on, dated before its end, until the root writes again.
  const now = Date.now();
  let reached = -Infinity;
  const covered = coveredLines(list, lines);
  const listed = list && covered < lines.length && verifyRevocations(list, issuer, roots, stops).ok ? Math.min(Date.parse(list.updated), now) : -Infinity;
  const docs = lines.map(parsed);
  const times = lineTimes(docs);
  let prev: string | null = null;
  for (const [i, line] of lines.entries()) {
    const e = docs[i];
    // Since 0.31.1 also a line that two readers can read in two ways. It is not in `entries`, and the log is not good: who asks gets no for every certificate. A line that stops a key counts in any case (logKeyStops).
    if (!e || ambiguous(line, e) !== undefined) {
      problems.push({ seq: i, problem: "bad_json" });
      prev = line;
      continue;
    }
    const t = typeof e.ts === "string" ? Date.parse(e.ts) : NaN;
    if (Number.isNaN(t)) problems.push({ seq: i, problem: "bad_time" });
    const on = Number.isNaN(t) ? undefined : new Date(Math.max(t, reached, i < covered ? -Infinity : listed)).toISOString().slice(0, 10);
    // Only the root starts a log (its first delegation). That line names the issuer state.
    if (i === 0 && e.key_id !== "root") problems.push({ seq: 0, problem: "the first line is not signed by the root" });
    if (e.seq !== i) problems.push({ seq: i, problem: "bad_seq" });
    if (e.prev !== (prev === null ? null : sha(prev))) problems.push({ seq: i, problem: "broken_chain" });
    const why = typeof e.key_id === "string" ? (signedByTrusted(e, e.key_id, issuer, roots, { on, roles: CERT_ROLES, evenRevoked: true }) ?? stopped(e.key_id, i)) : "no key_id";
    if (why) problems.push({ seq: i, problem: `bad_signature: ${why}` });
    // Key and tester events are root decisions: an issuing or auditor key must not write them.
    else if ((e.event === "key" || e.event === "tester") && e.key_id !== "root") problems.push({ seq: i, problem: `bad_signature: a ${e.event} event must be signed by the root, not ${e.key_id}` });
    if (e.key_id === "root" && times[i]! <= now) reached = times[i]!;
    entries.push(e);
    prev = line;
  }
  return { ok: problems.length === 0, count: lines.length, problems, entries, stops };
}

/**
 * Since 0.24: does this `revoke` line count for a certificate that `certKeyId` signed? Only an issuing key, or the key
 * that signed the certificate, may revoke it (the same rule as for `renew`). An auditor key cannot revoke the
 * certificates of others. Use it on the entries of a log that verifies.
 */
export function revokeLineCounts(e: { event: string; key_id: string }, issuer: IssuerDoc | undefined, certKeyId: string | undefined): boolean {
  return e.event === "revoke" && (e.key_id === certKeyId || issuer?.keys?.find((k) => k?.key_id === e.key_id)?.role === "issuing");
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

const readJson = <T>(p: string): T => {
  const text = readFileSync(p, "utf8");
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error(`${p} is not JSON (cut off or damaged): restore this file from your own copy of the state`);
  }
};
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

/** No log line can be taken back, so a time later than now (a wrong clock, a typo) is refused before anything is written. */
export function refuseLater(ts: string): void {
  if (Date.parse(ts) > Date.now() + NEXT_UPDATE_SKEW_MS) throw new Error(`the log line would be dated ${ts}, later than now: check the time`);
}

/** Append one signed, hash-chained line to the issuance log. */
export function appendLog(state: string, priv: SigningKey, keyId: string, e: Omit<LogEntry, "v" | "seq" | "ts" | "prev" | "sig" | "key_id">, ts = nowIso(), beforeWrite?: () => void): LogEntry {
  refuseLater(ts);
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
  } catch (e) {
    rmSync(path, { force: true }); // a full disk: an empty lock would keep everyone out until it is old
    throw e;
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

/**
 * What the owner must know after a key revocation: the certificates it stops, and that versions of stet before 0.24
 * refuse the whole log once a key with log lines is revoked (KEY-MANAGEMENT.md, Rules).
 */
export function keyRevocationNotes(state: string, keyId: string): string[] {
  const entries = readLogLines(state).map((l) => JSON.parse(l) as LogEntry);
  const lines = entries.filter((e) => e.key_id === keyId).length;
  const gone = new Set([...(loadRevocations(state)?.entries.map((e) => e.serial) ?? []), ...entries.filter((e) => e.event === "renew").map((e) => e.renews)]);
  const certs = entries.filter((e) => e.key_id === keyId && (e.event === "issue" || e.event === "renew") && e.serial && !gone.has(e.serial)).map((e) => e.serial!);
  const out: string[] = [];
  if (certs.length) out.push(`these certificates of ${keyId} are not valid now: ${certs.join(", ")}. Issue them again with another key`);
  if (lines) out.push(`${keyId} signed ${lines} line${lines === 1 ? "" : "s"} of the log. Verifiers before 0.24 now refuse the whole log (not_in_log), so for them every certificate of this registry fails. For a planned change of key, do not revoke: let the key reach its last day`);
  // As compromised, the list is refused as it is: compare the log with your own copy, then build the list again.
  const list = loadRevocations(state);
  const bad = keyRevoked(loadIssuer(state), keyId)?.reason === "key_compromise";
  if (list?.key_id === keyId) out.push(`the revocation list is signed by ${keyId}: sign it again with another ${bad ? "issuing key, after you compared the log with your own copy," : "key"} before you publish: ${refreshCommand(state, bad ? " --rebuild-from-log" : "")}`);
  return out;
}

const refreshCommand = (state: string, more = "") => command(`stet issuer refresh-status --key - ${shellFlag("state", state) ?? "--state <the state folder: its path is not safe to paste>"}${more}`);

/** The key document in issuer.json that belongs to this private key. It must be trusted under the state's own root today. */
export function signerFor(state: string, priv: KeyObject, roles: KeyRole[] = CERT_ROLES): KeyDoc {
  const issuer = loadIssuer(state);
  const pub = publicPemOf(priv);
  if (samePublicKey(pub, issuer.root)) throw new Error("this is the root key: sign certificates with an issuing key, never the root");
  const doc = issuer.keys.find((k) => samePublicKey(k.public_key, pub));
  if (!doc) throw new Error("this key is not delegated in issuer.json: run stet issuer delegate first");
  // The log too: a crash between the root's revocation line and issuer.json (rootChange) leaves only the line.
  const k = trustedKey(issuer, doc.key_id, [issuer.root], { on: today(), roles, stops: logKeyStops(readLogLines(state), issuer, [issuer.root]) });
  if (!k.ok) throw new Error(`cannot sign with ${doc.key_id}: ${k.why}`);
  return k.key;
}

/** The log's sequence numbers and hash chain, without the line signatures. */
function logChainProblem(lines: string[]): string | undefined {
  let prev: string | null = null;
  for (const [i, line] of lines.entries()) {
    let e: LogEntry;
    try {
      e = parseSigned(line) as LogEntry;
    } catch (err) {
      return `line ${i} ${err instanceof AmbiguousJson ? err.message : "is not JSON"}`;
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
  if (old && !listSignedByDelegated(old, issuer)) throw new Error(`the revocation list in ${state} is not signed by a delegated key: restore it from the issuer, or build it again from the log there: stet issuer refresh-status --rebuild-from-log with an issuing key`);
  logProblemBeforeSigning(state, old, lines);
}

/** The log chain holds and the log is not behind the log_head of `old` (pass `old` only when it is trusted). */
function logProblemBeforeSigning(state: string, old: RevocationList | undefined, lines: string[]): void {
  const chain = logChainProblem(lines);
  if (chain) throw new Error(`the log in ${state} is broken: ${chain}. Restore log.jsonl from your own copy of the state`);
  const head = logHeadProblem(old, lines);
  if (head) throw new Error(`the log in ${state} does not match the last revocation list (${head}): restore the log from the issuer`);
}

/** The key that signed a certificate of this state folder (undefined: no such file). */
function certKeyIn(state: string, serial: unknown): string | undefined {
  if (typeof serial !== "string" || !SERIAL_RE.test(serial)) return undefined;
  const p = join(statePaths(state).certs, `${serial}.json`);
  return existsSync(p) ? readJson<{ issuer?: { key_id?: string } }>(p).issuer?.key_id : undefined;
}

/**
 * Review P-002: a `revoke` line that may go into the list. It must be signed by a key the root delegated as issuing,
 * or by the auditor key that signed the certificate (a retired key counts; a key revoked as compromised counts only
 * for lines before its revoked_on day), name a well-formed serial, and carry a known reason. Other lines are left out
 * of the list.
 */
function trustedRevokeLine(state: string, issuer: IssuerDoc, e: LogEntry): RevocationEntry | undefined {
  if (e?.event !== "revoke" || typeof e.serial !== "string" || !SERIAL_RE.test(e.serial) || typeof e.ts !== "string") return undefined;
  if (!CERT_REVOKE_REASONS.includes(e.reason as CertRevokeReason)) return undefined;
  // No certificate-file requirement for an issuing key (review N-001): its signature on the line is enough.
  const roles: KeyRole[] = certKeyIn(state, e.serial) === e.key_id ? CERT_ROLES : ["issuing"];
  const k = trustedKey(issuer, e.key_id, [issuer.root], { roles });
  let key = k.ok ? k.key : undefined;
  if (!key && k.key && roles.includes(k.key.role)) {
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

/** The list in the state that the next one goes on from (`old`), or the entries to keep when it is built again from the log. */
function listBefore(state: string, issuer: IssuerDoc, rebuildFromLog = false): { old?: RevocationList; keep: RevocationEntry[] } {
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
      if (!rebuildFromLog) throw new Error(`the revocation list in ${state} ${why}: restore it from your own copy, or check the log against your own copy and run again with --rebuild-from-log`);
      warn(say`warning: the revocation list in ${state} ${why}: building it again from the log`);
      keep = sigOk ? stored.entries.filter((e) => SERIAL_RE.test(e?.serial) && CERT_REVOKE_REASONS.includes(e.reason) && typeof e.revoked_at === "string") : [];
      old = undefined;
    }
  }
  return { old, keep };
}

/** A log line that nothing but its own key speaks for, and that key is not valid today. `line` counts from 0, as in verify. */
export interface UncoveredLine {
  line: number;
  event: string;
  serial?: string;
  key_id: string;
  ts: string;
  cert_sha256?: string; // the certificate that the line stands for
  line_sha256: string; // sha256 of the raw line
  why: string;
}

/** A person must look at these lines first (`stet issuer refresh-status --vouch-lines`). Nothing was signed. */
export class UncoveredLines extends Error {
  constructor(
    message: string,
    readonly lines: UncoveredLine[],
  ) {
    super(message);
  }
}

/** Is the stored list by a key that may still speak? A list of a retired key from before the root's revocation line is (S-001). */
function listKey(old: RevocationList, issuer: IssuerDoc, lines: string[]): { ok: boolean; why?: string } {
  const stops = logKeyStops(lines, issuer, [issuer.root]);
  const stop = stops.get(old.key_id);
  return trustedKey(issuer, old.key_id, [issuer.root], { on: today(), stops, evenRevoked: !!stop && (old.log_head?.count ?? Infinity) <= stop.seq });
}

/**
 * The log lines whose key is not valid today and that the stored list does not cover. A list
 * vouches for the lines up to its log_head, but only when its own key is still good: a list by an ended key, or none,
 * covers nothing. So the signer of the next list decides on these: they can be the last lines of a key that has just
 * ended, or lines that somebody added with an old key. A line of a revoked key before the root's revocation line stays
 * good, as for every verifier.
 */
function uncoveredLines(old: RevocationList | undefined, issuer: IssuerDoc, lines: string[]): UncoveredLine[] {
  const from = old && listKey(old, issuer, lines).ok ? (old.log_head?.count ?? 0) : 0;
  const stops = logKeyStops(lines, issuer, [issuer.root]);
  return lines.slice(from).flatMap((l, i) => {
    const e = JSON.parse(l) as LogEntry;
    if (e.key_id === "root") return [];
    const stop = stops.get(e.key_id);
    const k = trustedKey(issuer, e.key_id, [issuer.root], { on: today(), stops, evenRevoked: !!stop && from + i < stop.seq });
    return k.ok ? [] : [{ line: from + i, event: shown(e.event), ...(e.serial ? { serial: shown(e.serial) } : {}), key_id: shown(e.key_id), ts: shown(e.ts), ...(e.cert_sha256 ? { cert_sha256: shown(e.cert_sha256) } : {}), line_sha256: sha(l), why: shown(k.why ?? "not valid") }];
  });
}
/** Text of a log line for a person: somebody else may have written it. */
const shown = (v: unknown) => clean(v).slice(0, 200);
/** What a person repeats to vouch for a line: its number and the start of its hash. */
const lineToken = (u: UncoveredLine) => `${u.line}:${u.line_sha256.slice(0, 16)}`;
const lineText = (u: UncoveredLine) => `log line ${u.line} (${[u.event, u.serial].filter(Boolean).join(" ")}, dated ${u.ts}, ${u.cert_sha256 ? `certificate sha256 ${u.cert_sha256}, ` : ""}line ${lineToken(u)}): no revocation list by a valid key covers it, and its key is not valid today (${u.why})`;
const NOT_YOURS = "If you did not write this, restore the state from your own copy and do not sign";

/**
 * `3:<hash>,7:<hash>` names exactly these lines? Undefined when it does, else what is wrong. A number
 * alone does not say which line the person compared, another one can stand in its place when the list is signed.
 */
function vouchProblem(text: string, need: UncoveredLine[]): string | undefined {
  if (!/^\d{1,9}:[0-9a-f]{12,64}(,\d{1,9}:[0-9a-f]{12,64})*$/.test(text)) return "--vouch-lines wants the number and the hash of each line, such as 3:<hash>,7:<hash>";
  const given = text.split(",").map((x) => x.split(":") as [string, string]).map(([n, h]) => [Number(n), h] as const);
  for (const [n, h] of given) {
    const u = need.find((x) => x.line === n);
    if (!u) return `--vouch-lines names line ${n}, which needs no confirmation: look at the numbers again`;
    if (!u.line_sha256.startsWith(h)) return `line ${n} has another hash than the one in --vouch-lines: it is not the line that you looked at`;
  }
  const missing = need.filter((u) => !given.some(([n]) => n === u.line)).map((u) => u.line);
  return missing.length ? `--vouch-lines does not name line ${missing.join(", ")}` : undefined;
}

/** What a status key may sign: a job uses it and nobody looks, so it goes on only from what a valid key left there. */
function statusKeyProblem(state: string, old: RevocationList | undefined, issuer: IssuerDoc, lines: string[]): Shown | string | undefined {
  const byOthers = lines.some((l) => (JSON.parse(l) as LogEntry).key_id !== "root");
  if (!old) return byOthers ? `there is no revocation list in ${state}, but its log has certificates: restore it from the issuer's own copy` : undefined;
  const k = listKey(old, issuer, lines);
  const n = k.ok ? uncoveredLines(old, issuer, lines) : [];
  const why = k.ok ? n[0] && `${lineText(n[0])}${n.length > 1 ? `, and ${n.length - 1} more like it` : ""}` : `the stored revocation list is by a key that is not valid today (${k.why})`;
  return why && say`${ours(NOT_YOURS)}: ${why}. A status key does not sign for that. On the issuer's own machine, a person must compare the log with your own copy, sign once with an issuing key: ${refreshCommand(state)}, and push the state. Then this job goes on`;
}

/**
 * Whoever can write the state folder, without any key, can put back an older one that was good in its
 * time. A job keeps the head of the last log that it published, outside the folder (keepHead), and refuses a log that
 * is shorter or another one. `folder`: the state or the registry that the log is in.
 */
export function headFileProblem(file: string, folder: string, lines: string[]): string | undefined {
  const inside = relative(realpathSync(folder), join(realpathSync(dirname(resolve(file))), basename(file)));
  if (!inside.startsWith("..") && !isAbsolute(inside)) return `--head-file ${file} is inside the folder that it checks: whoever changes the folder changes it too. Keep it outside`;
  const st = lstatSync(file, { throwIfNoEntry: false });
  if (!st) return undefined;
  if (!st.isFile()) return `--head-file ${file} is ${st.isSymbolicLink() ? "a symbolic link" : "not a file"}: name a normal file outside the state`;
  let h: Partial<LogHead> | undefined;
  try {
    h = JSON.parse(readFileSync(file, "utf8")) as Partial<LogHead>;
  } catch {}
  if (!Number.isInteger(h?.count) || h!.count! < 1 || typeof h!.sha256 !== "string") return `${file} is damaged, so this machine does not know the last log. The state folder is not the problem, do not restore it. Compare its log with the issuer's own copy, then delete ${file}: the next good run writes it again`;
  const why = lines.length < h!.count! ? `it has ${lines.length} lines, and ${h!.count} were there before` : sha(lines[h!.count! - 1]!) !== h!.sha256 ? `line ${h!.count! - 1} is another one than before` : undefined;
  return why && `the log in ${folder} is not the one that this machine published last time (${why}, ${file}): somebody put back an older state or changed it. Do not sign: push the newest state from the issuer's own machine. Only when the issuer started a new log on purpose, delete ${file} on this machine`;
}

/** Keep the head of a log whose registry was verified (not of one that was only signed). */
export function keepHead(file: string, head: LogHead, ts = nowIso()): void {
  const tmp = `${file}.${randomBytes(6).toString("hex")}.tmp`;
  writeFileSync(tmp, JSON.stringify({ ...head, kept_at: ts }, null, 2) + "\n", { mode: 0o600, flag: "wx" });
  renameSync(tmp, file);
}

/** Revoke a certificate: add it to the signed revocation list and the log. */
export function revokeCert(state: string, priv: KeyObject, serial: string, reason: CertRevokeReason, ts = nowIso(), nextUpdateHours = DEFAULT_NEXT_UPDATE_HOURS, o: { rebuildFromLog?: boolean; warn?: (w: string) => void } = {}): RevocationList {
  if (!CERT_REVOKE_REASONS.includes(reason)) throw new Error(`--reason must be one of ${CERT_REVOKE_REASONS.join(", ")}`);
  if (!SERIAL_RE.test(serial) || !existsSync(join(statePaths(state).certs, `${serial}.json`))) throw new Error(`no certificate ${serial} in ${state}`);
  const signer = signerFor(state, priv, ["issuing"]);
  const issuer = loadIssuer(state);
  const { old, keep } = listBefore(state, issuer, o.rebuildFromLog);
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
  // A warning only: a revocation must never wait for it.
  const n = uncoveredLines(old, issuer, before);
  if (n.length) (o.warn ?? ((w) => warn(say`warning: ${raw(w)}`)))(`If you did not write one of these lines, restore the state from your own copy, revoke ${serial} there again, and do not publish this one:\n${n.map((u) => `  ${lineText(u)}\n`).join("")}The new list covers them`);
  const list = signRevocations(priv, signer.key_id, entries, ts, nextUpdateHours, logHeadOf(readLogLines(state)));
  writeJson(statePaths(state).revoked, list);
  return list;
}

/**
 * Sign the revocation list again with the same entries and a new `updated` and `next_update`. Run it (and publish
 * the registry) before `next_update`, else every kill switch that uses this registry denies (status_stale).
 */
export function refreshRevocations(state: string, priv: KeyObject, ts = nowIso(), nextUpdateHours = DEFAULT_NEXT_UPDATE_HOURS, o: { rebuildFromLog?: boolean; vouchLines?: string; headFile?: string; vouched?: (lines: UncoveredLine[]) => void } = {}): RevocationList {
  // Since 0.20 a status key may do this: it re-signs the entries in the state folder, it never adds or drops one.
  // Since 0.24 with rebuildFromLog (an issuing key only): when the list there was signed by a key that is revoked as
  // compromised, its entries and those of the log go into a new list. Before, only the next `revoke` could do that.
  const signer = signerFor(state, priv, o.rebuildFromLog ? ["issuing"] : ["issuing", "status"]);
  const lines = readLogLines(state);
  const before = o.rebuildFromLog ? listBefore(state, loadIssuer(state), true) : undefined;
  const old = before ? before.old : loadRevocations(state);
  if (before) logProblemBeforeSigning(state, old, lines);
  else stateProblemBeforeSigning(state, old, loadIssuer(state), lines);
  // Review P-004: a status-key list needs log_head, and an empty log has none.
  if (signer.role === "status" && !lines.length) throw new Error(`the log in ${state} is empty: a status key cannot sign a list without a log head`);
  // Every revoke line that counts for a verifier must be in the list, else refuse to vouch for it.
  const issuer = loadIssuer(state);
  const stop = signer.role === "status" ? statusKeyProblem(state, old, issuer, lines) : undefined;
  if (stop) throw typeof stop === "string" ? new Error(stop) : failure(stop);
  const moved = o.headFile === undefined ? undefined : headFileProblem(o.headFile, state, lines);
  if (moved) throw new Error(moved);
  if (o.vouchLines !== undefined && signer.role === "status") throw new Error("--vouch-lines is for a person with an issuing key");
  let vouched: UncoveredLine[] = [];
  if (signer.role === "issuing") {
    // A person says for each such line that it is the issuer's own.
    const need = uncoveredLines(old, issuer, lines);
    const wrong = o.vouchLines === undefined ? undefined : vouchProblem(o.vouchLines, need);
    if (wrong && !need.length) throw new Error("no log line needs --vouch-lines: run it without");
    if (need.length && (o.vouchLines === undefined || wrong)) throw new UncoveredLines(`${NOT_YOURS}:\n${need.map((u) => `  ${lineText(u)}\n`).join("")}Nothing was signed.${wrong ? ` ${wrong}.` : ""} When you compared each of these lines with your own copy, run it again with --vouch-lines and the number and hash of each, with commas between them`, need);
    vouched = need;
  }
  const all = new Map([...(before?.keep ?? []), ...(old?.entries ?? [])].map((e) => [e.serial, e]));
  if (before) for (const l of lines) {
    const e = trustedRevokeLine(state, issuer, JSON.parse(l) as LogEntry);
    if (e && !all.has(e.serial)) all.set(e.serial, e);
  }
  const listed = new Set(all.keys());
  const missing = lines.map((l) => JSON.parse(l) as LogEntry).filter((e) => e.event === "revoke" && e.serial && !listed.has(e.serial) && revokeLineCounts(e, issuer, certKeyIn(state, e.serial))).map((e) => e.serial);
  if (missing.length) throw new Error(`the log revokes ${missing.join(", ")} but the revocation list does not: run stet issuer revoke for it again on the issuer (it only re-signs the list) and sync the state`);
  const list = signRevocations(priv, signer.key_id, before ? [...all.values()].sort((a, b) => a.serial.localeCompare(b.serial)) : (old?.entries ?? []), ts, nextUpdateHours, logHeadOf(lines));
  // A list vouches for the lines of the log, so every line must verify first. Judged with the new list,
  // because that is what a verifier gets.
  const v = verifyLog(lines, issuer, [issuer.root], undefined, list);
  if (!v.ok) throw new Error(`the log in ${state} does not verify: ${v.problems.slice(0, 5).map((p) => `line ${p.seq} ${shown(p.problem)}`).join("; ")}${v.problems.length > 5 ? `; and ${v.problems.length - 5} more` : ""}. Nothing was signed. Restore log.jsonl from your own copy of the state`);
  writeJson(statePaths(state).revoked, list);
  if (vouched.length) o.vouched?.(vouched);
  return list;
}

export { readJson, writeJson };
