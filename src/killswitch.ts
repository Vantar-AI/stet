// Kill switch for `stet act check` (RECEIPTS.md, "Kill switch"): a local stop file, STET_STOP=1, and the
// status of the agent's certificate. Every unknown state denies (fail closed, as stet agent verify).
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync, appendFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { AGENT_ID_RE, verifyCert, type AgentCert, type Reason } from "./agentcert";
import { stetDir } from "./config";
import { isPresentation } from "./disclose";
import { SERIAL_RE, verifyLog, verifyRevocations, type IssuerDoc, type RevocationList } from "./issuer";
import { canonical, samePublicKey, sha } from "./keys";
import { PATHS, readRegistryFile, type RegistryIndex } from "./registry";
import { today } from "./spec";
import { DEFAULT_REGISTRY, trustRoots, type TrustRoots } from "./trust";

export const DEFAULT_STATUS_MAX_AGE = 300; // seconds

export const stopPath = (root: string) => join(stetDir(root), "agent", "STOP");
export const statusCachePath = (root: string) => join(stetDir(root), "cache", "status.json");
/**
 * Since 0.15: requesters' certificates have their own cache, one file per registry, so a requester from another
 * registry never replaces the agent's own status cache (or another registry's peer cache).
 */
export const peerCachePath = (root: string, registry: string) => join(stetDir(root), "cache", `peer-status-${sha(registry).slice(0, 16)}.json`);

/**
 * Since 0.24: one lock for every writer of the STOP file (stet act stop, stet act resume, stet agent drill), so the
 * drill's "read STOP, then delete my own file" cannot have a person's stop written in between.
 * The lock is the file STOP.lock, created exclusively; it holds the pid and the time and is removed after the write.
 * A lock file older than STOP_LOCK_STALE_MS belongs to a process that died: it is taken over.
 */
export const STOP_LOCK_STALE_MS = 10_000;
/** How long a writer waits for the lock. After that stet act stop writes its stop anyway: a person's stop never waits on a lock. */
export const STOP_LOCK_WAIT_MS = 2_000;
export const stopLockPath = (root: string) => `${stopPath(root)}.lock`;
export interface StopLock {
  release(): void;
  heldMs(): number;
}
const sleepSync = (ms: number) => void Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

/** Take the STOP lock, or undefined when it is not free within `waitMs` (or cannot be created at all). */
export function takeStopLock(root: string, waitMs = STOP_LOCK_WAIT_MS): StopLock | undefined {
  const file = stopLockPath(root);
  const body = JSON.stringify({ v: 1, type: "stet-stop-lock", pid: process.pid, id: randomUUID(), at: new Date().toISOString() }) + "\n";
  const t0 = Date.now();
  for (;;) {
    try {
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, body, { flag: "wx" });
      const took = performance.now();
      return {
        heldMs: () => performance.now() - took,
        // Only our own lock file: after a take-over (we were too slow) the file is another writer's.
        release: () => {
          try {
            if (readFileSync(file, "utf8") === body) rmSync(file, { force: true });
          } catch {}
        },
      };
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") return undefined;
    }
    try {
      const seen = readFileSync(file, "utf8");
      if (Date.now() - statSync(file).mtimeMs > STOP_LOCK_STALE_MS) {
        // Take over: remove it only when it is still the file that was seen, then try the exclusive create again.
        if (readFileSync(file, "utf8") === seen) rmSync(file, { force: true });
        continue;
      }
    } catch {} // gone in the meantime, or not readable: wait and try again
    if (Date.now() - t0 >= waitMs) return undefined;
    sleepSync(10);
  }
}

/**
 * Stop every action of this agent until `stet act resume`.
 * `exclusive` (since 0.24, stet agent drill): fail with EEXIST when a STOP file is there, never replace it.
 * `unlocked` (since 0.24): the STOP lock was not free in time and the stop was written without it (fail closed).
 */
export function stopAgent(root: string, reason?: string, at = new Date().toISOString(), exclusive = false): { file: string; stopped_at: string; unlocked?: true } {
  const file = stopPath(root);
  mkdirSync(dirname(file), { recursive: true });
  const lock = takeStopLock(root);
  try {
    writeFileSync(file, JSON.stringify({ v: 1, type: "stet-stop", stopped_at: at, reason }, null, 2) + "\n", exclusive ? { flag: "wx" } : {});
  } finally {
    lock?.release();
  }
  return { file, stopped_at: at, ...(lock ? {} : { unlocked: true as const }) };
}

export function resumeAgent(root: string): { file: string; was_stopped: boolean } {
  const file = stopPath(root);
  const lock = takeStopLock(root); // not free in time: resume anyway, it is a person's command
  try {
    const was = existsSync(file);
    rmSync(file, { force: true });
    return { file, was_stopped: was };
  } finally {
    lock?.release();
  }
}

/** Why the agent is stopped, or undefined. A STOP file that cannot be read still stops. */
export function stopped(root: string, env: string | undefined = process.env.STET_STOP): string | undefined {
  if (env !== undefined && env.trim() !== "" && env.trim() !== "0") return "stopped by the operator (STET_STOP is set)";
  const file = stopPath(root);
  if (!existsSync(file)) return undefined;
  let reason: string | undefined;
  try {
    const d = JSON.parse(readFileSync(file, "utf8")) as { reason?: unknown; stopped_at?: unknown };
    reason = [typeof d.stopped_at === "string" ? `since ${d.stopped_at}` : "", typeof d.reason === "string" && d.reason ? `: ${d.reason}` : ""].join("");
  } catch {}
  return `stopped by the operator (STOP file${reason ? ` ${reason}` : ""}); run stet act resume to go on`;
}

/** The registry files as fetched. Signatures are checked every time they are used, never when stored. */
interface StatusDocs {
  issuer?: IssuerDoc;
  revoked?: RevocationList;
  log?: string[];
}

interface StatusCache {
  v: 1;
  type: "stet-status-cache";
  registry: string;
  fetched_at: string; // when the files were read (not signed: it only decides when to read again)
  issuer?: IssuerDoc;
  revoked?: RevocationList;
  log?: string[];
  certs?: Record<string, AgentCert>; // certificates found by serial or agent id
}

function readCache(path: string): StatusCache | undefined {
  try {
    const c = JSON.parse(readFileSync(path, "utf8")) as StatusCache;
    return c && c.type === "stet-status-cache" && c.v === 1 && typeof c.registry === "string" && typeof c.fetched_at === "string" ? c : undefined;
  } catch {
    return undefined;
  }
}

function writeCache(root: string, p: string, c: StatusCache) {
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, JSON.stringify(c) + "\n");
  const gi = join(stetDir(root), ".gitignore");
  const text = existsSync(gi) ? readFileSync(gi, "utf8") : "";
  if (!text.split("\n").includes("cache/")) appendFileSync(gi, `${text && !text.endsWith("\n") ? "\n" : ""}cache/\n`);
}

const ids = (xs: unknown, k: string) => new Set((Array.isArray(xs) ? xs : []).map((x) => (x as Record<string, unknown>)?.[k]).filter((v): v is string => typeof v === "string"));

/**
 * Never go back. The cache keeps the issuer document, list and log it has seen (each checked against the cached
 * issuer document). When the registry now serves an issuer document with fewer keys or key revocations, an older
 * list, or a shorter or different log, that is a possible rollback: keep the newer cached item when it still
 * verifies with the served issuer document, else deny. A cached item is never dropped silently.
 */
function mergeWithCache(fetched: Required<StatusDocs>, cached: StatusCache | undefined, roots: string[]): { docs: Required<StatusDocs> } | { rollback: string } {
  if (!cached?.issuer) return { docs: fetched };
  const ci = cached.issuer;
  const fi = fetched.issuer;
  const lostKeys = [...ids(ci.keys, "key_id")].filter((k) => !ids(fi.keys, "key_id").has(k));
  const lostRevs = [...ids(ci.revoked_keys, "key_id")].filter((k) => !ids(fi.revoked_keys, "key_id").has(k));
  if (lostKeys.length || lostRevs.length) return { rollback: `the registry's issuer document lacks ${[...lostKeys.map((k) => `key ${k}`), ...lostRevs.map((k) => `the revocation of key ${k}`)].join(", ")} that this folder has seen before (possible rollback)` };
  const out = { ...fetched };
  if (cached.revoked && verifyRevocations(cached.revoked, ci, roots).ok && Date.parse(cached.revoked.updated) > Date.parse(fetched.revoked.updated)) {
    if (!verifyRevocations(cached.revoked, fi, roots).ok) return { rollback: `the registry serves a revocation list from ${fetched.revoked.updated}, older than the one seen before (${cached.revoked.updated}) (possible rollback)` };
    out.revoked = cached.revoked;
  }
  if (Array.isArray(cached.log) && cached.log.length && verifyLog(cached.log, ci, roots).ok) {
    const c = cached.log;
    const f = fetched.log;
    const extends_ = f.length >= c.length && c.every((l, i) => f[i] === l);
    const prefix = f.length < c.length && f.every((l, i) => c[i] === l);
    if (!extends_) {
      if (!prefix) return { rollback: "the registry log differs from the log seen before (possible rollback)" };
      if (!verifyLog(c, fi, roots).ok) return { rollback: `the registry log has ${f.length} lines, ${c.length} were seen before (possible rollback)` };
      out.log = c;
    }
  }
  return { docs: out };
}

export const NEXT_UPDATE_SKEW_MS = 5 * 60 * 1000;

/** Why a signed revocation list is too old to stop a revoked agent, or undefined. */
function staleness(list: RevocationList | undefined, nowMs: number, maxAge: number): string | undefined {
  if (!list) return undefined;
  if (list.next_update !== undefined) {
    const nu = Date.parse(String(list.next_update));
    if (typeof list.next_update !== "string" || Number.isNaN(nu) || nu <= Date.parse(list.updated)) return "the revocation list has a bad next_update";
    if (nowMs > nu + NEXT_UPDATE_SKEW_MS) return `the revocation list was due for an update at ${list.next_update}`;
    return undefined;
  }
  // A list without next_update (registries before 0.13) is fresh only for --status-max-age after it was signed.
  const up = Date.parse(list.updated);
  if (Number.isNaN(up) || nowMs - up > maxAge * 1000) return `the revocation list has no next_update and was signed at ${list.updated}, more than ${maxAge} s ago`;
  return undefined;
}

export interface CertStatusOptions {
  registry?: string;
  offline?: boolean;
  maxAge?: number; // seconds a cached status counts as fresh; default 300
  receiptsFile?: string; // build_changed is checked when given
  roots?: TrustRoots;
  now?: Date;
  on?: string;
  gatewayKey?: string; // stet gateway (GATEWAY.md): the certificate must name this key as agent.gateway_key
  // Since 0.15 (on behalf of another agent): the certificate is a requester's, not this folder's. It must be for this
  // agent id, Stet issued (never self-declared) and hide no fields; the receipt key is not compared with this folder's.
  peer?: string;
}

/** What the kill switch said: `halt` is why the call is denied; `cert` is the certificate status when one was checked. */
export interface KillSwitch {
  halt?: string;
  reason?: "stopped" | "cert_invalid";
  cert?: CertStatus;
}

/**
 * The kill switch as `stet act check` runs it (RECEIPTS.md, Kill switch): the operator stop first, then, with a
 * certificate, its status. Since 0.24 one function, so that `stet agent drill` probes the code that `act check` runs.
 */
export async function killSwitch(root: string, cert?: { ref: string; options?: CertStatusOptions }): Promise<KillSwitch> {
  const stop = stopped(root);
  if (stop) return { halt: stop, reason: "stopped" };
  if (!cert) return {};
  const s = await certStatus(root, cert.ref, cert.options);
  return s.ok ? { cert: s } : { halt: s.why, reason: "cert_invalid", cert: s };
}

/**
 * Since 0.21 (RECEIPTS.md, Status at decision time): which revocation list a decision used, and when THIS folder
 * fetched it. fetched_at is the one time the list's issuer does not control; the gateway signs it with the receipt.
 */
export interface StatusAsOf {
  source: "registry" | "cache";
  fetched_at: string;
  list_key: string;
  list_updated: string;
  list_sha256: string;
}

/**
 * Times are written as ISO UTC with Z (toISOString), whatever form the list or the cache used, so a receipt is never
 * lost to a bad status shape (review Q-002). A list whose key id or time cannot be written gives no status.
 */
export function statusAsOf(list: RevocationList | undefined, source: "registry" | "cache", fetchedAt: string): StatusAsOf | undefined {
  if (!list || typeof list.key_id !== "string" || !list.key_id || list.key_id.length > 200 || typeof list.updated !== "string") return undefined;
  const iso = (v: string) => {
    const t = Date.parse(v);
    if (Number.isNaN(t)) return undefined;
    const s = new Date(t).toISOString();
    return /^\d{4}-/.test(s) ? s : undefined; // a year past 9999 ("+010000-…") is not ISO UTC (review R-001)
  };
  const fetched = iso(fetchedAt);
  const updated = iso(list.updated);
  if (!fetched || !updated) return undefined;
  return { source, fetched_at: fetched, list_key: list.key_id, list_updated: updated, list_sha256: sha(canonical(list)) };
}

export interface CertStatus {
  ok: boolean;
  why: string;
  serial?: string;
  level?: string;
  agent?: string;
  mandate_sha256?: string; // the certificate's mandate hash (stet gateway compares it with its --mandate)
  reasons: string[];
  source: "self_declared" | "cache" | "registry" | "none";
  age_s?: number;
  status_as_of?: StatusAsOf; // since 0.21: the revocation list this decision used and when this folder fetched it
  warnings: string[];
  cert?: AgentCert; // only with `peer`: the requester's certificate (its mandate summary and receipt key)
}

function unwrap(v: unknown): AgentCert {
  if (isPresentation(v)) return v.certificate as AgentCert;
  const x = v as { certificate?: AgentCert };
  return (x && typeof x === "object" && x.certificate ? x.certificate : v) as AgentCert;
}

/** Reasons that stop the agent. bad_receipts (a past call broke the mandate) is a warning here: verify reports it. */
const WARN_ONLY: Reason[] = ["bad_receipts", "self_declared", "domain_mismatch"];

/** A failure inside the status check is a deny, never an allow (fail closed). */

/**
 * The status of the agent's own certificate before an action. ok false means deny.
 * `ref`: a certificate file, a serial or an agent id (looked up in the registry).
 */
export async function certStatus(root: string, ref: string, o: CertStatusOptions = {}): Promise<CertStatus> {
  try {
    return await certStatusInner(root, ref, o);
  } catch (e) {
    return { ok: false, why: `status check failed: ${(e as Error).message}`, reasons: ["status_unchecked"], source: "none", warnings: [] };
  }
}

async function certStatusInner(root: string, ref: string, o: CertStatusOptions): Promise<CertStatus> {
  const now = o.now ?? new Date();
  const maxAge = o.maxAge ?? DEFAULT_STATUS_MAX_AGE;
  const warnings: string[] = [];
  const deny = (why: string, extra: Partial<CertStatus> = {}): CertStatus => ({ ok: false, why, reasons: [], source: "none", warnings, ...extra });
  let roots: TrustRoots;
  try {
    roots = o.roots ?? trustRoots();
  } catch (e) {
    return deny((e as Error).message);
  }
  const receipts = o.receiptsFile ? readFileSync(resolve(o.receiptsFile), "utf8").split("\n").filter(Boolean) : undefined;
  const byRef = !existsSync(ref) && (SERIAL_RE.test(ref) || AGENT_ID_RE.test(ref));
  if (!existsSync(ref) && !byRef) return deny(`--cert: no such file, and not a serial or agent id: ${ref}`);

  let cert: AgentCert | undefined;
  if (!byRef) {
    try {
      cert = unwrap(JSON.parse(readFileSync(ref, "utf8")));
    } catch (e) {
      return deny(`--cert: cannot read ${ref}: ${(e as Error).message}`);
    }
  }
  // Where the status comes from. Trust comes from the pinned roots, not from the location.
  let registry = o.registry ?? process.env.STET_REGISTRY;
  if (!registry && typeof cert?.status_uri === "string" && /^https:\/\/[^/]+\/.*v1\/agents\//.test(cert.status_uri)) registry = cert.status_uri.split("/v1/agents/")[0];
  registry ??= DEFAULT_REGISTRY;
  const cachePath = o.peer !== undefined ? peerCachePath(root, registry) : statusCachePath(root);
  const cached = readCache(cachePath);

  // The folder writes the receipts: the certificate must name its key, else it is someone else's certificate.
  const ownKey = () => {
    if (o.peer !== undefined) {
      if (!cert || cert.agent?.id !== o.peer) return `the requester's certificate is for ${String(cert?.agent?.id)}, not ${o.peer}`;
      if (cert.level === "self_declared") return "the requester's certificate is self-declared: anyone can make one, so it proves no mandate";
      const sd = (cert as unknown as { _sd?: unknown })._sd;
      if (Array.isArray(sd) && sd.length) return "the requester's certificate hides fields: its mandate cannot be checked";
      if (typeof cert.agent?.receipt_key !== "string") return "the requester's certificate has no receipt key";
      return undefined;
    }
    if (o.gatewayKey !== undefined) {
      if (!cert || typeof cert.agent?.gateway_key !== "string") return "the certificate names no gateway key (agent.gateway_key): stet agent init --gateway-key, then get it issued again";
      return samePublicKey(cert.agent.gateway_key, o.gatewayKey) ? undefined : "the certificate names another gateway key than this gateway's key";
    }
    const pub = join(stetDir(root), "keys", "public.pem");
    if (!existsSync(pub)) return "this folder has no signing key (run stet init)";
    if (!cert || typeof cert.agent?.receipt_key !== "string" || !samePublicKey(cert.agent.receipt_key, readFileSync(pub, "utf8"))) return "the certificate names another receipt key than this folder's key";
    return undefined;
  };
  const base = () => ({ serial: cert?.serial, level: cert?.level, agent: cert?.agent?.id, mandate_sha256: typeof cert?.mandate?.sha256 === "string" ? cert.mandate.sha256 : undefined });
  const decide = (docs: StatusDocs, source: CertStatus["source"], age_s?: number, fetchedAt?: string): CertStatus => {
    const asOf = (source === "registry" || source === "cache") && fetchedAt ? statusAsOf(docs.revoked, source, fetchedAt) : undefined;
    const at = asOf ? { status_as_of: asOf } : {};
    const wrong = ownKey();
    if (wrong) return deny(wrong, { ...base(), source, age_s, ...at });
    const r = verifyCert(cert!, { roots: roots.roots, rootsSource: roots.source, issuer: docs.issuer, revoked: docs.revoked, log: docs.log, receipts, on: o.on ?? today(), now });
    warnings.push(...r.warnings.filter((w) => w !== "domain not checked"));
    const stop: string[] = r.reasons.filter((x) => !WARN_ONLY.includes(x));
    if (r.reasons.includes("bad_receipts")) warnings.push("bad_receipts: earlier calls broke the mandate; run stet agent verify --receipts");
    // Self-declared: signature, dates and key only (no registry). Others fail closed without a list and a log.
    if (cert!.level !== "self_declared" && (!docs.revoked || !docs.log)) stop.push("status_unchecked");
    const stale = cert!.level !== "self_declared" ? staleness(docs.revoked, now.getTime(), maxAge) : undefined;
    if (stale) stop.push("status_stale");
    if (stop.length) {
      const details = r.details.filter((d) => stop.some((s) => d.startsWith(`${s}:`)));
      if (stale) details.push(`status_stale: ${stale}`);
      return deny(`certificate ${cert!.serial ?? "?"}: ${stop.join(", ")}${details.length ? ` (${details.join("; ")})` : ""}`, { ...base(), reasons: stop, source, age_s, ...at });
    }
    return { ok: true, why: cert!.level === "self_declared" ? "self-declared certificate: signature and dates checked, not checked by Stet" : `certificate ${cert!.serial} is valid`, ...base(), reasons: [], source, age_s, ...at, warnings, ...(o.peer !== undefined ? { cert } : {}) };
  };

  if (cert?.level === "self_declared") return o.peer !== undefined ? deny("the requester's certificate is self-declared: anyone can make one, so it proves no mandate", base()) : decide({}, "self_declared");

  // A certificate looked up by serial or agent id must be that certificate, and Stet issued (never self-declared).
  const bound = (c: AgentCert | undefined): string | undefined => {
    if (!c || typeof c !== "object") return `no certificate for ${ref}`;
    if (c.level === "self_declared") return `the registry entry for ${ref} is a self-declared certificate: a lookup by serial or agent id needs a Stet certificate`;
    if (SERIAL_RE.test(ref) && c.serial !== ref) return `the registry entry for ${ref} is the certificate ${String(c.serial)}`;
    if (AGENT_ID_RE.test(ref) && c.agent?.id !== ref) return `the registry entry for ${ref} is for ${String(c.agent?.id)}`;
    return undefined;
  };

  const fresh = cached && cached.registry === registry ? (now.getTime() - Date.parse(cached.fetched_at)) / 1000 : NaN;
  const useCache = cached && cached.registry === registry && fresh >= 0 && fresh <= maxAge;
  if (useCache) {
    if (byRef) {
      cert = cached!.certs?.[ref];
      const wrong = cert ? bound(cert) : undefined;
      if (wrong) return deny(wrong, { source: "cache" });
    }
    if (cert) return decide(cached!, "cache", Math.round(fresh), cached!.fetched_at);
    if (o.offline) return deny(`offline: the status cache has no certificate for ${ref}`);
  } else if (o.offline) {
    return deny(cached && cached.registry === registry ? `offline: the cached status is ${Number.isNaN(fresh) ? "unreadable" : `${Math.round(fresh)} s old`}, more than --status-max-age ${maxAge}` : `offline: no cached status for ${registry} in ${cachePath}`);
  }
  if (o.offline) return deny("offline: no status");

  // Read the registry now. Any failure: the status is unknown and the cache is too old, so deny.
  const docs: StatusDocs = {};
  const certs: Record<string, AgentCert> = { ...(cached?.registry === registry ? cached.certs ?? {} : {}) };
  try {
    const json = async <T>(rel: string) => {
      const t = await readRegistryFile(registry!, rel);
      return t === undefined ? undefined : (JSON.parse(t) as T);
    };
    if (byRef) {
      let serial = ref;
      if (AGENT_ID_RE.test(ref)) {
        const index = await json<RegistryIndex>(PATHS.index);
        const s = index?.agents?.[ref];
        if (!s || !SERIAL_RE.test(s)) return deny(`${ref} is not in the registry ${registry}`);
        serial = s;
      }
      const doc = await json<unknown>(PATHS.agent(serial));
      if (!doc) return deny(`${serial} is not in the registry ${registry}`);
      cert = unwrap(doc);
      const wrong = bound(cert) ?? (AGENT_ID_RE.test(ref) && cert.serial !== serial ? `the registry index names ${serial} for ${ref}, the entry is ${String(cert.serial)}` : undefined);
      if (wrong) return deny(wrong);
      certs[ref] = cert;
    }
    docs.issuer = await json<IssuerDoc>(PATHS.issuer);
    docs.revoked = await json<RevocationList>(PATHS.revoked);
    const logText = await readRegistryFile(registry, PATHS.log);
    docs.log = logText === undefined ? undefined : logText.split("\n").filter(Boolean);
  } catch (e) {
    return deny(`status unknown: ${(e as Error).message}; the cached status is ${Number.isNaN(fresh) ? "missing" : `${Math.round(fresh)} s old`} (max ${maxAge} s)`, { ...base() });
  }
  if (!docs.issuer || !docs.revoked || !docs.log) {
    const missing = [!docs.issuer && "issuer document", !docs.revoked && "revocation list", !docs.log && "issuance log"].filter(Boolean).join(", ");
    return deny(`status unknown: no ${missing} at ${registry}`, { ...base(), reasons: ["status_unchecked"] });
  }
  const merged = mergeWithCache(docs as Required<StatusDocs>, cached?.registry === registry ? cached : undefined, roots.roots);
  if ("rollback" in merged) return deny(`status not trusted: ${merged.rollback}`, { ...base(), reasons: ["status_rollback"] });
  const fetchedAt = now.toISOString();
  writeCache(root, cachePath, { v: 1, type: "stet-status-cache", registry, fetched_at: fetchedAt, ...merged.docs, certs });
  return decide(merged.docs, "registry", 0, fetchedAt);
}
