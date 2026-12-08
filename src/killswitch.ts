// Kill switch for `stet act check` (RECEIPTS.md, "Kill switch"): a local stop file, STET_STOP=1, and the
// status of the agent's certificate. Every unknown state denies (fail closed, as stet agent verify).
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync, appendFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { AGENT_ID_RE, verifyCert, type AgentCert, type Reason } from "./agentcert";
import { stetDir } from "./config";
import { isPresentation } from "./disclose";
import { SERIAL_RE, verifyLog, verifyRevocations, type IssuerDoc, type RevocationList } from "./issuer";
import { samePublicKey } from "./keys";
import { PATHS, readRegistryFile, type RegistryIndex } from "./registry";
import { today } from "./spec";
import { DEFAULT_REGISTRY, trustRoots, type TrustRoots } from "./trust";

export const DEFAULT_STATUS_MAX_AGE = 300; // seconds

export const stopPath = (root: string) => join(stetDir(root), "agent", "STOP");
export const statusCachePath = (root: string) => join(stetDir(root), "cache", "status.json");

/** Stop every action of this agent until `stet act resume`. */
export function stopAgent(root: string, reason?: string, at = new Date().toISOString()): { file: string; stopped_at: string } {
  const file = stopPath(root);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify({ v: 1, type: "stet-stop", stopped_at: at, reason }, null, 2) + "\n");
  return { file, stopped_at: at };
}

export function resumeAgent(root: string): { file: string; was_stopped: boolean } {
  const file = stopPath(root);
  const was = existsSync(file);
  rmSync(file, { force: true });
  return { file, was_stopped: was };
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

function readCache(root: string): StatusCache | undefined {
  try {
    const c = JSON.parse(readFileSync(statusCachePath(root), "utf8")) as StatusCache;
    return c && c.type === "stet-status-cache" && c.v === 1 && typeof c.registry === "string" && typeof c.fetched_at === "string" ? c : undefined;
  } catch {
    return undefined;
  }
}

function writeCache(root: string, c: StatusCache) {
  const p = statusCachePath(root);
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, JSON.stringify(c) + "\n");
  const gi = join(stetDir(root), ".gitignore");
  const text = existsSync(gi) ? readFileSync(gi, "utf8") : "";
  if (!text.split("\n").includes("cache/")) appendFileSync(gi, `${text && !text.endsWith("\n") ? "\n" : ""}cache/\n`);
}

/**
 * Never go back: a signed list or log seen before stays when the registry now serves an older one.
 * Without this, serving an old revocation list (from before a revocation) would unrevoke a certificate.
 */
function keepNewest(fetched: StatusDocs, cached: StatusCache | undefined, roots: string[]): StatusDocs {
  if (!cached || !fetched.issuer) return fetched;
  const out = { ...fetched };
  if (cached.revoked && fetched.revoked && verifyRevocations(cached.revoked, fetched.issuer, roots).ok && verifyRevocations(fetched.revoked, fetched.issuer, roots).ok) {
    if (Date.parse(cached.revoked.updated) > Date.parse(fetched.revoked.updated)) out.revoked = cached.revoked;
  }
  if (Array.isArray(cached.log) && fetched.log && cached.log.length > fetched.log.length && fetched.log.every((l, i) => cached.log![i] === l) && verifyLog(cached.log, fetched.issuer, roots).ok) {
    out.log = cached.log;
  }
  return out;
}

export interface CertStatusOptions {
  registry?: string;
  offline?: boolean;
  maxAge?: number; // seconds a cached status counts as fresh; default 300
  receiptsFile?: string; // build_changed is checked when given
  roots?: TrustRoots;
  now?: Date;
  on?: string;
}

export interface CertStatus {
  ok: boolean;
  why: string;
  serial?: string;
  level?: string;
  agent?: string;
  reasons: string[];
  source: "self_declared" | "cache" | "registry" | "none";
  age_s?: number;
  warnings: string[];
}

function unwrap(v: unknown): AgentCert {
  if (isPresentation(v)) return v.certificate as AgentCert;
  const x = v as { certificate?: AgentCert };
  return (x && typeof x === "object" && x.certificate ? x.certificate : v) as AgentCert;
}

/** Reasons that stop the agent. bad_receipts (a past call broke the mandate) is a warning here: verify reports it. */
const WARN_ONLY: Reason[] = ["bad_receipts", "self_declared", "domain_mismatch"];

/**
 * The status of the agent's own certificate before an action. ok false means deny.
 * `ref`: a certificate file, a serial or an agent id (looked up in the registry).
 */
export async function certStatus(root: string, ref: string, o: CertStatusOptions = {}): Promise<CertStatus> {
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
  const cached = readCache(root);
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

  // The folder writes the receipts: the certificate must name its key, else it is someone else's certificate.
  const ownKey = () => {
    const pub = join(stetDir(root), "keys", "public.pem");
    if (!existsSync(pub)) return "this folder has no signing key (run stet init)";
    if (!cert || typeof cert.agent?.receipt_key !== "string" || !samePublicKey(cert.agent.receipt_key, readFileSync(pub, "utf8"))) return "the certificate names another receipt key than this folder's key";
    return undefined;
  };
  const base = () => ({ serial: cert?.serial, level: cert?.level, agent: cert?.agent?.id });
  const decide = (docs: StatusDocs, source: CertStatus["source"], age_s?: number): CertStatus => {
    const wrong = ownKey();
    if (wrong) return deny(wrong, { ...base(), source, age_s });
    const r = verifyCert(cert!, { roots: roots.roots, rootsSource: roots.source, issuer: docs.issuer, revoked: docs.revoked, log: docs.log, receipts, on: o.on ?? today() });
    warnings.push(...r.warnings.filter((w) => w !== "domain not checked"));
    const stop = r.reasons.filter((x) => !WARN_ONLY.includes(x));
    if (r.reasons.includes("bad_receipts")) warnings.push("bad_receipts: earlier calls broke the mandate; run stet agent verify --receipts");
    // Self-declared: signature, dates and key only (no registry). Others fail closed without a list and a log.
    if (cert!.level !== "self_declared" && (!docs.revoked || !docs.log)) stop.push("status_unchecked");
    if (stop.length) {
      const details = r.details.filter((d) => stop.some((s) => d.startsWith(`${s}:`)));
      return deny(`certificate ${cert!.serial ?? "?"}: ${stop.join(", ")}${details.length ? ` (${details.join("; ")})` : ""}`, { ...base(), reasons: stop, source, age_s });
    }
    return { ok: true, why: cert!.level === "self_declared" ? "self-declared certificate: signature and dates checked, not checked by Stet" : `certificate ${cert!.serial} is valid`, ...base(), reasons: [], source, age_s, warnings };
  };

  if (cert?.level === "self_declared") return decide({}, "self_declared");

  const fresh = cached && cached.registry === registry ? (now.getTime() - Date.parse(cached.fetched_at)) / 1000 : NaN;
  const useCache = cached && cached.registry === registry && fresh >= 0 && fresh <= maxAge;
  if (useCache) {
    if (byRef) cert = cached!.certs?.[ref];
    if (cert) return cert.level === "self_declared" ? decide({}, "self_declared") : decide(cached!, "cache", Math.round(fresh));
    if (o.offline) return deny(`offline: the status cache has no certificate for ${ref}`);
  } else if (o.offline) {
    return deny(cached && cached.registry === registry ? `offline: the cached status is ${Number.isNaN(fresh) ? "unreadable" : `${Math.round(fresh)} s old`}, more than --status-max-age ${maxAge}` : `offline: no cached status for ${registry} in ${statusCachePath(root)}`);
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
  const kept = keepNewest(docs, cached?.registry === registry ? cached : undefined, roots.roots);
  writeCache(root, { v: 1, type: "stet-status-cache", registry, fetched_at: now.toISOString(), ...kept, certs });
  return decide(kept, "registry", 0);
}
