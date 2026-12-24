// Edge example (since 0.22, plan-edge-demo.md): a request signed with Web Bot Auth arrives at the edge. The edge
// checks the HTTP signature with Cloudflare's reference library (web-bot-auth, no Stet crypto), looks the keyid up
// in the Stet registry (`stet agent verify wba:<keyid>`), and tells the origin who runs the agent and what it may do.
//
// Policy in this example (a stated choice, change it for your site):
//   no signature                         -> origin, Stet-Status: none
//   signed, keyid not in the registry    -> origin, Stet-Status: none (a Web Bot Auth agent without a Stet certificate)
//   certificate revoked/expired/stale    -> 403 (AGENT-CERT.md, Revocation: an edge stops, it does not warn)
//   registry not reachable               -> 403 (fail closed: a blocked registry must not let a revoked agent through)
//   bad signature, replayed nonce        -> 401
//   signature made for another site      -> 401 (since 0.24: `authority` names your own hosts)
//   valid signature + valid certificate  -> origin, with Stet-Agent / Stet-Operator / Stet-Mandate / Stet-Status
// The edge removes every incoming Stet-* header first (also Stet_*, Stet.*: a CGI, WSGI or PHP origin can read them as one),
// so a client can never send its own.
// The mandate says what the agent MAY do. Whether THIS request stays inside it is for the origin (or stet gateway).
// Stet-Status: valid vouches for the KEY that signed the request. Web Bot Auth signs only @authority by default, so
// the method, path and body are not covered unless you pass requiredComponents (review E-006).
import { verify } from "web-bot-auth";
import { verifierFromJWK } from "web-bot-auth/crypto";
import type { CertCheck, MandateSummary } from "../../src/agentcert";
import { verifyTarget, type AgentVerifyOptions } from "../../src/agentverify";
import { jwkThumbprint, KEYID_RE, wbaDirectoryUrl, type OkpJwk } from "../../src/wba";

export interface EdgeOptions {
  // Since 0.24, required: the hosts of your own site, as the client sees them ("shop.example", "shop.example:8443").
  // Web Bot Auth signs the host. Without this check, another site that the agent visits could send the agent's signed
  // request on to you, with its own name in Host. "any" switches the check off (only behind something that pins Host).
  authority: string | string[];
  stet: AgentVerifyOptions; // registry, trust roots, ...
  origin: (req: Request) => Promise<Response> | Response;
  directory?: (domain: string) => string; // where the operator's key directory is (default https://<domain>/.well-known/...)
  maxAgeMs?: number; // how long one registry answer is reused; default 300 s, the --status-max-age default
  failMs?: number; // how long "registry not reachable" is reused; default 10 s (review E-003)
  maxEntries?: number; // lookup cache size limit, oldest entries go first; default 10 000 (review E-002)
  maxNonces?: number; // nonces still inside their window; when full, new signed requests get 503 (review R-001); default 100 000
  maxNoncesPerKey?: number; // the share of one key; when full, that key gets 429 (since 0.24); default a tenth of maxNonces
  signatureMaxAgeS?: number; // oldest accepted signature (created); default 300 s (review E-005)
  requiredComponents?: string[]; // e.g. ["@authority", "@method", "@path"] to make the signature cover the request
  now?: () => number;
}

interface Lookup {
  at: number;
  kind: "valid" | "invalid" | "none" | "unavailable";
  check?: CertCheck;
  jwk?: OkpJwk;
  why?: string;
}

const ascii = (s: string, max = 300) => s.replace(/[^\x20-\x7e]/g, "?").slice(0, max);
const MAX_LINE = 1000; // Stet-Mandate
const MAX_DIRECTORY = 64 * 1024; // the operator's key directory
const MAX_NONCE = 256; // characters
const CLOCK_SKEW_S = 5; // a client's clock may be this much ahead or behind

/** The body as JSON, at most `max` bytes, never packed (1 MB can unpack to 1 GB): the operator chooses what this address sends. */
async function smallJson<T>(url: string, max: number): Promise<T> {
  const stop = new AbortController();
  // decompress: Bun unpacks the first part before anybody can count it. Other runtimes do not know the option.
  const init = { redirect: "error", decompress: false, headers: { "accept-encoding": "identity" }, signal: AbortSignal.any([AbortSignal.timeout(10_000), stop.signal]) } as const;
  const res = await fetch(url, init);
  const packed = res.headers.get("content-encoding");
  if (!res.ok || (packed && packed !== "identity")) {
    stop.abort();
    throw new Error(res.ok ? `${url}: content-encoding ${JSON.stringify(packed!.slice(0, 40))}: not read, this file must not be packed` : `GET ${url}: HTTP ${res.status}`);
  }
  const parts: Uint8Array[] = [];
  let size = 0;
  const reader = res.body?.getReader();
  for (let p = await reader?.read(); p && !p.done; p = await reader!.read()) {
    if ((size += p.value.byteLength) > max) {
      stop.abort(); // ends the transfer, cancel() alone lets Bun read on
      throw new Error(`${url} is larger than ${max / 1024} KB: not read`);
    }
    parts.push(p.value);
  }
  return JSON.parse(Buffer.concat(parts).toString("utf8")) as T;
}

/** The hosts of the site, as URL writes them (lower case, no default port). undefined: no check. */
function ownHosts(a: EdgeOptions["authority"] | undefined): Set<string> | undefined {
  if (a === "any") return undefined;
  const list = (Array.isArray(a) ? a : [a]).filter((x): x is string => typeof x === "string" && x !== "");
  if (!list.length || !list.every((x) => /^[^/?#@\s]+$/.test(x) && URL.canParse(`https://${x}`))) throw new Error('stetEdge needs authority: the host names of your site, for example "shop.example" ("any" switches the check off)');
  return new Set(list.flatMap((x) => ["https", "http"].map((p) => new URL(`${p}://${x}`).host)));
}

/**
 * One line for the origin: `issue_refund<=50.00 USD (200.00 USD per day); approval over 400.00 USD`. A restriction that
 * the line does not show is named at the end, so the origin never reads a wider mandate than the certificate grants.
 */
export function mandateLine(m: MandateSummary | undefined): string {
  if (!m) return "";
  const more = Object.entries(m).filter(([k, v]) => !["actions", "limits", "human_approval_over"].includes(k) && v !== undefined && !(Array.isArray(v) && !v.length)).map(([k]) => k);
  const parts = m.actions.map((a) => {
    const all = (m.limits ?? []).filter((x) => x.action === a);
    for (const l of all) more.push(...Object.keys(l).filter((k) => !["action", "currency", "max_per_action", "max_per_day"].includes(k)));
    return a + all.map((l) => `${l.max_per_action ? `<=${l.max_per_action} ${l.currency}` : ""}${l.max_per_day ? ` (${l.max_per_day} ${l.currency} per day)` : ""}`).join(" and ");
  });
  if (m.human_approval_over) parts.push(`approval over ${m.human_approval_over}`);
  if (more.length) parts.push(`more limits in the certificate: ${[...new Set(more)].join(", ")}`);
  const line = parts.join("; ");
  return line.length <= MAX_LINE ? line : `${m.actions.length} actions, too long for a header: read the certificate`;
}

export function stetEdge(o: EdgeOptions) {
  const maxAge = o.maxAgeMs ?? 300_000;
  const failMs = Math.min(o.failMs ?? 10_000, maxAge);
  const maxEntries = o.maxEntries ?? 10_000;
  const sigMaxAge = o.signatureMaxAgeS ?? 300;
  const maxNonces = o.maxNonces ?? 100_000;
  const maxPerKey = o.maxNoncesPerKey ?? Math.max(1, Math.floor(maxNonces / 10));
  const hosts = ownHosts(o.authority);
  const now = o.now ?? Date.now;
  // Both maps are bounded: a Map keeps insertion order, so the first key is the oldest one.
  const cache = new Map<string, Lookup>();
  // nonce -> time (ms) after which the signature is too old anyway. A nonce is never dropped before that time,
  // or its request could be replayed (review R-001): when the list is full, the edge refuses new signed requests.
  // Each key has its own share, so one busy agent cannot fill the list for the others.
  const nonces = new Map<string, { until: number; keyid: string }>();
  const perKey = new Map<string, number>();
  const bounded = <V>(m: Map<string, V>, k: string, v: V) => {
    m.delete(k);
    m.set(k, v);
    while (m.size > maxEntries) m.delete(m.keys().next().value!);
  };
  let pruned = 0;

  async function lookup(keyid: string): Promise<Lookup> {
    const hit = cache.get(keyid);
    if (hit && now() - hit.at < (hit.kind === "unavailable" ? failMs : maxAge)) return hit;
    let l: Lookup;
    try {
      const report = await verifyTarget(`wba:${keyid}`, o.stet);
      const check = report.results[0]!;
      if (!report.valid) l = { at: now(), kind: "invalid", check, why: check.reasons.join(",") || "invalid" };
      // A plain check only warns about a list that is out of date, undated or from the future. An edge stops, like the kill switch.
      else if (check.warnings.some((w) => w.startsWith("status_stale"))) l = { at: now(), kind: "invalid", check, why: "status_stale" };
      else {
        // The key itself comes from the operator's directory; its thumbprint must be the keyid (never trust `kid`).
        const url = (o.directory ?? wbaDirectoryUrl)(check.operator!.domain);
        const dir = await smallJson<{ keys?: OkpJwk[] }>(url, MAX_DIRECTORY);
        const jwk = (dir.keys ?? []).find((k) => k?.kty === "OKP" && k.crv === "Ed25519" && typeof k.x === "string" && jwkThumbprint({ kty: "OKP", crv: "Ed25519", x: k.x }) === keyid);
        l = jwk ? { at: now(), kind: "valid", check, jwk: { kty: "OKP", crv: "Ed25519", x: jwk.x } } : { at: now(), kind: "invalid", check, why: "wba_key_missing" };
      }
    } catch (e) {
      const msg = (e as Error).message;
      l = /^no current Stet certificate/.test(msg) ? { at: now(), kind: "none" } : { at: now(), kind: "unavailable", why: msg };
    }
    bounded(cache, keyid, l);
    return l;
  }

  const deny = (status: number, why: string, extra: Record<string, string> = {}) =>
    new Response(`${why}\n`, { status, headers: { "content-type": "text/plain", "stet-status": status === 401 ? "bad_signature" : "denied", "stet-reasons": ascii(why), ...extra } });

  return async function handle(req: Request): Promise<Response> {
    const clean = new Headers(req.headers);
    for (const h of [...clean.keys()]) if (h.toLowerCase().replace(/[^a-z0-9]/g, "-").startsWith("stet-")) clean.delete(h); // review E-001
    const pass = (h: Record<string, string>) => {
      for (const [k, v] of Object.entries(h)) clean.set(k, ascii(v, 1200));
      return o.origin(new Request(req, { headers: clean }));
    };
    if (!req.headers.has("signature") && !req.headers.has("signature-input")) return pass({ "stet-status": "none" });

    const host = new URL(req.url).host;
    if (hosts && !hosts.has(host)) return deny(401, `the request is for ${host}, not for this site`);

    // Every key the resolver looked up (a request may carry several signatures, review E-007).
    const looked: Lookup[] = [];
    let seen: Lookup | undefined;
    let full: "list" | "key" | undefined;
    const t = now();
    const prune = () => {
      if (t === pruned) return;
      pruned = t;
      for (const [n, { until, keyid }] of nonces) {
        if (until >= t) continue;
        nonces.delete(n);
        const left = perKey.get(keyid)! - 1;
        if (left) perKey.set(keyid, left);
        else perKey.delete(keyid);
      }
    };
    if (t - pruned > 60_000) prune();
    try {
      await verify(req, {
        maxAge: sigMaxAge,
        clockSkew: CLOCK_SKEW_S,
        now: new Date(t),
        ...(o.requiredComponents ? { requiredComponents: o.requiredComponents as never } : {}),
        resolver: async (c) => {
          if (!KEYID_RE.test(c.keyid)) return undefined;
          seen = await lookup(c.keyid);
          looked.push(seen);
          return seen.kind === "valid" ? verifierFromJWK(seen.jwk!) : undefined;
        },
        // The library calls this only after the signature is good.
        validate: ({ keyid, nonce, created, expires }) => {
          if (!nonce || nonce.length > MAX_NONCE) return false;
          const id = `${keyid} ${nonce}`;
          if (nonces.has(id)) return false;
          const used = () => perKey.get(keyid) ?? 0;
          if ((nonces.size >= maxNonces || used() >= maxPerKey) && t - pruned >= 1000) prune();
          full = nonces.size >= maxNonces ? "list" : used() >= maxPerKey ? "key" : undefined;
          if (full) return false;
          // One second more than the library accepts the signature: it counts in whole seconds.
          nonces.set(id, { until: Math.min(expires.getTime(), created.getTime() + sigMaxAge * 1000) + (CLOCK_SKEW_S + 1) * 1000, keyid });
          perKey.set(keyid, used() + 1);
        },
      });
    } catch (e) {
      if (full) return new Response("busy\n", { status: full === "key" ? 429 : 503, headers: { "retry-after": "5", "stet-status": "busy" } });
      const bad = looked.find((l) => l.kind === "invalid");
      if (bad) return deny(403, `stet certificate not valid: ${bad.why}`, bad.check?.agent ? { "stet-agent": bad.check.agent } : {});
      const down = looked.find((l) => l.kind === "unavailable");
      if (down) return deny(403, `stet status not checked: ${down.why}`);
      if (looked.length && looked.every((l) => l.kind === "none")) return pass({ "stet-status": "none" });
      return deny(401, `web bot auth signature not valid: ${(e as Error).message}`);
    }
    const c = seen!.check!;
    return pass({
      "stet-status": "valid",
      "stet-agent": c.agent ?? "",
      "stet-operator": `${c.operator?.legal_name ?? ""} (${c.operator?.domain ?? ""})`,
      "stet-certificate": c.serial ?? "",
      "stet-mandate": mandateLine(c.mandate) + (c.disclosed?.hidden ? `; ${c.disclosed.hidden} field(s) hidden by the operator` : ""),
    });
  };
}
