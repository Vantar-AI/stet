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
//   valid signature + valid certificate  -> origin, with Stet-Agent / Stet-Operator / Stet-Mandate / Stet-Status
// The edge removes every incoming Stet-* header first, so a client can never send its own.
// The mandate says what the agent MAY do. Whether THIS request stays inside it is for the origin (or stet gateway).
// Stet-Status: valid vouches for the KEY that signed the request. Web Bot Auth signs only @authority by default, so
// the method, path and body are not covered unless you pass requiredComponents (review E-006).
import { verify } from "web-bot-auth";
import { verifierFromJWK } from "web-bot-auth/crypto";
import type { CertCheck, MandateSummary } from "../../src/agentcert";
import { verifyTarget, type AgentVerifyOptions } from "../../src/agentverify";
import { jwkThumbprint, KEYID_RE, wbaDirectoryUrl, type OkpJwk } from "../../src/wba";

export interface EdgeOptions {
  stet: AgentVerifyOptions; // registry, trust roots, ...
  origin: (req: Request) => Promise<Response> | Response;
  directory?: (domain: string) => string; // where the operator's key directory is (default https://<domain>/.well-known/...)
  maxAgeMs?: number; // how long one registry answer is reused; default 300 s, the --status-max-age default
  failMs?: number; // how long "registry not reachable" is reused; default 10 s (review E-003)
  maxEntries?: number; // lookup cache size limit, oldest entries go first; default 10 000 (review E-002)
  maxNonces?: number; // nonces still inside their window; when full, new signed requests get 503 (review R-001); default 100 000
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

const ascii = (s: string) => s.replace(/[^\x20-\x7e]/g, "?").slice(0, 300);

/** One line for the origin: `issue_refund<=50.00 USD; approval over 400.00 USD`. */
export function mandateLine(m: MandateSummary | undefined): string {
  if (!m) return "";
  const parts = m.actions.map((a) => {
    const l = m.limits?.find((x) => x.action === a);
    return l?.max_per_action ? `${a}<=${l.max_per_action} ${l.currency}` : a;
  });
  if (m.human_approval_over) parts.push(`approval over ${m.human_approval_over}`);
  return parts.join("; ");
}

export function stetEdge(o: EdgeOptions) {
  const maxAge = o.maxAgeMs ?? 300_000;
  const failMs = Math.min(o.failMs ?? 10_000, maxAge);
  const maxEntries = o.maxEntries ?? 10_000;
  const sigMaxAge = o.signatureMaxAgeS ?? 300;
  const maxNonces = o.maxNonces ?? 100_000;
  const now = o.now ?? Date.now;
  // Both maps are bounded: a Map keeps insertion order, so the first key is the oldest one.
  const cache = new Map<string, Lookup>();
  // nonce -> time (ms) after which the signature is too old anyway. A nonce is never dropped before that time,
  // or its request could be replayed (review R-001): when the list is full, the edge refuses new signed requests.
  const nonces = new Map<string, number>();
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
      else {
        // The key itself comes from the operator's directory; its thumbprint must be the keyid (never trust `kid`).
        const url = (o.directory ?? wbaDirectoryUrl)(check.operator!.domain);
        const res = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(10_000) });
        const dir = (await res.json()) as { keys?: OkpJwk[] };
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
    for (const h of [...clean.keys()]) if (h.toLowerCase().startsWith("stet-")) clean.delete(h); // review E-001
    const pass = (h: Record<string, string>) => {
      for (const [k, v] of Object.entries(h)) clean.set(k, ascii(v));
      return o.origin(new Request(req, { headers: clean }));
    };
    if (!req.headers.has("signature") && !req.headers.has("signature-input")) return pass({ "stet-status": "none" });

    // Every key the resolver looked up (a request may carry several signatures, review E-007).
    const looked: Lookup[] = [];
    let seen: Lookup | undefined;
    let full = false;
    const t = now();
    const prune = () => {
      for (const [n, until] of nonces) if (until < t) nonces.delete(n);
      pruned = t;
    };
    if (t - pruned > 60_000) prune();
    try {
      await verify(req, {
        maxAge: sigMaxAge,
        now: new Date(t),
        ...(o.requiredComponents ? { requiredComponents: o.requiredComponents as never } : {}),
        resolver: async (c) => {
          if (!KEYID_RE.test(c.keyid)) return undefined;
          seen = await lookup(c.keyid);
          looked.push(seen);
          return seen.kind === "valid" ? verifierFromJWK(seen.jwk!) : undefined;
        },
        validate: ({ nonce, created, expires }) => {
          if (!nonce || nonces.has(nonce)) return false;
          if (nonces.size >= maxNonces) prune();
          if (nonces.size >= maxNonces) {
            full = true;
            return false;
          }
          nonces.set(nonce, Math.min(expires.getTime(), created.getTime() + sigMaxAge * 1000));
        },
      });
    } catch (e) {
      if (full) return new Response("busy\n", { status: 503, headers: { "retry-after": "5", "stet-status": "busy" } });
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
