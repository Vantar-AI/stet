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
  now?: () => number;
}

interface Lookup {
  at: number;
  kind: "valid" | "invalid" | "none" | "unavailable";
  check?: CertCheck;
  jwk?: OkpJwk;
  why?: string;
}

const STATUS_HEADERS = ["stet-status", "stet-agent", "stet-operator", "stet-certificate", "stet-mandate", "stet-reasons"];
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
  const now = o.now ?? Date.now;
  const cache = new Map<string, Lookup>();
  const nonces = new Map<string, number>(); // nonce -> expiry (ms); a replayed request is refused

  async function lookup(keyid: string): Promise<Lookup> {
    const hit = cache.get(keyid);
    if (hit && now() - hit.at < maxAge) return hit;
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
    cache.set(keyid, l);
    return l;
  }

  const deny = (status: number, why: string, extra: Record<string, string> = {}) =>
    new Response(`${why}\n`, { status, headers: { "content-type": "text/plain", "stet-status": status === 401 ? "bad_signature" : "denied", "stet-reasons": ascii(why), ...extra } });

  return async function handle(req: Request): Promise<Response> {
    const clean = new Headers(req.headers);
    for (const h of STATUS_HEADERS) clean.delete(h);
    const pass = (h: Record<string, string>) => {
      for (const [k, v] of Object.entries(h)) clean.set(k, ascii(v));
      return o.origin(new Request(req, { headers: clean }));
    };
    if (!req.headers.has("signature") && !req.headers.has("signature-input")) return pass({ "stet-status": "none" });

    let seen: Lookup | undefined;
    try {
      await verify(req, {
        resolver: async (c) => {
          if (!KEYID_RE.test(c.keyid)) return undefined;
          seen = await lookup(c.keyid);
          return seen.kind === "valid" ? verifierFromJWK(seen.jwk!) : undefined;
        },
        validate: ({ nonce, expires }) => {
          const t = now();
          for (const [n, exp] of nonces) if (exp < t) nonces.delete(n);
          if (!nonce || nonces.has(nonce)) return false;
          nonces.set(nonce, expires.getTime());
        },
      });
    } catch (e) {
      if (seen?.kind === "none") return pass({ "stet-status": "none" });
      if (seen?.kind === "invalid") return deny(403, `stet certificate not valid: ${seen.why}`, seen.check?.agent ? { "stet-agent": seen.check.agent } : {});
      if (seen?.kind === "unavailable") return deny(403, `stet status not checked: ${seen.why}`);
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
