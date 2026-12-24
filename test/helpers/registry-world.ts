// One issuer with a root, an issuing, an auditor and a status key, and its registry in a folder. No network: useHosts
// replaces fetch with a map from host name to folder (or answer) and refuses every other host.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildRequest, issueIntoState, type AgentCert, type IssueOptions } from "./agentcert";
import { delegate, readLogLines, refreshRevocations, revokeCert, revokeKey, type IssuerDoc, type KeyRole, type RevocationList } from "../../src/issuer";
import { generateEd25519, privateKeyFromPem } from "../../src/keys";
import { ensureKeys } from "../../src/receipts";
import { buildRegistry } from "../../src/registry";

const DAY = 86_400_000;
export const at = (days: number, ms = 0) => new Date(Date.now() + days * DAY + ms).toISOString();
export const day = (days: number) => at(days).slice(0, 10);
export const PASS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
export const OFFICIAL = "stet.vantar.xyz"; // the pinned default registry: in tests a folder, never the real one
export const json = <T = any>(f: string) => JSON.parse(readFileSync(f, "utf8")) as T;

export function keyPair() {
  const k = generateEd25519();
  return { pem: k.publicPem, priv: privateKeyFromPem(k.privatePem) };
}
export type Pair = ReturnType<typeof keyPair>;

export function world(dir: string, name = "w", root: Pair = keyPair()) {
  const base = join(dir, name);
  mkdirSync(base, { recursive: true });
  const state = join(base, "state");
  const reg = join(base, "reg");
  const [iss, aud, stat] = [keyPair(), keyPair(), keyPair()];
  const del = (k: Pair, role: KeyRole, keyId: string, o: { validFrom?: string; validUntil?: string; auditor?: string; ts?: string } = {}) =>
    delegate(state, root.priv, { publicPem: k.pem, role, keyId, validFrom: day(-300), validUntil: day(300), ts: at(-200), ...o });
  del(iss, "issuing", "iss-1");
  del(aud, "auditor", "aud-1", { auditor: "auditor:firm" });
  del(stat, "status", "stat-1");
  /** An operator folder with its own key and mandate. */
  const op = (n: string, actions = ["answer"], extra: object = {}) => {
    const root = join(base, n);
    mkdirSync(root, { recursive: true });
    ensureKeys(root);
    const domain = `${n}.example`;
    const id = `agent:${domain}/bot`;
    const mandate = join(root, "mandate.json");
    writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: id, actions, signed_by: `person:j@${domain}`, ...extra }));
    return { root, id, domain, mandate, req: () => buildRequest(root, { id, operator: n, domain, mandateFile: mandate }) };
  };
  type Op = ReturnType<typeof op>;
  const issue = (o: Op, k: Pair = iss, ts = at(-90), x: Partial<IssueOptions> & { serial?: string } = {}): AgentCert =>
    issueIntoState(state, o.req(), { level: "verified", checks: PASS, priv: k.priv, registry: `https://${OFFICIAL}`, issued: ts, days: 365, ...x });
  const build = (to = reg) => {
    buildRegistry(state, to, { url: `https://${OFFICIAL}` });
    return to;
  };
  const refresh = (ts = at(0), hours = 168, k: Pair = iss, vouchLines?: string): RevocationList => refreshRevocations(state, k.priv, ts, hours, { vouchLines });
  const file = (v: unknown, n = "cert.json") => {
    const f = join(base, n);
    writeFileSync(f, typeof v === "string" ? v : JSON.stringify(v));
    return f;
  };
  return {
    base, state, reg, root, iss, aud, stat, del, op, issue, build, refresh, file,
    revoke: (serial: string, ts = at(-1), reason: Parameters<typeof revokeCert>[3] = "key_compromise") => revokeCert(state, iss.priv, serial, reason, ts, 168),
    stopKey: (id: string, reason: Parameters<typeof revokeKey>[3] = "key_compromise", ts = at(-0.5)) => revokeKey(state, root.priv, id, reason, ts),
    issuer: (r = reg) => json<IssuerDoc>(join(r, ".well-known/stet-issuer.json")),
    putIssuer: (doc: unknown, r = reg) => writeFileSync(join(r, ".well-known/stet-issuer.json"), JSON.stringify(doc)),
    log: () => readLogLines(state),
    roots: { roots: [root.pem], source: "pinned" as const },
  };
}
export type World = ReturnType<typeof world>;

export type Host = string | ((url: URL) => Response | Promise<Response>);
/** Replaces fetch. `asked` lists every URL. Call `restore` in afterEach. */
export function useHosts(hosts: Record<string, Host>) {
  const real = globalThis.fetch;
  const asked: URL[] = [];
  globalThis.fetch = (async (u: string | URL | Request) => {
    const url = new URL(u instanceof Request ? u.url : String(u));
    asked.push(url);
    const h = hosts[url.host];
    if (h === undefined) throw new Error(`blocked by the test: ${url.host}`);
    if (typeof h === "function") return h(url);
    const f = join(h, decodeURIComponent(url.pathname));
    return existsSync(f) ? new Response(readFileSync(f)) : new Response("no", { status: 404 });
  }) as typeof fetch;
  return { asked, hostsAsked: () => [...new Set(asked.map((a) => a.host))].sort(), restore: () => void (globalThis.fetch = real) };
}
