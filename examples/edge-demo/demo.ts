// Edge demo (about 40 s): an agent signs its HTTP requests with Web Bot Auth. The edge in front of shop.example
// checks the signature, looks the key up in a Stet registry, and passes on who runs the agent and what it may do.
// Then the operator revokes the certificate, and the next request after the cache time is blocked.
//
//   bun examples/edge-demo/demo.ts        DEMO_PAUSE=2 (seconds after each step)
//
// Everything is local and thrown away at the end: a demo issuer, a test registry on localhost (never the public
// stet.vantar.xyz), the operator's key directory, the edge and the shop. The cache time is 5 s here (300 s default).
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, existsSync, writeFileSync } from "node:fs";
import { createPrivateKey } from "node:crypto";
import { tmpdir } from "node:os";
import { join, normalize } from "node:path";
import { generateNonce, sign } from "web-bot-auth";
import { signerFromJWK } from "web-bot-auth/crypto";
import { buildRequest, issueIntoState } from "../../src/agentcert";
import { delegate, revokeCert } from "../../src/issuer";
import { generateEd25519, privateKeyFromPem } from "../../src/keys";
import { ensureKeys } from "../../src/receipts";
import { buildRegistry } from "../../src/registry";
import { jwkFromPem, jwkThumbprint, wbaDirectory } from "../../src/wba";
import { stetEdge } from "./edge";

const PAUSE = Number(process.env.DEMO_PAUSE ?? 2) * 1000;
const pause = () => new Promise((r) => setTimeout(r, PAUSE));
const say = (s: string) => console.log(`\n\x1b[1m${s}\x1b[0m`);
const dim = (s: string) => console.log(`\x1b[2m${s}\x1b[0m`);

const dir = mkdtempSync(join(tmpdir(), "stet-edge-demo-"));
const servers: { stop: (force?: boolean) => void }[] = [];
try {
  // ---------- setup: demo issuer, the agent's certificate (with its Web Bot Auth key), a local registry ----------
  process.env.STET_TODAY ??= new Date().toISOString().slice(0, 10);
  const reg = join(dir, "registry");
  const files = Bun.serve({
    port: 0,
    fetch(req) {
      const p0 = join(reg, normalize(decodeURIComponent(new URL(req.url).pathname)));
      const p = existsSync(p0) && statSync(p0).isDirectory() ? join(p0, "index.html") : p0;
      return existsSync(p) ? new Response(readFileSync(p)) : new Response("not found", { status: 404 });
    },
  });
  servers.push(files);
  const base = `http://localhost:${files.port}`;
  const root = generateEd25519();
  const issuing = generateEd25519();
  const web = generateEd25519(); // the agent's request-signing key (Web Bot Auth)
  const state = join(dir, "issuer");
  const op = join(dir, "agent");
  mkdirSync(op);
  ensureKeys(op);
  const nextYear = `${new Date().getUTCFullYear() + 1}-12-31`;
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "demo-issuing-1", validUntil: nextYear });
  writeFileSync(join(dir, "mandate.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.com/refund-bot", actions: ["issue_refund", "read_order"], limits: [{ action: "issue_refund", max_per_action: "50.00", currency: "USD" }], human_approval_over: "40.00 USD", signed_by: "person:jane@acme.com" }));
  const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain", "wba_key_possession"].map((id) => ({ id, result: "pass" as const }));
  const cert = issueIntoState(state, buildRequest(op, { id: "agent:acme.com/refund-bot", name: "Acme refund bot", operator: "Acme Inc.", domain: "acme.com", mandateFile: join(dir, "mandate.json"), wbaKey: web.publicPem }), { mandate: readFileSync(join(dir, "mandate.json")), level: "verified", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), registry: base });
  buildRegistry(state, reg, { url: base });
  mkdirSync(join(reg, "domains", "acme.com"), { recursive: true });
  writeFileSync(join(reg, "domains", "acme.com", "stet-agent.json"), JSON.stringify({ v: 1, type: "stet-agent-list", domain: "acme.com", agents: [{ id: cert.agent.id, serial: cert.serial }] }));
  writeFileSync(join(reg, "domains", "acme.com", "wba.json"), JSON.stringify(wbaDirectory([web.publicPem])));

  // ---------- the shop behind the edge: it only reads the headers the edge sets ----------
  const edge = stetEdge({
    stet: { registry: base, roots: { roots: [root.publicPem], source: "override" }, wellKnown: (d) => `${base}/domains/${d}/stet-agent.json`, wbaDirectory: (d) => `${base}/domains/${d}/wba.json` },
    directory: (d) => `${base}/domains/${d}/wba.json`,
    authority: "any", // the demo has a port of its own on localhost; your site: authority: "shop.example"
    maxAgeMs: 5_000,
    origin: (r) => {
      const h = (k: string) => r.headers.get(k);
      const line = h("stet-status") === "valid" ? `shop sees: ${h("stet-agent")}, run by ${h("stet-operator")}\n           may: ${h("stet-mandate")}` : `shop sees: Stet-Status ${h("stet-status")}`;
      return new Response(line);
    },
  });
  const shop = Bun.serve({ port: 0, fetch: edge });
  servers.push(shop);

  const jwk = createPrivateKey(web.privatePem).export({ format: "jwk" }) as { kty: "OKP"; crv: "Ed25519"; x: string; d: string };
  const signer = await signerFromJWK(jwk);
  async function agentCall(label: string, key = signer) {
    const url = `http://localhost:${shop.port}/refunds/A-1042`;
    const now = new Date();
    const f = await sign(new Request(url), { signer: key, created: now, expires: new Date(now.getTime() + 60_000), nonce: generateNonce() });
    const res = await fetch(url, { headers: { signature: f.signature, "signature-input": f.signatureInput } });
    const body = (await res.text()).trim();
    console.log(`  ${label}: HTTP ${res.status}  ${res.status === 200 ? body : `${res.headers.get("stet-status")}: ${res.headers.get("stet-reasons")}`}`);
  }

  // ---------- the demo ----------
  say("1. The refund bot of Acme signs its request with Web Bot Auth (RFC 9421). The request carries only a keyid.");
  dim(`   keyid ${jwkThumbprint(jwkFromPem(web.publicPem))}`);
  await pause();
  say("2. The edge checks the signature, then looks the keyid up in the Stet registry: one GET, cached.");
  await agentCall("refund bot ");
  await pause();
  say("3. A request signed with a key that has no Stet certificate: the shop learns that, and decides.");
  await agentCall("other bot  ", await signerFromJWK(createPrivateKey(generateEd25519().privatePem).export({ format: "jwk" }) as typeof jwk));
  await pause();
  say("4. Acme revokes the refund bot's certificate (stet issuer revoke) and the registry is rebuilt.");
  revokeCert(state, privateKeyFromPem(issuing.privatePem), cert.serial, "operator_request");
  buildRegistry(state, reg, { url: base });
  await agentCall("refund bot ");
  dim("   (still the cached answer: the edge reuses one registry answer for up to 5 s here, 300 s by default)");
  await new Promise((r) => setTimeout(r, 5_500));
  await agentCall("refund bot ");
  await pause();
  say("The signature says who sent the request. The Stet certificate says who runs the agent, what it may do, and that it was not revoked.");
} finally {
  for (const s of servers) s.stop(true);
  rmSync(dir, { recursive: true, force: true });
}
