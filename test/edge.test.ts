// examples/edge-demo/edge.ts (since 0.22): Web Bot Auth signature (reference library) + Stet lookup by keyid.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { createPrivateKey } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, normalize } from "node:path";
import { generateNonce, sign } from "web-bot-auth";
import { signerFromJWK } from "web-bot-auth/crypto";
import { mandateLine, stetEdge } from "../examples/edge-demo/edge";
import { buildRequest, issueIntoState } from "../src/agentcert";
import { delegate, revokeCert } from "../src/issuer";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
import { ensureKeys } from "../src/receipts";
import { buildRegistry } from "../src/registry";
import { wbaDirectory } from "../src/wba";

let tmp: string;
let reg: string;
let server: ReturnType<typeof Bun.serve>;
let base: string;
let down = false;
const root = generateEd25519();
const issuing = generateEd25519();
const web = generateEd25519();
beforeAll(() => {
  process.env.STET_TODAY = "2026-12-01";
  tmp = mkdtempSync(join(tmpdir(), "stet-edge-"));
  reg = join(tmp, "registry");
  server = Bun.serve({
    port: 0,
    fetch(req) {
      if (down) return new Response("down", { status: 503 });
      const path = normalize(decodeURIComponent(new URL(req.url).pathname));
      let p = join(reg, path);
      if (existsSync(p) && statSync(p).isDirectory()) p = join(p, "index.html");
      return existsSync(p) ? new Response(readFileSync(p)) : new Response("not found", { status: 404 });
    },
  });
  base = `http://localhost:${server.port}`;
});
afterAll(() => {
  server.stop(true);
  rmSync(tmp, { recursive: true, force: true });
});

const jwkOf = (pem: string) => createPrivateKey(pem).export({ format: "jwk" }) as { kty: "OKP"; crv: "Ed25519"; x: string; d: string };
async function signedAt(now: Date, pem: string, url = "https://shop.example/refunds", extra: Record<string, string> = {}): Promise<Request> {
  const req = new Request(url, { headers: extra });
  const f = await sign(req, { signer: await signerFromJWK(jwkOf(pem)), created: now, expires: new Date(now.getTime() + 60_000), nonce: generateNonce() });
  return new Request(url, { headers: { ...extra, signature: f.signature, "signature-input": f.signatureInput } });
}

test("edge: signed + certified passes with Stet headers; forged headers, replay, bad signature, revoked and an unreachable registry do not", async () => {
  const state = join(tmp, "state");
  const op = join(tmp, "op");
  mkdirSync(op);
  ensureKeys(op);
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validUntil: "2027-12-31" });
  const mandate = join(tmp, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.example/refund-bot", actions: ["issue_refund"], limits: [{ action: "issue_refund", max_per_action: "50.00", currency: "USD" }], human_approval_over: "40.00 USD", signed_by: "person:jane@acme.example" }));
  const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain", "wba_key_possession"].map((id) => ({ id, result: "pass" as const }));
  const cert = issueIntoState(state, buildRequest(op, { id: "agent:acme.example/refund-bot", name: "Refund bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile: mandate, wbaKey: web.publicPem }), { level: "verified", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), registry: base });
  buildRegistry(state, reg, { url: base });
  mkdirSync(join(reg, "domains", "acme.example"), { recursive: true });
  writeFileSync(join(reg, "domains", "acme.example", "stet-agent.json"), JSON.stringify({ v: 1, type: "stet-agent-list", domain: "acme.example", agents: [{ id: cert.agent.id, serial: cert.serial }] }));
  writeFileSync(join(reg, "domains", "acme.example", "wba.json"), JSON.stringify(wbaDirectory([web.publicPem])));

  let clock = Date.now();
  // Signed with the edge's own clock, which stands still here: a signature of the next real second is "in the future".
  const signed = (pem: string, url?: string, extra?: Record<string, string>) => signedAt(new Date(clock), pem, url, extra);
  const seen: Headers[] = [];
  const edge = stetEdge({
    stet: { registry: base, roots: { roots: [root.publicPem], source: "override" }, on: "2026-12-10", wellKnown: (d) => `${base}/domains/${d}/stet-agent.json`, wbaDirectory: (d) => `${base}/domains/${d}/wba.json` },
    directory: (d) => `${base}/domains/${d}/wba.json`,
    maxAgeMs: 5_000,
    now: () => clock,
    origin: (r) => {
      seen.push(r.headers);
      return new Response("ok");
    },
  });

  // Valid: the origin learns who runs the agent and what it may do.
  const req = await signed(web.privatePem);
  const replay = new Request(req.url, { headers: req.headers });
  expect((await edge(req)).status).toBe(200);
  const h = seen.at(-1)!;
  expect(h.get("stet-status")).toBe("valid");
  expect(h.get("stet-agent")).toBe("agent:acme.example/refund-bot");
  expect(h.get("stet-operator")).toBe("Acme Example Inc. (acme.example)");
  expect(h.get("stet-certificate")).toBe(cert.serial);
  expect(h.get("stet-mandate")).toBe("issue_refund<=50.00 USD; approval over 40.00 USD");

  // The same signed request again (same nonce): refused.
  expect((await edge(replay)).status).toBe(401);

  // A client cannot send its own Stet headers: unsigned with a forged Stet-Agent reaches the origin as "none".
  expect((await edge(new Request("https://shop.example/", { headers: { "stet-status": "valid", "stet-agent": "agent:bank.example/x", "STET-LEVEL": "audited", "Stet-Verified": "yes" } }))).status).toBe(200);
  expect(seen.at(-1)!.get("stet-status")).toBe("none");
  expect(seen.at(-1)!.get("stet-agent")).toBeNull();
  expect(seen.at(-1)!.get("stet-level")).toBeNull(); // review E-001: every Stet-* header, any case
  expect(seen.at(-1)!.get("stet-verified")).toBeNull();
  // ... and not on a signed request either (the edge sets its own values).
  expect((await edge(await signed(web.privatePem, undefined, { "stet-mandate": "everything" }))).status).toBe(200);
  expect(seen.at(-1)!.get("stet-mandate")).toBe("issue_refund<=50.00 USD; approval over 40.00 USD");

  // A signature by another key that claims this keyid: 401, the origin never sees it.
  const good = await signed(web.privatePem);
  const forged = await signed(generateEd25519().privatePem);
  const n = seen.length;
  const mixed = new Request(good.url, { headers: { signature: forged.headers.get("signature")!, "signature-input": good.headers.get("signature-input")! } });
  expect((await edge(mixed)).status).toBe(401);
  expect(seen.length).toBe(n);

  // A Web Bot Auth agent without a Stet certificate: passed on as "none" (the site decides).
  expect((await edge(await signed(generateEd25519().privatePem))).status).toBe(200);
  expect(seen.at(-1)!.get("stet-status")).toBe("none");

  // Review R-001: a full nonce list refuses new signed requests (503); it never drops a live nonce, so no replay.
  const small = stetEdge({ stet: { registry: base, roots: { roots: [root.publicPem], source: "override" }, on: "2026-12-10", wellKnown: (d) => `${base}/domains/${d}/stet-agent.json`, wbaDirectory: (d) => `${base}/domains/${d}/wba.json` }, directory: (d) => `${base}/domains/${d}/wba.json`, maxNonces: 2, now: () => clock, origin: () => new Response("ok") });
  const first = await signed(web.privatePem);
  const again = new Request(first.url, { headers: first.headers });
  expect((await small(first)).status).toBe(200);
  expect((await small(await signed(web.privatePem))).status).toBe(200);
  expect((await small(await signed(web.privatePem))).status).toBe(503);
  expect((await small(again)).status).toBe(401);

  // Revoked: within the cache time the old answer stands; after it, 403.
  revokeCert(state, privateKeyFromPem(issuing.privatePem), cert.serial, "operator_request");
  buildRegistry(state, reg, { url: base });
  expect((await edge(await signed(web.privatePem))).status).toBe(200);
  clock += 6_000;
  const r = await edge(await signed(web.privatePem));
  expect(r.status).toBe(403);
  expect(r.headers.get("stet-status")).toBe("denied");

  // Registry down: fail closed for a key the edge has not seen yet... and for a cached one once the cache ends.
  down = true;
  clock += 6_000;
  const k2 = generateEd25519();
  const unknown = await edge(await signed(k2.privatePem));
  expect(unknown.status).toBe(403);
  expect(unknown.headers.get("stet-reasons")).toContain("status not checked");
  // Review E-003: a failure is reused for 10 s only, not for the whole cache time.
  down = false;
  clock += 3_000;
  expect((await edge(await signed(k2.privatePem))).status).toBe(403);
  clock += 8_000;
  expect((await edge(await signed(k2.privatePem))).status).toBe(200);
  expect(seen.at(-1)!.get("stet-status")).toBe("none");
});

test("edge: the lookup cache is bounded (review E-002)", async () => {
  let gets = 0;
  const reg2 = Bun.serve({ port: 0, fetch: () => (gets++, new Response("not found", { status: 404 })) });
  const edge = stetEdge({ stet: { registry: `http://localhost:${reg2.port}`, roots: { roots: [root.publicPem], source: "override" } }, maxEntries: 3, origin: () => new Response("ok") });
  const keys = [0, 1, 2, 3].map(() => generateEd25519().privatePem);
  for (const k of keys) expect((await edge(await signedAt(new Date(), k))).status).toBe(200);
  const before = gets;
  await edge(await signedAt(new Date(), keys[3]!)); // newest: still cached
  expect(gets).toBe(before);
  await edge(await signedAt(new Date(), keys[0]!)); // oldest: pushed out, looked up again
  expect(gets).toBeGreaterThan(before);
  reg2.stop(true);
});

test("mandateLine: actions, per-action limits, approval threshold", () => {
  expect(mandateLine({ actions: ["read", "pay"], limits: [{ action: "pay", max_per_action: "10.00", currency: "EUR" }] })).toBe("read; pay<=10.00 EUR");
  expect(mandateLine(undefined)).toBe("");
});
