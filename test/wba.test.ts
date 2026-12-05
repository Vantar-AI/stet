import { afterAll, beforeAll, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, normalize } from "node:path";
import { buildRequest, issueIntoState } from "../src/agentcert";
import { verifyTarget } from "../src/agentverify";
import { delegate } from "../src/issuer";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
import { ensureKeys, publicKeyPem } from "../src/receipts";
import { buildRegistry } from "../src/registry";
import { directoryHasKey, jwkFromPem, jwkThumbprint, wbaDirectory } from "../src/wba";

test("RFC 8037 A.3: the JWK thumbprint of the example Ed25519 key", () => {
  expect(jwkThumbprint({ kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" })).toBe("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
});

test("directory: kid is the thumbprint; a listed kid that does not match the key does not count", () => {
  const k = generateEd25519();
  const dir = wbaDirectory([k.publicPem]);
  const id = jwkThumbprint(jwkFromPem(k.publicPem));
  expect(dir.keys[0]).toMatchObject({ kty: "OKP", crv: "Ed25519", kid: id });
  expect(JSON.stringify(dir)).not.toContain('"d"');
  expect(directoryHasKey(dir, id)).toBe(true);
  const other = wbaDirectory([generateEd25519().publicPem]);
  other.keys[0]!.kid = id; // a lying kid
  expect(directoryHasKey(other, id)).toBe(false);
});

let tmp: string;
let reg: string;
let server: ReturnType<typeof Bun.serve>;
let base: string;
const root = generateEd25519();
const issuing = generateEd25519();
const web = generateEd25519();
beforeAll(() => {
  process.env.STET_TODAY = "2026-12-01";
  tmp = mkdtempSync(join(tmpdir(), "stet-wba-"));
  reg = join(tmp, "registry");
  server = Bun.serve({
    port: 0,
    fetch(req) {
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

test("an agent certificate binds the Web Bot Auth key; verify checks the operator's key directory; the registry lists a card", async () => {
  const state = join(tmp, "state");
  const op = join(tmp, "op");
  mkdirSync(op);
  ensureKeys(op);
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validUntil: "2027-12-31" });
  const mandate = join(tmp, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.example/bot", actions: ["answer_questions"], signed_by: "person:jane@acme.example" }));
  const input = { id: "agent:acme.example/bot", name: "Acme bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile: mandate };
  expect(() => buildRequest(op, { ...input, wbaKey: publicKeyPem(op) })).toThrow(/another key/);
  const req = buildRequest(op, { ...input, wbaKey: web.publicPem });
  const keyid = jwkThumbprint(jwkFromPem(web.publicPem));
  expect(req.agent.web_bot_auth).toEqual({ keyid, directory: "https://acme.example/.well-known/http-message-signatures-directory" });
  const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
  const cert = issueIntoState(state, req, { level: "verified", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), registry: base });
  buildRegistry(state, reg, { url: base });
  mkdirSync(join(reg, "domains", "acme.example"), { recursive: true });
  writeFileSync(join(reg, "domains", "acme.example", "stet-agent.json"), JSON.stringify({ v: 1, type: "stet-agent-list", domain: "acme.example", agents: [{ id: cert.agent.id, serial: cert.serial }] }));
  const dirFile = join(reg, "domains", "acme.example", "wba.json");
  const opts = { registry: base, roots: { roots: [root.publicPem], source: "override" as const }, on: "2026-12-10", wellKnown: (d: string) => `${base}/domains/${d}/stet-agent.json`, wbaDirectory: (d: string) => `${base}/domains/${d}/wba.json` };

  writeFileSync(dirFile, JSON.stringify(wbaDirectory([web.publicPem])));
  const ok = await verifyTarget(cert.serial, opts);
  expect(ok.valid).toBe(true);

  // the operator removed or replaced the key: the certificate no longer vouches for the requests
  writeFileSync(dirFile, JSON.stringify(wbaDirectory([generateEd25519().publicPem])));
  const bad = await verifyTarget(cert.serial, opts);
  expect(bad.valid).toBe(false);
  expect(bad.results[0]!.reasons).toContain("wba_key_missing");

  const list = readFileSync(join(reg, "v1", "wba", "registry.txt"), "utf8");
  expect(list).toContain(`${base}/v1/wba/cards/${cert.serial}.json`);
  const card = JSON.parse(readFileSync(join(reg, "v1", "wba", "cards", `${cert.serial}.json`), "utf8"));
  // draft-04: client_id equals the URL the card is served from; bot metadata is in web_bot_auth.
  expect(card.client_id).toBe(`${base}/v1/wba/cards/${cert.serial}.json`);
  expect(card.web_bot_auth.trigger).toBe("fetcher");
  expect(card.purpose).toBeUndefined();
  expect(card.jwks).toBeUndefined();
  expect(card).toMatchObject({ client_name: "Acme bot", client_uri: "https://acme.example", jwks_uri: "https://acme.example/.well-known/http-message-signatures-directory", stet_certificate: { serial: cert.serial, keyid, level: "verified" } });
});
