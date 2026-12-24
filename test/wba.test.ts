import { keepEnv } from "./helpers/env";
keepEnv();
import { afterAll, beforeAll, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, normalize } from "node:path";
import { buildRequest, issueIntoState } from "./helpers/agentcert";
import { verifyTarget } from "../src/agentverify";
import { delegate } from "../src/issuer";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
import { ensureKeys, publicKeyPem } from "../src/receipts";
import { forgetRegistry } from "../src/seen";
import { buildRegistry, verifyRegistry } from "../src/registry";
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
  const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain", "wba_key_possession"].map((id) => ({ id, result: "pass" as const }));
  const cert = issueIntoState(state, req, { level: "verified", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), registry: base });
  buildRegistry(state, reg, { url: base });
  mkdirSync(join(reg, "domains", "acme.example"), { recursive: true });
  writeFileSync(join(reg, "domains", "acme.example", "stet-agent.json"), JSON.stringify({ v: 1, type: "stet-agent-list", domain: "acme.example", agents: [{ id: cert.agent.id, serial: cert.serial }] }));
  const dirFile = join(reg, "domains", "acme.example", "wba.json");
  const opts = { registry: base, roots: { roots: [root.publicPem], source: "override" as const }, on: "2026-12-02", wellKnown: (d: string) => `${base}/domains/${d}/stet-agent.json`, wbaDirectory: (d: string) => `${base}/domains/${d}/wba.json` };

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

// Since 0.22 (plan-edge-demo.md): a site that sees only the keyid of a signed request finds the certificate.
test("lookup by keyid: wba:<keyid> verifies the current certificate; forged pointers, revoked and duplicate keys fail closed", async () => {
  rmSync(reg, { recursive: true, force: true });
  forgetRegistry(base); // another issuer state at the same address, with the same first log line (a fixed day)
  const state = join(tmp, "state-keyid");
  const op = join(tmp, "op-keyid");
  mkdirSync(op);
  ensureKeys(op);
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validUntil: "2027-12-31" });
  const mandate = join(tmp, "mandate-keyid.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", actions: ["issue_refund"], limits: [{ action: "issue_refund", max_per_action: "50.00", currency: "USD" }], signed_by: "person:jane@acme.example" }));
  const key = generateEd25519();
  const keyid = jwkThumbprint(jwkFromPem(key.publicPem));
  const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain", "wba_key_possession"].map((id) => ({ id, result: "pass" as const }));
  const issue = (id: string, wbaKey?: string) => issueIntoState(state, buildRequest(op, { id, name: id, operator: "Acme Example Inc.", domain: "acme.example", mandateFile: mandate, ...(wbaKey ? { wbaKey } : {}) }), { level: "verified", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), registry: base });
  const cert = issue("agent:acme.example/refund-bot", key.publicPem);
  const plain = issue("agent:acme.example/other-bot");
  buildRegistry(state, reg, { url: base });
  mkdirSync(join(reg, "domains", "acme.example"), { recursive: true });
  writeFileSync(join(reg, "domains", "acme.example", "stet-agent.json"), JSON.stringify({ v: 1, type: "stet-agent-list", domain: "acme.example", agents: [cert, plain].map((c) => ({ id: c.agent.id, serial: c.serial })) }));
  writeFileSync(join(reg, "domains", "acme.example", "wba.json"), JSON.stringify(wbaDirectory([key.publicPem])));
  const opts = { registry: base, roots: { roots: [root.publicPem], source: "override" as const }, on: "2026-12-02", wellKnown: (d: string) => `${base}/domains/${d}/stet-agent.json`, wbaDirectory: (d: string) => `${base}/domains/${d}/wba.json` };

  const index = JSON.parse(readFileSync(join(reg, "v1", "index.json"), "utf8"));
  expect(index.wba).toEqual({ [keyid]: cert.serial });
  const ok = await verifyTarget(`wba:${keyid}`, opts);
  expect(ok.valid).toBe(true);
  expect(ok.results[0]).toMatchObject({ serial: cert.serial, agent: cert.agent.id });
  expect((await verifyRegistry(base, { roots: [root.publicPem], on: "2026-12-02" })).ok).toBe(true);

  // Unknown or malformed keyid.
  await expect(verifyTarget(`wba:${jwkThumbprint(jwkFromPem(generateEd25519().publicPem))}`, opts)).rejects.toThrow(/no current Stet certificate/);
  await expect(verifyTarget("wba:short", opts)).rejects.toThrow(/43 base64url/);

  // A forged pointer: the key file names a valid certificate that does not carry this key.
  const kfile = join(reg, "v1", "wba", "k", `${keyid}.json`);
  const good = readFileSync(kfile, "utf8");
  writeFileSync(kfile, JSON.stringify({ ...JSON.parse(good), serial: plain.serial, agent: plain.agent.id }));
  const forged = await verifyTarget(`wba:${keyid}`, opts);
  expect(forged.valid).toBe(false);
  expect(forged.results[0]!.reasons).toContain("wba_key_missing");
  expect((await verifyRegistry(base, { roots: [root.publicPem], on: "2026-12-02" })).problems.join("\n")).toContain("does not match the index");
  writeFileSync(kfile, good);

  // Revoked: the key file stays and points at the revoked certificate, so the lookup answers "revoked", not
  // "no certificate"; the index no longer lists the key, and the card is gone.
  const { revokeCert } = await import("../src/issuer");
  revokeCert(state, privateKeyFromPem(issuing.privatePem), cert.serial, "operator_request");
  buildRegistry(state, reg, { url: base });
  expect(JSON.parse(readFileSync(join(reg, "v1", "index.json"), "utf8")).wba).toBeUndefined();
  expect(JSON.parse(readFileSync(kfile, "utf8")).serial).toBe(cert.serial);
  expect(existsSync(join(reg, "v1", "wba", "cards", `${cert.serial}.json`))).toBe(false);
  expect((await verifyRegistry(base, { roots: [root.publicPem], on: "2026-12-02" })).ok).toBe(true);
  const stale = await verifyTarget(`wba:${keyid}`, opts);
  expect(stale.valid).toBe(false);
  expect(stale.results[0]!.reasons).toContain("revoked");

  // Review E-004: one key, one agent. Issuance refuses a key another live agent names (a revoked one does not count).
  const key2 = generateEd25519();
  const twinA = issue("agent:acme.example/twin-a", key2.publicPem);
  expect(() => issue("agent:acme.example/twin-b", key2.publicPem)).toThrow(/already bound to agent:acme.example\/twin-a/);
  issue("agent:acme.example/again", key.publicPem); // the revoked refund bot's key may be bound again
  // Review R-002: renew runs the same check (a material change may swap the key).
  const twinC = issue("agent:acme.example/twin-c", generateEd25519().publicPem);
  const { renewIntoState } = await import("./helpers/agentcert");
  const swap = buildRequest(op, { id: "agent:acme.example/twin-c", name: "agent:acme.example/twin-c", operator: "Acme Example Inc.", domain: "acme.example", mandateFile: mandate, wbaKey: key2.publicPem });
  expect(() => renewIntoState(state, twinC.serial, swap, { reason: "scheduled", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), registry: base })).toThrow(/already bound to agent:acme.example\/twin-a/);
  // Review E-004: a certificate that binds a Web Bot Auth key needs the issuer's wba_key_possession check.
  const noPossession = CHECKS.filter((c) => c.id !== "wba_key_possession");
  expect(() => issueIntoState(state, buildRequest(op, { id: "agent:acme.example/np", name: "np", operator: "Acme Example Inc.", domain: "acme.example", mandateFile: mandate, wbaKey: generateEd25519().publicPem }), { level: "verified", checks: noPossession, priv: privateKeyFromPem(issuing.privatePem), registry: base })).toThrow(/wba_key_possession/);
  // A state that has two anyway (made outside issueIntoState): the build leaves the key out and warns, and still publishes.
  const certsDir = join(state, "certs");
  const twinB = { ...twinA, serial: twinA.serial.replace(/\d+$/, (d) => String(Number(d) + 900).padStart(d.length, "0")), agent: { ...twinA.agent, id: "agent:acme.example/twin-b" } };
  writeFileSync(join(certsDir, `${twinB.serial}.json`), JSON.stringify(twinB));
  const built = buildRegistry(state, reg, { url: base });
  const k2 = jwkThumbprint(jwkFromPem(key2.publicPem));
  expect(built.warnings.join("\n")).toContain(`Web Bot Auth key ${k2} is named by`);
  expect(existsSync(join(reg, "v1", "wba", "k", `${k2}.json`))).toBe(false);
  expect(existsSync(join(reg, "v1", "revoked.json"))).toBe(true);
});
