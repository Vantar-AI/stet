// 0.14 F2: agent.key_storage, a declared claim about where the receipt key is kept (AGENT-CERT.md, Key storage claim).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { createPrivateKey, sign as nodeSign } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certShapeProblems, folderKeyKind, folderKeyStorage, issueIntoState, keyStorageProblems, renewIntoState, selfDeclare, verifyCert, verifyRequest, type AgentCert, type AgentRequest } from "./helpers/agentcert";
import { createHardwareKey, HARDWARE_BACKENDS } from "../src/hwkeys";
import { delegate, loadIssuer, loadRevocations, readLogLines } from "../src/issuer";
import { generateEd25519, generateP256, privateKeyFromPem, sealWith } from "../src/keys";
import { folderPrivateKey } from "../src/receipts";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));

let tmp: string;
const saved = HARDWARE_BACKENDS["secure-enclave"];
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-ks-"));
  process.env.STET_STATE_DIR = join(tmp, "state");
  delete process.env.STET_MANDATE;
  delete process.env.STET_BUILD;
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  HARDWARE_BACKENDS["secure-enclave"] = saved!;
  delete HARDWARE_BACKENDS["test-fake"];
});

function fileFolder(dir: string) {
  const k = generateEd25519();
  mkdirSync(join(dir, ".stet", "keys"), { recursive: true });
  writeFileSync(join(dir, ".stet", "keys", "private.pem"), k.privatePem);
  writeFileSync(join(dir, ".stet", "keys", "public.pem"), k.publicPem);
  return dir;
}

/** A folder whose key is a "hardware" key of `kind`, made by a fake backend (no real Secure Enclave in tests). */
function hardwareFolder(dir: string, kind: "secure-enclave" | "test-fake") {
  const keys = new Map<string, string>();
  HARDWARE_BACKENDS[kind] = {
    create() {
      const k = generateP256();
      const handle = Buffer.from(String(keys.size + 1)).toString("base64");
      keys.set(handle, k.privatePem);
      return { publicPem: k.publicPem, handle };
    },
    sign: (handle, data) => nodeSign("sha256", data, { key: createPrivateKey(keys.get(handle)!), dsaEncoding: "ieee-p1363" }),
  };
  createHardwareKey(join(dir, ".stet", "keys"), kind, { hasReceipts: false });
  return dir;
}

function request(dir: string, keyStorage?: string, warnings?: string[]): AgentRequest {
  const mandate = join(dir, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.example/bot", actions: ["answer_questions"], signed_by: "person:jane@acme.example" }));
  return buildRequest(dir, { id: "agent:acme.example/bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile: mandate, keyStorage, warnings });
}

function issuerState() {
  const state = join(tmp, "issuer");
  const root = generateEd25519();
  const k = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: k.publicPem, role: "issuing", keyId: "t-1", validFrom: "2026-12-01", validUntil: "2027-12-31", ts: "2026-12-01T00:00:00.000Z" });
  return { state, root, key: privateKeyFromPem(k.privatePem) };
}

/** Change the request body and sign it again with the folder key (an operator can send anything). */
const resign = (dir: string, req: AgentRequest, agent: Record<string, unknown>) => sealWith(folderPrivateKey(dir), (({ sig: _s, ...b }) => ({ ...b, agent: { ...b.agent, ...agent } }))(req)) as AgentRequest;

test("key_storage only with --key-storage (review B-1): never by default, also not for hardware.json; never contradicts the folder", () => {
  const f = fileFolder(join(tmp, "file"));
  expect(request(f).agent.key_storage).toBeUndefined();
  expect(request(f, "file").agent.key_storage).toEqual({ kind: "file", proof: "declared" });
  // Never contradicts the folder.
  expect(() => request(f, "secure-enclave")).toThrow(/is a file/);
  expect(() => request(f, "hsm")).toThrow(/--key-storage must be one of/);
  const se = hardwareFolder(join(tmp, "se"), "secure-enclave");
  // Nothing new in a request by default: 0.13 verifiers reject unknown fields. A hint says how to declare it.
  const warnings: string[] = [];
  expect(request(se, undefined, warnings).agent.key_storage).toBeUndefined();
  expect(warnings.join()).toContain("add --key-storage secure-enclave");
  const fw: string[] = [];
  request(f, undefined, fw);
  expect(fw.join()).not.toContain("--key-storage");
  const r = request(se, "secure-enclave");
  expect(r.agent.key_storage).toEqual({ kind: "secure-enclave", proof: "declared" });
  expect(verifyRequest(r)).toBe(true); // signed by the hardware key with the rest of the request
  expect(() => request(se, "file")).toThrow(/is a hardware key/);
  expect(request(se, "pkcs11").agent.key_storage).toEqual({ kind: "pkcs11", proof: "declared" });
  // A hardware kind Stet does not name is "other".
  const fake = hardwareFolder(join(tmp, "fake"), "test-fake");
  expect(folderKeyKind(fake)).toBe("other");
  expect(folderKeyStorage(fake)).toBeUndefined();
  expect(folderKeyStorage(fake, "other")).toEqual({ kind: "other", proof: "declared" });
});

test("key_storage shape: kinds, declared only, attested reserved, no unknown fields", () => {
  expect(keyStorageProblems({ kind: "tpm", proof: "declared" })).toEqual([]);
  expect(keyStorageProblems({ kind: "tpm", proof: "attested" }).join()).toContain("attested is reserved");
  expect(keyStorageProblems({ kind: "tpm", proof: "signed" }).join()).toContain("must be declared");
  expect(keyStorageProblems({ kind: "hsm", proof: "declared" }).join()).toContain("kind must be one of");
  expect(keyStorageProblems({ kind: "tpm", proof: "declared", vendor: "x" }).join()).toContain("unknown field agent.key_storage.vendor");
  expect(keyStorageProblems("tpm").join()).toContain("must be an object");
});

test("issuer copies key_storage as declared; verify shows it as a claim; it never changes level, valid or attested", () => {
  process.env.STET_TODAY = "2026-12-10";
  const se = hardwareFolder(join(tmp, "se"), "secure-enclave");
  const req = request(se, "secure-enclave");
  const is = issuerState();
  const cert = issueIntoState(is.state, req, { level: "verified", checks: CHECKS, priv: is.key, issued: "2026-12-10T00:00:00.000Z" });
  expect(cert.agent.key_storage).toEqual({ kind: "secure-enclave", proof: "declared" });
  expect(cert.hardware).toBeUndefined();
  expect(certShapeProblems(cert)).toEqual([]);
  const opts = { roots: [is.root.publicPem], issuer: loadIssuer(is.state), revoked: loadRevocations(is.state), log: readLogLines(is.state), domainSerials: [cert.serial], on: "2026-12-10" };
  const v = verifyCert(cert, opts);
  expect(v).toMatchObject({ valid: true, level: "verified", label: "Stet Certified Agent: Verified", key_storage: { kind: "secure-enclave", proof: "declared" } });
  expect(v.attested).toBeUndefined();
  // The same agent without the claim: the same result apart from the claim.
  const f = fileFolder(join(tmp, "file"));
  const plain = issueIntoState(is.state, request(f), { level: "verified", checks: CHECKS, priv: is.key, issued: "2026-12-10T00:00:00.000Z" });
  const vp = verifyCert(plain, { ...opts, log: readLogLines(is.state), domainSerials: [plain.serial] });
  expect({ ...v, key_storage: undefined, serial: undefined }).toEqual({ ...vp, key_storage: undefined, serial: undefined });
  // Renew: adding the claim to a certificate without it is not a material change.
  const withClaim = request(f, "file");
  const { change } = renewIntoState(is.state, plain.serial, withClaim, { reason: "scheduled", checks: CHECKS, priv: is.key, issued: "2026-12-11T00:00:00.000Z" });
  expect(change).toBe("none");
});

test("a request claiming attested key storage is refused (issue, renew, self-declare); a certificate with it is bad_format", () => {
  process.env.STET_TODAY = "2026-12-10";
  const f = fileFolder(join(tmp, "file"));
  const ok = request(f, "file");
  const att = resign(f, ok, { key_storage: { kind: "secure-enclave", proof: "attested" } });
  expect(verifyRequest(att)).toBe(true);
  const is = issuerState();
  expect(() => issueIntoState(is.state, att, { level: "verified", checks: CHECKS, priv: is.key, issued: "2026-12-10T00:00:00.000Z" })).toThrow(/attested is reserved/);
  expect(() => issueIntoState(is.state, resign(f, ok, { key_storage: { kind: "file", proof: "declared", by: "x" } }), { level: "verified", checks: CHECKS, priv: is.key, issued: "2026-12-10T00:00:00.000Z" })).toThrow(/unknown field/);
  expect(() => selfDeclare(f, att)).toThrow(/attested is reserved/);
  const cert = issueIntoState(is.state, ok, { level: "verified", checks: CHECKS, priv: is.key, issued: "2026-12-10T00:00:00.000Z" });
  expect(() => renewIntoState(is.state, cert.serial, att, { reason: "scheduled", checks: CHECKS, priv: is.key, issued: "2026-12-11T00:00:00.000Z" })).toThrow(/attested is reserved/);
  // Even an issuer-signed certificate with proof attested is not valid: verifiers fail closed on it.
  const forged = sealWith(is.key, (({ sig: _s, ...b }) => ({ ...b, agent: { ...b.agent, key_storage: { kind: "secure-enclave", proof: "attested" } } }))(cert)) as unknown as AgentCert;
  expect(certShapeProblems(forged).join()).toContain("attested is reserved");
  const v = verifyCert(forged, { roots: [is.root.publicPem], issuer: loadIssuer(is.state), on: "2026-12-10" });
  expect(v.valid).toBe(false);
  expect(v.reasons).toContain("bad_format");
  expect(v.attested).toBeUndefined();
});

test("self-declared certificates may carry key_storage, declared; verify shows the claim", () => {
  const se = hardwareFolder(join(tmp, "se"), "secure-enclave");
  const cert = selfDeclare(se, request(se, "secure-enclave"), { issued: "2026-12-10T00:00:00.000Z" });
  expect(cert.agent.key_storage).toEqual({ kind: "secure-enclave", proof: "declared" });
  expect(certShapeProblems(cert)).toEqual([]);
});

test("CLI: agent init --key-storage writes the claim; a contradicting kind exits 2", () => {
  const f = fileFolder(join(tmp, "cli"));
  writeFileSync(join(f, "mandate.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.example/bot", actions: ["answer_questions"], signed_by: "person:jane@acme.example" }));
  const run = (...extra: string[]) => Bun.spawnSync(["bun", CLI, "agent", "init", "--id", "agent:acme.example/bot", "--operator", "Acme Example Inc.", "--domain", "acme.example", "--mandate", "mandate.json", "--json", ...extra], { cwd: f, env: { ...process.env } });
  expect(run("--key-storage", "file").exitCode).toBe(0);
  const req = JSON.parse(readFileSync(join(f, ".stet", "agent", "request.json"), "utf8")) as AgentRequest;
  expect(req.agent.key_storage).toEqual({ kind: "file", proof: "declared" });
  expect(verifyRequest(req)).toBe(true);
  const bad = run("--key-storage", "tpm");
  expect(bad.exitCode).toBe(2);
  expect(bad.stdout.toString() + bad.stderr.toString()).toContain("is a file");
});
