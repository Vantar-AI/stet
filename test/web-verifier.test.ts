// Web verifier (vantar.xyz/stet/verify): the browser bundle must give the same result as the CLI code.
// The bundle is built here with the real build pipeline (node:crypto -> crypto-shim, other node:* -> stubs).
// Rule: same result for every input Stet makes; where Node accepts odd encodings, the bundle may only be stricter.
import { afterAll, beforeAll, beforeEach, expect, test } from "bun:test";
import { generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { verifyCert, type AgentCert, type VerifyOptions } from "../src/agentcert";
import type { IssuerDoc, RevocationList } from "../src/issuer";
import { verifyDocument } from "../src/agentverify";
import { canonical, keyFingerprint, lowS, P256_N, verifyWith } from "../src/keys";
import { bundle } from "../scripts/build-web-verifier";

const VEC = join(import.meta.dir, "vectors", "agent-cert");
const ON = "2026-12-10";
const text = (f: string) => readFileSync(join(VEC, f), "utf8");
const vec = <T = AgentCert>(f: string): T => JSON.parse(text(f)) as T;
const lines = (f: string) => text(f).split("\n").filter(Boolean);
const ROOT = text("root.pub.pem");
const domainSerials = () => vec<{ agents: { serial: string }[] }>("stet-agent.json").agents.map((a) => a.serial);
const fullOpts = (extra: Partial<VerifyOptions> = {}): VerifyOptions => ({ roots: [ROOT], issuer: vec<IssuerDoc>("issuer.json"), revoked: vec<RevocationList>("revoked-list.json"), log: lines("log.jsonl"), domainSerials: domainSerials(), on: ON, ...extra });

type Web = {
  verifyCert: typeof verifyCert;
  verifyDocument: typeof verifyDocument;
  verifyWith: typeof verifyWith;
  keyFingerprint: typeof keyFingerprint;
  verifyText: (t: string) => Promise<unknown>;
  verifyLookup: (t: string) => Promise<unknown>;
};
let web: Web;
let dir: string;
let server: ReturnType<typeof Bun.serve>;
const stubCalls = () => ((globalThis as { __stetStubCalls?: string[] }).__stetStubCalls ??= []);

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "stet-web-"));
  const js = await bundle(join(import.meta.dir, "..", "src/browser/test-entry.ts"), { minify: false });
  // The test bundle must not contain Node's crypto: only the shim.
  expect(js).not.toContain('from "node:crypto"');
  writeFileSync(join(dir, "web.mjs"), js);
  web = (await import(join(dir, "web.mjs"))) as Web;
  // A local registry with the vector files, for the verifyDocument path (fetch, like the browser).
  const files: Record<string, string> = {
    "/.well-known/stet-issuer.json": text("issuer.json"),
    "/v1/revoked.json": text("revoked-list.json"),
    "/v1/log.jsonl": text("log.jsonl"),
    "/stet-agent.json": text("stet-agent.json"),
  };
  server = Bun.serve({ port: 0, fetch: (r) => (files[new URL(r.url).pathname] !== undefined ? new Response(files[new URL(r.url).pathname]) : new Response("no", { status: 404 })) });
});
afterAll(() => {
  server?.stop(true);
  rmSync(dir, { recursive: true, force: true });
});
beforeEach(() => {
  stubCalls().length = 0;
});

const CERTS = ["valid.json", "expired.json", "revoked.json", "tampered.json", "wrong-root.json", "build-valid.json"];

test("parity: every certificate vector gives the same CertCheck in Node and in the bundle", () => {
  for (const f of CERTS) {
    const c = vec(f);
    const ds = [...domainSerials(), c.serial];
    expect(web.verifyCert(c, fullOpts({ domainSerials: ds }))).toEqual(verifyCert(c, fullOpts({ domainSerials: ds })));
    // fewer inputs: no revocation list, no log, no domain list
    expect(web.verifyCert(c, { roots: [ROOT], issuer: vec<IssuerDoc>("issuer.json"), on: ON })).toEqual(verifyCert(c, { roots: [ROOT], issuer: vec<IssuerDoc>("issuer.json"), on: ON }));
  }
  expect(verifyCert(vec("valid.json"), fullOpts()).valid).toBe(true); // the parity check covers a real "valid"
  expect(stubCalls()).toEqual([]);
});

test("parity: build receipts files (agent receipt signatures) give the same rows", () => {
  const c = vec("build-valid.json");
  const ds = [...domainSerials(), c.serial];
  for (const f of ["build-same.jsonl", "build-changed.jsonl", "build-retest.jsonl", "build-unreported.jsonl", "build-error.jsonl", "receipts.jsonl", "receipts-other-key.jsonl"]) {
    const o = fullOpts({ domainSerials: ds, receipts: lines(f) });
    expect(web.verifyCert(c, o)).toEqual(verifyCert(c, o));
  }
  expect(stubCalls()).toEqual([]);
});

test("parity: one changed character anywhere in a valid certificate", () => {
  const raw = text("valid.json");
  const c0 = JSON.parse(raw) as AgentCert;
  const fields = [
    ["sig", (c: AgentCert & { sig: string }) => (c.sig = (c.sig[0] === "A" ? "B" : "A") + c.sig.slice(1))],
    ["sig-last", (c: AgentCert & { sig: string }) => (c.sig = c.sig.slice(0, 84) + (c.sig[84] === "A" ? "Q" : "A") + "==")],
    ["serial", (c: AgentCert) => (c.serial = c.serial.replace(/1$/, "2"))],
    ["expires", (c: AgentCert) => (c.expires = "2099-01-01")],
    ["key_id", (c: AgentCert) => (c.issuer.key_id = c.issuer.key_id + "x")],
    ["level", (c: AgentCert) => (c.level = c.level === "verified" ? "audited" : "verified")],
    ["domain", (c: AgentCert) => (c.operator.domain = "evil.example")],
  ] as const;
  for (const [name, change] of fields) {
    const c = structuredClone(c0) as AgentCert & { sig: string };
    (change as (x: typeof c) => void)(c);
    const node = verifyCert(c, fullOpts());
    expect({ name, r: web.verifyCert(c, fullOpts()) }).toEqual({ name, r: node });
    expect({ name, valid: node.valid }).toEqual({ name, valid: false });
  }
});

test("keys: Ed25519 and P-256 signatures, high-S, wrong key and bad encodings agree with Node", () => {
  const body = { a: 1, b: "x" };
  const data = Buffer.from(canonical(body));
  const ed = generateKeyPairSync("ed25519");
  const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const pem = (k: typeof ed.publicKey) => k.export({ type: "spki", format: "pem" }).toString();
  const edSig = nodeSign(null, data, ed.privateKey).toString("base64");
  const ecLow = lowS(nodeSign("sha256", data, { key: ec.privateKey, dsaEncoding: "ieee-p1363" }));
  const s = BigInt(`0x${ecLow.subarray(32).toString("hex")}`);
  const ecHigh = Buffer.concat([ecLow.subarray(0, 32), Buffer.from((P256_N - s).toString(16).padStart(64, "0"), "hex")]).toString("base64");
  const cases: [string, string, string | undefined, { allowP256?: boolean }][] = [
    ["ed ok", pem(ed.publicKey), edSig, {}],
    ["ed other body", pem(ed.publicKey), edSig, {}],
    ["ed wrong key", pem(ec.publicKey), edSig, { allowP256: true }],
    ["p256 ok", pem(ec.publicKey), ecLow.toString("base64"), { allowP256: true }],
    ["p256 not allowed", pem(ec.publicKey), ecLow.toString("base64"), {}],
    ["p256 high-S", pem(ec.publicKey), ecHigh, { allowP256: true }],
    ["ed sig flipped", pem(ed.publicKey), (edSig[0] === "A" ? "B" : "A") + edSig.slice(1), {}],
    ["no sig", pem(ed.publicKey), undefined, {}],
    ["junk pem", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", edSig, {}],
  ];
  for (const [name, key, sig, opts] of cases) {
    const b = name === "ed other body" ? { a: 2, b: "x" } : body;
    expect({ name, web: web.verifyWith(key, b, sig, opts) }).toEqual({ name, web: verifyWith(key, b, sig, opts) });
  }
  expect(web.verifyWith(pem(ed.publicKey), body, edSig)).toBe(true);
  expect(web.verifyWith(pem(ec.publicKey), body, ecLow.toString("base64"), { allowP256: true })).toBe(true);
  expect(web.keyFingerprint(pem(ed.publicKey))).toBe(keyFingerprint(pem(ed.publicKey)));
  expect(web.keyFingerprint(pem(ec.publicKey))).toBe(keyFingerprint(pem(ec.publicKey)));
  expect(web.keyFingerprint(ROOT)).toBe(keyFingerprint(ROOT));
});

test("keys: inputs Node accepts but Stet never writes are rejected by the bundle (stricter, never looser)", () => {
  const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const body = { a: 1 };
  const sig = lowS(nodeSign("sha256", Buffer.from(canonical(body)), { key: ec.privateKey, dsaEncoding: "ieee-p1363" })).toString("base64");
  // A private key PEM where a public key belongs: Node derives the public key, the bundle refuses.
  const privPem = ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  expect(verifyWith(privPem, body, sig, { allowP256: true })).toBe(true);
  expect(web.verifyWith(privPem, body, sig, { allowP256: true })).toBe(false);
  // A compressed P-256 point in the SPKI.
  const jwk = ec.publicKey.export({ format: "jwk" }) as { x: string; y: string };
  const x = Buffer.from(jwk.x, "base64url");
  const yOdd = Buffer.from(jwk.y, "base64url")[31]! & 1;
  const der = Buffer.concat([Buffer.from("3039301306072a8648ce3d020106082a8648ce3d030107032200", "hex"), Buffer.from([yOdd ? 3 : 2]), x]);
  const compressed = `-----BEGIN PUBLIC KEY-----\n${der.toString("base64")}\n-----END PUBLIC KEY-----\n`;
  expect(web.verifyWith(compressed, body, sig, { allowP256: true })).toBe(false);
});

test("verifyDocument over fetch (registry on localhost) matches Node, and no stub is reached", async () => {
  const base = `http://localhost:${server.port}`;
  for (const f of CERTS) {
    const c = vec(f);
    const o = { registry: base, roots: { roots: [ROOT], source: "override" as const }, on: ON, wellKnown: () => `${base}/stet-agent.json` };
    const [n, w] = [await verifyDocument(c, o), await web.verifyDocument(c, o)];
    expect({ f, w }).toEqual({ f, w: n });
    // presentation / registry-record wrapper
    expect(await web.verifyDocument({ certificate: c }, o)).toEqual(await verifyDocument({ certificate: c }, o));
  }
  expect((await verifyDocument(vec("valid.json"), { registry: base, roots: { roots: [ROOT], source: "override" }, on: ON, wellKnown: () => `${base}/stet-agent.json` })).valid).toBe(true);
  expect(stubCalls()).toEqual([]);
});

test("production entry: pinned roots only, so a test-root certificate is untrusted; bad input gives a clear error", async () => {
  const r = (await web.verifyText(text("valid.json"))) as { valid: boolean; results: { reasons: string[] }[] };
  expect(r.valid).toBe(false);
  expect(r.results[0]!.reasons).toContain("untrusted_issuer");
  await expect(web.verifyText("not json")).rejects.toThrow("not JSON");
  await expect(web.verifyText("[1]")).rejects.toThrow("not a certificate");
  await expect(web.verifyLookup("example.com")).rejects.toThrow("enter a serial");
  await expect(web.verifyLookup("https://evil.example/x")).rejects.toThrow("enter a serial");
});
