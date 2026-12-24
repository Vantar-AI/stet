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
import { verifyDocument, verifyTarget } from "../src/agentverify";
import { canonical, keyFingerprint, lowS, P256_N, verifyWith } from "../src/keys";
import { answerSheet } from "../src/answers";
import { applyRule, RULES } from "../src/buyrule";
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
  verifyTarget: typeof verifyTarget;
  answers: typeof import("../src/browser/verify").answers;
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
    [`/v1/agents/${vec("valid.json").serial}.json`]: text("valid.json"),
    "/v1/index.json": JSON.stringify({ v: 1, agents: { [vec("valid.json").agent.id]: vec("valid.json").serial }, domains: {} }),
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
    const o = { registry: base, roots: { roots: [ROOT], source: "override" as const }, on: ON, wellKnown: () => `${base}/stet-agent.json`, noFiles: true }; // as the page calls it
    const [n, w] = [await verifyDocument(c, o), await web.verifyDocument(c, o)];
    expect({ f, w }).toEqual({ f, w: n });
    // presentation / registry-record wrapper
    expect(await web.verifyDocument({ certificate: c }, o)).toEqual(await verifyDocument({ certificate: c }, o));
  }
  expect((await verifyDocument(vec("valid.json"), { registry: base, roots: { roots: [ROOT], source: "override" }, on: ON, wellKnown: () => `${base}/stet-agent.json` })).valid).toBe(true);
  expect(stubCalls()).toEqual([]);
}, 30_000);

test("production entry: pinned roots only, so a test-root certificate is untrusted; bad input gives a clear error", async () => {
  const r = (await web.verifyText(text("valid.json"))) as { valid: boolean; results: { reasons: string[] }[] };
  expect(r.valid).toBe(false);
  expect(r.results[0]!.reasons).toContain("untrusted_issuer");
  await expect(web.verifyText("not json")).rejects.toThrow("not JSON");
  await expect(web.verifyText("[1]")).rejects.toThrow("not a certificate");
  await expect(web.verifyLookup("example.com")).rejects.toThrow("enter a serial");
  await expect(web.verifyLookup("https://evil.example/x")).rejects.toThrow("enter a serial");
});

// Review R-001: noble's own Ed25519 verify is cofactored and accepted a torsion part that OpenSSL/BoringSSL reject.
// These signatures are made with the private scalar, so only a key holder can make them; the page must still agree.
const { ed25519: ED } = await import("@noble/curves/ed25519.js");
const { sha512 } = await import("@noble/hashes/sha2.js");
const EP = ED.Point;
const EL = EP.Fn.ORDER;
const leN = (b: Uint8Array) => b.reduceRight((n, x) => (n << 8n) | BigInt(x), 0n);
const toLE = (n: bigint) => Uint8Array.from({ length: 32 }, (_, i) => Number((n >> BigInt(8 * i)) & 0xffn));
const TORSION = EP.fromHex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"); // order 8
const edPem = (raw: Uint8Array) => `-----BEGIN PUBLIC KEY-----\n${Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(raw)]).toString("base64")}\n-----END PUBLIC KEY-----\n`;
function edSignRaw(a: bigint, pubRaw: Uint8Array, body: object, o: { rExtra?: typeof TORSION; sAdd?: bigint } = {}): string {
  const msg = Buffer.from(canonical(body));
  const r = 31337n;
  const R = (o.rExtra ? EP.BASE.multiply(r).add(o.rExtra) : EP.BASE.multiply(r)).toBytes();
  const k = leN(sha512(Buffer.concat([R, pubRaw, msg]))) % EL;
  return Buffer.concat([R, toLE((r + k * a) % EL + (o.sAdd ?? 0n))]).toString("base64");
}

test("R-001: Ed25519 with a torsion R, a mixed-order key or S+L: the bundle rejects what Node rejects", () => {
  const a = 5555555555555555555555n;
  const A = EP.BASE.multiply(a).toBytes();
  const Amix = EP.BASE.multiply(a).add(TORSION).toBytes();
  for (let i = 0; i < 16; i++) {
    const body = { i };
    for (const [name, pub, sig] of [
      ["honest", A, edSignRaw(a, A, body)],
      ["torsion R", A, edSignRaw(a, A, body, { rExtra: TORSION })],
      ["mixed-order key", Amix, edSignRaw(a, Amix, body)],
      ["S+L", A, edSignRaw(a, A, body, { sAdd: EL })],
    ] as const) {
      const node = verifyWith(edPem(pub), body, sig);
      expect({ name, i, web: web.verifyWith(edPem(pub), body, sig) }).toEqual({ name, i, web: node });
      if (name === "honest") expect(node).toBe(true);
      if (name === "torsion R" || name === "S+L") expect(node).toBe(false);
    }
  }
}, 30_000);

test("R-001: a self-declared certificate signed with a torsion R is invalid in both", () => {
  const a = 777777777777777n;
  const A = EP.BASE.multiply(a).toBytes();
  const c = structuredClone(vec("valid.json")) as unknown as Record<string, unknown> & { agent: Record<string, unknown>; operator: { legal_name: string } };
  delete c.sig;
  delete c.status_uri;
  Object.assign(c, { level: "self_declared", serial: "self_0123456789abcdef", checks: [], auditor: { id: "self", license: null }, issuer: { name: `${c.operator.legal_name} (self-declared)`, key_id: "self" } });
  c.agent.receipt_key = edPem(A);
  const o = { roots: [ROOT], on: ON };
  const honest = { ...c, sig: edSignRaw(a, A, c) } as unknown as AgentCert;
  expect(web.verifyCert(honest, o)).toEqual(verifyCert(honest, o));
  expect(verifyCert(honest, o).status).toBe("self_declared");
  const forged = { ...c, sig: edSignRaw(a, A, c, { rExtra: TORSION }) } as unknown as AgentCert;
  const n = verifyCert(forged, o);
  expect(web.verifyCert(forged, o)).toEqual(n);
  expect(n.reasons).toContain("bad_signature");
});

test("P-256: r = 0, s = 0, r >= n are rejected in both", () => {
  const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const pemEc = ec.publicKey.export({ type: "spki", format: "pem" }).toString();
  const body = { z: 1 };
  const good = lowS(nodeSign("sha256", Buffer.from(canonical(body)), { key: ec.privateKey, dsaEncoding: "ieee-p1363" }));
  const n32 = Buffer.from(P256_N.toString(16).padStart(64, "0"), "hex");
  const zero = Buffer.alloc(32);
  for (const [name, sig] of [
    ["r=0", Buffer.concat([zero, good.subarray(32)])],
    ["s=0", Buffer.concat([good.subarray(0, 32), zero])],
    ["r=n", Buffer.concat([n32, good.subarray(32)])],
  ] as const) {
    const b64 = sig.toString("base64");
    expect({ name, web: web.verifyWith(pemEc, body, b64, { allowP256: true }) }).toEqual({ name, web: false });
    expect({ name, node: verifyWith(pemEc, body, b64, { allowP256: true }) }).toEqual({ name, node: false });
  }
});

test("R-002: a forged certificate makes no fetch to the URLs it names (domain, Web Bot Auth)", async () => {
  const hits: string[] = [];
  const trap = Bun.serve({ port: 0, fetch: (r) => (hits.push(new URL(r.url).pathname), new Response("{}")) });
  try {
    const base = `http://localhost:${server.port}`;
    // (a) only the signature is forged; (b) also a Web Bot Auth directory (bad_format: the shape check fails too)
    const sigOnly = structuredClone(vec("valid.json")) as AgentCert & { sig: string };
    sigOnly.sig = "A".repeat(86) + "==";
    const withWba = structuredClone(sigOnly) as typeof sigOnly & { agent: { web_bot_auth?: unknown } };
    withWba.agent.web_bot_auth = { keyid: "x", directory: `http://localhost:${trap.port}/tracker` };
    const o = { registry: base, roots: { roots: [ROOT], source: "override" as const }, on: ON, wellKnown: () => `http://localhost:${trap.port}/domain` };
    for (const [c, reason] of [[sigOnly, "bad_signature"], [withWba, "bad_format"]] as const) {
      for (const v of [verifyDocument, web.verifyDocument]) {
        const r = await v(c, o);
        expect(r.valid).toBe(false);
        expect(r.results[0]!.reasons).toContain(reason);
        expect(r.results[0]!.warnings.join(" ")).toContain("the certificate itself is not trusted");
      }
    }
    expect(hits).toEqual([]);
    // the trusted vector still fetches the domain list (so the gate is not "never fetch")
    await web.verifyDocument(vec("valid.json"), o);
    expect(hits).toEqual(["/domain"]);
  } finally {
    trap.stop(true);
  }
});

test("R-003: the bundle reads no process.env, so page globals cannot set the date or the roots", async () => {
  const js = await bundle(join(import.meta.dir, "..", "src/browser/verify.ts"));
  expect(js).not.toContain("process.env");
});

test("S-001: lookup by serial and by agent id works in the bundle (no file system) and matches Node", async () => {
  const base = `http://localhost:${server.port}`;
  const c = vec("valid.json");
  const o = { registry: base, roots: { roots: [ROOT], source: "override" as const }, on: ON, wellKnown: () => `${base}/stet-agent.json`, noFiles: true };
  for (const t of [c.serial, c.agent.id]) {
    const [n, w] = [await verifyTarget(t, o), await web.verifyTarget(t, o)];
    expect(w).toEqual(n);
    expect(w.valid).toBe(true);
  }
  // the production entry no longer dies in the file branch: it reaches the (real, pinned) registry path
  const err = await (web.verifyLookup("sac_2099_999999") as Promise<unknown>).then(() => "", (e: Error) => e.message);
  expect(err).not.toContain("not available in the browser verifier");
});

test("S-003: with no issuer document the domain warning says so (not 'not trusted')", async () => {
  const empty = Bun.serve({ port: 0, fetch: () => new Response("no", { status: 404 }) });
  try {
    const o = { registry: `http://localhost:${empty.port}`, roots: { roots: [ROOT], source: "override" as const }, on: ON, wellKnown: () => `http://localhost:${empty.port}/x` };
    for (const v of [verifyDocument, web.verifyDocument]) {
      const r = await v(vec("valid.json"), o);
      expect(r.valid).toBe(false);
      expect(r.results[0]!.warnings.join(" ")).toContain("no issuer document, so the certificate cannot be trusted yet");
    }
  } finally {
    empty.stop(true);
  }
});

test("non-canonical Ed25519 public keys: the bundle refuses them (stricter than native, never looser)", () => {
  const a = 4242424242n;
  const body = { q: 1 };
  for (const hex of ["edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "0100000000000000000000000000000000000000000000000000000000000080"]) {
    const raw = Buffer.from(hex, "hex");
    const sig = edSignRaw(a, raw, body);
    expect({ hex, web: web.verifyWith(edPem(raw), body, sig) }).toEqual({ hex, web: false });
  }
});

test("S-005: the bundle uses its own Buffer (with base64url), not a page global; disclosures match Node", async () => {
  const { hideFields, applyDisclosures } = await import("../src/disclose");
  const c = vec("valid.json");
  const hidden = hideFields(c as unknown as Record<string, unknown>, ["mandate.summary.actions", "agent.purpose"]);
  const node = applyDisclosures(hidden.body as unknown as AgentCert, hidden.disclosures);
  const nodeHalf = applyDisclosures(hidden.body as unknown as AgentCert, hidden.disclosures.slice(0, 1));
  const nodeCheck = verifyCert(vec("valid.json"), fullOpts());
  const saved = globalThis.Buffer;
  try {
    // A page with no Buffer, or with a wrong one: the bundle must not care.
    (globalThis as { Buffer?: unknown }).Buffer = undefined;
    const w = web as Web & { applyDisclosures: typeof applyDisclosures };
    expect(w.applyDisclosures(hidden.body as unknown as AgentCert, hidden.disclosures)).toEqual(node);
    expect(w.applyDisclosures(hidden.body as unknown as AgentCert, hidden.disclosures.slice(0, 1))).toEqual(nodeHalf);
    expect(web.verifyCert(vec("valid.json"), fullOpts())).toEqual(nodeCheck);
  } finally {
    globalThis.Buffer = saved;
  }
  expect(node.revealed.length).toBe(2);
});

test("T-001/T-002: the bundle Buffer decodes invalid UTF-8 and upper-case encoding names as Node does", () => {
  const BB = (web as unknown as { BundleBuffer: typeof Buffer }).BundleBuffer;
  expect(BB).not.toBe(Buffer);
  const cases = [[0xe7, 0xb4], [0xff], [0xc0, 0x80], [0xed, 0xa0, 0x80], [0xf0, 0x9f, 0x98], [0xef, 0xbb, 0xbf, 0x41], [0x41, 0xe2, 0x82]];
  for (let i = 0; i < 2000; i++) cases.push(Array.from({ length: 1 + (i % 9) }, (_, j) => (i * 131 + j * 197) & 0xff));
  for (const bytes of cases) {
    expect({ bytes, s: BB.from(bytes).toString("utf8") }).toEqual({ bytes, s: Buffer.from(bytes).toString("utf8") });
    expect(BB.from(bytes).toString()).toBe(Buffer.from(bytes).toString());
    expect(BB.from(bytes).toString("utf8", 1)).toBe(Buffer.from(bytes).toString("utf8", 1));
    const u = Buffer.from(bytes).toString("base64url");
    expect(BB.from(bytes).toString("BASE64URL" as BufferEncoding)).toBe(u);
    expect([...BB.from(u, "base64url")]).toEqual(bytes);
  }
  expect(BB.isEncoding("BASE64URL")).toBe(true);
});

test("T-543/S-006: the bundle refuses small-order keys like the CLI", () => {
  const forged = Buffer.concat([Buffer.from("01" + "00".repeat(31), "hex"), Buffer.alloc(32)]).toString("base64");
  for (const h of ["01" + "00".repeat(31), "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"]) {
    const pem = edPem(Buffer.from(h, "hex"));
    expect({ h, web: web.verifyWith(pem, { m: 1 }, forged) }).toEqual({ h, web: false });
    expect({ h, node: verifyWith(pem, { m: 1 }, forged) }).toEqual({ h, node: false });
  }
});

test("parity: signed-mandate vectors (0.20) give the same CertCheck in Node and in the bundle", () => {
  const MV = join(import.meta.dir, "vectors", "mandate-sig");
  const t = (f: string) => readFileSync(join(MV, f), "utf8");
  const opts: VerifyOptions = { roots: [t("root.pub.pem")], issuer: JSON.parse(t("issuer.json")), revoked: JSON.parse(t("revoked-list.json")), log: t("log.jsonl").split("\n").filter(Boolean), domainSerials: [JSON.parse(t("signed.json")).serial], on: ON };
  for (const f of ["signed.json", "bad-mandate-sig.json"]) {
    const c = JSON.parse(t(f)) as AgentCert;
    const node = verifyCert(c, opts);
    expect({ f, r: web.verifyCert(c, opts) }).toEqual({ f, r: node });
  }
  expect(verifyCert(JSON.parse(t("signed.json")), opts).mandate_signature).toBeDefined();
  expect(stubCalls()).toEqual([]); // no node:* stub was called on the verify path
});

test("the 16 questions on the page are the ones of the CLI, and nothing on the way needs Node", () => {
  const day = new Date().toISOString().slice(0, 10);
  for (const f of CERTS) {
    const c = vec(f);
    const o = fullOpts({ domainSerials: [...domainSerials(), c.serial] });
    const page = web.answers({ target: "document", valid: true, results: [web.verifyCert(c, o)] }, { rule: "payments" });
    const cli = answerSheet({ on: day, cert: verifyCert(c, o) });
    expect([f, page.sheet, page.rule]).toEqual([f, cli, applyRule(cli, RULES.payments!)]);
    expect(page.rule!.fits).toBe(false);
    expect(page.summary.de.length).toBeGreaterThan(0);
  }
  const rep = { target: "document", valid: true, results: [web.verifyCert(vec("valid.json"), fullOpts())] };
  expect(() => web.answers(rep, { rule: "constructor" })).toThrow("no rule");
  expect(() => web.answers(rep, { signed: "{" })).toThrow("not JSON");
  expect(web.answers(rep, { signed: '[{"v":1}]' }).sheet.notes[0]!.en).toContain("do not count");
  expect(stubCalls()).toEqual([]);
});
