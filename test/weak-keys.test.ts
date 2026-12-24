// T-543 (web verifier review S-006 and S-004): small-order Ed25519 keys are refused everywhere, and the CLI
// does not read a registry that only the (unchecked) certificate names.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeAll, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { gatewayKeyProblem, verifyCert, type AgentCert } from "../src/agentcert";
import { verifyDocument } from "../src/agentverify";
import { canonical, generateEd25519, isSmallOrderEd25519, publicKeyAlg, verifyWith } from "../src/keys";
import { DEFAULT_REGISTRY } from "../src/trust";

const VEC = join(import.meta.dir, "vectors", "agent-cert");
const vec = <T = AgentCert>(f: string): T => JSON.parse(readFileSync(join(VEC, f), "utf8")) as T;
const ROOT = readFileSync(join(VEC, "root.pub.pem"), "utf8");

const SMALL = [
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];
// each entry with the sign bit flipped too
const ALL = SMALL.flatMap((h) => {
  const b = Buffer.from(h, "hex");
  const f = Buffer.from(b);
  f[31] = f[31]! ^ 0x80;
  return [b, f];
});
const pemOf = (raw: Uint8Array) => `-----BEGIN PUBLIC KEY-----\n${Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(raw)]).toString("base64")}\n-----END PUBLIC KEY-----\n`;
// R = identity, S = 0: native Ed25519 accepts this for ANY message under a small-order key.
const FORGED = Buffer.concat([Buffer.from(SMALL[1]!, "hex"), Buffer.alloc(32)]).toString("base64");

const realFetch = globalThis.fetch;
beforeAll(() => void delete process.env.STET_REGISTRY); // what happens without one; fetch is a stub here
afterEach(() => {
  globalThis.fetch = realFetch;
});

test("isSmallOrderEd25519: all 14 encodings yes, real keys no", () => {
  for (const b of ALL) expect({ h: b.toString("hex"), small: isSmallOrderEd25519(b) }).toEqual({ h: b.toString("hex"), small: true });
  for (let i = 0; i < 20; i++) {
    const k = generateEd25519().publicPem;
    expect(publicKeyAlg(k)).toBe("ed25519");
  }
});

test("a small-order key verifies nothing, not even the universal forgery", () => {
  for (const b of ALL) {
    const pem = (() => {
      try {
        return pemOf(b);
      } catch {
        return undefined;
      }
    })();
    if (!pem) continue;
    expect({ h: b.toString("hex"), ok: verifyWith(pem, { any: "message" }, FORGED, { allowP256: true }) }).toEqual({ h: b.toString("hex"), ok: false });
    expect(publicKeyAlg(pem)).toBeUndefined();
  }
});

test("a certificate with a small-order receipt_key or gateway_key is bad_format", () => {
  const id = pemOf(Buffer.from(SMALL[1]!, "hex"));
  const c = structuredClone(vec("valid.json")) as unknown as Record<string, unknown> & { agent: Record<string, unknown>; operator: { legal_name: string } };
  delete c.status_uri;
  Object.assign(c, { level: "self_declared", serial: "self_0123456789abcdef", checks: [], auditor: { id: "self", license: null }, issuer: { name: `${c.operator.legal_name} (self-declared)`, key_id: "self" } });
  c.agent.receipt_key = id;
  c.sig = FORGED;
  const r = verifyCert(c as unknown as AgentCert, { roots: [ROOT], on: "2026-12-10" });
  expect(r.status).toBe("invalid");
  expect(r.reasons).toContain("bad_format");
  expect(gatewayKeyProblem(id, generateEd25519().publicPem)).toContain("not of small order");
});

test("S-004: a registry named only by status_uri is not read; the public registry is used instead", async () => {
  const urls: string[] = [];
  globalThis.fetch = (async (u: string | URL | Request) => {
    urls.push(String(u instanceof Request ? u.url : u));
    return new Response("no", { status: 404 });
  }) as typeof fetch;
  const c = { ...vec("valid.json"), status_uri: "https://evil.example/v1/agents/sac_2026_000001.json" };
  const r = await verifyDocument(c, { roots: { roots: [ROOT], source: "override" }, on: "2026-12-10", wellKnown: () => "https://domain.example/x" });
  expect(urls.some((u) => u.includes("evil.example"))).toBe(false);
  expect(urls.some((u) => u.startsWith(DEFAULT_REGISTRY))).toBe(true);
  expect(r.valid).toBe(false);
  expect(r.results[0]!.warnings.join(" ")).toContain("not read unless you pass --registry https://evil.example");
  // the public registry named in status_uri: used, no warning
  urls.length = 0;
  const d = { ...vec("valid.json"), status_uri: `${DEFAULT_REGISTRY}/v1/agents/sac_2026_000001.json` };
  const r2 = await verifyDocument(d, { roots: { roots: [ROOT], source: "override" }, on: "2026-12-10", wellKnown: () => "https://domain.example/x" });
  expect(urls.some((u) => u.startsWith(DEFAULT_REGISTRY))).toBe(true);
  expect(r2.results[0]!.warnings.join(" ")).not.toContain("not read unless");
  void canonical;
});

test("U-002: evidence keys and approver keys of small order are refused at the shape check", async () => {
  const { keysDocProblems } = await import("../src/evidence");
  const { parseApprovers } = await import("../src/approval");
  const id = pemOf(Buffer.from(SMALL[1]!, "hex"));
  const probs = keysDocProblems({ v: 1, type: "stet-evidence-keys", domain: "tester.example", keys: [{ key_sha256: "0".repeat(64), public_key: id, not_after: "2027-01-01" }] });
  expect(probs.join(" ")).toContain("not of small order");
  expect(() => parseApprovers([{ id: "person:a@b.example", key: id }])).toThrow("not of small order");
  expect(parseApprovers([{ id: "person:a@b.example", key: generateEd25519().publicPem }])).toHaveLength(1);
});

test("U-009: harmless off-list encodings are not flagged; keyAlgOf works on private keys", async () => {
  const { createPrivateKey } = await import("node:crypto");
  const { keyAlgOf } = await import("../src/keys");
  // y = 2..18 (non-small-order, some off-curve) with both signs: not in the blocklist
  for (let y = 2; y <= 18; y++) {
    const b = Buffer.alloc(32);
    b[0] = y;
    expect(isSmallOrderEd25519(b)).toBe(false);
    b[31] = 0x80;
    expect(isSmallOrderEd25519(b)).toBe(false);
  }
  const k = generateEd25519();
  expect(keyAlgOf(createPrivateKey(k.privatePem))).toBe("ed25519");
});

test("U-003: the public registry in status_uri with another case, port or slash gives no false warning", async () => {
  globalThis.fetch = (async () => new Response("no", { status: 404 })) as unknown as typeof fetch;
  for (const base of ["https://STET.vantar.xyz", "https://stet.vantar.xyz:443", "https://stet.vantar.xyz/"]) {
    const c = { ...vec("valid.json"), status_uri: `${base}/v1/agents/sac_2026_000001.json` };
    const r = await verifyDocument(c, { roots: { roots: [ROOT], source: "override" }, on: "2026-12-10", wellKnown: () => "https://domain.example/x" });
    const w = r.results[0]!.warnings.join(" | ");
    expect({ base, w: w.includes("not read unless") || w.includes("is not the one named") }).toEqual({ base, w: false });
  }
  // another host: exactly one registry warning
  const e = { ...vec("valid.json"), status_uri: "https://evil.example/v1/agents/sac_2026_000001.json" };
  const r = await verifyDocument(e, { roots: { roots: [ROOT], source: "override" }, on: "2026-12-10", wellKnown: () => "https://domain.example/x" });
  const ws = r.results[0]!.warnings.filter((x) => x.includes("registry"));
  expect(ws.filter((x) => x.includes("not read unless") || x.includes("is not the one named"))).toHaveLength(1);
});
