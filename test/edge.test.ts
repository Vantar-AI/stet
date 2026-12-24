// examples/edge-demo/edge.ts (since 0.22): Web Bot Auth signature (reference library) + Stet lookup by keyid.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterAll, beforeAll, expect, test } from "bun:test";
import { createPrivateKey } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, normalize } from "node:path";
import { generateNonce, sign } from "web-bot-auth";
import { signerFromJWK } from "web-bot-auth/crypto";
import { mandateLine, stetEdge, type EdgeOptions } from "../examples/edge-demo/edge";
import { buildRequest, issueIntoState } from "./helpers/agentcert";
import { delegate, revokeCert } from "../src/issuer";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
import { ensureKeys } from "../src/receipts";
import { forgetRegistry } from "../src/seen";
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
    stet: { registry: base, roots: { roots: [root.publicPem], source: "override" }, on: "2026-12-01", wellKnown: (d) => `${base}/domains/${d}/stet-agent.json`, wbaDirectory: (d) => `${base}/domains/${d}/wba.json` },
    directory: (d) => `${base}/domains/${d}/wba.json`,
    authority: "shop.example",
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
  // G8-009: a CGI, WSGI or PHP origin may read any of these as Stet-Agent, so none arrives.
  const odd = ["stet_agent", "stet.agent", "stet~agent", "Stet!Agent", "stet*agent", "stet-_agent"];
  expect((await edge(new Request("https://shop.example/", { headers: { ...Object.fromEntries(odd.map((h) => [h, "agent:bank.example/x"])), stetson: "hat" } }))).status).toBe(200);
  expect([...seen.at(-1)!.keys()].filter((h) => h.startsWith("stet"))).toEqual(["stet-status", "stetson"]);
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
  const small = stetEdge({ stet: { registry: base, roots: { roots: [root.publicPem], source: "override" }, on: "2026-12-01", wellKnown: (d) => `${base}/domains/${d}/stet-agent.json`, wbaDirectory: (d) => `${base}/domains/${d}/wba.json` }, directory: (d) => `${base}/domains/${d}/wba.json`, authority: ["shop.example"], maxNonces: 2, maxNoncesPerKey: 2, now: () => clock, origin: () => new Response("ok") });
  const first = await signed(web.privatePem);
  const again = new Request(first.url, { headers: first.headers });
  expect((await small(first)).status).toBe(200);
  expect((await small(await signed(web.privatePem))).status).toBe(200);
  expect((await small(await signed(web.privatePem))).status).toBe(503);
  expect((await small(again)).status).toBe(401);

  // A list past its next_update by more than 5 minutes stops here, although a plain check still accepts it for a day (F178).
  const late = stetEdge({ authority: "shop.example", stet: { registry: base, roots: { roots: [root.publicPem], source: "override" }, on: "2026-12-02", wellKnown: (d) => `${base}/domains/${d}/stet-agent.json`, wbaDirectory: (d) => `${base}/domains/${d}/wba.json` }, directory: (d) => `${base}/domains/${d}/wba.json`, now: () => clock, origin: () => new Response("ok") });
  const stale = await late(await signed(web.privatePem));
  expect([stale.status, stale.headers.get("stet-reasons")]).toEqual([403, expect.stringContaining("status_stale")]);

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
  const edge = stetEdge({ stet: { registry: `http://localhost:${reg2.port}`, roots: { roots: [root.publicPem], source: "override" } }, authority: "shop.example", maxEntries: 3, origin: () => new Response("ok") });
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

// ---- group 8 (0.24): authority, size cap, header names, a share per key, clock, the whole mandate ----
async function site(name: string, mandateExtra: Record<string, unknown> = {}) {
  const dir = join(tmp, name);
  const state = join(dir, "state");
  forgetRegistry(base); // another registry at the same address: what this machine saw there before does not count
  const op = join(dir, "op");
  mkdirSync(op, { recursive: true });
  ensureKeys(op);
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validUntil: "2027-12-31" });
  const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain", "wba_key_possession"].map((id) => ({ id, result: "pass" as const }));
  const keys = { a: generateEd25519(), b: generateEd25519() };
  for (const bot of ["a", "b"] as const) {
    const domain = `${bot}.example`;
    const id = `agent:${domain}/bot`;
    writeFileSync(join(dir, "m.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: id, actions: ["read_order"], signed_by: `person:jane@${domain}`, ...mandateExtra }));
    const botDir = bot === "a" ? op : join(dir, bot);
    mkdirSync(botDir, { recursive: true });
    ensureKeys(botDir);
    const cert = issueIntoState(state, buildRequest(botDir, { id, name: "Bot", operator: "Op", domain, mandateFile: join(dir, "m.json"), wbaKey: keys[bot].publicPem }), { level: "verified", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), registry: base });
    buildRegistry(state, reg, { url: base });
    mkdirSync(join(reg, "domains", domain), { recursive: true });
    writeFileSync(join(reg, "domains", domain, "stet-agent.json"), JSON.stringify({ v: 1, type: "stet-agent-list", domain, agents: [{ id, serial: cert.serial }] }));
    writeFileSync(join(reg, "domains", domain, "wba.json"), JSON.stringify(wbaDirectory([keys[bot].publicPem])));
  }
  const seen: Headers[] = [];
  const edge = (o: Record<string, unknown> = {}) =>
    stetEdge({
      stet: { registry: base, roots: { roots: [root.publicPem], source: "override" }, on: "2026-12-01", wellKnown: (d) => `${base}/domains/${d}/stet-agent.json`, wbaDirectory: (d) => `${base}/domains/${d}/wba.json` },
      directory: (d) => `${base}/domains/${d}/wba.json`,
      authority: "shop.example",
      origin: (r) => {
        seen.push(r.headers);
        return new Response("ok");
      },
      ...o,
    } as EdgeOptions);
  return { keys, seen, edge };
}

test("F57: a signature made for another site is refused, also when Host names that site; the edge needs its own names", async () => {
  down = false;
  const { keys, seen, edge } = await site("f57");
  const relayed = () => signedAt(new Date(), keys.a.privatePem, "https://attacker.example/refunds");
  const e = edge();
  const r = await e(await relayed());
  expect(r.status).toBe(401);
  expect(r.headers.get("stet-reasons")).toContain("attacker.example");
  expect(seen).toHaveLength(0);
  expect((await e(await signedAt(new Date(), keys.a.privatePem))).status).toBe(200);
  // Case and the default port do not matter, another port does.
  expect((await edge({ authority: ["Shop.Example:443"] })(await signedAt(new Date(), keys.a.privatePem))).status).toBe(200);
  expect((await e(await signedAt(new Date(), keys.a.privatePem, "https://shop.example:8443/"))).status).toBe(401);
  // Unsigned requests stay as they were.
  expect((await e(new Request("https://other.example/"))).status).toBe(200);
  expect(() => edge({ authority: undefined })).toThrow("authority");
  expect(() => edge({ authority: [] })).toThrow("authority");
  expect(() => edge({ authority: "https://shop.example/x" })).toThrow("authority");
  expect((await edge({ authority: "any" })(await relayed())).status).toBe(200); // the old way, by name
});

test("F58: the operator's key directory is read up to 64 KB, also when it is packed, and only with a 200", async () => {
  const { keys, edge } = await site("f58");
  let sent = 0;
  const big = Bun.serve({
    port: 0,
    fetch(req) {
      const kind = new URL(req.url).pathname;
      if (kind === "/500") return new Response(readFileSync(join(reg, "domains", "a.example", "wba.json")), { status: 500 });
      if (kind === "/gzip") return new Response(Bun.gzipSync(Buffer.alloc(64 << 20, 32)), { headers: { "content-encoding": "gzip" } });
      return new Response(new ReadableStream({
        async pull(c) {
          if ((sent += 1 << 16) > 256 << 20) return c.close();
          c.enqueue(new Uint8Array(1 << 16).fill(32));
          await Bun.sleep(0);
        },
      }));
    },
  });
  try {
    for (const kind of ["stream", "gzip", "500"]) {
      const r = await edge({ directory: () => `http://localhost:${big.port}/${kind}` })(await signedAt(new Date(), keys.a.privatePem));
      expect(`${kind} ${r.status}`).toBe(`${kind} 403`);
      expect(r.headers.get("stet-reasons")).toContain(kind === "500" ? "HTTP 500" : kind === "gzip" ? "content-encoding" : "larger than 64 KB");
    }
    expect(sent).toBeLessThan(16 << 20);
  } finally {
    big.stop(true);
  }
});

test("G8-013: a packed key directory is refused before it is unpacked", async () => {
  const { keys, edge } = await site("g8-013");
  const packed = Bun.gzipSync(Buffer.alloc(256 << 20, 32));
  let asked: string | null = null;
  const s = Bun.serve({ port: 0, fetch: (req) => ((asked = req.headers.get("accept-encoding")), new Response(packed, { headers: { "content-encoding": "gzip" } })) });
  try {
    const before = process.memoryUsage().rss;
    const r = await edge({ directory: () => `http://localhost:${s.port}/` })(await signedAt(new Date(), keys.a.privatePem));
    expect([r.status, r.headers.get("stet-reasons")]).toEqual([403, expect.stringContaining("content-encoding")]);
    expect(asked as string | null).toBe("identity");
    expect((process.memoryUsage().rss - before) >> 20).toBeLessThan(64);
  } finally {
    s.stop(true);
  }
});

test("F69: a client's Stet headers go also when they are written with an underscore", async () => {
  const { seen, edge } = await site("f69");
  await edge()(new Request("https://shop.example/", { headers: { Stet_Agent: "agent:bank.example/x", "STET_mandate": "all", "stet-status": "valid", "x-stet": "kept" } }));
  expect([...seen[0]!.keys()].filter((k) => /^stet/i.test(k))).toEqual(["stet-status"]);
  expect(seen[0]!.get("stet-status")).toBe("none");
  expect(seen[0]!.get("x-stet")).toBe("kept");
});

test("F138: one key fills only its own share of the nonce list; a clock up to 5 s ahead is fine", async () => {
  const { keys, edge } = await site("f138");
  let clock = Date.now();
  const e = edge({ maxNonces: 20, now: () => clock });
  const at = (ms: number, k = keys.a) => signedAt(new Date(clock + ms), k.privatePem);
  expect((await e(await at(0))).status).toBe(200);
  expect((await e(await at(0))).status).toBe(200);
  const r = await e(await at(0));
  expect(r.status).toBe(429);
  expect(r.headers.get("retry-after")).toBe("5");
  expect((await e(await at(0, keys.b))).status).toBe(200);
  clock += 70_000; // the signatures are over: the share is free again
  expect((await e(await at(0))).status).toBe(200);
  // Clock: 5 s ahead passes, more does not, and such a request cannot be sent twice while it is good.
  const ahead = await at(5_000, keys.b);
  const again = new Request(ahead.url, { headers: ahead.headers });
  expect((await e(ahead)).status).toBe(200);
  clock += 64_000; // 1 s before the end of its time (60 s after 5 s ahead, plus 5 s)
  expect((await e(again)).status).toBe(401);
  expect((await e(await at(7_000, keys.b))).status).toBe(401);
});

test("F143: the mandate line shows every limit or names what it does not show, and is never cut without a word", async () => {
  expect(mandateLine({ actions: ["a", "b"], limits: [{ action: "a", max_per_action: "50.00", max_per_day: "200.00", currency: "USD" }, { action: "b", max_per_day: "9.00", currency: "EUR" }], human_approval_over: "40.00 USD" } as never)).toBe("a<=50.00 USD (200.00 USD per day); b (9.00 EUR per day); approval over 40.00 USD");
  expect(mandateLine({ actions: ["a"], counterparties: "acme.com only", arg_rules: { a: {} }, on_behalf: "deny", new_field: 1, approvers: [] } as never)).toBe("a; more limits in the certificate: counterparties, arg_rules, on_behalf, new_field");
  expect(mandateLine({ actions: ["a"], limits: [{ action: "a", max_per_action: "5.00", currency: "USD", max_per_week: "9.00" }] } as never)).toBe("a<=5.00 USD; more limits in the certificate: max_per_week");
  const long = mandateLine({ actions: Array.from({ length: 200 }, (_, i) => `action_${i}`), human_approval_over: "1.00 USD" } as never);
  expect(long).toBe("200 actions, too long for a header: read the certificate");
  // The origin gets it whole.
  const { keys, seen, edge } = await site("f143", { actions: Array.from({ length: 30 }, (_, i) => `action_number_${i}`), human_approval_over: "40.00 USD" });
  expect((await edge()(await signedAt(new Date(), keys.a.privatePem))).status).toBe(200);
  expect(seen.at(-1)!.get("stet-mandate")).toEndWith("action_number_29; approval over 40.00 USD");
});
