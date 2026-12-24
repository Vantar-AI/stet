// F28, F14: what an agent asks stet_agent_verify to look at is read only from a public address, and one check reads each
// registry file once. Only 127.0.0.1 is connected to.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { verifyTarget } from "../src/agentverify";
import { checkDealCerts, verifyDeal, type Deal, type DealTerms } from "../src/deal";
import { cannotRead, type Net } from "../src/net";
import { OFFICIAL, useHosts, world } from "./helpers/registry-world";
import { acceptDeal, offerDeal } from "./helpers/deals";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
let tmp: string;
let net: ReturnType<typeof useHosts> | undefined;
let server: ReturnType<typeof Bun.serve> | undefined;
const keep = { ...process.env };
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-vn-")));
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_CERT", "STET_MANDATE"]) delete process.env[k];
});
afterEach(() => {
  net?.restore();
  net = undefined;
  server?.stop(true);
  server = undefined;
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});
const TERMS: DealTerms = { action: "place_order", amount: "10.00", currency: "USD" } as DealTerms;

/** A registry folder served on 127.0.0.1; `asked` names every request. */
function serve(reg: string) {
  const asked: string[] = [];
  server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch: (r) => {
      const p = new URL(r.url).pathname;
      asked.push(p);
      if (p === "/503") return new Response("internal", { status: 503 });
      const f = join(reg, p);
      return existsSync(f) && p !== "/" ? new Response(readFileSync(f)) : new Response("no", { status: 404 });
    },
  });
  return { asked, url: `http://127.0.0.1:${server.port}` };
}
async function mcp<T>(root: string, env: Record<string, string>, fn: (verify: (args: object) => Promise<{ error: boolean; text: string }>) => Promise<T>): Promise<T> {
  const client = new Client({ name: "t", version: "1" });
  await client.connect(new StdioClientTransport({ command: "bun", args: [CLI, "mcp", "--root", root], env: { ...process.env, ...env } as Record<string, string>, stderr: "ignore" }));
  try {
    return await fn(async (args) => {
      const r = (await client.callTool({ name: "stet_agent_verify", arguments: args as Record<string, unknown> })) as { isError?: boolean; content: { text: string }[] };
      return { error: r.isError === true, text: r.content[0]!.text };
    });
  } finally {
    await client.close();
  }
}

test("MCP: a target at an address that is not public makes no request and has one answer; the operator's own registry may be local", async () => {
  const w = world(tmp);
  const a = w.op("a");
  const c = w.issue(a);
  w.refresh();
  w.build();
  const s = serve(w.reg);
  const roots = w.file(w.root.pem, "root.pem");
  await mcp(a.root, { STET_REGISTRY: s.url, STET_TRUST_ROOTS: roots }, async (verify) => {
    const port = new URL(s.url).port;
    const targets = [`${s.url}/503`, `${s.url}/`, `${s.url}/v1/revoked.json`, `https://127.0.0.1:${port}/`, "https://127.0.0.1:9/", "http://127.0.0.1:9/x", "https://[::1]/", "https://[::ffff:127.0.0.1]/", "https://localhost/x", "https://169.254.169.254/latest", "https://2130706433/", "127.0.0.1", "https://printer.local/"];
    const texts = new Set<string>();
    for (const target of targets) {
      const r = await verify({ target });
      expect([target, r.error]).toEqual([target, true]);
      texts.add(r.text);
    }
    expect([...texts]).toEqual([cannotRead()]);
    expect(s.asked).toEqual([]);
    // The registry that the operator set is asked, also by the address of one of its entries.
    for (const target of [c.serial, `${s.url}/v1/agents/${c.serial}.json`]) {
      const r = await verify({ target });
      expect([target, r.error, JSON.parse(r.text).results[0].reasons]).toEqual([target, false, []]);
    }
    expect(s.asked).toContain("/v1/log.jsonl");
  });
}, 60_000);

test("MCP: an agent cannot choose another registry than the operator's or the public one", async () => {
  const w = world(tmp);
  const a = w.op("a");
  const c = w.issue(a);
  w.refresh();
  w.build();
  const s = serve(w.reg);
  await mcp(a.root, { STET_REGISTRY: s.url, STET_TRUST_ROOTS: w.file(w.root.pem, "root.pem") }, async (verify) => {
    const texts = new Set<string>();
    for (const registry of ["https://mirror.example", "http://127.0.0.1:9", `http://localhost:${new URL(s.url).port}`, `${s.url}/v1`, `${s.url}@evil.example`, w.reg, join(tmp, "none"), ".", "", " "]) {
      const r = await verify({ target: c.serial, registry });
      expect([registry, r.error]).toEqual([registry, true]);
      texts.add(r.text);
    }
    expect([...texts]).toEqual([expect.stringMatching(/^registry: this tool asks only the registry that the operator/)]);
    expect(s.asked).toEqual([]);
    for (const registry of [s.url, `${s.url}/`, undefined]) expect(JSON.parse((await verify({ target: c.serial, registry })).text).results[0].reasons).toEqual([]);
  });
}, 60_000);

test("a name with a private address is refused for the target, the domain, the domain's list and the key directory", async () => {
  const w = world(tmp);
  const c = w.issue(w.op("a"));
  w.refresh();
  w.build();
  net = useHosts({ [OFFICIAL]: w.reg });
  const looked: string[] = [];
  const guard: Net = {
    lookup: async (h) => (looked.push(h), [{ address: "8.8.8.8" }, { address: "10.0.0.5" }]),
    dial: () => {
      throw new Error("the connect step must not run");
    },
  };
  const o = { roots: w.roots, forAgent: true, net: guard };
  await expect(verifyTarget("https://intranet.example/cert.json", o)).rejects.toThrow(cannotRead());
  await expect(verifyTarget("intranet.example", o)).rejects.toThrow(cannotRead());
  const r = (await verifyTarget(c.serial, o)).results[0]!;
  expect(r.valid).toBe(true);
  expect(r.warnings).toContain(`domain not checked: ${cannotRead()}`);
  expect(looked).toEqual(["intranet.example", "intranet.example", "a.example"]);
  expect(net.hostsAsked()).toEqual([OFFICIAL]);
});

test("one run reads each registry file once; a domain list is checked once per serial and up to 100", async () => {
  const w = world(tmp);
  const [a, b] = [w.op("a", ["place_order"]), w.op("b", ["place_order"])];
  const [ca, cb] = [w.issue(a), w.issue(b)];
  w.refresh();
  w.build();
  let agents: unknown[] = [];
  net = useHosts({ [OFFICIAL]: w.reg, "list.test": () => new Response(JSON.stringify({ v: 1, type: "stet-agent-list", domain: "a.example", agents })) });
  const o = { roots: w.roots, wellKnown: () => "https://list.test/x" };
  const count = (p: string) => net!.asked.filter((u) => u.pathname.endsWith(p)).length;

  agents = [null, 7, { serial: 7 }, ...Array.from({ length: 2000 }, () => ({ id: a.id, serial: ca.serial })), { serial: cb.serial }];
  const r = await verifyTarget("a.example", o);
  expect(r.results.map((x) => x.serial)).toEqual([ca.serial, cb.serial]);
  expect(r.results[0]!.valid).toBe(true);
  for (const p of ["/v1/log.jsonl", "/v1/revoked.json", "/stet-issuer.json", `${ca.serial}.json`]) expect([p, count(p)]).toEqual([p, 1]);

  agents = Array.from({ length: 101 }, (_, i) => ({ serial: `sac_2026_${String(i + 100).padStart(6, "0")}` }));
  net.asked.length = 0;
  await expect(verifyTarget("a.example", o)).rejects.toThrow("a.example lists 101 certificates, more than 100: check one by its serial");
  expect(net.asked).toHaveLength(1);

  // A deal: the form first, then both parties against the same copy of the registry.
  const deal = acceptDeal(b.root, cb, offerDeal(a.root, ca, TERMS));
  net.asked.length = 0;
  const checks = await checkDealCerts(deal, [ca, cb], { roots: w.roots });
  expect(Object.values(checks).map((x) => x.valid)).toEqual([true, true]);
  expect([count("/v1/log.jsonl"), count("/v1/revoked.json")]).toEqual([1, 1]);
  net.asked.length = 0;
  const party = deal.parties[0]!;
  for (const bad of [{ ...deal, parties: Array(200).fill(party) }, { ...deal, parties: [party, party] }, { ...deal, parties: [party] }, { ...deal, parties: [party, null] }, { ...deal, terms: {} }, { ...deal, v: 2 }, null, { parties: "x" }] as unknown as Deal[]) {
    expect(await checkDealCerts(bad, [ca, cb], { roots: w.roots })).toEqual({});
    expect(verifyDeal(bad, { certs: [ca, cb], roots: w.roots.roots }).status).toBe("invalid");
  }
  expect(net.asked).toEqual([]);
});
