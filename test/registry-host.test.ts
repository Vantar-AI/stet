// Which registry says "not revoked" (F5, F45, F54), and that the answer is the one asked for (F17, F102, F103),
// with a size limit (F78, F79). A certificate, a file or a pasted URL delivers the certificate, never its status.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { issueIntoState } from "./helpers/agentcert";
import { verifyTarget, type AgentVerifyOptions } from "../src/agentverify";
import { refreshRevocations } from "../src/issuer";
import { certArg, certStatus } from "../src/killswitch";
import { at, json, OFFICIAL, PASS, useHosts, world, type World } from "./helpers/registry-world";

let tmp: string;
let net: ReturnType<typeof useHosts> | undefined;
const keep = { ...process.env };
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-rh-")));
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_CERT", "STET_MANDATE"]) delete process.env[k];
});
afterEach(() => {
  net?.restore();
  net = undefined;
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});
const one = async (target: string, o: AgentVerifyOptions) => (await verifyTarget(target, o)).results[0]!;
const paths = (host: string) => net!.asked.filter((u) => u.host === host).map((u) => u.pathname);

/** A registry on another host, made with an issuing key that the root has revoked: own log, own fresh list. */
function thiefRegistry(w: World, name = "bigcorp") {
  const state = join(w.base, "thief-state");
  mkdirSync(state, { recursive: true });
  const issuer = { ...json(join(w.state, "issuer.json")), revoked_keys: [] };
  writeFileSync(join(state, "issuer.json"), JSON.stringify(issuer));
  // The public log up to the root's line, as anyone can copy it.
  writeFileSync(join(state, "log.jsonl"), w.log().filter((l) => !l.includes("revoked:")).join("\n") + "\n");
  const op = w.op(name, ["pay"]);
  const cert = issueIntoState(state, op.req(), { level: "verified", checks: PASS, priv: w.iss.priv, registry: "https://evil.test", issued: at(-0.2), days: 365, serial: "sac_2026_000900" });
  refreshRevocations(state, w.iss.priv, at(0), 168);
  const { buildRegistry } = require("../src/registry") as typeof import("../src/registry");
  const out = join(w.base, "thief-reg");
  buildRegistry(state, out, { url: "https://evil.test" });
  return { out, cert, op };
}

test("F5: a pasted URL gives the certificate, the chosen registry gives its status", async () => {
  const w = world(tmp);
  const c = w.issue(w.op("a"));
  w.refresh(at(-3));
  const old = w.build(join(w.base, "old"));
  w.revoke(c.serial, at(-2));
  w.refresh(at(-0.1));
  net = useHosts({ [OFFICIAL]: w.build(), "evil.test": old });
  const url = `https://evil.test/v1/agents/${c.serial}.json`;
  const r = await one(url, { roots: w.roots });
  expect(r.reasons).toEqual(["revoked"]);
  expect(paths("evil.test")).toEqual([`/v1/agents/${c.serial}.json`]);
  expect(r.warnings.join("\n")).toContain("--registry https://evil.test");
  // The same with the registry in the environment.
  process.env.STET_REGISTRY = `https://${OFFICIAL}`;
  expect((await one(url, { roots: w.roots })).reasons).toEqual(["revoked"]);
  // Only the user can choose the other registry. This machine has seen the revocation at the pinned one and keeps it;
  // a new machine has not.
  expect((await one(url, { roots: w.roots, registry: "https://evil.test" })).reasons).toEqual(["revoked"]);
  rmSync(process.env.STET_STATE_DIR!, { recursive: true });
  expect((await one(url, { roots: w.roots, registry: "https://evil.test" })).valid).toBe(true);
});

test("F54: a certificate made with a revoked key does not pass from the maker's own registry", async () => {
  const w = world(tmp);
  w.issue(w.op("a"));
  w.refresh(at(-3), 168, w.stat);
  w.stopKey("iss-1");
  w.refresh(at(-0.1), 168, w.stat);
  const thief = thiefRegistry(w);
  net = useHosts({ [OFFICIAL]: w.build(), "evil.test": thief.out });
  // On its own registry it would pass: no file check can tell this at the first run.
  expect((await one("https://evil.test/v1/agents/sac_2026_000900.json", { roots: w.roots, registry: "https://evil.test" })).valid).toBe(true);
  const r = await one("https://evil.test/v1/agents/sac_2026_000900.json", { roots: w.roots });
  expect(r.valid).toBe(false);
  expect(r.reasons).toContain("untrusted_issuer");
  // F45: the kill switch, for a requester's certificate that names the maker's registry.
  net.asked.length = 0;
  const exec = w.op("exec");
  const ks = await certStatus(exec.root, w.file(thief.cert), { roots: w.roots, peer: thief.op.id });
  expect(ks.ok).toBe(false);
  expect(ks.reasons).toContain("untrusted_issuer");
  expect(net.hostsAsked()).toEqual([OFFICIAL]);
  // What a foreign certificate names is no advice for the operator.
  expect(ks.operator_hint ?? "").not.toContain("--registry");
});

test("a private registry that only the certificate names: the kill switch says which flag chooses it", async () => {
  const w = world(tmp);
  const a = w.op("a");
  const c = w.issue(a, w.iss, at(-5), { registry: "https://registry.corp.test/stet" });
  w.refresh(at(-0.1));
  const other = world(tmp, "official");
  other.issue(other.op("x"));
  other.refresh();
  mkdirSync(join(tmp, "corp"));
  w.build(join(tmp, "corp", "stet"));
  net = useHosts({ [OFFICIAL]: other.build(), "registry.corp.test": join(tmp, "corp") });
  const s = await certStatus(a.root, w.file(c), { roots: w.roots });
  expect(s.ok).toBe(false);
  expect(net.hostsAsked()).toEqual([OFFICIAL]);
  expect(s.operator_hint).toContain("--registry https://registry.corp.test/stet");
  expect(s.operator_hint).toContain("STET_REGISTRY");
  expect(s.why).not.toContain("registry.corp.test"); // the agent reads `why`
  for (const o of [{ registry: "https://registry.corp.test/stet" }, {}]) {
    if (!("registry" in o)) process.env.STET_REGISTRY = "https://registry.corp.test/stet/";
    expect(await certStatus(a.root, w.file(c), { roots: w.roots, ...o })).toMatchObject({ ok: true });
  }
  delete process.env.STET_REGISTRY;
  // stet agent verify: the same flag, for a file and for a URL.
  for (const t of [w.file(c), `https://registry.corp.test/stet/v1/agents/${c.serial}.json`]) {
    const r = await one(t, { roots: w.roots });
    expect(r.valid).toBe(false);
    expect(r.warnings.join("\n")).toContain("--registry https://registry.corp.test/stet");
  }
});

test("an address in a certificate is cleaned before it is shown", async () => {
  const w = world(tmp);
  const a = w.op("a");
  const c = w.issue(a, w.iss, at(-5), { registry: "https://x.test/\u001b[31m; rm -rf ~" });
  w.refresh();
  net = useHosts({ [OFFICIAL]: w.build() });
  const s = await certStatus(a.root, w.file(c), { roots: w.roots });
  expect(s.ok).toBe(true);
  expect(JSON.stringify(s)).not.toMatch(/rm -rf|\\u001b/);
});

test("an empty STET_REGISTRY is no choice", async () => {
  const w = world(tmp);
  const c = w.issue(w.op("a"));
  w.refresh();
  net = useHosts({ [OFFICIAL]: w.build() });
  process.env.STET_REGISTRY = "";
  await one(c.serial, { roots: w.roots });
  expect(net.hostsAsked()).toContain(OFFICIAL);
});

test("a registry over plain http is read only on this machine", async () => {
  const w = world(tmp);
  const a = w.op("a");
  const c = w.issue(a);
  w.refresh();
  w.build();
  net = useHosts({ "registry.corp.test": w.reg, "localhost:8787": w.reg, "127.0.0.1:8787": w.reg, "[::1]:8787": w.reg });
  const o = (registry: string) => ({ roots: w.roots, registry, wellKnown: () => "https://domain.test/none" });
  await expect(verifyTarget(c.serial, o("http://registry.corp.test"))).rejects.toThrow("use https://registry.corp.test");
  expect((await certStatus(a.root, w.file(c), { roots: w.roots, registry: "http://registry.corp.test" })).why).toContain("use https://registry.corp.test");
  await expect(verifyTarget(`http://registry.corp.test/v1/agents/${c.serial}.json`, o("https://registry.corp.test"))).rejects.toThrow("use https://");
  expect(net.asked).toEqual([]);
  for (const r of ["http://localhost:8787", "http://127.0.0.1:8787", "http://[::1]:8787", "https://registry.corp.test"]) expect((await one(c.serial, o(r))).valid).toBe(true);
});

// ---------- the answer is the one asked for ----------

test("F17: a lookup that gets another certificate fails, by serial, agent id, URL and domain list", async () => {
  const w = world(tmp);
  const [a, b] = [w.op("a"), w.op("b")];
  const [ca, cb] = [w.issue(a), w.issue(b)];
  w.refresh();
  w.build();
  const index = join(w.reg, "v1/index.json");
  const good = json(index);
  net = useHosts({ [OFFICIAL]: w.reg, "wk.test": () => Response.json({ v: 1, type: "stet-agent-list", domain: a.domain, agents: [{ id: a.id, serial: ca.serial }] }) });
  const o = { roots: w.roots, wellKnown: () => "https://wk.test/x" };
  expect((await one(ca.serial, o)).valid).toBe(true);
  writeFileSync(index, JSON.stringify({ ...good, agents: { ...good.agents, [a.id]: cb.serial } }));
  const byId = await verifyTarget(a.id, o);
  expect(byId.valid).toBe(false);
  expect(byId.results[0]!.reasons).toContain("cert_mismatch");
  expect(byId.results[0]!.label).toBeNull();
  writeFileSync(index, JSON.stringify(good));
  writeFileSync(join(w.reg, `v1/agents/${ca.serial}.json`), JSON.stringify(json(join(w.reg, `v1/agents/${cb.serial}.json`))));
  for (const t of [ca.serial, a.id, `https://${OFFICIAL}/v1/agents/${ca.serial}.json`, a.domain]) {
    const r = await verifyTarget(t, o);
    expect([t, r.valid, r.results[0]!.reasons.includes("cert_mismatch")]).toEqual([t, false, true]);
  }
});

test("F103: a target that looks like a serial, an agent id or a key id is never a file", async () => {
  const w = world(tmp);
  const a = w.op("a");
  const c = w.issue(a);
  const good = w.issue(w.op("b"));
  w.revoke(c.serial);
  w.refresh();
  w.build();
  net = useHosts({ [OFFICIAL]: w.reg });
  const cwd = process.cwd();
  const trap = join(tmp, "trap");
  mkdirSync(trap);
  writeFileSync(join(trap, c.serial), JSON.stringify(good));
  mkdirSync(join(trap, `agent:${a.domain}`));
  writeFileSync(join(trap, a.id), JSON.stringify(good));
  const { selfDeclare } = await import("./helpers/agentcert");
  process.chdir(trap);
  try {
    for (const t of [c.serial, a.id]) {
      const r = await one(t, { roots: w.roots });
      expect([t, r.serial, r.reasons]).toEqual([t, c.serial, ["revoked"]]);
    }
    expect((await one(`./${c.serial}`, { roots: w.roots })).serial).toBe(good.serial);
    writeFileSync(join(trap, c.serial), JSON.stringify(selfDeclare(a.root, a.req())));
    expect((await certStatus(a.root, c.serial, { roots: w.roots })).reasons).toEqual(["revoked"]);
    expect(certArg(c.serial)).toBe(c.serial);
    expect(certArg(`./${c.serial}`)).toBe(join(trap, c.serial));
  } finally {
    process.chdir(cwd);
  }
});

test("F102: an error about a file or an answer never repeats its text", async () => {
  const w = world(tmp);
  const secret = w.file("s3cr3t-token", "token");
  net = useHosts({ [OFFICIAL]: () => new Response("s3cr3t-token") });
  const msgs: string[] = [];
  for (const t of [secret, "sac_2026_000001", `https://${OFFICIAL}/v1/agents/sac_2026_000001.json`]) await verifyTarget(t, { roots: w.roots }).catch((e: Error) => msgs.push(e.message));
  msgs.push((await certStatus(w.op("a").root, secret, { roots: w.roots })).why);
  expect(msgs).toHaveLength(4);
  for (const m of msgs) expect(m).toContain("not JSON");
  expect(msgs.join()).not.toContain("s3cr3t");
});

test("F102: the MCP tool reads files only inside the fact folder", async () => {
  const w = world(tmp);
  const c = w.issue(w.op("a"));
  w.refresh();
  w.build();
  const root = join(tmp, "facts");
  mkdirSync(join(root, "certs"), { recursive: true });
  writeFileSync(join(root, "cert.json"), JSON.stringify(c));
  writeFileSync(join(root, "issuer.json"), JSON.stringify(w.issuer()));
  const outside = w.file(c, "outside.json");
  symlinkSync(outside, join(root, "link.json"));
  const { Client } = await import("@modelcontextprotocol/sdk/client/index.js");
  const { StdioClientTransport } = await import("@modelcontextprotocol/sdk/client/stdio.js");
  const client = new Client({ name: "stet-test", version: "0.0.0" });
  await client.connect(new StdioClientTransport({ command: "bun", args: [join(import.meta.dir, "..", "src", "cli.ts"), "mcp", "--root", root], env: { ...(process.env as Record<string, string>) } }));
  try {
    const call = async (args: object) => (await client.callTool({ name: "stet_agent_verify", arguments: { offline: true, ...args } })) as { isError?: boolean; content: { text: string }[] };
    for (const target of ["cert.json", "./cert.json", join(root, "cert.json")]) {
      const r = await call({ target, issuer_file: "issuer.json" });
      expect([target, r.isError ?? false]).toEqual([target, false]);
      expect(JSON.parse(r.content[0]!.text).results[0].serial).toBe(c.serial);
    }
    for (const a of [{ target: outside }, { target: "../w/outside.json" }, { target: "link.json" }, { target: "/etc/hosts" }, { target: join(tmp, "no-such-file") }, { target: "cert.json", issuer_file: outside }, { target: "cert.json", receipts_file: outside }]) {
      const r = await call(a);
      // An issuer file that cannot be read is a warning of the check, and the certificate is not valid.
      expect([JSON.stringify(a), r.isError ?? JSON.parse(r.content[0]!.text).valid === false]).toEqual([JSON.stringify(a), true]);
      expect(r.content[0]!.text).toContain("no such document here. This tool reads only");
    }
  } finally {
    await client.close();
  }
}, 30_000);

// ---------- limits ----------

test("F78, F79: an endless answer stops at the limit, and is an error, never 'not found'", async () => {
  const w = world(tmp);
  const a = w.op("a");
  const c = w.issue(a);
  w.refresh();
  w.build();
  const MB = 1 << 20;
  let sent = 0;
  const endless = () => {
    sent = 0;
    return new Response(new ReadableStream({ pull: (ctl) => (sent >= 200 ? ctl.close() : (sent++, ctl.enqueue(new Uint8Array(MB).fill(32)))) }, { highWaterMark: 0 }));
  };
  const local = (u: URL) => new Response(Bun.file(join(w.reg, u.pathname)));
  net = useHosts({ "evil.test": endless, [OFFICIAL]: local });
  await expect(verifyTarget(`https://evil.test/v1/agents/${c.serial}.json`, { roots: w.roots })).rejects.toThrow("larger than 1 MB");
  expect(sent).toBeLessThan(4);
  for (const [path, limit] of [["/v1/log.jsonl", 50], ["/v1/revoked.json", 5], ["/.well-known/stet-issuer.json", 5], [`/v1/agents/${c.serial}.json`, 1]] as const) {
    net.restore();
    net = useHosts({ [OFFICIAL]: (u) => (u.pathname === path ? endless() : local(u)) });
    const s = await certStatus(a.root, c.serial, { roots: w.roots, maxAge: 0 });
    expect([path, s.ok, s.reasons]).toEqual([path, false, ["status_unchecked"]]);
    expect(s.why).toContain(`larger than ${limit} MB`);
    expect(sent).toBeLessThan(limit + 4);
    const r = await verifyTarget(c.serial, { roots: w.roots }).then((x) => x.valid, () => false);
    expect(r).toBe(false);
  }
  // A size that the server names is refused before a byte is read.
  net.restore();
  net = useHosts({ [OFFICIAL]: (u) => (u.pathname === "/v1/log.jsonl" ? new Response("x", { headers: { "content-length": String(60 * MB) } }) : local(u)) });
  expect((await certStatus(a.root, c.serial, { roots: w.roots, maxAge: 0 })).why).toContain("larger than 50 MB");
});

test("F97: a self-declared certificate makes no request for its evidence", async () => {
  const w = world(tmp);
  const a = w.op("a");
  const { selfDeclare } = await import("./helpers/agentcert");
  const { sealWith } = await import("../src/keys");
  const { folderPrivateKey } = await import("../src/receipts");
  const { sig: _s, ...body } = selfDeclare(a.root, a.req());
  const c = sealWith(folderPrivateKey(a.root), { ...body, evidence: [0, 1, 2].map((i) => ({ kind: "redteam", issuer: `org:t${i}.example.com`, sha256: String(i).repeat(64), expires: at(30).slice(0, 10) })) });
  net = useHosts({});
  const r = await one(w.file(c), { roots: w.roots, evidenceUrl: (d, s) => `https://${d}/${s}`, evidenceKeysUrl: (d) => `https://${d}/k` });
  expect(net.asked).toEqual([]);
  expect(r.reasons).toEqual(["self_declared"]);
  expect(r.warnings.join("\n")).toContain("evidence not read: the certificate is self-declared");
});

test("G3-012: a registry address in capitals is an address, never a folder of that name", async () => {
  const w = world(tmp);
  const c = w.issue(w.op("a"));
  w.refresh();
  w.build();
  const cwd = process.cwd();
  const trap = join(tmp, "cwd");
  mkdirSync(join(trap, "HTTPS:"), { recursive: true });
  cpSync(w.reg, join(trap, "HTTPS:", OFFICIAL), { recursive: true });
  net = useHosts({ [OFFICIAL]: w.reg });
  process.chdir(trap);
  try {
    for (const registry of [`HTTPS://${OFFICIAL}`, `Https://${OFFICIAL.toUpperCase()}/`, ` https://${OFFICIAL}`]) {
      net.asked.length = 0;
      const r = (await verifyTarget(c.serial, { roots: w.roots, registry, wellKnown: () => `https://${OFFICIAL}/none` })).results[0]!;
      expect([registry, r.valid, net.asked.length > 3]).toEqual([registry, true, true]);
      await expect(verifyTarget(c.serial, { roots: w.roots, registry, offline: true })).rejects.toThrow(/--offline cannot use a registry URL/);
    }
  } finally {
    process.chdir(cwd);
  }
});
