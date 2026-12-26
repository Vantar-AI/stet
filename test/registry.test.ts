import { keepEnv } from "./helpers/env";
keepEnv();
import { afterAll, afterEach, beforeAll, beforeEach, expect, test } from "bun:test";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, normalize } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { buildRequest, issueIntoState, type AgentCert } from "./helpers/agentcert";
import { verifyTarget } from "../src/agentverify";
import { delegate, revokeCert } from "../src/issuer";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
import { buildRegistry, verifyRegistry } from "../src/registry";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const VEC = join(import.meta.dir, "vectors", "agent-cert");
const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));

let tmp: string;
let state: string;
let reg: string;
let root: ReturnType<typeof generateEd25519>;
let issuing: ReturnType<typeof generateEd25519>;
let cert: AgentCert;
let server: ReturnType<typeof Bun.serve>;
let base: string;

beforeAll(() => {
  // A static file server over `reg`, plus each operator's /.well-known/stet-agent.json under /domains/<domain>/.
  server = Bun.serve({
    port: 0,
    fetch(req) {
      const path = normalize(decodeURIComponent(new URL(req.url).pathname));
      if (path.includes("..")) return new Response("no", { status: 400 });
      let p = join(reg, path);
      if (existsSync(p) && statSync(p).isDirectory()) p = join(p, "index.html");
      if (!existsSync(p)) return new Response("not found", { status: 404 });
      return new Response(readFileSync(p));
    },
  });
  base = `http://localhost:${server.port}`;
});
afterAll(() => server.stop(true));

beforeEach(() => {
  process.env.STET_TODAY = "2026-12-01";
  delete process.env.STET_REGISTRY;
  tmp = mkdtempSync(join(tmpdir(), "stet-reg-"));
  state = join(tmp, "state");
  reg = join(tmp, "registry");
  mkdirSync(join(tmp, "op"));
  root = generateEd25519();
  issuing = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validUntil: "2027-12-31" });
  const mandate = join(tmp, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.example/bot", actions: ["answer_questions"], signed_by: "person:jane@acme.example" }));
  const req = buildRequest(join(tmp, "op"), { id: "agent:acme.example/bot", name: "Acme <bot>", operator: "Acme Example Inc.", domain: "acme.example", mandateFile: mandate });
  cert = issueIntoState(state, req, { level: "verified", checks: CHECKS, priv: privateKeyFromPem(issuing.privatePem), registry: base });
  buildRegistry(state, reg, { url: base });
  mkdirSync(join(reg, "domains", "acme.example"), { recursive: true });
  writeFileSync(join(reg, "domains", "acme.example", "stet-agent.json"), JSON.stringify({ v: 1, type: "stet-agent-list", domain: "acme.example", agents: [{ id: cert.agent.id, serial: cert.serial }] }));
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

const opts = () => ({ registry: base, roots: { roots: [root.publicPem], source: "override" as const }, on: "2026-12-02", wellKnown: (d: string) => `${base}/domains/${d}/stet-agent.json` });

function snapshot(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (d: string) => {
    for (const f of readdirSync(d).sort()) {
      const p = join(d, f);
      if (statSync(p).isDirectory()) walk(p);
      else out[p.slice(dir.length)] = readFileSync(p, "utf8");
    }
  };
  walk(dir);
  return out;
}

test("registry build is deterministic and escapes HTML", () => {
  const again = join(tmp, "again");
  buildRegistry(state, again, { url: base });
  const a = snapshot(reg);
  delete a["/domains/acme.example/stet-agent.json"];
  expect(snapshot(again)).toEqual(a);
  expect(Object.keys(a)).toContain(`/a/${cert.serial}/index.html`);
  expect(Object.keys(a)).toContain("/a/acme.example/bot/index.html");
  expect(Object.keys(a)).toContain(`/badge/${cert.serial}.svg`);
  expect(a["/_headers"]).toContain("Access-Control-Allow-Origin: *");
  const page = a[`/a/${cert.serial}/index.html`]!;
  expect(page).toContain("Acme &lt;bot&gt;");
  expect(page).not.toContain("<bot>");
  expect(page).toContain("Stet Certified Agent: Verified");
});

test("verify by serial, agent id, domain and URL against a served registry", async () => {
  for (const target of [cert.serial, cert.agent.id, "acme.example", `${base}/v1/agents/${cert.serial}.json`]) {
    const r = await verifyTarget(target, opts());
    expect(r.valid).toBe(true);
    expect(r.results[0]).toMatchObject({ valid: true, serial: cert.serial, reasons: [] });
    // The list was signed on 2026-12-01 with next_update a day later; late on 2026-12-02 it is stale (a warning; 24 hours after next_update it fails, status-freshness.test.ts).
    expect(r.results[0]!.warnings).toEqual(["mandate not signed: signed_by person:jane@acme.example is a name only (stet mandate sign, since 0.20)", "trust roots come from STET_TRUST_ROOTS (test or demo), not from the pinned Stet root", "status_stale: the revocation list was due for an update at 2026-12-02T00:00:00.000Z; a newer revocation may be missing"]);
  }
  // a file with an explicit registry verifies; a plain-http status_uri is never followed on its own
  const file = join(tmp, "cert.json");
  writeFileSync(file, JSON.stringify(cert));
  expect((await verifyTarget(file, opts())).valid).toBe(true);
  expect((await verifyTarget(file, { ...opts(), registry: undefined })).results[0]!.reasons).toContain("untrusted_issuer");
  // a domain that lists a serial of another operator does not vouch for it
  mkdirSync(join(reg, "domains", "evil.example"), { recursive: true });
  writeFileSync(join(reg, "domains", "evil.example", "stet-agent.json"), JSON.stringify({ v: 1, type: "stet-agent-list", domain: "evil.example", agents: [{ id: "agent:evil.example/x", serial: cert.serial }] }));
  expect((await verifyTarget("evil.example", opts())).results[0]!.reasons).toContain("domain_mismatch");
  expect((await verifyRegistry(base, { roots: [root.publicPem] })).ok).toBe(true);
});

test("after revoke and rebuild, verify says revoked; a tampered registry is caught", async () => {
  revokeCert(state, privateKeyFromPem(issuing.privatePem), cert.serial, "operator_request");
  buildRegistry(state, reg, { url: base });
  const r = await verifyTarget(cert.serial, opts());
  expect(r.valid).toBe(false);
  expect(r.results[0]!.reasons).toEqual(["revoked"]);
  expect(readFileSync(join(reg, "badge", `${cert.serial}.svg`), "utf8")).toContain("revoked");
  expect((await verifyRegistry(reg, { roots: [root.publicPem] })).ok).toBe(true);
  // someone deletes the revocation entry on the server
  const list = JSON.parse(readFileSync(join(reg, "v1", "revoked.json"), "utf8"));
  list.entries = [];
  writeFileSync(join(reg, "v1", "revoked.json"), JSON.stringify(list));
  expect((await verifyTarget(cert.serial, opts())).results[0]!.reasons).toEqual(["bad_revocation_list", "revoked"]);
  const v = await verifyRegistry(reg, { roots: [root.publicPem] });
  expect(v.ok).toBe(false);
  expect(v.problems.join(" ")).toContain("revocation list");
  // a registry under another root is not trusted
  expect((await verifyRegistry(reg, { roots: [generateEd25519().publicPem] })).ok).toBe(false);
});

test("fail closed: no revocation list or no log means not valid online; the log alone still shows a revocation", async () => {
  revokeCert(state, privateKeyFromPem(issuing.privatePem), cert.serial, "key_compromise");
  buildRegistry(state, reg, { url: base });
  // the revocation list is removed (or an old one from before the revocation is served): the log still shows it
  rmSync(join(reg, "v1", "revoked.json"));
  const noList = await verifyTarget(cert.serial, opts());
  expect(noList.valid).toBe(false);
  expect(noList.results[0]!.reasons).toEqual(["revoked", "status_unchecked"]);
  // the attacker also removes the log: online that is not valid (before 0.7 it was valid, with warnings)
  rmSync(join(reg, "v1", "log.jsonl"));
  const gone = await verifyTarget(cert.serial, opts());
  expect(gone.valid).toBe(false);
  expect(gone.results[0]!.reasons).toEqual(["status_unchecked"]);
});

const runCliFixed = (args: string[], env: Record<string, string> = {}, stdin?: string) => {
  const p = Bun.spawnSync(["bun", CLI, ...args], { env: { ...process.env, STET_TODAY: "2026-12-01", ...env }, stdin: stdin === undefined ? "ignore" : Buffer.from(stdin) });
  return { code: p.exitCode, out: p.stdout.toString(), err: p.stderr.toString() };
};
const runCli = runCliFixed;

test("CLI: keygen, delegate and issue with keys on stdin, build, then agent verify (the demo flow)", () => {
  // The real day, not the fixed one: agent verify compares the list with the real clock (since 0.24).
  const runCli = (args: string[], env: Record<string, string> = {}, stdin?: string) => runCliFixed(args, { STET_TODAY: new Date().toISOString().slice(0, 10), ...env }, stdin);
  const nextYear = `${new Date().getUTCFullYear() + 1}-12-31`;
  const keys = join(tmp, "keys");
  const st = join(tmp, "cli-state");
  const out = join(tmp, "cli-reg");
  const op = join(tmp, "cli-op");
  mkdirSync(op);
  expect(runCli(["issuer", "keygen", "--root", "--out", keys, "--json"]).code).toBe(0);
  expect(runCli(["issuer", "keygen", "--issuing", "--out", keys, "--json"]).code).toBe(0);
  expect(statSync(join(keys, "root.private.pem")).mode & 0o777).toBe(0o600);
  expect(runCli(["issuer", "keygen", "--root", "--out", keys, "--json"]).code).toBe(2); // never overwrite a key
  const rootPem = readFileSync(join(keys, "root.private.pem"), "utf8");
  const issPem = readFileSync(join(keys, "issuing.private.pem"), "utf8");
  expect(runCli(["issuer", "delegate", "--root-key", "-", "--pub", join(keys, "issuing.pub.pem"), "--role", "issuing", "--key-id", "demo-issuing-1", "--valid-until", nextYear, "--state", st, "--json"], {}, rootPem).code).toBe(0);
  const init = runCli(["agent", "init", "--root", op, "--id", "agent:acme.example/support-bot", "--operator", "Acme Example Inc.", "--domain", "acme.example", "--mandate", join(VEC, "mandate.json"), "--json"]);
  expect(init.code).toBe(0);
  const issue = runCli(["issuer", "issue", join(op, ".stet", "agent", "request.json"), "--mandate", join(op, ".stet", "agent", "mandate.json"), "--level", "verified", "--checks", join(VEC, "checks.yml"), "--key", "-", "--state", st, "--json"], {}, issPem);
  expect(issue.code).toBe(0);
  const serial = JSON.parse(issue.out).serial;
  expect(runCli(["issuer", "registry", "build", "--state", st, "--out", out, "--json"]).code).toBe(0);
  const env = { STET_TRUST_ROOTS: join(keys, "root.pub.pem") };
  const ok = runCli(["agent", "verify", serial, "--registry", out, "--json"], env);
  expect(ok.code).toBe(0);
  expect(JSON.parse(ok.out).results[0]).toMatchObject({ valid: true, label: "Stet Certified Agent: Verified" });
  // without a trusted root (nothing is pinned in this version) the same certificate is not Stet Certified
  const pinned = runCli(["agent", "verify", serial, "--registry", out, "--json"]);
  expect(pinned.code).toBe(1);
  expect(JSON.parse(pinned.out).results[0].reasons).toContain("untrusted_issuer");
  expect(runCli(["issuer", "registry", "verify", out, "--json"], env).code).toBe(0);
  expect(runCli(["issuer", "revoke", serial, "--reason", "operator_request", "--key", "-", "--state", st, "--json"], {}, issPem).code).toBe(0);
  expect(runCli(["agent", "verify", "nonsense", "--json"]).code).toBe(2);
}, 30_000);

test("MCP smoke test: stet_agent_verify returns the same JSON as the CLI", async () => {
  const env = { STET_TRUST_ROOTS: join(VEC, "root.pub.pem"), STET_TODAY: "2026-12-10" };
  const args = ["agent", "verify", join(VEC, "valid.json"), "--offline", "--issuer", join(VEC, "issuer.json"), "--json"];
  const cli = runCli(args, env);
  expect(cli.code).toBe(0);
  const transport = new StdioClientTransport({ command: "bun", args: [CLI, "mcp", "--root", tmp], env: { ...(process.env as Record<string, string>), ...env } });
  const client = new Client({ name: "stet-test", version: "0.0.0" });
  await client.connect(transport);
  try {
    const tools = await client.listTools();
    expect(tools.tools.map((t) => t.name)).toEqual(expect.arrayContaining(["stet_agent_verify", "stet_deal_offer", "stet_deal_accept", "stet_deal_verify"]));
    // The tool reads only files inside the fact folder (since 0.24).
    for (const f of ["valid.json", "issuer.json"]) copyFileSync(join(VEC, f), join(tmp, f));
    const res = (await client.callTool({ name: "stet_agent_verify", arguments: { target: "./valid.json", offline: true, issuer_file: "issuer.json" } })) as { content: { text: string }[] };
    const mcp = JSON.parse(res.content[0]!.text);
    expect({ ...mcp, target: join(VEC, "valid.json") }).toEqual(JSON.parse(cli.out));
    expect(mcp.valid).toBe(true);
    expect(mcp.results[0].warnings).toContain("revocation not checked");
  } finally {
    await client.close();
  }
}, 30_000);

test("the index and the log are kept by no cache: an old index beside a new log refuses every domain (review 3, 7)", () => {
  const src = readFileSync(join(import.meta.dir, "..", "src", "registry.ts"), "utf8");
  for (const f of ["index.json", "log.jsonl", "revoked.json"]) expect(src).toMatch(new RegExp(`/v1/${f.replace(".", "\\.")}\\n(?:  Content-Type: \\S+\\n)?  ! Cache-Control\\n  Cache-Control: no-cache\\n`));
});

test("_headers sets Content-Type at most once for every registry path (Cloudflare joins matching rules)", () => {
  const src = readFileSync(join(import.meta.dir, "..", "src", "registry.ts"), "utf8");
  const block = src.slice(src.indexOf("const HEADERS = `") + 17, src.indexOf("`;", src.indexOf("const HEADERS = `")));
  const rules: { pattern: string; headers: string[] }[] = [];
  for (const line of block.split("\n")) {
    if (!line.trim()) continue;
    if (!line.startsWith(" ")) rules.push({ pattern: line.trim(), headers: [] });
    else rules.at(-1)!.headers.push(line.trim().split(":")[0]!.toLowerCase());
  }
  const match = (p: string, path: string) => (p.endsWith("*") ? path.startsWith(p.slice(0, -1)) : p === path);
  for (const path of ["/v1/index.json", "/v1/log.jsonl", "/v1/revoked.json", "/v1/wba/registry.txt", "/v1/wba/cards/sac_2026_000001.json", "/.well-known/stet-issuer.json", "/badge/x.svg"]) {
    const hs = rules.filter((r) => match(r.pattern, path)).flatMap((r) => r.headers);
    expect(hs.filter((h) => h === "content-type").length).toBeLessThanOrEqual(1);
  }
});
