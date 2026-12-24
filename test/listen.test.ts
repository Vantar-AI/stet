// Group 4, part I: the HTTP listener of stet gateway (F124, F125).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, selfDeclare } from "../src/agentcert";
import { readReceipts, writeReceipt } from "../src/receipts";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const AGENT = "agent:acme.com/bot";
const TOKEN = "t0ken-0123456789-0123456789-abcdef";
const H = { "content-type": "application/json", accept: "application/json, text/event-stream" };
const INIT = { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "c", version: "1" } } };
let tmp: string;
let proc: ReturnType<typeof Bun.spawn> | undefined;
let url = "";
let starts = "";
let more: object = {}; // extra mandate fields
let run: string[];
beforeEach(() => {
  more = {};
  run = ["bun", CLI];
  process.env.STET_TEST = "1";
  tmp = mkdtempSync(join(tmpdir(), "stet-listen-"));
  starts = join(tmp, "starts.log");
});
afterEach(async () => {
  proc?.kill();
  await proc?.exited;
  proc = undefined;
  rmSync(tmp, { recursive: true, force: true });
});
/** An upstream that answers initialize and ends only on SIGTERM (as a server that forgets its stdin). */
const UPSTREAM = `
const fs = require("node:fs");
const mark = (m) => fs.appendFileSync(process.env.STARTS, m + "\\n");
mark("start");
setTimeout(() => process.exit(0), 20_000); // never an orphan for long
process.on("SIGTERM", () => { mark("stop"); process.exit(0); });
let b = "";
process.stdin.on("data", (d) => {
  b += d;
  for (let i; (i = b.indexOf("\\n")) >= 0; b = b.slice(i + 1)) {
    const m = JSON.parse(b.slice(0, i));
    if (m.method === "initialize") process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: { protocolVersion: "2025-06-18", capabilities: {}, serverInfo: { name: "u", version: "1" } } }) + "\\n");
    if (m.method === "tools/call") {
      mark("call " + m.params.arguments.n);
      if (!m.params.arguments.hang) process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: { content: [{ type: "text", text: "done" }] } }) + "\\n");
    }
  }
});
`;
async function open(...args: string[]): Promise<string> {
  const root = join(tmp, "gw");
  mkdirSync(root, { recursive: true });
  writeReceipt(root, { kind: "read", agent: AGENT, tool: "get", facts: [] });
  writeFileSync(join(tmp, "m.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer"], signed_by: "person:jane@acme.com", ...more }));
  writeFileSync(join(tmp, "cert.json"), JSON.stringify(selfDeclare(root, buildRequest(root, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "m.json") }))));
  writeFileSync(join(tmp, "up.js"), UPSTREAM);
  const port = 20000 + Math.floor(Math.random() * 20000);
  url = `http://127.0.0.1:${port}/mcp`;
  const err = join(tmp, `err-${port}.txt`);
  proc = Bun.spawn([...run, "gateway", "--root", root, "--listen", `http://127.0.0.1:${port}`, "--upstream-cmd", `bun ${join(tmp, "up.js")}`, "--mandate", join(tmp, "m.json"), "--cert", join(tmp, "cert.json"), "--allow-self-declared", ...args], { env: { ...process.env, STARTS: starts }, stdout: "ignore", stderr: Bun.file(err) });
  const said = () => (existsSync(err) ? readFileSync(err, "utf8") : "");
  for (let i = 0; i < 200 && !said().includes("listening on") && proc.exitCode === null; i++) await Bun.sleep(50);
  return said();
}
const marks = () => (existsSync(starts) ? readFileSync(starts, "utf8").split("\n").filter(Boolean) : []);
const post = async (body: unknown, headers: Record<string, string> = H) => {
  const r = await fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
  await r.text();
  return r;
};

test("F125: an initialize that the transport would refuse starts no upstream", async () => {
  await open();
  const bad: [unknown, Record<string, string>, number][] = [
    [INIT, { "content-type": "application/json" }, 406],
    [INIT, { ...H, accept: "application/json" }, 406],
    [INIT, { ...H, "content-type": "text/plain" }, 415],
    [{ method: "initialize" }, H, 400],
    [{ ...INIT, params: {} }, H, 400],
    [{ ...INIT, id: undefined }, H, 400],
    [{ ...INIT, jsonrpc: "1.0" }, H, 400],
  ];
  for (const [b, h, status] of bad) expect([JSON.stringify([b, h]), (await post(b, h)).status]).toEqual([JSON.stringify([b, h]), status]);
  await Bun.sleep(300);
  expect(marks()).toEqual([]);
  expect((await post(INIT, { ...H, "content-type": "application/json; charset=utf-8" })).status).toBe(200);
}, 30_000);

test("F125: --max-sessions counts an upstream until its process has ended", async () => {
  await open("--max-sessions", "2");
  const got: number[] = [];
  for (let i = 0; i < 12; i++) {
    const r = await post(INIT);
    got.push(r.status);
    const sid = r.headers.get("mcp-session-id");
    if (sid) expect((await fetch(url, { method: "DELETE", headers: { ...H, "mcp-session-id": sid } })).status).toBe(200);
  }
  expect(got.filter((s) => s === 200).length).toBe(2);
  expect(got.filter((s) => s === 503).length).toBe(10);
  let alive = 0;
  for (const m of marks()) expect((alive += m === "start" ? 1 : -1)).toBeLessThanOrEqual(2);
  // The places come back: a client that tries again gets in.
  let r = await post(INIT);
  for (let i = 0; i < 80 && r.status === 503; i++) {
    await Bun.sleep(100);
    r = await post(INIT);
  }
  expect(r.status).toBe(200);
}, 40_000);

test("F124: with --listen-token every request needs the token, and nothing starts without it", async () => {
  const file = join(tmp, "token");
  writeFileSync(file, TOKEN + "\n", { mode: 0o600 });
  const said = await open("--listen-token", file);
  expect(said).not.toContain("warning: any program");
  expect(said).not.toContain(TOKEN);
  const wrong = [undefined, "", TOKEN, "Bearer", "Bearer ", `Bearer ${TOKEN}x`, `Bearer ${TOKEN.slice(0, -1)}`, `Basic ${TOKEN}`, `Bearer ${TOKEN.toUpperCase()}`];
  for (const a of wrong) {
    const r = await post(INIT, { ...H, ...(a === undefined ? {} : { authorization: a }) });
    expect([a, r.status, r.headers.get("www-authenticate")]).toEqual([a, 401, "Bearer"]);
  }
  await Bun.sleep(200);
  expect(marks()).toEqual([]);
  const ok = { ...H, authorization: `Bearer ${TOKEN}` };
  const r = await post(INIT, ok);
  expect(r.status).toBe(200);
  // Also a request in an open session: its id alone is not enough.
  const sid = { "mcp-session-id": r.headers.get("mcp-session-id")! };
  const ping = { jsonrpc: "2.0", id: 2, method: "ping" };
  expect((await post(ping, { ...H, ...sid })).status).toBe(401);
  expect((await fetch(url, { method: "DELETE", headers: { ...H, ...sid } })).status).toBe(401);
  expect((await fetch(url, { method: "DELETE", headers: { ...ok, authorization: `bearer  ${TOKEN}`, ...sid } })).status).toBe(200);
}, 30_000);

test("F124: without a token the start warns; a token file that cannot protect anything is refused", async () => {
  expect(await open()).toContain("warning: any program on this machine can open a session");
  proc!.kill();
  const file = join(tmp, "token");
  for (const [text, why] of [["", "at least 32"], ["short", "at least 32"], ["a b".repeat(20), "printable"], [`${TOKEN}\n${TOKEN}`, "printable"]] as const) {
    writeFileSync(file, text);
    const said = await open("--listen-token", file);
    expect(said).toContain(why);
    expect(await proc!.exited).toBe(2);
  }
  expect(await open("--listen-token", join(tmp, "none"))).toContain("--listen-token");
  expect(await proc!.exited).toBe(2);
  // stdio has no listener.
  const r = Bun.spawnSync(["bun", CLI, "gateway", "--listen-token", file, "--upstream-cmd", "x", "--mandate", "m", "--cert", "c"], { env: process.env });
  expect([r.exitCode, r.stderr.toString()]).toEqual([2, expect.stringContaining("--listen http")]);
}, 60_000);

// The npm package runs on Node. Bun 1.3.10 (running from the source) never tells a server that the client went away.
const node = Bun.which("node");
if (!node) console.warn("SKIPPED: `node` is not on this machine, so the check of a client that disconnects (G4-005) did not run.");
test.skipIf(!node)("G4-005: a client that starts a call no tool answers and disconnects holds the queue only for the grace time", async () => {
  more = { actions: ["answer", "refund"], limits: [{ action: "refund", max_per_day: "200", currency: "USD" }], tool_map: { rf: { action: "refund", amount_arg: "a", currency_arg: "c" } } };
  expect((await Bun.build({ entrypoints: [CLI], target: "node", outdir: tmp, naming: "cli.mjs" })).success).toBe(true);
  run = [node!, join(tmp, "cli.mjs")];
  await open("--cancel-grace", "1");
  const session = async () => ({ ...H, "mcp-protocol-version": "2025-06-18", "mcp-session-id": (await post(INIT)).headers.get("mcp-session-id")! });
  const call = async (h: Record<string, string>, n: number, a: string, hang = false, signal?: AbortSignal) => {
    const r = await fetch(url, { method: "POST", headers: h, signal, body: JSON.stringify({ jsonrpc: "2.0", id: n, method: "tools/call", params: { name: "rf", arguments: { a, c: "USD", n, ...(hang ? { hang } : {}) } } }) });
    return r.text();
  };
  const [a, b] = [await session(), await session()];
  expect(await call(a, 1, "1")).toContain("done"); // a normal call whose stream ends is not a client that is gone
  const gone = new AbortController();
  const lost = [call(a, 2, "150", true, gone.signal), call(a, 3, "1", true, gone.signal), call(a, 4, "1", true, gone.signal)].map((p) => p.catch(() => "aborted"));
  for (let i = 0; i < 100 && !marks().includes("call 2"); i++) await Bun.sleep(20);
  await Bun.sleep(100);
  gone.abort();
  await Promise.all(lost);
  const t = Date.now();
  const got = await call(b, 5, "49");
  expect(Date.now() - t).toBeLessThan(5000);
  expect(got).toContain("done");
  expect(await call(b, 6, "1")).toContain("over the daily limit"); // 1 + 150 (unknown counts) + 49
  expect(marks().filter((m) => m.startsWith("call"))).toEqual(["call 1", "call 2", "call 5"]); // 3 and 4 never went out
  expect(readReceipts(join(tmp, "gw")).filter(({ receipt: r }) => r.kind === "act").map(({ receipt: r }) => [r.amount, r.outcome])).toEqual([["1", "ok"], ["150", "unknown"], ["1", "error"], ["1", "error"], ["49", "ok"], ["1", "blocked"]]);
  expect(await call(a, 7, "0")).toContain("done"); // the session itself goes on
}, 30_000);

test("G4-009: a token file that other users can read or change gives a warning, one for the owner only does not", async () => {
  const f = join(tmp, "tok");
  writeFileSync(f, TOKEN);
  chmodSync(f, 0o644);
  expect(await open("--listen-token", f)).toContain("chmod 600");
  proc!.kill();
  chmodSync(f, 0o600);
  expect(await open("--listen-token", f)).not.toContain("chmod 600");
});

for (const rt of ["bun", "node"]) test.skipIf(!Bun.which(rt))(`G4-015: ${rt}: a body over 4 MB gets 413 'too large' and a later call never waits on that connection`, async () => {
  if (rt === "node") {
    expect((await Bun.build({ entrypoints: [CLI], target: "node", outdir: tmp, naming: "cli.mjs" })).success).toBe(true);
    run = ["node", join(tmp, "cli.mjs")];
  }
  await open();
  const sid = (await post(INIT)).headers.get("mcp-session-id")!;
  const port = Number(new URL(url).port);
  const raw = (size: number, session: string) =>
    new Promise<string>((ok, no) => {
      let got = "";
      const s = connect(port, "127.0.0.1", () => {
        s.write(`POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\ncontent-type: application/json\r\naccept: application/json, text/event-stream\r\n${session}content-length: ${size}\r\n\r\n`);
        s.write("x".repeat(size));
      });
      let next = false;
      s.on("data", (d) => {
        got += d;
        // Bun keeps the connection open after "connection: close": then the next call on it must have its answer.
        if (!next && got.includes("too large")) next = s.write(`DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nmcp-session-id: none\r\n\r\n`) || true;
        if (got.includes("HTTP/1.1 404")) s.destroy();
      });
      s.on("close", () => ok(got));
      s.on("error", (e) => (got.includes("too large") ? ok(got) : no(e))); // Node ended it
      setTimeout(() => (s.destroy(), no(new Error(`no answer after: ${got.slice(0, 300)}`))), 8000).unref();
    });
  for (const session of ["", `mcp-session-id: ${sid}\r\n`]) {
    const got = await raw(5 * 1024 * 1024, session);
    expect(got).toStartWith("HTTP/1.1 413");
    expect(got.toLowerCase()).toContain("connection: close");
    expect(got).toContain("too large");
  }
  // A client library with kept connections: the next call has its answer.
  expect((await post({ ...INIT, x: "x".repeat(5 * 1024 * 1024) })).status).toBe(413);
  expect((await post({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "answer", arguments: { n: 1 } } }, { ...H, "mcp-session-id": sid })).status).toBe(200);
}, 40_000);
