// F4, F11, F114: who named a source decides what is read. An agent over MCP and the text of a fact get no answer about a
// file outside the folder or an address that is not public. Only 127.0.0.1 is connected to.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { attest } from "../src/attest";
import type { Net } from "../src/net";
import { readFact, scan } from "../src/scan";
import { agentFingerprint, checkSources, sourceFingerprint } from "../src/sources";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
let tmp: string;
let root: string;
let asked: string[];
let server: ReturnType<typeof Bun.serve>;
let base: string;
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-scope-")));
  root = join(tmp, "facts");
  mkdirSync(root);
  Bun.spawnSync(["bun", CLI, "init", "--root", root], { env: { ...process.env, STET_STATE_DIR: join(tmp, "state") } as Record<string, string> });
  process.env.STET_STATE_DIR = join(tmp, "state");
  asked = [];
  server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch: (r) => {
      const p = new URL(r.url).pathname;
      asked.push(p);
      if (p === "/to") return Response.redirect("/page", 302);
      if (p === "/inside") return Response.redirect("http://intranet.example/page", 302);
      if (p === "/loop") return Response.redirect("/loop", 302);
      if (p === "/big") return new Response("x".repeat(6 << 20));
      if (p === "/503") return new Response("", { status: 503 });
      return new Response("<p>Price USD 49</p>", { headers: { "content-type": "text/html" } });
    },
  });
  base = `http://127.0.0.1:${server.port}`;
});
afterEach(() => {
  server.stop(true);
  rmSync(tmp, { recursive: true, force: true });
});
const put = (p: string, t: string) => (mkdirSync(join(p, ".."), { recursive: true }), writeFileSync(p, t), p);
const fact = (name: string, source: string, extra: object = {}) => {
  const p = put(join(root, name), `# ${name}\n\nPrice USD 49.\n`);
  attest(root, p, { by: "agent:t", result: "confirmed", evidence: "looked at it", source, ...extra });
  return p;
};
const quoted = { source_sha256: "0".repeat(64), source_quote: "USD 49" };
// Not spawnSync: the server of these tests runs in this process.
const run = async (...args: string[]) => {
  const p = Bun.spawn(["bun", CLI, ...args, "--root", root, "--json"], { env: { ...process.env } as Record<string, string>, stderr: "ignore" });
  return { out: JSON.parse((await new Response(p.stdout).text()) || "{}"), code: await p.exited };
};
async function mcp<T>(fn: (call: (name: string, args: object) => Promise<{ error: boolean; text: string }>) => Promise<T>): Promise<T> {
  const client = new Client({ name: "t", version: "1" });
  await client.connect(new StdioClientTransport({ command: "bun", args: [CLI, "mcp", "--root", root], env: { ...process.env } as Record<string, string>, stderr: "ignore" }));
  try {
    return await fn(async (name, args) => {
      const r = (await client.callTool({ name, arguments: args as Record<string, unknown> })) as { isError?: boolean; content: { text: string }[] };
      return { error: r.isError === true, text: r.content[0]!.text };
    });
  } finally {
    await client.close();
  }
}

test("attest: a source that is a path to no file gives a warning; a URL, free text and a file that is there do not", async () => {
  const p = put(join(root, "w.md"), "# w\n\nPrice USD 49.\n");
  put(join(root, "there.md"), "x\n");
  const attested = async (source?: string) => {
    const r = Bun.spawn(["bun", CLI, "attest", p, "--by", "agent:t", "--result", "confirmed", "--evidence", "looked", ...(source === undefined ? [] : ["--source", source]), "--root", root, "--json"], { env: { ...process.env } as Record<string, string>, stderr: "pipe" });
    const [out, err] = await Promise.all([new Response(r.stdout).text(), new Response(r.stderr).text()]);
    return { warnings: JSON.parse(out).warnings as string[] | undefined, err, code: await r.exited };
  };
  for (const s of ["pricing.txt", "./notes", "../x", "~/nothing-here", "/nothing/here", "docs/prices.PDF", "file:///nothing/here", root]) {
    const r = await attested(s);
    expect([s, r.code, r.warnings?.length]).toEqual([s, 0, 1]);
    expect(r.warnings![0]).toContain(s.startsWith("file:") ? "Stet does not read a file: address" : "there is no file");
    expect(r.err).toBe(`stet: warning: ${r.warnings![0]}\n`);
  }
  expect((await attested()).warnings).toHaveLength(1); // the source on file is still the one that is not there
  for (const s of [`${base}/page`, "the price list of 2026", "Anna said so", "and/or", "acme.com/terms.html", "ISO 27001:2022", "see contract.pdf", "there.md", "./there.md", join(root, "there.md")]) {
    const r = await attested(s);
    expect([s, r.code, r.warnings, r.err]).toEqual([s, 0, undefined, ""]);
  }
}, 60_000);

test("MCP attest: a right and a wrong guess about a file or an address that is not public give the same answer", async () => {
  fact("price.md", "https://x.test/p");
  const secret = put(join(tmp, "outside.txt"), "-----begin private key----- mK7");
  symlinkSync(secret, join(root, "link.txt"));
  symlinkSync(secret, join(root, "link.md"));
  symlinkSync(join(tmp, "nothing"), join(root, "dangling.md"));
  put(join(root, "prices.csv"), "USD 49");
  const closed = `http://127.0.0.1:9/`;
  const sources = [secret, join(tmp, "nothing"), "../outside.txt", "~/.ssh/id_ed25519", ".stet/keys/private.pem", ".stet/config.yml", ".stet/none", "link.txt", "link.md", "dangling.md", "prices.csv", "none.csv", root, "/", `${base}/page`, `${base}/503`, `${base}/to`, closed, "http://localhost/", "https://[::1]/", "HTTP://127.0.0.1/", "call with Anna", "\0"];
  await mcp(async (call) => {
    const texts = new Set<string>();
    for (const source of sources) {
      for (const quote of ["mK7", "USD 49", "no such text"]) {
        const r = await call("stet_attest", { file: "price.md", result: "confirmed", evidence: "looked at it", source, quote });
        expect([source, r.error]).toEqual([source, true]);
        texts.add(r.text.split(" Ask a person")[0]!);
      }
      // Without a quote the attest goes on, with no word on what was there.
      const r = await call("stet_attest", { file: "price.md", result: "confirmed", evidence: "looked at it", source });
      expect([source, r.error]).toEqual([source, false]);
      const j = JSON.parse(r.text);
      expect([source, j.certificate.source_sha256, j.certificate.source_quote]).toEqual([source, undefined, undefined]);
      texts.add(j.note);
    }
    expect([...texts]).toEqual([expect.stringMatching(/The quote was not checked\.$/), expect.stringMatching(/No fingerprint of the source was stored$/)]);
    expect(asked).toEqual([]);
    // What stet_get shows is a source as before.
    put(join(root, "terms.md"), "Refund within 30 days.");
    const ok = await call("stet_attest", { file: "price.md", result: "confirmed", evidence: "looked at it", source: "terms.md", quote: "within 30 days" });
    expect(JSON.parse(ok.text).certificate.source_quote).toBe("within 30 days");
    expect((await call("stet_attest", { file: "price.md", result: "confirmed", evidence: "looked at it", source: "terms.md", quote: "60 days" })).text).toContain("the quote is not in the source");
  });
}, 60_000);

test("MCP attest: the fingerprint of the same source stays when it cannot be read from here, so a change is still seen", async () => {
  const src = put(join(tmp, "list.txt"), "Pro USD 49");
  const p = fact("price.md", src, await sourceFingerprint(root, src, "USD 49"));
  await mcp(async (call) => {
    const r = JSON.parse((await call("stet_attest", { file: "price.md", result: "confirmed", evidence: "looked at it" })).text);
    expect(r.certificate).toMatchObject({ source: src, source_quote: "USD 49" });
    expect(r.note).toContain("The fingerprint from the last check stays");
  });
  writeFileSync(src, "Pro USD 59");
  expect((await checkSources(root, scan(root), { local: true }))[0]!.status).toBe("quote_missing");
  expect(await agentFingerprint(root, "price.md", `${src}x`, undefined, readFact(root, p).cert)).toEqual({ note: expect.stringContaining("No fingerprint") });
}, 30_000);

test("stet sources: what a fact names is read inside the folder or at a public address, the rest is not_read and says how", async () => {
  const hash = (t: string) => createHash("sha256").update(t).digest("hex");
  put(join(root, "docs/list.txt"), "USD 49");
  put(join(root, ".private/list.txt"), "USD 49");
  const secret = put(join(tmp, "secret.txt"), "USD 49");
  symlinkSync(secret, join(root, "out.txt"));
  symlinkSync(join(tmp, "none"), join(root, "gone.txt"));
  symlinkSync(join(root, "docs"), join(root, "linked"));
  const names: Record<string, [string, string]> = {
    "a1.md": ["docs/list.txt", "unchanged"],
    "a2.md": [join(root, "docs/list.txt"), "unchanged"],
    "a3.md": ["linked/list.txt", "unchanged"],
    "a4.md": ["docs/none.txt", "not_checkable"],
    "b1.md": [secret, "not_read"],
    "b2.md": [join(tmp, "none.txt"), "not_read"],
    "b3.md": ["../secret.txt", "not_read"],
    "b4.md": [".private/list.txt", "not_read"],
    "b5.md": [".stet/keys/private.pem", "not_read"],
    "b6.md": ["out.txt", "not_read"],
    "b7.md": ["gone.txt", "not_read"],
    "b8.md": ["~/.ssh/id_ed25519", "not_read"],
    "c1.md": [`${base}/page`, "not_read"],
    "c2.md": ["http://127.0.0.1:9/", "not_read"],
    "c3.md": ["https://localhost/", "not_read"],
  };
  for (const [n, [s]] of Object.entries(names)) fact(n, s, { source_quote: "USD 49", source_sha256: hash("USD 49") });
  fact("d1.md", secret);
  fact("d2.md", join(tmp, "none.txt"));
  const r = await run("sources");
  expect(r.code).toBe(0);
  const got = Object.fromEntries(r.out.results.map((x: { file: string; status: string }) => [x.file, x.status]));
  expect(got).toEqual({ ...Object.fromEntries(Object.entries(names).map(([n, [, s]]) => [n, s])), "d1.md": "no_fingerprint", "d2.md": "no_fingerprint" });
  expect(r.out.results.find((x: { file: string }) => x.file === "b1.md").detail).toBe("outside the folder, or not a public address that is known here: add --local-sources");
  expect(asked).toEqual([]);
  expect((await run("renew", "--sources")).out.sources_not_read).toHaveLength(11);
  // A person who trusts the folder reads them as before.
  const all = Object.fromEntries((await run("sources", "--local-sources")).out.results.map((x: { file: string; status: string }) => [x.file, x.status]));
  expect(all).toMatchObject({ "b1.md": "unchanged", "b2.md": "not_checkable", "b3.md": "unchanged", "b4.md": "unchanged", "c1.md": "unchanged", "c2.md": "unreachable" });
  expect(asked).toEqual(["/page"]);
  expect((await run("renew", "--sources", "--local-sources")).out.sources_not_read).toBeUndefined();
}, 30_000);

test("stet sources: a public page is read, also over a redirect; one that leads to a private address is not", async () => {
  const dialled: string[] = [];
  const net: Net = {
    lookup: async (h) => (h === "none.example" ? [] : [{ address: h === "public.example" ? "93.184.216.34" : "10.0.0.5" }]),
    interfaces: () => [],
    dial: (address) => (dialled.push(address), { host: "127.0.0.1", port: server.port! }),
  };
  const fp = { source_quote: "USD 49" };
  fact("a.md", "http://public.example/page", fp);
  fact("b.md", "http://public.example/to", fp);
  fact("c.md", "http://public.example/503", fp);
  fact("d.md", "http://intranet.example/page", fp);
  fact("e.md", "http://public.example/inside", fp);
  fact("f.md", "http://none.example/", fp);
  const r = await checkSources(root, scan(root), { net, concurrency: 1 });
  expect(r.map((x) => [x.file, x.status, x.detail])).toEqual([["a.md", "unchanged", undefined], ["b.md", "unchanged", undefined], ["c.md", "unreachable", "HTTP 503"], ["d.md", "not_read", expect.any(String)], ["e.md", "not_read", expect.any(String)], ["f.md", "not_read", expect.any(String)]]);
  expect(new Set(r.slice(3).map((x) => x.detail)).size).toBe(1); // G5-005: a private and an unknown name look the same
  expect(new Set(dialled)).toEqual(new Set(["93.184.216.34"]));
});

test("CLI attest: a person's source is read anywhere, a page and a file have a limit", async () => {
  fact("price.md", "https://x.test/p");
  const file = put(join(tmp, "contract.txt"), "USD 49");
  for (const source of [file, `${base}/page`, `${base}/to`]) expect([source, (await run("attest", "price.md", "--by", "agent:t", "--result", "confirmed", "--evidence", "looked at it", "--source", source, "--quote", "USD 49")).code]).toEqual([source, 0]);
  await expect(sourceFingerprint(root, `${base}/loop`, "x")).rejects.toThrow(/cannot read the source/);
  await expect(sourceFingerprint(root, `${base}/big`, "x")).rejects.toThrow(/larger than 5 MB/);
  await expect(sourceFingerprint(root, `${base}/503`, "x")).rejects.toThrow(/HTTP 503/);
  truncateSync(file, (50 << 20) + 1);
  await expect(sourceFingerprint(root, file, "x")).rejects.toThrow(/larger than 50 MB/);
  expect(readFileSync(join(root, "price.md"), "utf8")).toContain("source_sha256");
}, 30_000);

test("G5-002: attest names a source that it could not read, and keeps the fingerprint of the same source", async () => {
  const page = `${base}/page`;
  const attested = async (source: string) => (await run("attest", "price.md", "--by", "agent:t", "--result", "confirmed", "--evidence", "looked at it", "--source", source)).out as { note?: string; certificate: { source_sha256?: string } };
  fact("price.md", page);
  const file = put(join(root, "list.txt"), "USD 49");
  const first = await attested(file);
  expect([first.note, first.certificate.source_sha256]).toEqual([undefined, createHash("sha256").update("USD 49").digest("hex")]);
  truncateSync(file, (50 << 20) + 1);
  const again = await attested(file);
  expect([again.note, again.certificate.source_sha256]).toEqual([expect.stringMatching(/not read \(larger than 50 MB\)\. The fingerprint from the last check stays/), first.certificate.source_sha256]);
  expect((await checkSources(root, scan(root)))[0]).toMatchObject({ status: "unreachable", detail: "larger than 50 MB" });
  // Another source: its fingerprint is not the old one's, and stet sources says why there is none.
  const big = put(join(root, "big.txt"), "");
  truncateSync(big, (50 << 20) + 1);
  const other = await attested(big);
  expect([other.note, other.certificate.source_sha256]).toEqual([expect.stringMatching(/No fingerprint of the source was stored, so stet sources cannot see a change/), undefined]);
  expect((await checkSources(root, scan(root)))[0]).toMatchObject({ status: "no_fingerprint", detail: "the source cannot be read: larger than 50 MB" });
}, 30_000);

test("G5-007: stet_agent_verify gives one answer for a key, another file and a missing name", async () => {
  put(join(root, "secret.pem"), "-----BEGIN PRIVATE KEY-----");
  put(join(root, ".private/cert.json"), "{}");
  put(join(root, "cert.json"), "{}");
  await mcp(async (call) => {
    const names = [".stet/keys/private.pem", ".stet/keys/none.pem", "./secret.pem", "./none.pem", ".stet/config.yml", ".private/cert.json", ".private/none.json", "docs/none.json"];
    const said = new Set<string>();
    for (const n of names) for (const args of [{ target: n, offline: true }, { target: "./cert.json", offline: true, receipts_file: n }]) {
      const r = await call("stet_agent_verify", args);
      expect([n, r.error]).toEqual([n, true]);
      said.add(r.text.replace(n, "<name>"));
    }
    expect([...said]).toEqual([expect.stringMatching(/^<name>: no such document here\./)]);
    expect((await call("stet_agent_verify", { target: "./cert.json", offline: true })).text).toContain("bad_format");
    // The path that Stet itself gives the issuer document (G5-012), also in a copy of the registry.
    for (const n of [".well-known/stet-issuer.json", "registry/.well-known/stet-issuer.json"]) {
      put(join(root, n), "{}");
      const r = await call("stet_agent_verify", { target: "./cert.json", offline: true, issuer_file: n });
      expect([n, r.error, r.text]).toEqual([n, false, expect.not.stringContaining("no such document")]);
    }
  });
}, 30_000);
