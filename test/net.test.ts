// src/net.ts: what an agent, a fact or a document names is read only from a public address, and the connection goes to
// the address that was checked. Only 127.0.0.1 and ::1 are connected to; for a refused address the connect step throws.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cannotRead, NotRead, ownAddress, privateAddress, readUrl, type Net, type OwnAddress } from "../src/net";

const HERE = import.meta.dir;
let tmp: string;
let server: ReturnType<typeof Bun.spawn> | undefined;
let ports: { v4: number; v6: number; http: number; stat: number };
const tools = !!Bun.which("node") && !!Bun.which("openssl");

beforeAll(async () => {
  tmp = mkdtempSync(join(tmpdir(), "stet-net-"));
  if (!tools) return;
  const [c, k] = [join(tmp, "c.pem"), join(tmp, "k.pem")];
  const made = Bun.spawnSync(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", k, "-out", c, "-days", "2", "-subj", "/CN=test", "-addext", "subjectAltName=DNS:pinned.example,DNS:two.example,DNS:six.example,DNS:both.example,DNS:mixed.example,DNS:rebind.example,IP:93.184.216.34", "-addext", "basicConstraints=critical,CA:TRUE", "-pkeyopt", "ec_param_enc:named_curve"]);
  if (made.exitCode) throw new Error(made.stderr.toString());
  const p = Bun.spawn(["node", join(HERE, "helpers", "net-server.mjs"), c, k], { stdout: "pipe" });
  server = p;
  const { value } = await p.stdout.getReader().read();
  ports = JSON.parse(new TextDecoder().decode(value));
});
afterAll(() => {
  server?.kill();
  rmSync(tmp, { recursive: true, force: true });
});

const PRIVATE = [
  "0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "127.9.9.9", "169.254.169.254", "172.16.0.1", "172.31.255.255", "192.0.0.1", "192.0.2.1", "192.88.99.1", "192.168.1.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
  "::", "::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "0:0:0:0:0:ffff:a9fe:a9fe", "::ffff:0:7f00:1", "::7f00:1", "64:ff9b::7f00:1", "64:ff9b:1::1", "100::1", "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:20::1", "2001:db8::1", "2002:7f00:1::", "2002:c0a8:101::1", "2a01:4f8::5efe:7f00:1", "2a01:4f8::200:5efe:a00:1", "3fff::1", "4000::1", "5f00::1", "fc00::1", "fd12::1", "fe80::1", "fe80::1%en0", "fec0::1", "ff02::1", "x", "", "1.2.3",
];
const PUBLIC = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "172.32.0.1", "192.88.98.1", "::ffff:8.8.8.8", "2002:808:808::1", "2606:4700::1111", "2a00:1450:4001:80b::200e", "2001:4860:4860::8888"];

test("F105: addresses that are not public, in every form", () => {
  for (const a of PRIVATE) expect([a, privateAddress(a)]).toEqual([a, true]);
  for (const a of PUBLIC) expect([a, privateAddress(a)]).toEqual([a, false]);
});

test("a refused address is never connected to, as a literal, behind a name or among public ones", async () => {
  let dialled = 0;
  const net = (...addresses: string[]): Net => ({
    lookup: async () => addresses.map((address) => ({ address })),
    dial: () => {
      dialled++;
      throw new Error("the connect step must not run");
    },
  });
  const kind = (url: string, n: Net) => readUrl(url, { publicOnly: true, plainHttp: true, max: 10, net: n }).then(() => "read", (e) => (e instanceof NotRead ? e.kind : String(e)));
  for (const a of PRIVATE.filter((x) => /^[\d.]{7,}$|:/.test(x))) {
    expect([a, await kind("https://name.example/", net(a))]).toEqual([a, "refused"]);
    expect([a, await kind("https://name.example/", net("8.8.8.8", a))]).toEqual([a, "refused"]);
    if (a.includes("%")) continue;
    for (const scheme of ["https", "http"]) for (const port of ["", ":8443"]) expect([a, await kind(`${scheme}://${a.includes(":") ? `[${a}]` : a}${port}/`, net())]).toEqual([a, "refused"]);
  }
  for (const h of ["localhost", "localhost.", "LOCALHOST", "printer", "printer.local", "metadata.google.internal", "x.corp", "x.corp.", "2130706433", "0x7f.1", "0177.0.0.1", "127.1", "127.0.0.1.", "127.0.0.1..", "localhost...", "..", "①②⑦.0.0.1"]) expect([h, await kind(`https://${h}/`, net("8.8.8.8"))]).toEqual([h, "refused"]);
  for (const u of ["file:///etc/passwd", "ftp://a.example/", "data:text/plain,x", "https://user:pw@a.example/", "https://user@a.example/"]) expect([u, await kind(u, net("8.8.8.8"))]).toEqual([u, "refused"]);
  expect(dialled).toBe(0);
});

// Never the real interfaces of the machine that runs the tests.
const IF: OwnAddress[] = [
  { address: "127.0.0.1", netmask: "255.0.0.0" },
  { address: "fe80::1", netmask: "ffff:ffff:ffff:ffff::" },
  { address: "2a01:4f8:c17:7060::1", netmask: "ffff:ffff:ffff:ffff::" }, // a server
  { address: "2a02:810d:1:20::5", netmask: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" }, // DHCPv6 gives a /128
  { address: "2a03:1111:2222::9", netmask: "ffff:ffff:ffff::" },
  { address: "2a04::1", netmask: "::" }, // no use as a mask: never the whole internet
  { address: "93.184.216.34", netmask: "255.255.255.0" }, // an office with public addresses
  { address: "188.34.163.96", netmask: "255.255.255.255" }, // a server
  { address: "80.1.2.3", netmask: "255.0.0.0" }, // a tunnel with the mask of an old class
];

test("G5-001: an address of this machine or of its network is not public, in every form and also beside a public one", async () => {
  const own = ["2a01:4f8:c17:7060::1", "2a01:4f8:c17:7060:abcd::", "2a02:810d:1:20::5", "2a02:810d:1:20:1:2:3:4", "2a03:1111:2222:ff::1", "2a04::7", "93.184.216.34", "93.184.216.200", "::ffff:93.184.216.34", "2002:5db8:d822::1", "188.34.163.96", "80.1.2.3"];
  const other = ["2a01:4f8:c17:7061::1", "2a02:810d:1:21::5", "2a03:1111:2223::1", "2a05::1", "93.184.217.1", "188.34.163.97", "::ffff:188.34.163.97", "80.1.2.4", "8.8.8.8"];
  for (const a of own) expect([a, privateAddress(a), ownAddress(a, IF)]).toEqual([a, false, true]);
  for (const a of other) expect([a, ownAddress(a, IF)]).toEqual([a, false]);
  let now = IF;
  let dialled = 0;
  const net = (...addresses: string[]): Net => ({
    lookup: async () => addresses.map((address) => ({ address })),
    interfaces: () => now,
    dial: () => {
      dialled++;
      throw Object.assign(new Error("not here"), { code: "ECONNREFUSED" });
    },
  });
  const ask = (url: string, n: Net) => readUrl(url, { publicOnly: true, plainHttp: true, max: 10, net: n }).then(() => ["read"], (e) => [(e as NotRead).kind, (e as NotRead).message, (e as NotRead).detail]);
  for (const a of own) {
    for (const n of [net(a), net("8.8.8.8", a)]) expect([a, await ask("https://my-own-site.example/", n)]).toEqual([a, ["refused", cannotRead(), expect.stringContaining("which is an address of this machine or of its network")]]);
    expect([a, await ask(`http://${a.includes(":") ? `[${a}]` : a}/`, net())]).toEqual([a, ["refused", cannotRead(), expect.stringContaining("is an address of this machine or of its network")]]);
  }
  expect(dialled).toBe(0);
  // An interface with a 6to4 address of its own (G5-010).
  const six = [{ address: "2002:808:808:1::1", netmask: "ffff:ffff:ffff:ffff::" }];
  expect(["2002:808:808:1::1", "2002:808:808:1::9", "2002:808:808:2::1", "2606:4700::1111"].map((a) => ownAddress(a, six))).toEqual([true, true, false, false]);
  // Interfaces that cannot be read: nothing counts as public (G5-011).
  const blind: Net = { ...net("8.8.8.8"), interfaces: () => { throw new Error("uv_interface_addresses"); } };
  for (const u of ["https://x.example/", "https://8.8.8.8/"]) expect(await ask(u, blind)).toEqual(["refused", cannotRead(), expect.stringContaining("interfaces of this machine cannot be read")]);
  expect(dialled).toBe(0);
  // The interfaces are read again each time: another Wi-Fi, a VPN.
  const n = net("8.8.8.8");
  expect((await ask("https://x.example/", n))[0]).toBe("unreachable");
  now = [...IF, { address: "8.8.8.7", netmask: "255.255.255.0" }];
  expect((await ask("https://x.example/", n))[0]).toBe("refused");
  expect(dialled).toBe(1);
});

/** The same results from Bun and from Node 20. */
const runs = async (runtime: "bun" | "node") => {
  const src = join(HERE, "helpers", "net-client.ts");
  const js = join(tmp, "net-client.mjs");
  if (runtime === "node") {
    const b = Bun.spawnSync(["bun", "build", src, "--target", "node", "--outfile", js]);
    if (b.exitCode) throw new Error(b.stderr.toString());
  }
  const p = Bun.spawn([runtime, runtime === "node" ? js : src, JSON.stringify(ports), join(tmp, "c.pem")], { stdout: "pipe", stderr: "pipe" });
  const text = await new Response(p.stdout).text();
  if (await p.exited) throw new Error(await new Response(p.stderr).text());
  return JSON.parse(text) as Record<string, { result: string; said?: string; dialled: string[]; looked: number; sni: string[]; hosts: string[]; bodies: string[]; ms: number }>;
};
const A = "93.184.216.34:443";

for (const runtime of ["bun", "node"] as const)
  test.skipIf(!tools)(`connections on ${runtime}: the checked address, with the right name for TLS, SNI and Host`, async () => {
    const r = await runs(runtime);
    const is = (name: string, want: Record<string, unknown>) => expect({ name, ...r[name] }).toMatchObject({ name, ...want });
    is("name", { result: "https://pinned.example/a?b=c hello", dialled: [A], looked: 1, sni: ["pinned.example"], hosts: ["pinned.example"] });
    // The same address and port with another name, before and after a good one: no connection is used again.
    is("wrong name, same address", { result: expect.stringMatching(/^unreachable: .*ERR_TLS_CERT_ALTNAME_INVALID/), sni: ["evil.example"], hosts: [] });
    is("name again", { result: "https://pinned.example/ hello", sni: ["pinned.example"] });
    is("second name, same address", { result: "https://two.example/ hello", sni: ["two.example"], hosts: ["two.example"] });
    is("trailing dot", { result: "https://pinned.example/ hello", sni: ["pinned.example"], hosts: ["pinned.example"] });
    if (ports.v6) is("IPv6", { result: "https://six.example/ hello", dialled: ["2606:4700::1111:443"], sni: ["six.example"], hosts: ["six.example"] });
    is("first address is down", { result: "https://both.example/ hello", dialled: ["93.184.216.35:443", A] });
    is("one address is private", { result: expect.stringMatching(/^refused: mixed\.example resolves to 10\.0\.0\.5/), dialled: [], hosts: [] });
    is("literal in the certificate", { result: "https://93.184.216.34/ hello", looked: 0, hosts: ["93.184.216.34"] });
    is("literal not in the certificate", { result: expect.stringMatching(/ERR_TLS_CERT_ALTNAME_INVALID/), hosts: [] });
    if (runtime === "node") is("port", { result: "https://pinned.example:8443/ hello", dialled: ["93.184.216.34:8443"], sni: ["pinned.example"], hosts: ["pinned.example:8443"] });
    else is("port", { result: expect.stringMatching(/^refused: .*only when Stet runs on Node/), dialled: [], hosts: [] });
    is("http", { result: "http://pinned.example/ hello", dialled: ["93.184.216.34:80"], hosts: ["pinned.example"] });
    is("http with a port", { result: "http://pinned.example:8080/ hello", hosts: ["pinned.example:8080"] });
    is("http is not https", { result: "refused: http://pinned.example/: only https", dialled: [], looked: 0 });
    is("rebind", { result: "https://rebind.example/ hello", looked: 1, dialled: [A] });
    is("redirect", { result: "https://two.example/x hello", dialled: [A, A], looked: 2, hosts: ["pinned.example", "two.example"] });
    is("redirect not asked for", { result: expect.stringMatching(/^redirect:/), dialled: [A] });
    is("redirect to a private name", { result: expect.stringMatching(/^refused:/), dialled: [A] });
    is("redirect to the machine's own public address", { result: expect.stringMatching(/^refused: .*of this machine/), dialled: [A] });
    is("two trailing dots", { result: "https://pinned.example/ hello", sni: ["pinned.example"], hosts: ["pinned.example"] });
    is("redirect to this machine", { result: expect.stringMatching(/^refused:/), dialled: [A] });
    is("redirect to http", { result: expect.stringMatching(/^redirect:/), dialled: [A] });
    is("redirect to a file", { result: expect.stringMatching(/^redirect:/), dialled: [A] });
    is("redirect for ever", { result: expect.stringMatching(/^redirect:/), dialled: [A, A, A, A] });
    is("gzip", { result: "https://pinned.example/gzip small text" });
    for (const n of ["gzip bomb", "declared too long", "endless"]) is(n, { result: expect.stringMatching(/^too_large: .* is larger than 1 MB: not read$/) });
    is("unknown coding", { result: expect.stringMatching(/^unreachable: .*content-encoding zstd/) });
    is("cut", { result: expect.stringMatching(/^unreachable: cannot read /) });
    is("503", { result: "status: GET https://pinned.example/503: HTTP 503" }); // without the query
    for (const n of ["slow body", "no answer", "slow name server"]) {
      is(n, { result: expect.stringMatching(n === "slow name server" ? /^unresolved: .*timeout/ : /^unreachable: .*timeout/) });
      expect([n, r[n]!.ms < 1500]).toEqual([n, true]);
    }
    is("no such name", { result: "unresolved: cannot resolve gone.example", dialled: [] });
    // An agent gets one text for a private address, an unknown name, a wrong certificate, a closed port and an HTTP error.
    const quiet = Object.values(r).filter((x) => /^(refused|unresolved|unreachable|status)/.test(x.result));
    expect(quiet.length).toBeGreaterThan(10);
    for (const x of quiet) expect(x.said).toBe(cannotRead());
    is("post", { result: "https://pinned.example/p hello", bodies: ['{"a":"ä"}'], hosts: ["pinned.example"] });
  }, 60_000);

test("behind a proxy: Node goes to the checked address itself, Bun asks the proxy for that address and not for the name; the text says why a read fails", async () => {
  const asked: string[] = [];
  const proxy = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: (r) => (asked.push(r.url), new Response("from the proxy")) });
  const real = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response("direct") });
  try {
    const code = `import { cannotRead, readUrl } from ${JSON.stringify(join(HERE, "..", "src", "net.ts"))};
      const r = await readUrl("http://name.example/", { publicOnly: true, plainHttp: true, max: 100, net: { lookup: async () => [{ address: "8.8.8.8" }], dial: () => ({ host: "127.0.0.1", port: ${real.port} }) } });
      console.log(new TextDecoder().decode(r.body)); console.log(cannotRead());`;
    const at = `http://127.0.0.1:${proxy.port}`;
    const js = join(tmp, "proxy.mjs");
    await Bun.write(join(tmp, "proxy.ts"), code);
    Bun.spawnSync(["bun", "build", join(tmp, "proxy.ts"), "--target", "node", "--outfile", js]);
    for (const cmd of [["bun", join(tmp, "proxy.ts")], ...(tools ? [["node", js]] : [])]) {
      const p = Bun.spawn(cmd, { env: { ...process.env, HTTP_PROXY: at, http_proxy: at, HTTPS_PROXY: at, NO_PROXY: "", no_proxy: "" }, stdout: "pipe" });
      const text = await new Response(p.stdout).text();
      expect([cmd[0], text]).toEqual([cmd[0], expect.stringMatching(/^(direct|from the proxy)\n.*This machine sets HTTPS_PROXY: Stet connects here to the IP address that it checked/)]);
      if (cmd[0] === "node") expect([text.split("\n")[0], asked]).toEqual(["direct", []]);
      else expect(asked.every((u) => u === `http://127.0.0.1:${real.port}/`)).toBe(true);
      asked.length = 0;
    }
  } finally {
    proxy.stop(true);
    real.stop(true);
  }
}, 30_000);
