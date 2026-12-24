// The cases of test/net.test.ts that need a real connection. Runs in Bun and, bundled, in Node: argv: ports as JSON, certificate file.
// Every address below is mapped by `dial` to 127.0.0.1 or ::1: nothing leaves this machine.
import { readFileSync } from "node:fs";
import { request } from "node:http";
import { detailOf, readUrl, type Net, type ReadOptions } from "../../src/net";

const ports = JSON.parse(process.argv[2]!) as { v4: number; v6: number; http: number; stat: number };
const ca = readFileSync(process.argv[3]!, "utf8");
const A = "93.184.216.34";
const SIX = "2606:4700::1111";
const DOWN = "93.184.216.35";
const NAMES: Record<string, string[]> = { "pinned.example": [A], "two.example": [A], "evil.example": [A], "six.example": [SIX], "both.example": [DOWN, A], "mixed.example": [A, "10.0.0.5"], "inside.example": ["10.0.0.5"], "myself.example": ["93.184.216.99"], "gone.example": [] };

const stat = () =>
  new Promise<{ sni: string[]; requests: { host: string; url: string; body?: string }[]; connections: number }>((ok) => {
    request({ host: "127.0.0.1", port: ports.stat, agent: false }, async (r) => {
      let s = "";
      for await (const c of r) s += c;
      ok(JSON.parse(s));
    }).end();
  });

const own = [{ address: "93.184.216.99", netmask: "255.255.255.255" }]; // never the interfaces of this machine
let dialled: string[] = [];
let looked = 0;
const net: Net = {
  interfaces: () => own,
  lookup: async (h) => {
    looked++;
    if (h === "rebind.example") return [{ address: looked === 1 ? A : "127.0.0.1" }];
    return (NAMES[h] ?? []).map((address) => ({ address }));
  },
  dial: (address, port) => {
    dialled.push(`${address}:${port}`);
    if (address === DOWN) return { host: "127.0.0.1", port: 9, ca }; // nothing listens there
    if (address === SIX) return { host: "::1", port: ports.v6, ca };
    return { host: "127.0.0.1", port: port === 80 ? ports.http : ports.v4, ca };
  },
};
const out: Record<string, unknown> = {};
const run = async (name: string, url: string, o: Partial<ReadOptions> = {}) => {
  dialled = [];
  looked = 0;
  await stat();
  const t = performance.now();
  let result: unknown;
  let said: string | undefined;
  try {
    const a = await readUrl(url, { publicOnly: true, max: 1 << 20, net, ...o });
    result = `${a.url} ${new TextDecoder().decode(a.body).slice(0, 40)}`;
  } catch (e) {
    result = `${(e as { kind?: string }).kind}: ${detailOf(e)}`;
    said = (e as Error).message;
  }
  const s = await stat();
  out[name] = { result, said, dialled, looked, sni: s.sni, hosts: s.requests.map((r) => r.host), bodies: s.requests.flatMap((r) => r.body ?? []), ms: performance.now() - t };
};
const to = (u: string) => `https://pinned.example/?to=${encodeURIComponent(u)}`;

await run("name", "https://pinned.example/a?b=c");
await run("wrong name, same address", "https://evil.example/");
await run("name again", "https://pinned.example/");
await run("second name, same address", "https://two.example/");
await run("trailing dot", "https://pinned.example./");
if (ports.v6) await run("IPv6", "https://six.example/");
await run("first address is down", "https://both.example/");
await run("one address is private", "https://mixed.example/");
await run("literal in the certificate", `https://${A}/`);
await run("literal not in the certificate", `https://[${SIX}]/`);
await run("port", "https://pinned.example:8443/");
await run("http", "http://pinned.example:80/", { plainHttp: true });
await run("http with a port", "http://pinned.example:8080/", { plainHttp: true, net: { ...net, dial: (a) => (dialled.push(a), { host: "127.0.0.1", port: ports.http }) } });
await run("http is not https", "http://pinned.example/");
await run("rebind", "https://rebind.example/");
await run("redirect", to("https://two.example/x"), { redirects: 5 });
await run("redirect not asked for", to("https://two.example/x"));
await run("redirect to a private name", to("https://inside.example/"), { redirects: 5 });
await run("redirect to this machine", to("https://127.0.0.1/"), { redirects: 5 });
await run("redirect to the machine's own public address", to("https://myself.example/"), { redirects: 5 });
await run("two trailing dots", "https://pinned.example../");
await run("redirect to http", to("http://two.example/"), { redirects: 5, plainHttp: true });
await run("redirect to a file", to("file:///etc/passwd"), { redirects: 5 });
await run("redirect for ever", to(to(to(to("https://two.example/")))), { redirects: 3 });
await run("gzip", "https://pinned.example/gzip");
await run("gzip bomb", "https://pinned.example/bomb");
await run("unknown coding", "https://pinned.example/zstd");
await run("declared too long", "https://pinned.example/long");
await run("endless", "https://pinned.example/endless");
await run("cut", "https://pinned.example/cut");
await run("503", "https://pinned.example/503?token=SECRET");
await run("slow body", "https://pinned.example/slow", { timeoutMs: 400 });
await run("no answer", "https://pinned.example/silent", { timeoutMs: 400 });
await run("slow name server", "https://pinned.example/", { timeoutMs: 300, net: { ...net, lookup: () => new Promise(() => {}) } });
await run("no such name", "https://gone.example/");
await run("post", "https://pinned.example/p", { method: "POST", body: '{"a":"ä"}', headers: { "content-type": "application/json" } });
console.log(JSON.stringify(out));
process.exit(0);
