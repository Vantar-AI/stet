// A TLS server on 127.0.0.1 and ::1 for test/net.test.ts, run with Node: it reports the server name of each handshake.
// argv: certificate, key. Prints {v4, v6, http, stat} (ports). GET / on `stat` returns and clears what was seen.
import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { gzipSync } from "node:zlib";
const [cert, key] = process.argv.slice(2, 4).map((f) => readFileSync(f));
let seen = { sni: [], requests: [], connections: 0 };
const bomb = gzipSync(Buffer.alloc(20 << 20, 97));
const answer = (q, a) => {
  const u = new URL(q.url, "http://x");
  let body = "";
  q.on("data", (c) => (body += c));
  q.on("end", () => {
    seen.requests.push({ method: q.method, url: q.url, host: q.headers.host, ...(body ? { body } : {}) });
    const to = u.searchParams.get("to");
    if (to) return a.writeHead(302, { location: to }).end();
    if (u.pathname === "/bomb") return a.writeHead(200, { "content-encoding": "gzip" }).end(bomb);
    if (u.pathname === "/gzip") return a.writeHead(200, { "content-encoding": "gzip" }).end(gzipSync("small text"));
    if (u.pathname === "/zstd") return a.writeHead(200, { "content-encoding": "zstd" }).end("x");
    if (u.pathname === "/long") return void a.writeHead(200, { "content-length": "9999999" }).flushHeaders(); // open: a close could arrive before the header is read
    if (u.pathname === "/503") return a.writeHead(503).end("internal");
    if (u.pathname === "/silent") return;
    if (u.pathname === "/slow") return void a.write("a");
    if (u.pathname === "/cut") return void (a.writeHead(200, { "content-length": "1000" }), a.write("abc"), setTimeout(() => q.socket.destroy(), 30));
    if (u.pathname === "/endless") {
      const t = setInterval(() => a.write("y".repeat(100_000)), 1);
      return void q.socket.on("close", () => clearInterval(t));
    }
    a.end("hello");
  });
};
const listen = (s, host) => new Promise((r) => s.listen(0, host, () => r(s.address().port)));
const tls = () => https.createServer({ cert, key, SNICallback: (n, cb) => (seen.sni.push(n), cb(null, undefined)) }, answer).on("secureConnection", () => seen.connections++);
const v4 = await listen(tls(), "127.0.0.1");
const v6 = await listen(tls(), "::1").catch(() => 0);
const plain = await listen(http.createServer(answer), "127.0.0.1");
const stat = await listen(http.createServer((_, a) => (a.end(JSON.stringify(seen)), (seen = { sni: [], requests: [], connections: 0 }))), "127.0.0.1");
console.log(JSON.stringify({ v4, v6, http: plain, stat }));
