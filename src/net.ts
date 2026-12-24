// Every read of a web address that Stet does not only take from its operator goes through here (SECURITY.md).
// SECURITY CODE: with `publicOnly` the address was named by an agent, a fact or an untrusted document. Then the name is
// resolved once, every address must be public, and the connection goes to the address that was checked: a DNS answer
// that changes in between, a redirect or an odd way to write an address leads to no private service.
import { lookup } from "node:dns/promises";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import { networkInterfaces } from "node:os";
import { checkServerIdentity } from "node:tls";
import { createBrotliDecompress, createGunzip, createInflate } from "node:zlib";

// ---------- addresses ----------

/** IPv4 bytes that are not public: this network, private, loopback, link-local, CGNAT, documentation, benchmark, old 6to4 relays, multicast, reserved. */
function private4(a: number, b: number, c: number): boolean {
  return (
    a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 192 && b === 88 && c === 99) || (a === 198 && (b === 18 || b === 19)) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)
  );
}

/** Parse an IPv6 address (with "::" and a trailing dotted IPv4) into 16 bytes; undefined when it is not one. */
export function ipv6Bytes(addr: string): number[] | undefined {
  let x = addr.toLowerCase().split("%")[0]!;
  let tail: number[] = [];
  const v4 = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(x);
  if (v4) {
    if (isIP(v4[2]!) !== 4) return undefined;
    const q = v4[2]!.split(".").map(Number);
    tail = [(q[0]! << 8) | q[1]!, (q[2]! << 8) | q[3]!];
    x = v4[1]!.endsWith("::") ? v4[1]! : v4[1]!.slice(0, -1);
  }
  const halves = x.split("::");
  if (halves.length > 2) return undefined;
  const part = (h: string) => (h === "" ? [] : h.split(":"));
  const head = part(halves[0]!);
  const rest = halves.length === 2 ? part(halves[1]!) : [];
  const groups = [...head, ...rest].map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN));
  if (groups.some(Number.isNaN)) return undefined;
  const total = groups.length + tail.length;
  if (halves.length === 1 ? total !== 8 : total > 7) return undefined;
  const words = [...groups.slice(0, head.length), ...Array(8 - total).fill(0), ...groups.slice(head.length), ...tail];
  return words.flatMap((w) => [w >> 8, w & 255]);
}

/**
 * True for every address that is not public, for IPv4 and IPv6, also IPv4 inside IPv6 (mapped, 6to4, ISATAP). Of IPv6
 * only the global range 2000::/3 can be public. Anything that does not parse is private.
 */
export function privateAddress(addr: string): boolean {
  const v = isIP(addr.split("%")[0]!);
  if (v === 4) {
    const [a, b, c] = addr.split(".").map(Number) as [number, number, number];
    return private4(a, b, c);
  }
  if (v !== 6) return true;
  const b = ipv6Bytes(addr);
  if (!b) return true;
  const emb = (i: number) => private4(b[i]!, b[i + 1]!, b[i + 2]!);
  if (b.slice(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff) return emb(12); // ::ffff:a.b.c.d (mapped)
  if ((b[0]! & 0xe0) !== 0x20) return true; // not global: ::, ::1, compatible, NAT64, discard, unique and link local, multicast
  if (b[0] === 0x20 && b[1] === 0x01 && (b[2]! & 0xfe) === 0) return true; // 2001::/23: Teredo, ORCHID, benchmark
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return true; // 2001:db8::/32 documentation
  if (b[0] === 0x3f && b[1] === 0xff && (b[2]! & 0xf0) === 0) return true; // 3fff::/20 documentation
  if (b[0] === 0x20 && b[1] === 0x02) return emb(2); // 2002::/16 6to4: the IPv4 address in bytes 2-5
  if ((b[8]! & 0xfd) === 0 && b[9] === 0 && b[10] === 0x5e && b[11] === 0xfe) return true; // ISATAP: a tunnel to an IPv4 address
  return false;
}

/** An address of this machine, as os.networkInterfaces() gives it. */
export interface OwnAddress {
  address: string;
  netmask: string;
}
const ipBytes = (a: string): number[] | undefined => (isIP(a.split("%")[0]!) === 4 ? a.split(".").map(Number) : ipv6Bytes(a));
/** The IPv4 address inside a mapped or 6to4 IPv6 address: it leads to the same machine. */
const inner4 = (b: number[]): number[] => (b.length === 16 && b.slice(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff ? b.slice(12) : b.length === 16 && b[0] === 0x20 && b[1] === 0x02 ? b.slice(2, 6) : b);
const maskBits = (b: number[]): number => {
  const s = b.map((x) => x.toString(2).padStart(8, "0")).join("");
  return /^1*0*$/.test(s) ? s.lastIndexOf("1") + 1 : s.length;
};

/**
 * Is it this machine, or a neighbour in its network? The machine's own global address is a public one, but what listens
 * there is not meant for the public. IPv6: the whole network, at least a /64 (a provider gives that to
 * one customer). IPv4: the address, and the network when its size is one of a LAN (/16 to /30); some tunnels and
 * providers write a mask that says nothing.
 */
export function ownAddress(addr: string, own: OwnAddress[]): boolean {
  const parsed = ipBytes(addr);
  if (!parsed) return true;
  return own.some((o) => {
    const b = ipBytes(o.address);
    const m = ipBytes(o.netmask);
    // As written, and by the IPv4 address inside it: an interface can have a 6to4 address itself.
    const a = b && [parsed, inner4(parsed)].find((x) => x.length === b.length);
    if (!b || !a) return false;
    const n = m ? maskBits(m) : b.length * 8;
    const bits = b.length === 16 ? Math.min(64, Math.max(32, n)) : n >= 16 && n <= 30 ? n : 32;
    return b.every((x, i) => (x ^ a[i]!) >> Math.max(0, Math.min(8, 8 * (i + 1) - bits)) === 0);
  });
}
/** Read at each check: Wi-Fi, a VPN or a new IPv6 address change them. */
const interfacesNow = (): OwnAddress[] => Object.values(networkInterfaces()).flatMap((x) => x ?? []);

// Names that only resolve inside a network: never a public host.
const INTERNAL_SUFFIX = /(?:^|\.)(?:local|localhost|localdomain|internal|intranet|lan|corp|home|private|arpa|test|invalid|example\.internal)$/;
export const internalName = (d: string) => INTERNAL_SUFFIX.test(d);

// ---------- one request ----------

export type NotReadKind = "refused" | "unresolved" | "unreachable" | "status" | "too_large" | "redirect";
/**
 * The address was not read. With `publicOnly` the message is the same for a private address, an unknown name, a closed
 * port and an HTTP error, so an agent learns nothing about the network from it. `detail` is for a person.
 */
export class NotRead extends Error {
  detail: string;
  constructor(detail: string, public kind: NotReadKind, public status?: number) {
    super(detail);
    this.detail = detail;
  }
}
/** The reason in full, for a person at the command line only. */
export const detailOf = (e: unknown): string => (e instanceof NotRead ? e.detail : (e as Error).message);

const PROXY = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"];
/**
 * For a machine behind a company proxy, where nothing else would say why a read fails. Node uses no proxy here. Bun
 * sends the request to the proxy of the environment, but for the checked IP address, never for the name.
 */
export function proxyHint(): string {
  const name = PROXY.find((k) => process.env[k]);
  return name ? `. This machine sets ${name}: Stet connects here to the IP address that it checked, so a proxy that must see the host name does not help` : "";
}
/** The one text for an agent, whatever the reason was: a private address, an unknown name, a closed port, an HTTP error. */
export const cannotRead = (): string => `the address cannot be read from here: only a public address that answers without an error is read${proxyHint()}`;

/** Tests replace the steps that leave the machine or look at it. `dial` says where a checked address really is, and never runs for a refused one. */
export interface Net {
  lookup?: (host: string) => Promise<{ address: string }[]>;
  interfaces?: () => OwnAddress[];
  dial?: (address: string, port: number) => { host: string; port: number; ca?: string };
}

export interface ReadOptions {
  publicOnly?: boolean; // the host was named by an agent, a fact or an untrusted document
  plainHttp?: boolean; // with publicOnly: http:// is fine too (source pages)
  max: number; // bytes, after decompression
  timeoutMs?: number; // DNS, all redirects and the whole body; default 10 s
  signal?: AbortSignal;
  redirects?: number; // with publicOnly: at most this many, each checked like the first address; default none
  headers?: Record<string, string>;
  method?: "GET" | "POST";
  body?: string;
  fetchImpl?: typeof fetch; // without publicOnly
  net?: Net;
}
export interface Answer {
  url: string; // after redirects
  headers: { get(name: string): string | null };
  body: Uint8Array;
}

const MB = 1 << 20;
const size = (n: number) => (n % MB ? `${n} bytes` : `${n / MB} MB`);
const why = (e: unknown): string => {
  const x = e as Error & { code?: unknown; cause?: { code?: string; errors?: { code?: string }[] } };
  if (x.name === "TimeoutError" || x.name === "AbortError") return "timeout";
  return x.cause?.code ?? x.cause?.errors?.[0]?.code ?? (typeof x.code === "string" ? x.code : x.message);
};

/** At most `max` bytes of a body. `cancel` ends the transfer: Bun still reports a normal end after it, so the size decides here. */
async function readCapped(url: string, parts: AsyncIterable<Uint8Array>, max: number, cancel: () => void): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for await (const c of parts) {
      total += c.byteLength;
      if (total > max) throw new NotRead(`${url} is larger than ${size(max)}: not read`, "too_large");
      chunks.push(c);
    }
  } catch (e) {
    cancel();
    throw e instanceof NotRead ? e : new NotRead(`cannot read ${url} (${why(e)})`, "unreachable");
  }
  const all = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.byteLength;
  }
  return all;
}

async function* bodyParts(body: ReadableStream<Uint8Array> | null): AsyncGenerator<Uint8Array> {
  const reader = body?.getReader();
  if (!reader) return;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return;
      yield value;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
}

const OWN = "is an address of this machine or of its network";
/** The public addresses of a host name or literal; throws when one of them is not public. */
async function publicAddresses(u: URL, signal: AbortSignal, net?: Net): Promise<string[]> {
  const host = u.hostname.replace(/^\[|\]$/g, "");
  const refuse = (w: string) => new NotRead(`${host} ${w}: not read`, "refused");
  const own = () => {
    try {
      return (net?.interfaces ?? interfacesNow)();
    } catch {
      throw refuse("cannot be checked: the network interfaces of this machine cannot be read"); // not known is not public
    }
  };
  if (isIP(host)) {
    if (privateAddress(host)) throw refuse("is a private or local address");
    if (ownAddress(host, own())) throw refuse(OWN);
    return [host];
  }
  if (!host.includes(".") || host.endsWith(".") || internalName(host)) throw refuse("is not a public host name");
  let list: { address: string }[];
  try {
    list = await untilAbort((net?.lookup ?? ((h) => lookup(h, { all: true, verbatim: true })))(host), signal);
  } catch (e) {
    throw new NotRead(`cannot resolve ${host} (${why(e)})`, "unresolved");
  }
  const bad = list.find((a) => privateAddress(a.address));
  if (bad) throw refuse(`resolves to ${bad.address}, a private or local address`);
  if (!list.length) throw new NotRead(`cannot resolve ${host}`, "unresolved");
  const mine = own();
  const self = list.find((a) => ownAddress(a.address, mine));
  if (self) throw refuse(`resolves to ${self.address}, which ${OWN}`);
  return [...new Set(list.map((a) => a.address))].slice(0, 6);
}

function untilAbort<T>(p: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise((resolve, reject) => {
    const stop = () => reject(Object.assign(new Error("timeout"), { name: "TimeoutError" }));
    if (signal.aborted) return stop();
    signal.addEventListener("abort", stop, { once: true });
    p.then(resolve, reject).finally(() => signal.removeEventListener("abort", stop));
  });
}

const NEXT_ADDRESS_MS = 3000; // an address that does not answer the connection attempt: the next one is tried

/** One request to one checked address. The name stays in the Host header, in SNI and in the check of the TLS certificate. */
function requestAt(u: URL, address: string, last: boolean, signal: AbortSignal, o: ReadOptions): Promise<IncomingMessage> {
  const tls = u.protocol === "https:";
  const name = u.hostname.replace(/^\[|\]$/g, "");
  const port = Number(u.port) || (tls ? 443 : 80);
  const to = o.net?.dial?.(address, port) ?? { host: address, port };
  return new Promise((resolve, reject) => {
    const req = (tls ? httpsRequest : httpRequest)(
      {
        host: to.host,
        port: to.port,
        path: `${u.pathname}${u.search}`,
        method: o.method ?? "GET",
        headers: { ...o.headers, host: u.host, "accept-encoding": "identity", connection: "close", ...(o.body === undefined ? {} : { "content-length": String(Buffer.byteLength(o.body)) }) },
        agent: false, // a new connection each time: a pooled one could belong to another name
        signal,
        ...(tls ? { ...(isIP(name) ? {} : { servername: name }), checkServerIdentity: (_: string, cert: Parameters<typeof checkServerIdentity>[1]) => checkServerIdentity(name, cert), ...("ca" in to && to.ca ? { ca: to.ca } : {}) } : {}),
      },
      resolve,
    );
    const slow = last ? undefined : setTimeout(() => req.destroy(Object.assign(new Error("no connection"), { code: "ETIMEDOUT" })), NEXT_ADDRESS_MS);
    req.on("socket", (s) => s.once("connect", () => clearTimeout(slow)));
    req.on("response", () => clearTimeout(slow));
    req.on("error", (e) => {
      clearTimeout(slow);
      reject(e);
    });
    req.end(o.body);
  });
}

const NO_CONNECTION = new Set(["ECONNREFUSED", "EHOSTUNREACH", "ENETUNREACH", "EADDRNOTAVAIL", "ETIMEDOUT", "ConnectionRefused", "FailedToOpenSocket"]);
const DECODE: Record<string, () => NodeJS.ReadWriteStream> = { gzip: createGunzip, "x-gzip": createGunzip, deflate: createInflate, br: createBrotliDecompress };

/** "name.example." is the same host, but no certificate names it so. With more dots it is no host name, and an address stays an address. */
function withoutDot(u: URL): URL {
  if (u.hostname.endsWith(".")) u.hostname = u.hostname.replace(/\.+$/, "");
  return u;
}

async function readPublic(first: string, o: ReadOptions, signal: AbortSignal): Promise<Answer> {
  let u = withoutDot(new URL(first));
  for (let left = o.redirects ?? 0; ; left--) {
    const url = `${u.origin}${u.pathname}`; // for messages: a query may hold a secret
    if (u.protocol !== "https:" && !(o.plainHttp && u.protocol === "http:")) throw new NotRead(`${url}: only https`, "refused");
    if (u.username || u.password) throw new NotRead(`${url}: a user name or password in the address is not used`, "refused");
    // Bun 1.3 puts the port into the server name of the TLS handshake. Refused, not sent half right.
    if (process.versions.bun && u.protocol === "https:" && u.port) throw new NotRead(`${url}: a port other than 443 works only when Stet runs on Node`, "refused");
    const addresses = await publicAddresses(u, signal, o.net);
    let res: IncomingMessage | undefined;
    for (const [i, a] of addresses.entries()) {
      const last = i === addresses.length - 1;
      try {
        res = await untilAbort(requestAt(u, a, last, signal, o), signal); // Bun does not report the abort of a silent request
        break;
      } catch (e) {
        if (last || signal.aborted || !NO_CONNECTION.has((e as { code?: string }).code ?? "")) throw new NotRead(`cannot reach ${url} (${signal.aborted ? "timeout" : why(e)})`, "unreachable");
      }
    }
    const r = res!;
    const drop = () => void r.on("error", () => {}).destroy();
    const status = r.statusCode ?? 0;
    if ([301, 302, 303, 307, 308].includes(status) && r.headers.location) {
      drop();
      if (left <= 0) throw new NotRead(`${url} sends to another address, which is not followed`, "redirect");
      const next = new URL(r.headers.location, u);
      if (u.protocol === "https:" && next.protocol !== "https:") throw new NotRead(`${url} sends from https to another protocol, which is not followed`, "redirect");
      u = withoutDot(next);
      continue;
    }
    if (status < 200 || status > 299) {
      drop();
      throw new NotRead(`${o.method ?? "GET"} ${url}: HTTP ${status}`, "status", status);
    }
    const coding = (r.headers["content-encoding"] ?? "identity").trim().toLowerCase();
    const plain = coding === "identity" || coding === "";
    if (plain && Number(r.headers["content-length"]) > o.max) {
      drop();
      throw new NotRead(`${url} is larger than ${size(o.max)}: not read`, "too_large");
    }
    const decoder = plain ? undefined : DECODE[coding]?.();
    if (!plain && !decoder) {
      drop();
      throw new NotRead(`cannot read ${url} (content-encoding ${coding.slice(0, 20)})`, "unreachable");
    }
    if (decoder) r.on("error", (e) => (decoder as unknown as { destroy(e: Error): void }).destroy(e)).pipe(decoder);
    const body = await untilAbort(readCapped(url, (decoder ?? r) as AsyncIterable<Uint8Array>, o.max, drop), signal).catch((e) => {
      drop();
      throw e instanceof NotRead ? e : new NotRead(`cannot read ${url} (timeout)`, "unreachable");
    });
    if (plain && r.headers["content-length"] !== undefined && body.byteLength !== Number(r.headers["content-length"])) throw new NotRead(`cannot read ${url} (the answer was cut)`, "unreachable");
    return { url: u.href, headers: { get: (n) => ([r.headers[n.toLowerCase()] ?? null].flat()[0] as string | null) }, body };
  }
}

/**
 * Read a web address: at most `max` bytes, one time limit for everything. Without `publicOnly` the address is the
 * operator's own choice: any host, with the runtime's fetch (its proxy settings and connections, and in the browser).
 */
export async function readUrl(url: string, o: ReadOptions): Promise<Answer> {
  // Not AbortSignal.timeout: on Node that timer does not keep the process alive, and it would run on after the answer.
  const limit = new AbortController();
  const timer = setTimeout(() => limit.abort(Object.assign(new Error("timeout"), { name: "TimeoutError" })), o.timeoutMs ?? 10_000);
  const signal = o.signal ? AbortSignal.any([limit.signal, o.signal]) : limit.signal;
  try {
    return o.publicOnly ? await readPublic(url, o, signal) : await readChosen(url, o, signal);
  } catch (e) {
    // What only a public server can cause (too large, sends elsewhere) says nothing about this network.
    if (o.publicOnly && e instanceof NotRead) {
      if (e.kind === "unreachable" || e.kind === "unresolved") e.detail += proxyHint();
      if (e.kind !== "too_large" && e.kind !== "redirect") e.message = cannotRead();
    }
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

/** An address for a message or a receipt: a user name, a password, a query or a fragment may be a secret. */
export function shownUrl(url: string): string {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return url.replace(/^([^/]*\/\/)?.*@/s, "$1***@").replace(/([?#]).*/s, "$1…");
  }
  // user:password@ behind a mistyped scheme (https//u:p@host) is a part of the path.
  const path = u.pathname.replace(/[^/]*:.*@/s, "***@");
  if (!u.username && !u.password && !u.search && !u.hash && path === u.pathname) return url;
  return `${u.protocol}//${u.username || u.password ? "***@" : ""}${u.host}${path}${u.search ? "?…" : ""}${u.hash ? "#…" : ""}`;
}

async function readChosen(to: string, o: ReadOptions, signal: AbortSignal): Promise<Answer> {
  const url = shownUrl(to);
  let res: Response;
  try {
    res = await (o.fetchImpl ?? fetch)(to, { method: o.method ?? "GET", headers: o.headers, body: o.body, redirect: o.redirects ? "follow" : "error", signal });
  } catch (e) {
    // Node writes the whole address into some errors.
    throw new NotRead(`cannot reach ${url} (${to === url ? why(e) : why(e).replace(/https?:\/\/\S+/gi, url)})`, "unreachable");
  }
  if (!res.ok) {
    await res.body?.cancel().catch(() => {});
    throw new NotRead(`${o.method ?? "GET"} ${url}: HTTP ${res.status}`, "status", res.status);
  }
  if (Number(res.headers.get("content-length")) > o.max) {
    await res.body?.cancel().catch(() => {});
    throw new NotRead(`${url} is larger than ${size(o.max)}: not read`, "too_large");
  }
  return { url: res.url || to, headers: res.headers, body: await readCapped(url, bodyParts(res.body), o.max, () => {}) };
}

export const readText = async (url: string, o: ReadOptions): Promise<string> => new TextDecoder().decode((await readUrl(url, o)).body);
