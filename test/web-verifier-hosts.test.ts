// Host names in the url_host and email_domain rules of a mandate: the web verifier must judge them like the CLI. The CLI
// runs on Node, so both builds run in Node here (Bun reads some names in another way).
import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { bundle } from "../scripts/build-web-verifier";
import { at, day, world } from "./helpers/registry-world";
import { sealWith } from "../src/keys";
import type { AgentCert } from "../src/agentcert";

const SRC = join(import.meta.dir, "..", "src");
const long = (n: number) => `${"a".repeat(n)}.example`;
const NAMES = [
  "acme.example", "ACME.Example", "acme.example.", "acme.example..", ".acme.example", "a..b", "", ".", "localhost", "acme.",
  "*.acme.example", "*.ACME.example.", "*.*.example", "*", "*.", "a.*.example", "*.b\u00fccher.example",
  "b\u00fccher.example", "B\u00dcCHER.example", "bu\u0308cher.example", "xn--bcher-kva.example", "XN--BCHER-KVA.example", "xn--zz.example", "xn--a.example", "xn--.example", "xn--acme.example", "xn--acme-.example", "xn--fa-hia.example", "xn--3xa.example", "xn--4db.example", "xn--mgb.example", "xn--a-0hb.example", "xn--ls8h.example", "xn--80ak6aa92e.example", "xn--BCHER-kva.example", "a.xn--zz.example", "xn--zz.b\u00fccher.example", "xn--bcher-kva.xn--bcher-kva.example", "xn--bu-xkc.example", "xn--99999999.example", "xn---.example", "xn--a-.example", "xn--cher-0ld.example", "xn--ab-j1t.example", "xn--ab-m1t.example", "xn--10cl1a0b660p.example", "\u0dc1\u0dca\u200d\u0dbb\u0dd3.example", "1a.xn--4db.example", "xn--4db.1a.example", "1a.\u05d0.example", "xn--4db.example.xn--p1ai",
  "\u4f8b\u3048.jp", "\u4f8b\u3048\u3002jp", "\uff41\uff43\uff4d\uff45.example", "\u0430cme.example", "fa\u00df.example", "\u03c2a.example", "a\u200db.example", "a\u200cb.example", "a\u00adb.example", "a\u200bb.example",
  "\u0130stanbul.example", "\u0131x.example", "\u212aelvin.example", "\u2460.example", "1.\u2460", "\u2603.example", "\u{1f4a9}.example", "\u{1d49c}.example", "a\ud800.example", "\u0301a.example", "a\u2024com.example", "\u2100.example", "a\u0338=.example", "a\u2260b.example",
  "\u05d0a.example", "\u0627.example", "a.\u0627.example", "\u00fc.xn--p1ai", "xn--e1afmkfd.example",
  "acme.example:443", "acme.example:8443", "acme.example:0", "acme.example:65535", "acme.example:65536", "acme.example:", "acme.example:x", "acme.example:08443", "*.acme.example:8443",
  "u@acme.example", "u:p@acme.example", "@acme.example", "acme.example/", "acme.example/x", "acme.example\\x", "acme.example?x", "acme.example#x", "https://acme.example", "acme.example%00", "%61cme.example", "acme%2eexample",
  "a b.example", " acme.example", "acme.example ", "a\tb.example", "a\nb.example", "a\u0000b.example",
  "a_b.example", "_dmarc.acme.example", "-a.example", "a-.example", "a--b.example", "ab--c.example", "a!b.example", "a,b.example", "a+b.example", "a|b.example", "a^b.example", "a<b.example",
  "1.2.3.4", "1.2.3", "0x7f.1", "0177.0.0.1", "127.1", "2130706433", "256.1.1.1", "1.2.3.4.", "1.2.3.4:8443", "foo.0x1", "foo.1", "1.example", "1e3.example", "*.1.2.3.4",
  "[::1]", "[::1]:8443", "[::ffff:1.2.3.4]", "[2001:DB8::1]", "[::1", "::1", "[fe80::1%25en0]", "*.[::1]", "[v1.x]",
  long(63), long(64), `${"\u00fc".repeat(50)}.example`, `${"\u00fc".repeat(60)}.example`, `${`${"a".repeat(60)}.`.repeat(4)}example`, `${`${"a".repeat(63)}.`.repeat(4)}example`, "a".repeat(300),
];
interface Row { name: string; rule: string; cli: Result; web: Result }
interface Result { valid?: boolean; reasons?: string[]; all?: string; threw?: string }
let dir: string;
let rows: Row[];
let shim: { name: string; node: string; web: string; chrome: string }[];
let direct: { rule: string; value: string; cli: string; web: string }[];
let stubs: string[];

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "stet-web-hosts-"));
  const w = world(dir);
  const o = w.op("acme"); // no log below: these certificates are signed here and are not in one
  const good = w.issue(o, w.iss, at(-3));
  w.build();
  const cert = (rule: string, name: string): AgentCert => {
    const { sig: _s, ...b } = structuredClone(good) as AgentCert & { sig: string };
    b.mandate.summary = { ...b.mandate.summary, arg_rules: { answer: { to: { [rule]: [name] } } } } as never;
    return sealWith(w.iss.priv, b) as unknown as AgentCert;
  };
  const certs = NAMES.flatMap((name) => ["url_host", "email_domain"].map((rule) => ({ name, rule, cert: cert(rule, name) })));
  writeFileSync(join(dir, "in.json"), JSON.stringify({ certs, names: NAMES, opts: { roots: [w.root.pem], issuer: w.issuer(), revoked: w.refresh(), domainSerials: [good.serial], on: day(0) } }));
  const entry = join(dir, "entry.ts");
  writeFileSync(entry, `export { verifyCert } from ${JSON.stringify(join(SRC, "agentcert.ts"))};\nexport { parseArgRules, checkArgs } from ${JSON.stringify(join(SRC, "argrules.ts"))};\n`);
  writeFileSync(join(dir, "web.mjs"), await bundle(entry, { minify: false }));
  writeFileSync(join(dir, "shim.mjs"), await bundle(join(SRC, "browser/url-shim.ts"), { minify: false }));
  const cli = await Bun.build({ entrypoints: [entry], target: "node", format: "esm" });
  writeFileSync(join(dir, "cli.mjs"), await cli.outputs[0]!.text());
  writeFileSync(
    join(dir, "run.mjs"),
    `import { readFileSync, writeFileSync } from "node:fs";
import { domainToASCII } from "node:url";
import punycode from "node:punycode";
import * as cli from "./cli.mjs";
import * as web from "./web.mjs";
import { domainToASCII as ours } from "./shim.mjs";
const { certs, names, opts } = JSON.parse(readFileSync("in.json", "utf8"));
const judge = (m, c) => { try { const r = m.verifyCert(c, opts); return { valid: r.valid, reasons: r.reasons, all: JSON.stringify(r) }; } catch (e) { return { threw: e.message }; } };
const say = (f) => { try { return JSON.stringify(f()) ?? "passes"; } catch (e) { return "refused: " + e.message; } };
const rows = certs.map(({ name, rule, cert }) => ({ name, rule, cli: judge(cli, cert), web: judge(web, cert) }));
const shim = names.map((name) => ({ name, node: domainToASCII(name), web: ours(name) }));
// Chrome does not look at the punycode of a name that is ASCII already, and it allows joiners everywhere. The same here,
// with another URL class. (Seen in Chrome 147.)
const Real = URL;
globalThis.URL = class {
  constructor(u) {
    const h = /^https:\\/\\/([^/]+)\\/$/.exec(u)?.[1] ?? "";
    const number = /^[0-9]/.test(h.split(".").filter(Boolean).at(-1) ?? "0");
    if (/^[a-z0-9.-]+$/.test(h) && !number) this.hostname = h;
    else if (/^[a-z\\u200c\\u200d.]+$/.test(h)) this.hostname = punycode.toASCII(h);
    else return new Real(u);
  }
};
for (const x of shim) x.chrome = ours(x.name);
globalThis.URL = Real;
// The rule at work: is this address or URL allowed?
const list = ["acme.example", "*.sub.example", "xn--bcher-kva.example"];
const direct = [];
for (const n of names) for (const [rule, value] of [["email_domain", "a@" + n], ["url_host", "https://" + n + "/x"]]) {
  const one = (m) => say(() => m.checkArgs(m.parseArgRules({ answer: { to: { [rule]: list } } }).get("answer"), { to: value }));
  direct.push({ rule, value, cli: one(cli), web: one(web) });
}
writeFileSync("out.json", JSON.stringify({ rows, shim, direct, stubs: globalThis.__stetStubCalls ?? [] }));
`,
  );
  const r = Bun.spawnSync(["node", "run.mjs"], { cwd: dir, env: { PATH: process.env.PATH!, HOME: dir }, stdout: "pipe", stderr: "pipe" });
  if (r.exitCode) throw new Error(r.stderr.toString());
  ({ rows, shim, direct, stubs } = await Bun.file(join(dir, "out.json")).json());
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

test("a certificate with a host name in a rule: the same verdict and reasons as the CLI", () => {
  expect(rows.length).toBe(NAMES.length * 2);
  for (const r of rows) expect([r.rule, r.name, r.web]).toEqual([r.rule, r.name, r.cli]);
  // The list has good names and bad ones, for both rules.
  for (const rule of ["url_host", "email_domain"]) for (const valid of [true, false]) expect([rule, valid, rows.filter((r) => r.rule === rule && r.cli.valid === valid).length > 10]).toEqual([rule, valid, true]);
  expect(rows.find((r) => r.name === "acme.example" && r.rule === "url_host")!.web.valid).toBe(true);
  // Node 24 takes this name, Node 20 does not. A certificate must not depend on that.
  for (const r of rows.filter((x) => x.name === "xn--zz.example")) expect([r.cli.valid, r.web.valid]).toEqual([false, false]);
  expect(stubs).toEqual([]);
});

test("domainToASCII of the bundle: the name that Node gives, or nothing", () => {
  for (const x of shim) if (x.web !== "") expect([x.name, x.web]).toEqual([x.name, x.node]);
  // In a browser that takes xn-- names without a look too: no name that Node refuses.
  for (const x of shim) expect([x.name, x.chrome]).toEqual([x.name, x.web]);
  expect(shim.filter((x) => x.web !== "").length).toBeGreaterThan(30);
});

test("an address or a URL passes a rule in the bundle exactly when it passes in the CLI", () => {
  for (const x of direct) expect([x.rule, x.value, x.web]).toEqual([x.rule, x.value, x.cli]);
});
