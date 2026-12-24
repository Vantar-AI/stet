// Which source addresses `stet publish` gives out (F77): the company's own pages and the hosts it lists, nothing else.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { attest } from "../src/attest";
import { buildFactsDoc, publicSource, verifyFactsDoc } from "../src/publish";

let tmp: string;
let root: string;
const keep = { ...process.env };
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-ps-")));
  root = join(tmp, "facts");
  mkdirSync(join(root, ".stet"), { recursive: true });
  process.env.STET_STATE_DIR = join(tmp, "state");
});
afterEach(() => {
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});

test("F77: the table of sources", () => {
  const cases: [string, string | undefined, boolean?][] = [
    ["https://acme.example/pricing", "https://acme.example/pricing"],
    ["https://www.acme.example/pricing", "https://www.acme.example/pricing"],
    ["HTTPS://ACME.example/Pricing", "https://acme.example/Pricing"],
    ["https://acme.example/pricing#plans", "https://acme.example/pricing"],
    ["https://listed.example/a", "https://listed.example/a"],
    // Cut: then the page is another one, so its quote and hash stay home.
    ["https://acme.example/list?token=s3cret", "https://acme.example/list", true],
    ["https://user:pw@acme.example/list", "https://acme.example/list", true],
    ["https://user@acme.example/list?a=1#b", "https://acme.example/list", true],
    // Not the company's own page and not listed.
    ["https://user:pw@10.0.0.5/list?token=s3cret", undefined],
    ["https://10.0.0.5/list", undefined],
    ["https://wiki.acme.example/x", undefined],
    ["https://acme.example.evil.example/x", undefined],
    ["https://evil.example/acme.example", undefined],
    ["https://acme.example@evil.example/x", undefined],
    ["https://sub.listed.example/a", undefined],
    ["https://acme.example:8443/admin", undefined],
    ["https://acme.example./x", undefined],
    ["http://acme.example/pricing", undefined],
    ["file:///etc/passwd", undefined],
    ["/Users/anna/wiki.md", undefined],
    ["wiki page 7", undefined],
    ["https://", undefined],
  ];
  for (const [s, shown, cut = false] of cases) expect([s, publicSource(s, "acme.example", ["Listed.example", "", "https://x/y z", 7 as never])]).toEqual([s, shown === undefined ? undefined : { url: shown, cut }]);
  expect(publicSource("https://bücher.example/x", "bücher.example", [])).toEqual({ url: "https://xn--bcher-kva.example/x", cut: false });
  expect(publicSource("https://10.0.0.5/x", "", [])).toBeUndefined();
});

test("F77: publish gives out neither the address nor the quote of another source, and names what it gives out", () => {
  const sources = { "own.md": "https://acme.example/p", "token.md": "https://acme.example/p?token=s3cret", "net.md": "https://user:pass-word@10.0.0.5/list?token=s3cret", "wiki.md": "https://wiki.partner.example/page" };
  for (const [n, source] of Object.entries(sources)) {
    writeFileSync(join(root, n), "---\nstet:\n  status: unconfirmed\n  risk: low\n  public: true\n---\nOpen at 9.\n");
    attest(root, join(root, n), { by: "agent:x", result: "confirmed", evidence: "looked", source, source_sha256: "a".repeat(64), source_quote: `quote of ${n}` });
  }
  const { doc, sources: given } = buildFactsDoc(root, "acme.example");
  const text = JSON.stringify(doc);
  for (const no of ["s3cret", "pass-word", "10.0.0.5", "partner", "quote of net", "quote of wiki", "quote of token"]) expect([no, text.includes(no)]).toEqual([no, false]);
  expect(doc.facts.map((f) => [f.path, f.cert.source, f.cert.source_quote, f.cert.source_sha256 !== undefined])).toEqual([
    ["net.md", "internal", undefined, false],
    ["own.md", "https://acme.example/p", "quote of own.md", true],
    ["token.md", "https://acme.example/p", undefined, false],
    ["wiki.md", "internal", undefined, false],
  ]);
  expect(given).toEqual([{ file: "own.md", source: "https://acme.example/p" }, { file: "token.md", source: "https://acme.example/p" }]);
  expect(verifyFactsDoc(doc, { origin: "acme.example" })).toMatchObject({ ok: true, facts: [{ valid: true }, { valid: true }, { valid: true }, { valid: true }] });
  // The company lists the partner. The rule is the same with people: show.
  writeFileSync(join(root, ".stet/config.yml"), "publish:\n  people: show\n  sources: [wiki.partner.example]\n");
  const two = buildFactsDoc(root, "acme.example").doc;
  expect(two.facts.map((f) => f.cert.source)).toEqual(["internal", "https://acme.example/p", "https://acme.example/p", "https://wiki.partner.example/page"]);
  expect(JSON.stringify(two)).not.toContain("s3cret");
  for (const bad of ["sources: wiki.partner.example", "sources: { a: 1 }", "sources:"]) {
    writeFileSync(join(root, ".stet/config.yml"), `publish:\n  ${bad}\n`);
    expect(buildFactsDoc(root, "acme.example").doc.facts[3]!.cert.source).toBe("internal");
  }
});

test("the program prints the sources that go out", () => {
  writeFileSync(join(root, "own.md"), "---\nstet:\n  status: unconfirmed\n  risk: low\n  public: true\n---\nOpen at 9.\n");
  attest(root, join(root, "own.md"), { by: "agent:x", result: "confirmed", evidence: "looked", source: "https://acme.example/p" });
  const p = Bun.spawnSync(["bun", join(import.meta.dir, "..", "src", "cli.ts"), "publish", "--origin", "acme.example", "--root", root, "--json"], { env: { ...process.env, NODE_ENV: "" } as Record<string, string> });
  expect(JSON.parse(p.stdout.toString()).sources).toEqual([{ file: "own.md", source: "https://acme.example/p" }]);
  expect(readFileSync(join(root, ".well-known/stet.json"), "utf8")).toContain("https://acme.example/p");
});
