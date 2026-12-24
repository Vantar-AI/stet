// What `stet publish` gives out (F70): the title and the schema.org data of a fact only as they were checked.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { attest, sign } from "../src/attest";
import { factMeta, metaHash } from "../src/meta";
import { buildFactsDoc, headSnippet, verifyFactsDoc } from "../src/publish";
import { readFact } from "../src/scan";
import { factValidity } from "../src/validity";
import { keyPair } from "./helpers/registry-world";

let tmp: string;
let root: string;
const keep = { ...process.env };
const anna = keyPair();
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-pm-")));
  root = join(tmp, "facts");
  mkdirSync(join(root, ".stet"), { recursive: true });
  process.env.STET_STATE_DIR = join(tmp, "state");
});
afterEach(() => {
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});
const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const at = (n: string) => join(root, n);
const text = (n: string) => readFileSync(at(n), "utf8");
const edit = (n: string, from: string | RegExp, to: string) => {
  const t = text(n).replace(from, to);
  expect(t).not.toBe(text(n));
  writeFileSync(at(n), t);
};
const LD = "title: Pro plan\njsonld:\n  \"@type\": Offer\n  price: 49.00\n  priceCurrency: USD\n";
const write = (n: string, head = LD) => writeFileSync(at(n), `---\n${head}stet:\n  status: unconfirmed\n  risk: low\n  public: true\n---\nPro plan: USD 49 per month.\n`);
const people = () => writeFileSync(at(".stet/people.yml"), JSON.stringify({ people: [{ id: "person:anna@acme.example", key: anna.pem }] }));
const check = (n: string, risk?: "low" | "high") => attest(root, at(n), { by: "agent:x", result: "confirmed", evidence: "looked", source: "https://acme.example/p", risk });
const person = (n: string, key: typeof anna | undefined = anna) => sign(root, at(n), "person:anna@acme.example", undefined, key?.priv);
const pub = () => buildFactsDoc(root, "acme.example");
const shown = (n: string) => {
  const f = pub().doc.facts.find((x) => x.path === n)!;
  return [f.title, (f.jsonld as { price?: number } | undefined)?.price];
};

test("F70: a fact goes out with the title and the data that a person signed, and without them after a change", () => {
  people();
  write("p.md");
  expect(check("p.md", "high").meta_signature).toBeUndefined();
  const c = person("p.md");
  expect([c.meta_sha256, c.meta_signature]).toEqual([expect.stringMatching(/^[0-9a-f]{64}$/), expect.stringMatching(/^[A-Za-z0-9+/]{86}==$/)]);
  expect([shown("p.md"), pub().meta]).toEqual([["Pro plan", 49], []]);
  const good = text("p.md");
  const edits: [string | RegExp, string][] = [
    ["price: 49.00", "price: 4.90"],
    ["title: Pro plan", "title: Free plan"],
    ["title: Pro plan\n", ""],
    ["priceCurrency: USD", "priceCurrency: USD\n  seller: evil"],
  ];
  for (const [from, to] of edits) {
    writeFileSync(at("p.md"), good);
    edit("p.md", from, to);
    const r = pub();
    expect(factValidity(readFact(root, at("p.md"))).valid).toBe(true); // the fact itself still holds, as in 0.23
    expect([shown("p.md"), r.doc.facts[0]!.content]).toEqual([[undefined, undefined], "Pro plan: USD 49 per month."]);
    expect(r.meta).toEqual([{ file: "p.md", published: false, why: expect.stringContaining("changed"), next: expect.stringContaining("stet sign p.md --by person:") }]);
    expect(headSnippet(r.doc)).not.toContain("ld+json");
  }
  // Somebody who can write the file can also write a new hash, but not the person's signature over it.
  writeFileSync(at("p.md"), good);
  edit("p.md", "price: 49.00", "price: 4.90");
  const forged = metaHash(factMeta(readFact(root, at("p.md")).frontmatter))!;
  edit("p.md", c.meta_sha256!, forged);
  expect([shown("p.md"), pub().meta[0]!.why]).toEqual([[undefined, undefined], expect.stringContaining("not signed")]);
  edit("p.md", c.meta_signature!, c.signature!);
  expect(shown("p.md")).toEqual([undefined, undefined]);
  // The repair: the person looks at them and signs again.
  person("p.md");
  expect([shown("p.md"), pub().meta]).toEqual([["Pro plan", 4.9], []]);
});

test("the signature over the data belongs to one fact and one check", () => {
  people();
  for (const n of ["a.md", "b.md"]) {
    write(n);
    check(n, "high");
  }
  const a = person("a.md");
  const b = person("b.md");
  expect(a.meta_sha256).toBe(b.meta_sha256!);
  edit("b.md", b.meta_signature!, a.meta_signature!);
  expect([shown("a.md"), shown("b.md")]).toEqual([["Pro plan", 49], [undefined, undefined]]);
  expect(pub().meta.map((m) => m.next)).toEqual(["stet sign b.md --by person:anna@acme.example --key <private.pem>"]);
  // An agent that attests again drops the person's word on both.
  expect(check("a.md")).toMatchObject({ status: "pending_sign", signature: undefined, meta_signature: undefined });
});

test("facts from before 0.24 keep their validity: a high-risk one goes out without title and data, a low-risk one with a warning", () => {
  people();
  write("high.md");
  write("low.md");
  writeFileSync(at("none.md"), "---\nstet:\n  status: unconfirmed\n  risk: low\n  public: true\n---\nNo title.\n");
  check("high.md", "high");
  person("high.md");
  for (const n of ["low.md", "none.md"]) check(n);
  expect(readFact(root, at("none.md")).cert!.meta_sha256).toBeUndefined();
  for (const n of ["high.md", "low.md"]) writeFileSync(at(n), text(n).replace(/^  meta_\w+:.*\n/gm, ""));
  const r = pub();
  expect(r.skipped).toEqual([]);
  expect([shown("high.md"), shown("low.md"), shown("none.md")]).toEqual([[undefined, undefined], ["Pro plan", 49], [undefined, undefined]]);
  expect(r.meta.map((m) => [m.file, m.published, /before 0\.24/.test(m.why), m.next.split(" ").slice(0, 3).join(" ")])).toEqual([
    ["high.md", false, true, "stet sign high.md"],
    ["low.md", true, true, "stet attest low.md"],
  ]);
  // A low-risk fact that was checked with the field and changed since: left out too.
  check("low.md");
  edit("low.md", "price: 49.00", "price: 4.90");
  expect(shown("low.md")).toEqual([undefined, undefined]);
  expect(pub().meta.find((m) => m.file === "low.md")).toMatchObject({ published: false, next: expect.stringContaining("stet attest low.md") });
});

test("the repair command can be pasted, whatever the file is called", () => {
  for (const [n, says] of [["a $(b).md", "stet attest 'a $(b).md' --by "], ["it's a plan.md", "stet attest 'it'\\''s a plan.md' --by "], ["it's $(b).md", "Rename the file first"]] as const) {
    write(n);
    check(n);
    edit(n, "price: 49.00", "price: 4.90");
    expect(pub().meta.find((m) => m.file === n)!.next).toStartWith(says);
  }
});

test("without people.yml the hash of the signer's check is enough, and the reader gets no internal field", () => {
  write("p.md");
  check("p.md", "high");
  person("p.md", undefined);
  expect([shown("p.md"), pub().meta]).toEqual([["Pro plan", 49], []]);
  edit("p.md", "price: 49.00", "price: 4.90");
  expect(shown("p.md")).toEqual([undefined, undefined]);
  const { doc } = pub();
  expect(JSON.stringify(doc)).not.toContain("meta_s");
  expect(verifyFactsDoc(doc, { origin: "acme.example" })).toMatchObject({ ok: true, facts: [{ valid: true }] });
});

test("the program shows what is signed, and names each fact that goes out without title and data", () => {
  people();
  write("p.md");
  check("p.md", "high");
  writeFileSync(join(tmp, "anna.pem"), anna.priv.export({ type: "pkcs8", format: "pem" }));
  const cli = (...a: string[]) => Bun.spawnSync(["bun", CLI, ...a, "--root", root], { env: { ...process.env, NODE_ENV: "" } as Record<string, string> });
  const s = cli("sign", "p.md", "--by", "person:anna@acme.example", "--key", join(tmp, "anna.pem"), "--json");
  expect(JSON.parse(s.stdout.toString())).toMatchObject({ ok: true, signed_with_text: { title: "Pro plan", jsonld: { "@type": "Offer", price: 49 } } });
  edit("p.md", "price: 49.00", "price: 4.90");
  const p = cli("publish", "--origin", "acme.example", "--out", join(tmp, "site"), "--json");
  expect([p.exitCode, JSON.parse(p.stdout.toString()).meta]).toEqual([0, [{ file: "p.md", published: false, why: expect.any(String), next: expect.stringContaining("stet sign p.md") }]]);
});

test("G5-004: stet sign shows title and jsonld before it signs, and warns when they are not what was checked", () => {
  people();
  const pem = anna.priv.export({ type: "pkcs8", format: "pem" }) as string;
  const cli = () => {
    const p = Bun.spawnSync(["bun", join(import.meta.dir, "..", "src", "cli.ts"), "sign", "p.md", "--by", "person:anna@acme.example", "--key", "-", "--root", root, "--json"], { stdin: Buffer.from(pem) });
    return { out: JSON.parse(p.stdout.toString()) as { ok: boolean; warnings?: string[] }, err: p.stderr.toString() };
  };
  write("p.md");
  check("p.md", "high");
  let r = cli();
  expect([r.out.ok, r.out.warnings]).toEqual([true, undefined]);
  expect(r.err).toMatch(/title: Pro plan\n.*jsonld: \{"@type":"Offer","price":49/);
  expect(r.err).not.toContain("warning");
  check("p.md");
  edit("p.md", "price: 49.00", "price: 4.90");
  r = cli();
  expect(r.out.warnings).toEqual([expect.stringContaining("changed after the last check")]);
  expect(r.err).toMatch(/jsonld: .*4\.9[\s\S]*\n.*warning: title or jsonld was changed/);
  // An agent with an older Stet stored no hash.
  check("p.md");
  writeFileSync(at("p.md"), text("p.md").replace(/^  meta_\w+:.*\n/gm, ""));
  r = cli();
  expect(r.out.warnings).toEqual([expect.stringContaining("does not cover title or jsonld")]);
}, 30_000);
