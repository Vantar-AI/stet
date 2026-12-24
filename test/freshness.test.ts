import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { attest } from "../src/attest";
import { brief } from "../src/brief";
import { check } from "../src/check";
import { buildFactsDoc, discoverLink, fetchFactsDoc, headSnippet, verifyFactsDoc, writeDiscovery, LLMS_LINE } from "../src/publish";
import { renewQueue } from "../src/renew";
import { AGENT_RULES, RULES_START, withRules } from "../src/rules";
import { readFact, scan } from "../src/scan";
import { getFact } from "../src/serve";
import { checkSources, sourceFingerprint } from "../src/sources";
import { factValidity } from "../src/validity";

let root: string;
const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const run = (...args: string[]) => Bun.spawnSync(["bun", CLI, ...args, "--root", root], { env: { ...process.env, STET_TODAY: "2026-12-01" } });

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "stet-fresh-"));
  process.env.STET_TODAY = "2026-12-01";
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

const fact = (name: string, body: string, extra = "") => {
  writeFileSync(join(root, name), `---\ntitle: ${name}\n${extra}---\n${body}\n`);
  return join(root, name);
};

test("1. editing the text after the check invalidates the certificate; frontmatter edits do not", () => {
  const p = fact("price.md", "Pro: USD 49.");
  attest(root, p, { by: "agent:t", result: "confirmed", evidence: "pricing page", source: "https://x.test/p" });
  expect(factValidity(readFact(root, p))).toEqual({ valid: true });
  writeFileSync(p, readFileSync(p, "utf8").replace("title: price.md", "title: Price\ntags: [x]"));
  expect(factValidity(readFact(root, p))).toEqual({ valid: true });
  writeFileSync(p, readFileSync(p, "utf8").replace("USD 49", "USD 59"));
  expect(factValidity(readFact(root, p))).toEqual({ valid: false, reason: "changed" });
  expect(check(scan(root)).map((f) => f.code)).toContain("CHANGED");
  expect(renewQueue(scan(root))[0]).toMatchObject({ file: "price.md", why: "changed" });
  const g = getFact(root, "price.md", { agent: "agent:t", receipts: false });
  expect(g.withheld[0]).toMatchObject({ reason: "changed" });
  expect(g.withheld[0]!.next).toContain("stet attest price.md");
  // the published copy carries the hash too: a changed content fails on the reader's side as well
  attest(root, p, { by: "agent:t", result: "changed", evidence: "new price on the page", source: "https://x.test/p" });
  expect(factValidity(readFact(root, p)).valid).toBe(true);
});

test("2. agent rules: written once, replaced in place, never duplicated; brief summarizes", () => {
  const once = withRules("# My agent file\n\nSome rule.\n");
  const twice = withRules(once);
  expect(twice).toBe(once);
  expect(once.split(RULES_START).length).toBe(2);
  expect(withRules("")).toBe(AGENT_RULES);
  const r = run("init", "--agents-file", join(root, "AGENTS.md"));
  expect(r.exitCode).toBe(0);
  expect(readFileSync(join(root, ".stet", "AGENT_RULES.md"), "utf8")).toBe(AGENT_RULES);
  expect(readFileSync(join(root, "AGENTS.md"), "utf8")).toContain("Facts in this folder are checked by Stet");
  const p = fact("old.md", "Hours 9-17.");
  attest(root, p, { by: "agent:t", result: "confirmed", evidence: "contact page", source: "https://x.test/c" });
  writeFileSync(p, readFileSync(p, "utf8").replace(/expires: \S+/, "expires: 2026-11-01"));
  expect(brief(root)).toContain("1 expired");
  expect(brief(root)).toContain('First: "old.md"');
});

test("4. sources: quote and hash detect a changed source; a missing quote fails the attest", async () => {
  const src = join(root, "src.html");
  writeFileSync(src, `<html><script>var t=${Date.now()}</script><p>Pro plan: <b>USD 49</b> per month</p></html>`);
  const a = fact("a.md", "Pro: USD 49.");
  const b = fact("b.md", "Pro: USD 49 (no quote).");
  await expect(sourceFingerprint(root, src, "USD 99 per month")).rejects.toThrow("not in the source");
  attest(root, a, { by: "agent:t", result: "confirmed", evidence: "page", source: src, ...(await sourceFingerprint(root, src, "USD 49 per month")) });
  attest(root, b, { by: "agent:t", result: "confirmed", evidence: "page", source: src, ...(await sourceFingerprint(root, src)) });
  // only the script changes: the quote is still there, the visible text hash too
  writeFileSync(src, readFileSync(src, "utf8").replace(/var t=\d+/, "var t=1"));
  expect((await checkSources(root, scan(root))).map((r) => r.status)).toEqual(["unchanged", "unchanged"]);
  // the price changes
  writeFileSync(src, readFileSync(src, "utf8").replace("USD 49", "USD 59"));
  const res = await checkSources(root, scan(root));
  expect(res.map((r) => [r.file, r.status])).toEqual([["a.md", "quote_missing"], ["b.md", "changed"]]);
  const r = run("renew", "--sources", "--json");
  const q = JSON.parse(r.stdout.toString());
  expect(q.tasks.slice(0, 2).map((t: { why: string }) => t.why)).toEqual(["source_changed", "source_changed"]);
});

test("5. discovery: head snippet, llms.txt line once, headers block, page link, value for site builds", async () => {
  const p = fact("pro.md", "Pro plan: USD 49 per month.", `jsonld:\n  "@type": Offer\n  name: "Pro </script><script>x"\n  price: "49"\n  priceCurrency: USD\n`);
  attest(root, p, { by: "agent:t", result: "confirmed", evidence: "page", source: "https://x.test/p", subject: "pro-price", value: "USD 49 per month" });
  writeFileSync(p, readFileSync(p, "utf8").replace("  risk: low", "  risk: low\n  public: true"));
  const { doc } = buildFactsDoc(root, "acme.example");
  expect(doc.valid_until).toBe(doc.facts[0]!.cert.expires);
  expect(doc.facts[0]!.jsonld).toMatchObject({ "@context": "https://schema.org", "@type": "Offer", priceValidUntil: doc.facts[0]!.cert.expires });
  const head = headSnippet(doc);
  expect(head).toContain('<link rel="stet-facts"');
  expect(head).not.toContain("</script><script>x");
  const out = join(root, "site");
  writeFileSync(join(root, "llms.txt"), "# Acme\n");
  require("node:fs").mkdirSync(out);
  writeFileSync(join(out, "llms.txt"), "# Acme\n");
  writeDiscovery(out, doc, { headers: true });
  writeDiscovery(out, doc, { headers: true });
  expect(readFileSync(join(out, "llms.txt"), "utf8").split(LLMS_LINE).length).toBe(2);
  expect(readFileSync(join(out, "_headers"), "utf8").split("# stet:start").length).toBe(2);
  expect(existsSync(join(out, "stet-head.html"))).toBe(true);

  expect(discoverLink(null, '<head><link rel="stet-facts" href="/.well-known/stet.json"></head>')).toBe("/.well-known/stet.json");
  expect(discoverLink('</.well-known/stet.json>; rel="stet-facts"', "")).toBe("/.well-known/stet.json");
  const server: ReturnType<typeof Bun.serve> = Bun.serve({
    port: 0,
    fetch: (req: Request): Response => {
      const path = new URL(req.url).pathname;
      if (path === "/pricing") return new Response(`<html><head><link rel="stet-facts" href="/.well-known/stet.json"></head></html>`, { headers: { "content-type": "text/html" } });
      if (path === "/evil") return new Response(`<link rel="stet-facts" href="https://evil.example/x.json">`, { headers: { "content-type": "text/html" } });
      if (path === "/.well-known/stet.json") return Response.json(buildFactsDoc(root, `127.0.0.1:${server.port}`).doc);
      return new Response("no", { status: 404 });
    },
  });
  try {
    const { url, doc: d } = await fetchFactsDoc(`http://127.0.0.1:${server.port}/pricing`);
    expect(url).toEndWith("/.well-known/stet.json");
    expect(verifyFactsDoc(d, { origin: new URL(url).host }).ok).toBe(true);
    await expect(fetchFactsDoc(`http://127.0.0.1:${server.port}/evil`)).rejects.toThrow("another origin");
  } finally {
    server.stop(true);
  }
  expect(run("value", "pro-price").stdout.toString()).toBe("USD 49 per month\n");
  expect(run("value", "nope").exitCode).toBe(1);
});
