// The text of a source page (stet attest, stet sources). Its sha256 is stored in every certificate, so the linear cut
// must give exactly the text that the regular expressions of Stet 0.23 gave: they stay here as the reference.
import { expect, test } from "bun:test";
import { discoverLink } from "../src/publish";
import { sourceText } from "../src/sources";

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', "#39": "'", apos: "'", nbsp: " " };
const old = (raw: string) =>
  raw
    .replace(/<(script|style|noscript|template)[\s\S]*?<\/\1>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&(amp|lt|gt|quot|#39|apos|nbsp);/g, (_, e: string) => ENTITIES[e]!)
    .replace(/\s+/g, " ")
    .trim();
const oldLink = (html: string) => {
  for (const tag of html.match(/<link\b[^>]*>/gi) ?? []) if (/\brel=["']?stet-facts["'\s>]/i.test(tag)) return tag.match(/\bhref=["']([^"']+)["']/i)?.[1];
  return undefined;
};

/** A repeatable random number source (mulberry32). */
const random = (seed: number) => () => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};

const PAGE = `<!DOCTYPE html>\r\n<HTML lang="en"><head><title>Pro &amp; Team</title><STYLE type="text/css">a > b { color: red } /* </style > */</STYLE>\r\n<script>if (a < b && c > d) { document.write("<!-- x -->"); } // <\/script >\n</script><!-- a comment with <script> and > in it --></head><body data-x="a>b"><p>USD&nbsp;49 per month</p>\u0000<br/><noscript><img src="x"></noscript><template><p>hidden</p></template>\u{1F600} \uD83D x \uDE00 İ ſ K</body></HTML>`;
const SHAPES = [
  "", "plain text", "a < b and c > d", "<", ">", "<>", "<><p>x</p>", "<<p>>", "a<b", "<p", "<p>x</p", "</p>", "< p >x",
  "<script", "<script>", "<script>x", "<script>x</script", "<script>x</script >y</script>z", "<script>x</SCRIPT>y", "<SCRIPT>x</script>y", "<scripty>x</script>y", "<scriptx</script>",
  "<script><!--</script>-->x", "<!--<script>-->x</script>y", "<script>a</style>b</script>c", "<style>a<script>b</style>c</script>d", "<script>a</script><script>b", "<template><template>a</template>b</template>",
  "<!--", "<!---->x", "<!-->x-->y", "<!--->x-->y", "<!-- a -- > b -->c", "<!-- a", "-->", "<!--a--><!--b", "<! --a-->", "<!doctype html>x",
  "a\r\nb\r\n<p>\r\n</p>\tc\u00a0d\u2028e\ufefff", "\u0000<\u0000>\u0000", "<\uD83D>x\uDE00", "\uD83D<b>\uDE00", "İ<script>İ</script>İx", "ſ<ſcript>x</ſcript>y", "<\u212Aey>x", "<noscript>İİİ</NOSCRIPT>z",
  "&amp;lt;", "&lt;p&gt;", "&amp", "&nbsp;&nbsp;", "&#39;&apos;&quot;", "&copy;",
  PAGE, PAGE.slice(0, 300), PAGE.slice(200), PAGE.repeat(3), PAGE.toUpperCase(), PAGE.replaceAll(">", ""), PAGE.replaceAll("</script>", "</script"), PAGE.replaceAll("-->", ""),
];

test("the text of a page is byte for byte the text of 0.23: known shapes", () => {
  for (const s of SHAPES) expect([s, sourceText(s, true)]).toEqual([s, old(s)]);
  for (const s of SHAPES) expect(sourceText(s, false)).toBe(s.replace(/\s+/g, " ").trim());
});

test("the same for random pages", () => {
  const next = random(20261224);
  const bits = ["<", ">", "/", "!", "-", "--", " ", "\r\n", "\u0000", "a", "x<y", "İ", "ſ", "\uD83D", "\uDE00", "\u{1F600}", "<>", "<p>", "</p>", "<br/>", "<script", "<SCRIPT src=x>", "script", "</script>", "</Script>", "</script", "</script >", "<style>", "</style>", "<STYLE", "<noscript>", "</noscript>", "<template", "</TEMPLATE>", "<!--", "-->", "<!-->", "<!--->", "&amp;", "&lt;", "&gt;", "&nbsp;", '"', "'"];
  for (let i = 0; i < 100_000; i++) {
    let s = "";
    for (let k = 1 + next() * 16; k > 0; k--) s += bits[(next() * bits.length) | 0];
    if (sourceText(s, true) !== old(s)) expect([s, sourceText(s, true)]).toEqual([s, old(s)]);
  }
  // Cut pieces of a real page, put together again.
  for (let i = 0; i < 20_000; i++) {
    let s = "";
    for (let k = 0; k < 4; k++) {
      const a = (next() * PAGE.length) | 0;
      s += PAGE.slice(a, a + next() * 120);
    }
    if (sourceText(s, true) !== old(s)) expect([s, sourceText(s, true)]).toEqual([s, old(s)]);
  }
}, 30_000);

test("the facts link of a page is found as before", () => {
  const next = random(7);
  const bits = ["<link ", "<LINK", "<linker ", ">", "rel=stet-facts", 'rel="stet-facts"', " REL='stet-facts' ", 'rel="stylesheet"', ' href="/a.json"', " href='b'", " HREF=\"c>d\"", "<", "x", "\n", '"'];
  for (let i = 0; i < 50_000; i++) {
    let s = "";
    for (let k = 1 + next() * 12; k > 0; k--) s += bits[(next() * bits.length) | 0];
    if (discoverLink(null, s) !== oldLink(s)) expect([s, discoverLink(null, s)]).toEqual([s, oldLink(s)]);
  }
});

test("F115: five megabytes of any opening without its end take less than a second", () => {
  for (const s of ["<", "<>", "<a", "<script", "<style>", "<!--", "<script></style>", "<script></script", "<noscript><!--", "</script>", "&amp", "<link ", " \n"]) {
    const page = s.repeat(Math.ceil((5 << 20) / s.length));
    const t = performance.now();
    sourceText(page, true);
    discoverLink(null, page);
    expect([s, performance.now() - t < 1000]).toEqual([s, true]);
  }
  const t = performance.now();
  discoverLink("<".repeat(1 << 20), "");
  expect(performance.now() - t).toBeLessThan(1000);
}, 30_000);
