// Finds words of Stet in a text of a company, also in letters that only look the same (PAGES.md). For a page: a reader
// must not take "Vеrified" with a Cyrillic letter for a level. It compares whole words, so Stetson and Vantara are fine.
// This file runs in the browser too: no files, no network.

/** One letter of ours, and the letters of other alphabets that look like it. Marks and wide forms are gone before. */
const LIKE: Record<string, string> = {
  a: "аɑαΑАᴀᎪ", b: "вВΒЬᏴ", c: "сСϲⅽᏟ", d: "ԁɗđᴅᎠ", e: "еЕεΕєɛᴇᎬ", f: "ғƒϝ", g: "ɡԍᏀ", h: "һнНΗᎻ", i: "іІιΙıɪᎥ", k: "кКκΚᏦ", l: "ӏłʟᏞ", m: "мМΜᎷ",
  n: "пηΝոɴ", o: "оОοΟօøσᴏ", p: "рРρΡᏢ", r: "гʀᏒ", s: "ѕЅꜱςᏚ", t: "тТτΤᴛŧᎢ", u: "υսᴜ", v: "ѵνᴠᏙ", x: "хХχΧ", y: "уУγΥʏ", z: "ᴢΖ",
};
const OURS = new Map(Object.entries(LIKE).flatMap(([ours, list]) => [...list].map((x) => [x, ours] as const)));
const DIGIT: Record<string, string> = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "|": "i" };

const plain = (v: string): string =>
  [...v.normalize("NFKD").replace(/[\p{M}\p{Cf}]/gu, "")]
    .map((x) => OURS.get(x) ?? x)
    .join("")
    .replace(/(?<=\p{L})[013457|]|[013457|](?=\p{L})/gu, (d) => DIGIT[d]!);
/** The ways to read a text: as it is, "VerifiedAgent" as two words, and "V e r i f i e d" as one. */
const readings = (v: string): string[] => {
  const t = plain(v);
  return [t, t.replace(/(?<=\p{Ll})(?=\p{Lu})/gu, " "), t.replace(/(?<![\p{L}\p{N}])\p{L}(?:[\s._*-]+\p{L}(?![\p{L}\p{N}])){3,}/gu, (x) => x.replace(/[\s._*-]+/g, ""))];
};

/** The first of these words in the text. The words are in small letters of our alphabet. */
export function saysWord(v: string, words: readonly string[]): string | undefined {
  const re = new RegExp(`(?<![\\p{L}\\p{N}])(?:${words.join("|")})(?![\\p{L}\\p{N}])`, "iu");
  for (const r of readings(v)) {
    const m = re.exec(r);
    if (m) return m[0].toLowerCase();
  }
  return undefined;
}
