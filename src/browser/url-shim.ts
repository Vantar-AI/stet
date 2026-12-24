// domainToASCII for the url_host and email_domain rules of a mandate (argrules.ts). The command line and the browser use
// this one, so a certificate gets one answer: Node 24 takes broken names such as "xn--zz.example", and Node 20 does not.
// SECURITY CODE (rope 1): same rule as crypto-shim.ts. The result is the one of Node 20, or "" (refused), never a name
// that Node refuses. `new URL` uses the same IDNA rules (UTS 46) as Node. Node also cuts a name at / ? # \, drops tabs
// and line ends and decodes %41: argrules.ts refuses these before it calls, and this function refuses them too.
const PLAIN = /^[a-z0-9.\-\u0080-\u{10ffff}]+$/iu;

/** The letters of a punycode label (RFC 3492), without "xn--". undefined when it is not punycode. */
function decode(input: string): string | undefined {
  const dash = input.lastIndexOf("-");
  const out = dash > 0 ? [...input.slice(0, dash)].map((c) => c.charCodeAt(0)) : [];
  let n = 128, i = 0, bias = 72;
  for (let at = dash > 0 ? dash + 1 : 0; at < input.length; ) {
    const old = i;
    for (let w = 1, k = 36; ; k += 36) {
      const d = "abcdefghijklmnopqrstuvwxyz0123456789".indexOf(input[at++] ?? "?");
      if (d < 0) return undefined;
      i += d * w;
      const t = Math.min(Math.max(k - bias, 1), 26);
      if (d < t) break;
      w *= 36 - t;
      if (w > 0x7fffffff || i > 0x7fffffff) return undefined;
    }
    let delta = Math.floor((i - old) / (old === 0 ? 700 : 2));
    delta += Math.floor(delta / (out.length + 1));
    let k = 0;
    for (; delta > 455; k += 36) delta = Math.floor(delta / 35);
    bias = k + Math.floor((36 * delta) / (delta + 38));
    n += Math.floor(i / (out.length + 1));
    i %= out.length + 1;
    if (n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) return undefined;
    out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}

const hostOf = (name: string): string => {
  try {
    return new URL(`https://${name}/`).hostname;
  } catch {
    return "";
  }
};

// U+200C and U+200D join letters. Node allows them after a virama (and U+200C between some Arabic letters), Chrome
// everywhere. Here: only after a virama. So a Persian name with U+200C is refused: stricter than Node, never looser.
const LOOSE_JOINER = /(?<![\u094d\u09cd\u0a4d\u0acd\u0b4d\u0bcd\u0c4d\u0ccd\u0d4d\u0dca])[\u200c\u200d]/;

/**
 * A host name in ASCII (punycode, lowercase). "" when it is not one.
 * Chrome takes a name that is ASCII already without a look at its punycode ("xn--zz.example"), and Node refuses it. So
 * the xn-- labels are decoded here, and the letters must give the same name again.
 */
export function domainToASCII(domain: string): string {
  if (typeof domain !== "string" || !PLAIN.test(domain)) return "";
  const host = hostOf(domain);
  if (!/(?:^|\.)xn--/.test(host)) return host;
  const labels = host.split(".").map((l) => (l.startsWith("xn--") ? decode(l.slice(4)) : l));
  if (labels.some((l, i) => l === undefined || (host.split(".")[i] !== l && !/[^\x00-\x7f]/.test(l)))) return "";
  const letters = labels.join(".");
  return PLAIN.test(letters) && !LOOSE_JOINER.test(letters) && hostOf(letters) === host ? host : "";
}
