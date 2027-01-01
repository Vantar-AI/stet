// Strict JSON for attested inference (since 0.15): the inference policy file and provider documents.
// SECURITY CODE (rope 1): a provider document or policy with a key twice must never be read as "last one wins".
// Its own file so adapters (inference-*.ts) can use it without importing inference.ts (no import cycle).

/**
 * JSON.parse that refuses a key twice in one object, at any depth (JSON.parse keeps the last one silently).
 * Used for the inference policy file and the generic/1 document.
 */
export function parseStrictJson(text: string): unknown {
  const value = JSON.parse(text) as unknown; // throws on invalid JSON, so the scan below sees valid JSON only
  const stack: { obj: boolean; keys: Set<string>; expectKey: boolean }[] = [];
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === "{") stack.push({ obj: true, keys: new Set(), expectKey: true });
    else if (c === "[") stack.push({ obj: false, keys: new Set(), expectKey: false });
    else if (c === "}" || c === "]") stack.pop();
    else if (c === ",") {
      const top = stack[stack.length - 1];
      if (top?.obj) top.expectKey = true;
    } else if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      const top = stack[stack.length - 1];
      if (top?.obj && top.expectKey) {
        const key = JSON.parse(text.slice(i, j + 1)) as string; // decode escapes: "\u0061" and "a" are one key
        if (top.keys.has(key)) throw new Error(`duplicate key ${JSON.stringify(key)}`);
        top.keys.add(key);
        top.expectKey = false;
      }
      i = j;
    }
  }
  return value;
}

/** Since 0.31.1: deeper than any file of Stet. A deeper one only costs time. */
const MAX_DEPTH = 200;
/** No double needs more characters. A longer number is refused before anything reads it: work on its digits costs time. */
const MAX_NUMBER = 64;

function tooDeep(text: string): boolean {
  if (text.length <= MAX_DEPTH) return false;
  let depth = 0;
  for (let i = 0, inText = false; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inText) {
      if (c === 92) i++;
      else if (c === 34) inText = false;
    } else if (c === 34) inText = true;
    else if (c === 123 || c === 91) {
      if (++depth > MAX_DEPTH) return true;
    } else if (c === 125 || c === 93) depth--;
  }
  return false;
}

/** A number as digits and a power of ten, so that 1.0, 1 and 1e0 are equal. */
function plainNumber(x: string): string {
  const [, sign, int, frac = "", exp = "0"] = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(x)!;
  const all = `${int}${frac}`.replace(/^0+/, ""); // at most MAX_NUMBER characters here
  const digits = all.replace(/0+$/, "");
  return digits ? `${sign}${digits}e${BigInt(exp) - BigInt(frac.length) + BigInt(all.length - digits.length)}` : "0";
}
const sameNumber = (x: string): boolean => {
  if (x.length > MAX_NUMBER) return false;
  const n = Number(x);
  return Number.isFinite(n) && plainNumber(x) === plainNumber(String(n));
};
/** Is there a number that a double does not hold as it is written? `text` is valid JSON. One pass, also for a long text. */
function oddNumber(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 34) {
      for (i++; text.charCodeAt(i) !== 34; i++) if (text.charCodeAt(i) === 92) i++;
    } else if (c === 45 || (c >= 48 && c <= 57)) {
      const from = i;
      while (i < text.length && "0123456789.eE+-".includes(text[i]!)) i++;
      if (!sameNumber(text.slice(from, i))) return true;
      i--;
    }
  }
  return false;
}

/**
 * Since 0.31.1: why two readers can see different values in one signed text, or undefined. `value`: what JSON.parse made
 * of it. The signature covers the last of two equal keys, and another reader, or a person, can take the first one; a
 * number with more digits than a double has is another number somewhere else. Cheap for text that JSON.stringify wrote, as
 * Stet writes its files: such text has neither.
 */
export function ambiguous(text: string, value: unknown): string | undefined {
  if (tooDeep(text)) return `is nested deeper than ${MAX_DEPTH} levels`;
  if (JSON.stringify(value) === text) return undefined;
  try {
    parseStrictJson(text);
  } catch {
    return "has a key twice: readers can see different values in it";
  }
  return oddNumber(text) ? "has a number that readers can read in different ways" : undefined;
}

/** The text of a signed file is JSON, but not one that every reader reads in the same way. */
export class AmbiguousJson extends Error {}

/** JSON.parse for a signed file of others: throws AmbiguousJson when two readers can see different values in it. */
export function parseSigned(text: string): unknown {
  const v = JSON.parse(text) as unknown;
  const why = ambiguous(text, v);
  if (why !== undefined) throw new AmbiguousJson(`it ${why}`);
  return v;
}
