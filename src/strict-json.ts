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
