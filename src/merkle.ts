// Merkle tree over receipt lines, as in RFC 9162 (Certificate Transparency 2.0), section 2.1.
// Leaf hash = SHA-256(0x00 || line), node hash = SHA-256(0x01 || left || right).
// A signed checkpoint names the root of the first N receipts; an inclusion proof shows one receipt
// is among them without handing over the others.
import { createHash } from "node:crypto";

const h = (...parts: Buffer[]) => createHash("sha256").update(Buffer.concat(parts)).digest();
export const leafHash = (line: string) => h(Buffer.from([0]), Buffer.from(line, "utf8"));
const nodeHash = (l: Buffer, r: Buffer) => h(Buffer.from([1]), l, r);

/** Largest power of two smaller than n (n > 1). */
function split(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function mth(leaves: Buffer[]): Buffer {
  if (leaves.length === 0) return h();
  if (leaves.length === 1) return leaves[0]!;
  const k = split(leaves.length);
  return nodeHash(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}

/** Root of the tree over these lines (hex). */
export const merkleRoot = (lines: string[]) => mth(lines.map(leafHash)).toString("hex");

/** Audit path for leaf m in a tree of the given lines (RFC 9162 2.1.3.1), hex, bottom up. */
export function inclusionPath(lines: string[], m: number): string[] {
  if (m < 0 || m >= lines.length) throw new Error(`index ${m} is outside a tree of ${lines.length}`);
  const path = (leaves: Buffer[], i: number): Buffer[] => {
    if (leaves.length <= 1) return [];
    const k = split(leaves.length);
    return i < k ? [...path(leaves.slice(0, k), i), mth(leaves.slice(k))] : [...path(leaves.slice(k), i - k), mth(leaves.slice(0, k))];
  };
  return path(lines.map(leafHash), m).map((b) => b.toString("hex"));
}

/** Recompute the root from one line, its index, the tree size and the path (RFC 9162 2.1.3.2). */
export function rootFromPath(line: string, index: number, size: number, path: string[]): string | null {
  if (index < 0 || index >= size || !path.every((p) => /^[0-9a-f]{64}$/.test(p))) return null;
  let fn = index;
  let sn = size - 1;
  let r = leafHash(line);
  for (const p of path.map((x) => Buffer.from(x, "hex"))) {
    if (sn === 0) return null;
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      }
    } else r = nodeHash(r, p);
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 ? r.toString("hex") : null;
}

/** Consistency proof between the trees of the first m and all n lines (RFC 9162 2.1.4.1), hex. 0 < m <= n. */
export function consistencyPath(lines: string[], m: number): string[] {
  const n = lines.length;
  if (!Number.isInteger(m) || m < 1 || m > n) throw new Error(`size ${m} is outside 1..${n}`);
  const sub = (mm: number, leaves: Buffer[], b: boolean): Buffer[] => {
    if (mm === leaves.length) return b ? [] : [mth(leaves)];
    const k = split(leaves.length);
    return mm <= k ? [...sub(mm, leaves.slice(0, k), b), mth(leaves.slice(k))] : [...sub(mm - k, leaves.slice(k), false), mth(leaves.slice(0, k))];
  };
  return sub(m, lines.map(leafHash), true).map((x) => x.toString("hex"));
}

/**
 * Check a consistency proof: the tree of size `first` with root `firstRoot` is a prefix of the tree of size
 * `second` with root `secondRoot`. Same result as RFC 9162 2.1.4.2, computed by walking the SUBPROOF
 * structure of 2.1.4.1 for exactly (first, second): the path must have the length and order that structure
 * gives, be fully used, and lead to both roots. No 32-bit operators: sizes up to 2^53 - 1.
 * Note: a Merkle root does not encode its tree size. Where a size-n tree and a size-n+1 tree have the same
 * shape for this path, one proof fits both; the size is bound by the signed checkpoint, not by the proof.
 */
export function verifyConsistency(first: number, second: number, firstRoot: string, secondRoot: string, path: string[]): boolean {
  if (!Number.isSafeInteger(first) || !Number.isSafeInteger(second) || first < 1 || first > second) return false;
  if (!/^[0-9a-f]{64}$/.test(firstRoot) || !/^[0-9a-f]{64}$/.test(secondRoot)) return false;
  if (!Array.isArray(path) || path.length > 128 || !path.every((p) => typeof p === "string" && /^[0-9a-f]{64}$/.test(p))) return false;
  const stack = path.map((x) => Buffer.from(x, "hex"));
  const first0 = Buffer.from(firstRoot, "hex");
  const pop = () => stack.pop();
  // Mirrors SUBPROOF(m, D[n], b): the last path element belongs to the top level, so it is taken first.
  const rec = (m: number, n: number, b: boolean): { old: Buffer; next: Buffer } | null => {
    if (m === n) {
      if (b) return { old: first0, next: first0 };
      const h = pop();
      return h ? { old: h, next: h } : null;
    }
    const k = split(n);
    if (m <= k) {
      const right = pop();
      if (!right) return null;
      const r = rec(m, k, b);
      return r && { old: r.old, next: nodeHash(r.next, right) };
    }
    const left = pop();
    if (!left) return null;
    const r = rec(m - k, n - k, false);
    return r && { old: nodeHash(left, r.old), next: nodeHash(left, r.next) };
  };
  const r = rec(first, second, true);
  return !!r && stack.length === 0 && r.old.equals(first0) && r.next.toString("hex") === secondRoot;
}
