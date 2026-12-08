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

/** Check a consistency proof (RFC 9162 2.1.4.2): the tree of size `first` with root `firstRoot` is a prefix of the tree of size `second`. */
export function verifyConsistency(first: number, second: number, firstRoot: string, secondRoot: string, path: string[]): boolean {
  if (!Number.isSafeInteger(first) || !Number.isSafeInteger(second) || first < 1 || first > second) return false;
  if (!Array.isArray(path) || !path.every((p) => typeof p === "string" && /^[0-9a-f]{64}$/.test(p))) return false;
  if (first === second) return path.length === 0 && firstRoot === secondRoot;
  if (path.length === 0) return false;
  let p = path.map((x) => Buffer.from(x, "hex"));
  if ((first & (first - 1)) === 0) p = [Buffer.from(firstRoot, "hex"), ...p];
  let fn = first - 1;
  let sn = second - 1;
  while (fn % 2 === 1) {
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  let fr = p[0]!;
  let sr = p[0]!;
  for (const c of p.slice(1)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      while (fn % 2 === 0 && fn !== 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else sr = nodeHash(sr, c);
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && fr.toString("hex") === firstRoot && sr.toString("hex") === secondRoot;
}
