// Minimal deterministic CBOR (RFC 8949) for COSE_Sign1 signed statements (RECEIPTS.md, SCITT export).
// Only the types Stet needs: unsigned and negative integers, byte strings, text strings, arrays, maps,
// tags, false, true and null. No floats, no indefinite lengths. Encoding follows the core deterministic
// rules of RFC 8949 section 4.2.1: shortest argument, definite lengths, map keys sorted by their encoded
// bytes. The decoder only accepts input that encodes back to the same bytes, so a second encoding of the
// same value is rejected.

export class Tagged {
  constructor(
    readonly tag: number,
    readonly value: CborValue,
  ) {}
}

export type CborValue = number | bigint | string | Uint8Array | boolean | null | CborValue[] | Map<CborValue, CborValue> | Tagged;

const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);

function head(major: number, arg: number | bigint): Buffer {
  const n = BigInt(arg);
  if (n < 0n || n > 0xffffffffffffffffn) throw new Error("CBOR argument out of range");
  const m = major << 5;
  if (n < 24n) return Buffer.from([m | Number(n)]);
  if (n < 0x100n) return Buffer.from([m | 24, Number(n)]);
  if (n < 0x10000n) {
    const b = Buffer.alloc(3);
    b[0] = m | 25;
    b.writeUInt16BE(Number(n), 1);
    return b;
  }
  if (n < 0x100000000n) {
    const b = Buffer.alloc(5);
    b[0] = m | 26;
    b.writeUInt32BE(Number(n), 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = m | 27;
  b.writeBigUInt64BE(n, 1);
  return b;
}

/** Deterministic CBOR encoding of a value. Throws on floats and other types it does not support. */
export function encode(v: CborValue): Buffer {
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error("CBOR: only safe integers, no floats");
    return v >= 0 ? head(0, v) : head(1, -1 - v);
  }
  if (typeof v === "bigint") return v >= 0n ? head(0, v) : head(1, -1n - v);
  if (typeof v === "string") {
    const b = Buffer.from(v, "utf8");
    return Buffer.concat([head(3, b.length), b]);
  }
  if (v instanceof Uint8Array) return Buffer.concat([head(2, v.length), Buffer.from(v)]);
  if (v === false) return Buffer.from([0xf4]);
  if (v === true) return Buffer.from([0xf5]);
  if (v === null) return Buffer.from([0xf6]);
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(encode)]);
  if (v instanceof Map) {
    const entries = [...v.entries()].map(([k, x]) => [encode(k), encode(x)] as const);
    entries.sort((a, b) => Buffer.compare(a[0], b[0]));
    for (let i = 1; i < entries.length; i++) if (entries[i]![0].equals(entries[i - 1]![0])) throw new Error("CBOR: duplicate map key");
    return Buffer.concat([head(5, entries.length), ...entries.flatMap(([k, x]) => [k, x])]);
  }
  if (v instanceof Tagged) return Buffer.concat([head(6, v.tag), encode(v.value)]);
  throw new Error(`CBOR: unsupported type ${typeof v}`);
}

/** Decode exactly one CBOR item. Throws unless the input is the deterministic encoding of a supported value. */
export function decode(bytes: Uint8Array): CborValue {
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let pos = 0;
  const need = (n: number) => {
    if (pos + n > buf.length) throw new Error("CBOR: truncated");
  };
  const arg = (ai: number): bigint => {
    if (ai < 24) return BigInt(ai);
    const size = ai === 24 ? 1 : ai === 25 ? 2 : ai === 26 ? 4 : ai === 27 ? 8 : 0;
    if (!size) throw new Error("CBOR: indefinite length or reserved value");
    need(size);
    const n = size === 1 ? BigInt(buf[pos]!) : size === 2 ? BigInt(buf.readUInt16BE(pos)) : size === 4 ? BigInt(buf.readUInt32BE(pos)) : buf.readBigUInt64BE(pos);
    pos += size;
    return n;
  };
  const len = (n: bigint) => {
    if (n > BigInt(buf.length - pos)) throw new Error("CBOR: length beyond input");
    return Number(n);
  };
  const item = (depth: number): CborValue => {
    if (depth > 32) throw new Error("CBOR: nested too deep");
    need(1);
    const ib = buf[pos++]!;
    const major = ib >> 5;
    const ai = ib & 31;
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
      throw new Error("CBOR: floats and other simple values are not supported");
    }
    const n = arg(ai);
    switch (major) {
      case 0:
        return n <= MAX_SAFE ? Number(n) : n;
      case 1:
        return n < MAX_SAFE ? -1 - Number(n) : -1n - n;
      case 2: {
        const l = len(n);
        const out = new Uint8Array(buf.subarray(pos, pos + l));
        pos += l;
        return out;
      }
      case 3: {
        const l = len(n);
        const raw = buf.subarray(pos, pos + l);
        pos += l;
        const s = new TextDecoder("utf-8", { fatal: true }).decode(raw);
        return s;
      }
      case 4: {
        const l = len(n);
        const out: CborValue[] = [];
        for (let i = 0; i < l; i++) out.push(item(depth + 1));
        return out;
      }
      case 5: {
        const l = len(n);
        const m = new Map<CborValue, CborValue>();
        for (let i = 0; i < l; i++) {
          const k = item(depth + 1);
          if (typeof k !== "number" && typeof k !== "string") throw new Error("CBOR: map keys must be integers or text");
          if (m.has(k)) throw new Error("CBOR: duplicate map key");
          m.set(k, item(depth + 1));
        }
        return m;
      }
      case 6:
        if (n > MAX_SAFE) throw new Error("CBOR: tag out of range");
        return new Tagged(Number(n), item(depth + 1));
    }
    throw new Error("CBOR: bad major type");
  };
  const v = item(0);
  if (pos !== buf.length) throw new Error("CBOR: extra bytes after the item");
  if (!encode(v).equals(buf)) throw new Error("CBOR: not the deterministic encoding");
  return v;
}
