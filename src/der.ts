// Minimal DER reader (X.690) for the X.509 extensions that attestation needs (tee.ts). Read-only, strict:
// definite lengths only, no trailing bytes where a single value is expected. Not a general ASN.1 library.

export interface Tlv {
  tag: number; // the first identifier byte (class, constructed bit, tag number < 31)
  value: Buffer; // the content octets
  end: number; // offset after this TLV in the input
}

/** Read one TLV at `at`. Throws on high tag numbers, indefinite or non-minimal lengths, and overruns. */
export function readTlv(b: Buffer, at = 0): Tlv {
  if (at + 2 > b.length) throw new Error("DER: truncated");
  const tag = b[at]!;
  if ((tag & 0x1f) === 0x1f) throw new Error("DER: high tag numbers are not supported");
  let len = b[at + 1]!;
  let p = at + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error("DER: bad length");
    if (p + n > b.length) throw new Error("DER: truncated");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[p + i]!;
    if (len < 0x80 || b[p] === 0) throw new Error("DER: non-minimal length");
    p += n;
  }
  if (p + len > b.length) throw new Error("DER: truncated");
  return { tag, value: b.subarray(p, p + len), end: p + len };
}

/** All TLVs inside a constructed value. */
export function children(v: Buffer): Tlv[] {
  const out: Tlv[] = [];
  let at = 0;
  while (at < v.length) {
    const t = readTlv(v, at);
    out.push(t);
    at = t.end;
  }
  return out;
}

/** Dotted text of an OBJECT IDENTIFIER's content octets. */
export function oidText(v: Buffer): string {
  if (!v.length) throw new Error("DER: empty OID");
  const parts: number[] = [];
  let n = 0;
  let start = true;
  for (const byte of v) {
    // A subidentifier never starts with 0x80 (non-minimal), and stays below 2^53.
    if (start && byte === 0x80) throw new Error("DER: non-minimal OID arc");
    n = n * 128 + (byte & 0x7f);
    if (n > Number.MAX_SAFE_INTEGER) throw new Error("DER: OID arc too large");
    start = !(byte & 0x80);
    if (start) {
      parts.push(n);
      n = 0;
    }
  }
  if (!start) throw new Error("DER: truncated OID");
  const first = parts.shift()!;
  const a = first < 40 ? 0 : first < 80 ? 1 : 2;
  return [a, first - a * 40, ...parts].join(".");
}

/** Unsigned value of a DER INTEGER's content octets (up to 2^53). */
export function intValue(v: Buffer): number {
  if (!v.length || v.length > 7 || v[0]! & 0x80) throw new Error("DER: bad or negative INTEGER");
  if (v.length > 1 && v[0] === 0 && !(v[1]! & 0x80)) throw new Error("DER: non-minimal INTEGER");
  let n = 0;
  for (const byte of v) n = n * 256 + byte;
  return n;
}

/** The extensions of an X.509 certificate (DER): OID text to the extnValue content (the inner DER). */
export function certExtensions(der: Buffer): Map<string, Buffer> {
  const cert = readTlv(der);
  if (cert.tag !== 0x30 || cert.end !== der.length) throw new Error("DER: not a certificate");
  const tbs = children(cert.value)[0];
  if (!tbs || tbs.tag !== 0x30) throw new Error("DER: no tbsCertificate");
  const out = new Map<string, Buffer>();
  const ext = children(tbs.value).find((t) => t.tag === 0xa3);
  if (!ext) return out;
  const seq = readTlv(ext.value);
  if (seq.tag !== 0x30) throw new Error("DER: bad extensions");
  for (const e of children(seq.value)) {
    const parts = children(e.value);
    const oid = parts[0];
    const val = parts[parts.length - 1];
    if (!oid || oid.tag !== 0x06 || !val || val.tag !== 0x04) throw new Error("DER: bad extension");
    const id = oidText(oid.value);
    if (out.has(id)) throw new Error(`DER: extension ${id} twice`);
    out.set(id, val.value);
  }
  return out;
}
