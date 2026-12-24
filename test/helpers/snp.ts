// Test-only: a fake AMD SEV-SNP chain (ARK -> ASK -> VCEK, all ECDSA P-384) and signed reports.
// Real AMD roots use RSA-PSS; the real Milan sample in test/vectors/attestation covers that path.
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";

const len = (n: number) => (n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]));
const tlv = (tag: number, v: Buffer) => Buffer.concat([Buffer.from([tag]), len(v.length), v]);
const seq = (...x: Buffer[]) => tlv(0x30, Buffer.concat(x));
const set = (...x: Buffer[]) => tlv(0x31, Buffer.concat(x));
const octet = (v: Buffer) => tlv(0x04, v);
const int = (n: number) => {
  let h = n.toString(16);
  if (h.length % 2) h = `0${h}`;
  let b = Buffer.from(h, "hex");
  if (b[0]! & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return tlv(0x02, b);
};
function oid(text: string): Buffer {
  const p = text.split(".").map(Number);
  const out = [p[0]! * 40 + p[1]!];
  for (const n of p.slice(2)) {
    const bytes = [n & 0x7f];
    for (let v = n >> 7; v > 0; v >>= 7) bytes.unshift((v & 0x7f) | 0x80);
    out.push(...bytes);
  }
  return tlv(0x06, Buffer.from(out));
}
const name = (cn: string) => seq(set(seq(oid("2.5.4.3"), tlv(0x0c, Buffer.from(cn)))));
const utc = (d: Date) => tlv(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z"));
const ECDSA_SHA384 = seq(oid("1.2.840.10045.4.3.3"));

export interface CertInput {
  subject: string;
  issuer: string;
  publicKey: KeyObject;
  signer: KeyObject;
  serial: number;
  notBefore?: Date;
  notAfter?: Date;
  ca?: boolean;
  extensions?: [string, Buffer][]; // OID, extnValue content
}

export function makeCert(c: CertInput): string {
  const exts: Buffer[] = [];
  if (c.ca) exts.push(seq(oid("2.5.29.19"), tlv(0x01, Buffer.from([0xff])), octet(seq(tlv(0x01, Buffer.from([0xff]))))));
  for (const [o, v] of c.extensions ?? []) exts.push(seq(oid(o), octet(v)));
  const tbs = seq(
    tlv(0xa0, int(2)),
    int(c.serial),
    ECDSA_SHA384,
    name(c.issuer),
    seq(utc(c.notBefore ?? new Date("2024-01-01T00:00:00Z")), utc(c.notAfter ?? new Date("2040-01-01T00:00:00Z"))),
    name(c.subject),
    c.publicKey.export({ type: "spki", format: "der" }),
    ...(exts.length ? [tlv(0xa3, seq(...exts))] : []),
  );
  const sig = sign("sha384", tbs, c.signer);
  const der = seq(tbs, ECDSA_SHA384, tlv(0x03, Buffer.concat([Buffer.from([0]), sig])));
  return `-----BEGIN CERTIFICATE-----\n${der.toString("base64").replace(/.{64}/g, "$&\n").replace(/\n?$/, "\n")}-----END CERTIFICATE-----\n`;
}

const p384 = () => generateKeyPairSync("ec", { namedCurve: "secp384r1" });

export interface SnpOpts {
  chipId?: Buffer;
  tcb?: { bl: number; tee: number; snp: number; ucode: number };
  vcekNotAfter?: Date;
  product?: string;
}

/** A fresh fake chain. `vcekExt` lets a test give the VCEK other TCB or hwID values than the report. */
export function makeChain(o: SnpOpts = {}) {
  const ark = p384();
  const ask = p384();
  const vcek = p384();
  const chipId = o.chipId ?? Buffer.alloc(64, 0xab);
  const t = o.tcb ?? { bl: 3, tee: 0, snp: 8, ucode: 115 };
  const i = (n: number) => int(n);
  const arkPem = makeCert({ subject: "ARK-Test", issuer: "ARK-Test", publicKey: ark.publicKey, signer: ark.privateKey, serial: 1, ca: true });
  const askPem = makeCert({ subject: "SEV-Test", issuer: "ARK-Test", publicKey: ask.publicKey, signer: ark.privateKey, serial: 2, ca: true });
  const vcekPem = makeCert({
    subject: "SEV-VCEK",
    issuer: "SEV-Test",
    publicKey: vcek.publicKey,
    signer: ask.privateKey,
    serial: 3,
    notAfter: o.vcekNotAfter,
    extensions: [
      ["1.3.6.1.4.1.3704.1.2", tlv(0x16, Buffer.from(o.product ?? "Genoa-B1"))],
      ["1.3.6.1.4.1.3704.1.3.1", i(t.bl)],
      ["1.3.6.1.4.1.3704.1.3.2", i(t.tee)],
      ["1.3.6.1.4.1.3704.1.3.3", i(t.snp)],
      ["1.3.6.1.4.1.3704.1.3.8", i(t.ucode)],
      ["1.3.6.1.4.1.3704.1.4", octet(chipId)],
    ],
  });
  return { ark, ask, vcek, pems: [vcekPem, askPem, arkPem], chipId, tcb: t };
}

export interface ReportInput {
  reportData: Buffer; // 64 bytes
  measurement?: Buffer; // 48 bytes
  chipId: Buffer;
  tcb: { bl: number; tee: number; snp: number; ucode: number };
  launchTcb?: { bl: number; tee: number; snp: number; ucode: number }; // default: tcb
  committedTcb?: { bl: number; tee: number; snp: number; ucode: number }; // default: tcb
  policy?: bigint; // default 0x30000 (SMT allowed, reserved bit 17, no debug)
  signingKey?: number; // SIGNING_KEY field, 0 = VCEK
  version?: number;
  vmpl?: number;
  tail?: Buffer; // bytes after the signature (0x330..), not signed
  hostData?: Buffer; // HOST_DATA (32 bytes at 0xC0), default zero
}

export const MEASUREMENT = Buffer.alloc(48, 0x5a);

/** A 1184-byte report signed by `vcek` (r and s little-endian in 72-byte fields, as AMD writes them). */
export function makeReport(r: ReportInput, vcek: KeyObject): Buffer {
  const b = Buffer.alloc(0x4a0);
  b.writeUInt32LE(r.version ?? 3, 0);
  b.writeBigUInt64LE(r.policy ?? 0x30000n, 0x08);
  b.writeUInt32LE(r.vmpl ?? 0, 0x30);
  b.writeUInt32LE(1, 0x34);
  b.writeUInt32LE((r.signingKey ?? 0) << 2, 0x48);
  r.reportData.copy(b, 0x50);
  (r.measurement ?? MEASUREMENT).copy(b, 0x90);
  r.hostData?.copy(b, 0xc0);
  for (const [o, t] of [[0x180, r.tcb], [0x1e0, r.committedTcb ?? r.tcb], [0x1f0, r.launchTcb ?? r.tcb]] as const) {
    b[o] = t.bl;
    b[o + 1] = t.tee;
    b[o + 6] = t.snp;
    b[o + 7] = t.ucode;
  }
  r.chipId.copy(b, 0x1a0);
  const sig = sign("sha384", b.subarray(0, 0x2a0), { key: vcek, dsaEncoding: "ieee-p1363" });
  const le = (x: Buffer) => Buffer.concat([Buffer.from(x).reverse(), Buffer.alloc(24)]);
  le(sig.subarray(0, 48)).copy(b, 0x2a0);
  le(sig.subarray(48)).copy(b, 0x2a0 + 72);
  r.tail?.copy(b, 0x330);
  return b;
}

