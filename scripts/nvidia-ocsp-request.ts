// Operator / test-vector helper (not part of the stet CLI, no network): writes a DER OCSP request (RFC 6960) for one
// NVIDIA GPU certificate, CertID with SHA-384 (as nvtrust), and a nonce extension with the 32 bytes you give.
// The stapled answers in test/vectors/attestation/nvidia-hopper/ were made with it:
//   bun scripts/nvidia-ocsp-request.ts <issuer.pem> <cert.pem> <nonce hex, 64> <out.der>
//   curl -s --data-binary @out.der -H 'Content-Type: application/ocsp-request' http://ocsp.ndis.nvidia.com -o answer.der
import { createHash, X509Certificate } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { children, readTlv } from "../src/der";

const len = (n: number) => (n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]));
const tlv = (tag: number, ...v: Buffer[]) => {
  const b = Buffer.concat(v);
  return Buffer.concat([Buffer.from([tag]), len(b.length), b]);
};
const sha384 = (b: Buffer) => createHash("sha384").update(b).digest();

/** The CertID fields of `cert` under `issuer`: SHA-384 of the issuer name DER and of the issuer key BIT STRING bits. */
export function ocspCertId(certPem: string, issuerPem: string): Buffer {
  const cert = new X509Certificate(certPem);
  const issuer = new X509Certificate(issuerPem);
  const tbs = children(readTlv(Buffer.from(issuer.raw)).value)[0]!;
  const f = children(tbs.value);
  const o = f[0]!.tag === 0xa0 ? 1 : 0; // version
  const subject = f[o + 4]!; // serial, sigalg, issuer, validity, subject, spki
  const spki = children(f[o + 5]!.value)[1]!; // BIT STRING
  const subjectDer = Buffer.concat([Buffer.from([subject.tag]), len(subject.value.length), subject.value]);
  const certTbs = children(children(readTlv(Buffer.from(cert.raw)).value)[0]!.value);
  const serial = certTbs[certTbs[0]!.tag === 0xa0 ? 1 : 0]!;
  return tlv(
    0x30,
    tlv(0x30, Buffer.from("0609608648016503040202", "hex"), Buffer.from([0x05, 0x00])),
    tlv(0x04, sha384(subjectDer)),
    tlv(0x04, sha384(spki.value.subarray(1))),
    tlv(0x02, serial.value),
  );
}

export function ocspRequest(certPem: string, issuerPem: string, nonce: Buffer): Buffer {
  const nonceExt = tlv(0x30, Buffer.from("06092b0601050507300102", "hex"), tlv(0x04, tlv(0x04, nonce)));
  return tlv(0x30, tlv(0x30, tlv(0x30, tlv(0x30, ocspCertId(certPem, issuerPem))), tlv(0xa2, tlv(0x30, nonceExt))));
}

if (import.meta.main) {
  const [issuer, cert, nonce, out] = process.argv.slice(2);
  if (!issuer || !cert || !nonce || !/^[0-9a-f]{64}$/.test(nonce) || !out) {
    console.error("usage: bun scripts/nvidia-ocsp-request.ts <issuer.pem> <cert.pem> <nonce hex, 64> <out.der>");
    process.exit(2);
  }
  writeFileSync(out, ocspRequest(readFileSync(cert, "utf8"), readFileSync(issuer, "utf8"), Buffer.from(nonce, "hex")));
}
