// Regenerates test/vectors/attestation/nvidia-test-root: a synthetic Hopper-shaped GPU chain under a TEST root (never
// the pinned NVIDIA root), a report re-signed by the test leaf, and OCSP answers (good, revoked, no nonce, no
// nextUpdate, responder by name). Needs the openssl command (3.x). Only public material is kept: every private key
// lives in a temp folder that is deleted at the end.
//   bun scripts/make-nvidia-vectors.ts
import { createPrivateKey, sign, X509Certificate } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { NVIDIA_SIG_LEN } from "../src/tee-nvidia";
import { ocspRequest } from "./nvidia-ocsp-request";

const here = join(import.meta.dir, "..", "test", "vectors", "attestation");
const out = join(here, "nvidia-test-root");
mkdirSync(out, { recursive: true });
const tmp = mkdtempSync(join(tmpdir(), "stet-nvidia-vec-"));
const T = (f: string) => join(tmp, f);

function ssl(...args: string[]): string {
  const r = Bun.spawnSync(["openssl", ...args], { cwd: tmp, stdout: "pipe", stderr: "pipe" });
  if (r.exitCode !== 0) throw new Error(`openssl ${args.join(" ")}: ${r.stderr.toString()}`);
  return r.stdout.toString();
}

// The nonce of every synthetic answer and of the synthetic report (not the nonce of the real nvtrust sample).
const NONCE = "5e7e7e5700000000000000000000000000000000000000000000000000000001";

const real = Buffer.from(readFileSync(join(here, "nvidia-hopper", "hopperAttestationReport.txt"), "utf8").trim(), "hex");

function key(name: string) {
  ssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", `${name}.key`);
}
function ext(name: string, lines: string[]) {
  writeFileSync(T(`${name}.ext`), `${lines.join("\n")}\n`);
}
const CA = ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign,cRLSign", "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid"];
const RESP = ["basicConstraints=CA:FALSE", "keyUsage=critical,digitalSignature", "extendedKeyUsage=critical,OCSPSigning", "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid"];
function issue(name: string, subj: string, issuer: string, lines: string[], serial: string) {
  key(name);
  ssl("req", "-new", "-key", `${name}.key`, "-subj", subj, "-out", `${name}.csr`);
  ext(name, lines);
  ssl("x509", "-req", "-in", `${name}.csr`, "-CA", `${issuer}.pem`, "-CAkey", `${issuer}.key`, "-set_serial", `0x${serial}`, "-days", "36500", "-sha384", "-extfile", `${name}.ext`, "-out", `${name}.pem`);
}

// Root, self-signed.
key("root");
writeFileSync(T("root.cnf"), "[req]\ndistinguished_name=dn\n[dn]\n[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n");
ssl("req", "-new", "-x509", "-key", "root.key", "-subj", "/O=Stet test/CN=Stet TEST NVIDIA Device Identity CA (not NVIDIA)", "-days", "36500", "-sha384", "-set_serial", "0x01", "-extensions", "v3", "-config", "root.cnf", "-out", "root.pem");
issue("identity", "/O=Stet test/CN=NVIDIA GH100 Identity", "root", CA, "1001");
issue("ica", "/O=Stet test/CN=Stet TEST GH100 Provisioner ICA", "identity", CA, "1002");
issue("brom", "/O=Stet test/CN=GH100 A01 GSP BROM (Stet TEST)", "ica", ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign", "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid"], "1003");
// Leaf with the TCG DICE FWID extension { 1, key, { sha384, fwid } } (the key: the leaf's own, as a placeholder).
key("leaf");
ssl("pkey", "-in", "leaf.key", "-pubout", "-outform", "DER", "-out", "leaf.spki");
const spki = readFileSync(T("leaf.spki"));
const der = (tag: number, ...v: Buffer[]) => {
  const b = Buffer.concat(v);
  const l = b.length < 0x80 ? Buffer.from([b.length]) : b.length < 0x100 ? Buffer.from([0x81, b.length]) : Buffer.from([0x82, b.length >> 8, b.length & 0xff]);
  return Buffer.concat([Buffer.from([tag]), l, b]);
};
// The real report's FWID opaque field: find type 20 (0x14 0x00), size 48 (0x30 0x00).
const at = real.indexOf(Buffer.from([0x14, 0x00, 0x30, 0x00]));
const realFwid = real.subarray(at + 4, at + 52);
const fwidExt = der(0x30, der(0x02, Buffer.from([1])), spki, der(0x30, Buffer.from("0609608648016503040202", "hex"), der(0x04, realFwid)));
ssl("req", "-new", "-key", "leaf.key", "-subj", "/O=Stet test/CN=GH100 A01 GSP FMC LF (Stet TEST)", "-out", "leaf.csr");
ext("leaf", ["keyUsage=critical,digitalSignature", "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid", `2.23.133.5.4.1=DER:${fwidExt.toString("hex")}`]);
ssl("x509", "-req", "-in", "leaf.csr", "-CA", "brom.pem", "-CAkey", "brom.key", "-set_serial", "0x1004", "-days", "36500", "-sha384", "-extfile", "leaf.ext", "-out", "leaf.pem");

// A second leaf (same BROM) whose FWID is not the report's, and the report signed by it: fwid_mismatch.
const otherFwid = Buffer.from(realFwid);
otherFwid[0]! ^= 0xff;
key("leaf2");
ssl("req", "-new", "-key", "leaf2.key", "-subj", "/O=Stet test/CN=GH100 A01 GSP FMC LF (Stet TEST other FWID)", "-out", "leaf2.csr");
ext("leaf2", ["keyUsage=critical,digitalSignature", "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid", `2.23.133.5.4.1=DER:${der(0x30, der(0x02, Buffer.from([1])), spki, der(0x30, Buffer.from("0609608648016503040202", "hex"), der(0x04, otherFwid))).toString("hex")}`]);
ssl("x509", "-req", "-in", "leaf2.csr", "-CA", "brom.pem", "-CAkey", "brom.key", "-set_serial", "0x1005", "-days", "36500", "-sha384", "-extfile", "leaf2.ext", "-out", "leaf2.pem");

// OCSP responders, each issued by the issuer of the certificate it answers for.
issue("resp-brom", "/O=Stet test/CN=Stet TEST OCSP Responder ICA", "ica", RESP, "2001");
issue("resp-ica", "/O=Stet test/CN=Stet TEST OCSP Responder Identity", "identity", RESP, "2002");
issue("resp-identity", "/O=Stet test/CN=Stet TEST OCSP Responder Root", "root", RESP, "2003");

// The report: the real nvtrust report with the synthetic nonce, re-signed by the test leaf.
const rep = Buffer.from(real);
Buffer.from(NONCE, "hex").copy(rep, 4);
const signed = rep.subarray(0, rep.length - NVIDIA_SIG_LEN);
const sig = sign("sha384", signed, { key: createPrivateKey(readFileSync(T("leaf.key"))), dsaEncoding: "ieee-p1363" });
sig.copy(rep, rep.length - NVIDIA_SIG_LEN);
writeFileSync(join(out, "report.bin"), rep);
writeFileSync(join(out, "chain.pem"), ["leaf", "brom", "ica", "identity", "root"].map((n) => readFileSync(T(`${n}.pem`), "utf8")).join(""));
const rep2 = Buffer.from(rep);
sign("sha384", rep2.subarray(0, rep2.length - NVIDIA_SIG_LEN), { key: createPrivateKey(readFileSync(T("leaf2.key"))), dsaEncoding: "ieee-p1363" }).copy(rep2, rep2.length - NVIDIA_SIG_LEN);
writeFileSync(join(out, "report-other-fwid.bin"), rep2);
writeFileSync(join(out, "chain-other-fwid.pem"), ["leaf2", "brom", "ica", "identity", "root"].map((n) => readFileSync(T(`${n}.pem`), "utf8")).join(""));

// Index files (openssl ca format): V = good, R = revoked.
const idx = (file: string, cert: string, revoked = false) => {
  const c = new X509Certificate(readFileSync(T(`${cert}.pem`)));
  const serial = c.serialNumber.toUpperCase();
  writeFileSync(T(file), `${revoked ? "R" : "V"}\t991231235959Z\t${revoked ? "261201000000Z,keyCompromise" : ""}\t${serial}\tunknown\t/CN=x\n`);
};
idx("brom.idx", "brom");
idx("brom-revoked.idx", "brom", true);
idx("ica.idx", "ica");
idx("identity.idx", "identity");
const answer = (cert: string, issuer: string, resp: string, index: string, outName: string, opts: { nonce?: boolean; next?: boolean; byKey?: boolean } = {}) => {
  const { nonce = true, next = true, byKey = true } = opts;
  if (nonce) writeFileSync(T(`${outName}.req`), ocspRequest(readFileSync(T(`${cert}.pem`), "utf8"), readFileSync(T(`${issuer}.pem`), "utf8"), Buffer.from(NONCE, "hex")));
  else ssl("ocsp", "-sha384", "-issuer", `${issuer}.pem`, "-cert", `${cert}.pem`, "-no_nonce", "-reqout", `${outName}.req`);
  ssl("ocsp", "-index", index, "-CA", `${issuer}.pem`, "-rsigner", `${resp}.pem`, "-rkey", `${resp}.key`, "-rmd", "sha384", "-reqin", `${outName}.req`, "-respout", join(out, `${outName}.der`), ...(next ? ["-ndays", "1"] : []), ...(byKey ? ["-resp_key_id"] : []));
};
answer("brom", "ica", "resp-brom", "brom.idx", "ocsp-brom");
answer("ica", "identity", "resp-ica", "ica.idx", "ocsp-ica");
answer("identity", "root", "resp-identity", "identity.idx", "ocsp-identity", { byKey: false }); // responderID by name
answer("brom", "ica", "resp-brom", "brom-revoked.idx", "ocsp-brom-revoked");
answer("brom", "ica", "resp-brom", "brom.idx", "ocsp-brom-no-nonce", { nonce: false });
answer("brom", "ica", "resp-brom", "brom.idx", "ocsp-brom-no-next-update", { next: false });
writeFileSync(T("empty.idx"), "");
answer("brom", "ica", "resp-brom", "empty.idx", "ocsp-brom-unknown"); // status unknown

// Review F-004 variants.
// A look-alike ICA: same subject and subjectKeyIdentifier as the ICA, another key. Its responder answers for the BROM.
const skiHex = ssl("x509", "-in", "ica.pem", "-noout", "-ext", "subjectKeyIdentifier").split("\n")[1]!.trim().replace(/:/g, "");
issue("ica-lookalike", "/O=Stet test/CN=Stet TEST GH100 Provisioner ICA", "identity", ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign,cRLSign", `subjectKeyIdentifier=${skiHex}`, "authorityKeyIdentifier=keyid"], "1012");
issue("resp-lookalike", "/O=Stet test/CN=Stet TEST OCSP Responder ICA", "ica-lookalike", RESP, "2011");
answer("brom", "ica", "resp-lookalike", "brom.idx", "ocsp-brom-lookalike-responder");
// A responder that is valid only in 2020.
key("resp-old");
ssl("req", "-new", "-key", "resp-old.key", "-subj", "/O=Stet test/CN=Stet TEST OCSP Responder ICA (2020)", "-out", "resp-old.csr");
ext("resp-old", RESP);
ssl("x509", "-req", "-in", "resp-old.csr", "-CA", "ica.pem", "-CAkey", "ica.key", "-set_serial", "0x2012", "-not_before", "20200101000000Z", "-not_after", "20200102000000Z", "-sha384", "-extfile", "resp-old.ext", "-out", "resp-old.pem");
answer("brom", "ica", "resp-old", "brom.idx", "ocsp-brom-expired-responder");
// producedAt 2 hours after thisUpdate, re-signed by the BROM responder (signature length kept, so no length changes).
{
  const a = readFileSync(join(out, "ocsp-brom.der"));
  const tAt = a.indexOf(Buffer.from([0x18, 0x0f])); // the first GeneralizedTime in ResponseData is producedAt
  const produced = a.subarray(tAt + 2, tAt + 17).toString("latin1");
  const later = new Date(Date.UTC(+produced.slice(0, 4), +produced.slice(4, 6) - 1, +produced.slice(6, 8), +produced.slice(8, 10) + 2, +produced.slice(10, 12), +produced.slice(12, 14)));
  const txt = later.toISOString().replace(/[-:T]/g, "").slice(0, 14) + "Z";
  const b = Buffer.from(a);
  Buffer.from(txt, "latin1").copy(b, tAt + 2);
  // tbsResponseData: the first SEQUENCE inside BasicOCSPResponse. Find it: OCTET STRING of the basic response.
  const basicAt = b.indexOf(Buffer.from("06092b0601050507300101", "hex")) + 11; // OID id-pkix-ocsp-basic, then OCTET STRING
  const hdr = (at: number) => (b[at + 1]! < 0x80 ? 2 : 2 + (b[at + 1]! & 0x7f));
  const len = (at: number) => (b[at + 1]! < 0x80 ? b[at + 1]! : b.readUIntBE(at + 2, b[at + 1]! & 0x7f));
  const basicSeq = basicAt + hdr(basicAt);
  const tbsAt = basicSeq + hdr(basicSeq);
  const tbs = b.subarray(tbsAt, tbsAt + hdr(tbsAt) + len(tbsAt));
  const algAt = tbsAt + tbs.length;
  const sigAt = algAt + hdr(algAt) + len(algAt); // BIT STRING
  const oldSig = b.subarray(sigAt + hdr(sigAt) + 1, sigAt + hdr(sigAt) + len(sigAt));
  let sig = Buffer.alloc(0);
  for (let i = 0; i < 200 && sig.length !== oldSig.length; i++) sig = sign("sha384", tbs, { key: createPrivateKey(readFileSync(T("resp-brom.key"))), dsaEncoding: "der" });
  if (sig.length !== oldSig.length) throw new Error("could not keep the signature length");
  sig.copy(b, sigAt + hdr(sigAt) + 1);
  writeFileSync(join(out, "ocsp-brom-produced-later.der"), b);
}
// Chain variants (no report needed: the chain check runs before the signature).
// An ICA with pathLen 0 (same key and name as the ICA, so the BROM still verifies under it): too short.
ext("ica-pathlen0", ["basicConstraints=critical,CA:TRUE,pathlen:0", "keyUsage=critical,keyCertSign,cRLSign", "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid"]);
ssl("req", "-new", "-key", "ica.key", "-subj", "/O=Stet test/CN=Stet TEST GH100 Provisioner ICA", "-out", "ica-pathlen0.csr");
ssl("x509", "-req", "-in", "ica-pathlen0.csr", "-CA", "identity.pem", "-CAkey", "identity.key", "-set_serial", "0x1022", "-days", "36500", "-sha384", "-extfile", "ica-pathlen0.ext", "-out", "ica-pathlen0.pem");
// Leaves (same key as the leaf, so the report signature would still verify): keyCertSign, an unknown critical
// extension, an extKeyUsage.
const leafVariant = (name: string, lines: string[], serial: string) => {
  ssl("req", "-new", "-key", "leaf.key", "-subj", "/O=Stet test/CN=GH100 A01 GSP FMC LF (Stet TEST)", "-out", `${name}.csr`);
  ext(name, [...lines, "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid", `2.23.133.5.4.1=DER:${fwidExt.toString("hex")}`]);
  ssl("x509", "-req", "-in", `${name}.csr`, "-CA", "brom.pem", "-CAkey", "brom.key", "-set_serial", `0x${serial}`, "-days", "36500", "-sha384", "-extfile", `${name}.ext`, "-out", `${name}.pem`);
};
leafVariant("leaf-keycertsign", ["keyUsage=critical,digitalSignature,keyCertSign"], "1031");
leafVariant("leaf-critical-ext", ["keyUsage=critical,digitalSignature", "1.2.3.4=critical,DER:0500"], "1032");
leafVariant("leaf-eku", ["keyUsage=critical,digitalSignature", "extendedKeyUsage=clientAuth"], "1033");
for (const n of ["ica-pathlen0", "leaf-keycertsign", "leaf-critical-ext", "leaf-eku"]) writeFileSync(join(out, `${n}.pem`), readFileSync(T(`${n}.pem`)));

writeFileSync(
  join(out, "NOTICE"),
  `Synthetic test vectors made by scripts/make-nvidia-vectors.ts under a TEST root ("Stet TEST NVIDIA Device Identity CA
(not NVIDIA)"). Not NVIDIA material and never trusted by Stet without an explicit extra root.

report.bin  the nvtrust Hopper sample report (../nvidia-hopper, BSD-3-Clause, see its NOTICE) with the requester nonce
            ${NONCE} and re-signed by the test leaf
chain.pem   leaf, BROM, ICA, "NVIDIA GH100 Identity" (test), root; the leaf FWID is the sample's FWID
report-other-fwid.bin, chain-other-fwid.pem  the same report signed by a second leaf whose FWID differs (first byte)
ocsp-*.der  answers for brom / ica / identity with nonce = the report nonce, valid 1 day from generation;
            ocsp-brom-revoked (status revoked), ocsp-brom-no-nonce, ocsp-brom-no-next-update; ocsp-identity names
            its responder by name, the others by key; ocsp-brom-unknown (status unknown);
            ocsp-brom-lookalike-responder (responder issued by a look-alike ICA: same name and SKI, other key);
            ocsp-brom-expired-responder (responder valid only 2020-01-01..02); ocsp-brom-produced-later
            (producedAt 2 hours after thisUpdate, re-signed by the BROM responder)
ica-pathlen0.pem, leaf-keycertsign.pem, leaf-critical-ext.pem, leaf-eku.pem  chain variants for negative tests
`,
);
rmSync(tmp, { recursive: true, force: true });
console.log(`wrote ${out}`);
