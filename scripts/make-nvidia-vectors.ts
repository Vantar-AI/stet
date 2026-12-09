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
            its responder by name, the others by key
`,
);
rmSync(tmp, { recursive: true, force: true });
console.log(`wrote ${out}`);
