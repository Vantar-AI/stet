// 0.14 F1: the pinned AMD SEV-SNP roots (src/tee-roots.ts) against the AMD KDS chains vendored in test/vectors.
import { expect, test } from "bun:test";
import { createHash, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { keyFingerprint } from "../src/keys";
import { splitPem } from "../src/tee";
import { AMD_ARKS, isPinnedArk, isPinnedNvidiaRoot, NVIDIA_DEVICE_ROOTS, PINNED_ARK_SHA256, PINNED_NVIDIA_ROOT_SHA256 } from "../src/tee-roots";

const KDS = join(import.meta.dir, "vectors", "attestation", "amd-kds");
const spki = (c: X509Certificate) => c.publicKey.export({ type: "spki", format: "pem" }).toString();

test("pinned ARKs: Milan, Genoa, Turin; each key hashes to its sha256", () => {
  expect(AMD_ARKS.map((a) => a.product)).toEqual(["Milan", "Genoa", "Turin"]);
  expect(PINNED_ARK_SHA256).toEqual([
    "9f056bee44377e29308cb5ffa895bdfb62d18881fa6bed8d6f075b0204089cb9",
    "429a69c9422aa258ee4d8db5fcda9c6470ef15f8cd5a9cebd6cbc7d90b863831",
    "4f125410563a2ab9a50356f9243f6fe0b6f73de98603f53f90339c70e9d7ad08",
  ]);
  for (const a of AMD_ARKS) {
    expect(keyFingerprint(a.spki_pem)).toBe(a.sha256);
    expect(a.source).toBe(`https://kdsintf.amd.com/vcek/v1/${a.product}/cert_chain`);
    expect(isPinnedArk(a.sha256)).toBe(true);
  }
  expect(isPinnedArk("0".repeat(64))).toBe(false);
  expect(Object.isFrozen(AMD_ARKS) && Object.isFrozen(PINNED_ARK_SHA256)).toBe(true);
});

test("pinned ARKs equal the KDS chains: ARK self-signed (RSASSA-PSS), ASK signed by ARK, both CA", () => {
  for (const a of AMD_ARKS) {
    const pems = splitPem(readFileSync(join(KDS, `${a.product}.pem`), "utf8"));
    expect(pems.length).toBe(2);
    const [ask, ark] = pems.map((p) => new X509Certificate(p)) as [X509Certificate, X509Certificate];
    expect(ark.subject).toContain(`CN=ARK-${a.product}`);
    expect(ask.subject).toContain(`CN=SEV-${a.product}`);
    expect(keyFingerprint(spki(ark))).toBe(a.sha256);
    expect(ark.ca && ask.ca).toBe(true);
    expect(ark.verify(ark.publicKey)).toBe(true);
    expect(ask.verify(ark.publicKey)).toBe(true);
    expect(ark.publicKey.asymmetricKeyType).toBe("rsa");
    // signatureAlgorithm OID 1.2.840.113549.1.1.10 (RSASSA-PSS) in the ARK's DER.
    expect(Buffer.from(ark.raw).includes(Buffer.from("06092a864886f70d01010a", "hex"))).toBe(true);
  }
  // The Milan sample from go-sev-guest uses the same ASK and ARK.
  expect(readFileSync(join(KDS, "Milan.pem"), "utf8")).toBe(readFileSync(join(import.meta.dir, "vectors", "attestation", "sev-snp-milan", "ask-ark.pem"), "utf8"));
});

// 0.17: the pinned NVIDIA Device Identity CA against the nvtrust file vendored in test/vectors/attestation/nvidia-roots.
test("pinned NVIDIA root: the key and the certificate hash to the pinned values, self-signed P-384 CA", () => {
  const NV = join(import.meta.dir, "vectors", "attestation", "nvidia-roots");
  expect(NVIDIA_DEVICE_ROOTS.length).toBe(1);
  const r = NVIDIA_DEVICE_ROOTS[0]!;
  expect(r.sha256).toBe("a90c4eb5acfd3e3d03a25db6a26b84f720ad0503196c627c21ddd48dd85b06a4");
  expect(r.cert_sha256).toBe("102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48");
  expect(keyFingerprint(r.spki_pem)).toBe(r.sha256);
  expect(PINNED_NVIDIA_ROOT_SHA256).toEqual([r.sha256]);
  expect(isPinnedNvidiaRoot(r.sha256)).toBe(true);
  expect(isPinnedNvidiaRoot("0".repeat(64))).toBe(false);
  // The NVIDIA root is not an AMD root and the other way round.
  for (const a of PINNED_ARK_SHA256) expect(isPinnedNvidiaRoot(a)).toBe(false);
  expect(isPinnedArk(r.sha256)).toBe(false);
  expect(Object.isFrozen(NVIDIA_DEVICE_ROOTS) && Object.isFrozen(NVIDIA_DEVICE_ROOTS[0]) && Object.isFrozen(PINNED_NVIDIA_ROOT_SHA256)).toBe(true);

  const pem = readFileSync(join(NV, "verifier_device_root.pem"), "utf8");
  expect(createHash("sha256").update(pem).digest("hex")).toBe("6e6e91e84068cb7de2c715ca73d6df168a16b23d96a895b42e553b297a471bfc");
  const certs = splitPem(pem);
  expect(certs.length).toBe(1);
  const c = new X509Certificate(certs[0]!);
  expect(createHash("sha256").update(c.raw).digest("hex")).toBe(r.cert_sha256);
  expect(keyFingerprint(spki(c))).toBe(r.sha256);
  expect(spki(c)).toBe(r.spki_pem);
  expect(c.subject).toBe("CN=NVIDIA Device Identity CA\nO=NVIDIA");
  expect(c.issuer).toBe(c.subject);
  expect(c.ca).toBe(true);
  expect(c.checkIssued(c) && c.verify(c.publicKey)).toBe(true);
  expect(c.publicKey.asymmetricKeyType).toBe("ec");
  expect(c.publicKey.asymmetricKeyDetails?.namedCurve).toBe("secp384r1");
  // signatureAlgorithm ecdsa-with-SHA384 (1.2.840.10045.4.3.3) in the DER.
  expect(Buffer.from(c.raw).includes(Buffer.from("06082a8648ce3d040303", "hex"))).toBe(true);
});
