// 0.14 F1: the pinned AMD SEV-SNP roots (src/tee-roots.ts) against the AMD KDS chains vendored in test/vectors.
import { expect, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { keyFingerprint } from "../src/keys";
import { splitPem } from "../src/tee";
import { AMD_ARKS, isPinnedArk, PINNED_ARK_SHA256 } from "../src/tee-roots";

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
