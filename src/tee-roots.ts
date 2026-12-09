// Pinned AMD SEV-SNP root keys (ARK) since 0.14. SECURITY CODE (rope 1), and a root change: AGENTS.md says a root
// change goes in its own PR, with nothing else in it. The attest policy can only narrow this list (ark_sha256 must be
// a subset). Another root needs `--trust-extra-root <pem>` on stet issuer issue|renew; it is logged.
//
// Source: the AMD Key Distribution Service, https://kdsintf.amd.com/vcek/v1/<product>/cert_chain (ASK first, ARK
// second), fetched 2026-12-08. Checked on that day for each product: the ARK is self-signed with RSASSA-PSS
// (RSA 4096, SHA-384), the ASK is signed by the ARK, and both are CA certificates (Node X509Certificate and
// `openssl verify -check_ss_sig`). `sha256` is the sha256 of the ARK public key, SPKI DER (keyFingerprint).
// A test (test/tee-roots.test.ts) checks each PEM against its sha256 and the vendored KDS chains in
// test/vectors/attestation/amd-kds/. Check them yourself before you rely on them.

export interface PinnedArk {
  product: "Milan" | "Genoa" | "Turin";
  sha256: string; // sha256 hex of the ARK key, SPKI DER
  spki_pem: string; // the ARK public key
  source: string; // where it was fetched
  fetched: string; // YYYY-MM-DD
}

export const AMD_ARKS: readonly PinnedArk[] = Object.freeze([
  {
    product: "Milan",
    sha256: "9f056bee44377e29308cb5ffa895bdfb62d18881fa6bed8d6f075b0204089cb9",
    spki_pem: `-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA0Ld52RJOdeiJlqK2JdsV
mD7FktuotWwX1fNgW41XY9Xz1HEhSUmhLz9Cu9DHRlvgJSNxbeYYsnJfvyjx1MfU
0V5tkKiU1EesNFta1kTA0szNisdYc9isqk7mXT5+KfGRbfc4V/9zRIcE8jlHN61S
1ju8X93+6dxDUrG2SzxqJ4BhqyYmUDruPXJSX4vUc01P7j98MpqOS95rORdGHeI5
2Naz5m2B+O+vjsC060d37jY9LFeuOP4Meri8qgfi2S5kKqg/aF6aPtuAZQVR7u3K
FYXP59XmJgtcog05gmI0T/OitLhuzVvpZcLph0odh/1IPXqx3+MnjD97A7fXpqGd
/y8KxX7jksTEzAOgbKAeam3lm+3yKIcTYMlsRMXPcjNbIvmsBykD//xSniusuHBk
gnlENEWx1UcbQQrs+gVDkuVPhsnzIRNgYvM48Y+7LGiJYnrmE8xcrexekBxrva2V
9TJQqnN3Q53kt5viQi3+gCfmkwC0F0tirIZbLkXPrPwzZ0M9eNxhIySb2npJfgnq
z55I0u33wh4r0ZNQeTGfw03MBUtyuzGesGkcw+loqMaq1qR4tjGbPYxCvpCq7+Og
pCCoMNit2uLo9M18fHz10lOMT8nWAUvRZFzteXCm+7PHdYPlmQwUw3LvenJ/ILXo
QPHfbkH0CyPfhl1jWhJFZasCAwEAAQ==
-----END PUBLIC KEY-----
`,
    source: "https://kdsintf.amd.com/vcek/v1/Milan/cert_chain",
    fetched: "2026-12-08",
  },
  {
    product: "Genoa",
    sha256: "429a69c9422aa258ee4d8db5fcda9c6470ef15f8cd5a9cebd6cbc7d90b863831",
    spki_pem: `-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA3Cd95S/uFOuRIskW9vz9
VDBF69NDQF79oRhL/L2PVQGhK3YdfEBgpF/JiwWFBsT/fXDhzA01p3LkcT/7Ldjc
RfKXjHl+0Qq/M4dZkh6QDoUeKzNBLDcBKDDGWo3v35NyrxbA1DnkYwUKU5AAk4P9
4tKXLp80oxt84ahyHoLmc/LqsGsp+oq1Bz4PPsYLwTG4iMKVaaT90/oZ4I8oibSr
u92vJhlqWO27d/Rxc3iUMyhNeGToOvgx/iUo4gGpG61NDpkEUvIzuKcaMx8IdTpW
g2DF6SwF0IgVMffnvtJmA68BwJNWo1E4PLJdaPfBifcJpuBFwNVQIPQEVX3aP89H
JSp8YbY9lySS6PlVEqTBBtaQmi4ATGmMR+n2K/e+JAhU2Gj7jIpJhOkdH9firQDn
mlA2SFfJ/Cc0mGNzW9RmIhyOUnNFoclmkRhl3/AQU5Ys9Qsan1jT/EiyT+pCpmnA
+y9edvhDCbOG8F2oxHGRdTBkylungrkXJGYiwGrR8kaiqv7NN8QhOBMqYjcbrkEr
0f8QMKklIS5ruOfqlLMCBw8JLB3LkjpWgtD7OpxkzSsohN47Uom86RY6lp72g8eX
HP1qYrnvhzaG1S70vw6OkbaaC9EjiH/uHgAJQGxon7u0Q7xgoREWA/e7JcBQwLg8
0Hq/sbRuqesxz7wBWSY254cCAwEAAQ==
-----END PUBLIC KEY-----
`,
    source: "https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain",
    fetched: "2026-12-08",
  },
  {
    product: "Turin",
    sha256: "4f125410563a2ab9a50356f9243f6fe0b6f73de98603f53f90339c70e9d7ad08",
    spki_pem: `-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAwaAriB7EIuVc4ZB1wD3Y
fDxL+9eyS7+izm0Jj3W772NINCWl8Bj3w/JD2ZjmbRxWdIq/4d9iarCKorXloJUB
1jRdgxqccTx1aOoig4+2w1XhVVJT7K457wT5ZLNJgQaxqa9Etkwjd6+9sOhlCDE9
l43kQ0R2BikVJa/uyyVOSwEk5w5tXKOuG9jvq6QtAMJasW38wlqRDaKEGtZ9VUgG
on27ZuL4sTJuC/azz9/iQBw8kEilzOl95AiTkeY5jSEBDWbAqnZk5qlM7kISKG20
kgQm14mhNKDI2p2oua+zuAG7i52epoRF2GfU0TYk/yf+vCNB2tnechFQuP2e8bLk
95ZdqPi9/UWw4JXjtdEA4u2JYplSSUPQVAXKt6LVqujtJcM59JKr2u0XQ75KwxcM
p15gSXhBfInvPAwuAY4dEwwGqT8oIg4esPHwEsmChhYeDIxPG9R4fx9O0q6p8Gb+
HXlTiS47P9YNeOpidOUKzDl/S1OvyhDtSL8LJc24QATFydo/iD/KUdvFTRlD0crk
AMkZLoWQ8hLDGc6BZJXsdd7Zf2e4UW3tI/1oh/2t23Ot3zyhTcv5gDbABu0LjVe9
8uRnS15SMwK//lJt9e5BqKvgABkSoABf+B4VFtPVEX0ygrYaFaI9i5ABrxnVBmzX
pRb21iI1NlNCfOGUPIhVpWECAwEAAQ==
-----END PUBLIC KEY-----
`,
    source: "https://kdsintf.amd.com/vcek/v1/Turin/cert_chain",
    fetched: "2026-12-08",
  },
]);

/** sha256 of the pinned ARK keys (SPKI DER). */
export const PINNED_ARK_SHA256: readonly string[] = Object.freeze(AMD_ARKS.map((a) => a.sha256));

/** True when `sha256` is a pinned AMD ARK. */
export const isPinnedArk = (sha256: string): boolean => PINNED_ARK_SHA256.includes(sha256);

// ---------- NVIDIA GPU confidential computing (since 0.17) ----------
// Pinned NVIDIA Device Identity CA. SECURITY CODE (rope 1), a root change in its own PR (AGENTS.md). Not used by any
// check yet: the GPU verifier (src/tee-nvidia.ts) comes in the next change, and `nvidia-cc` stays refused until then.
//
// Source: NVIDIA nvtrust, local GPU verifier, certs/verifier_device_root.pem at commit 78e7aa5 (2026-11-16), fetched
// 2026-12-09. Checked on that day with openssl: self-signed, ECDSA P-384 with SHA-384, CA:TRUE, key usage keyCertSign
// and cRLSign, valid 2021-11-05 to 9999-12-31, and the end of the nvtrust sample Hopper chain
// (samples/hopperCertChain.txt: GH100 A01 GSP FMC LF, GH100 A01 GSP BROM, NVIDIA GH100 Provisioner ICA 1,
// NVIDIA GH100 Identity, this root). `sha256` is the sha256 of the root public key, SPKI DER (keyFingerprint), as for
// the AMD ARKs; `cert_sha256` is the sha256 of the certificate DER. A test (test/tee-roots.test.ts) checks both against
// the vendored file in test/vectors/attestation/nvidia-roots/. Check them yourself before you rely on them.

export interface PinnedNvidiaRoot {
  name: "NVIDIA Device Identity CA";
  sha256: string; // sha256 hex of the root key, SPKI DER
  cert_sha256: string; // sha256 hex of the root certificate, DER
  spki_pem: string; // the root public key (ECDSA P-384)
  source: string; // where it was fetched
  fetched: string; // YYYY-MM-DD
}

export const NVIDIA_DEVICE_ROOTS: readonly PinnedNvidiaRoot[] = Object.freeze([
  Object.freeze({
    name: "NVIDIA Device Identity CA",
    sha256: "a90c4eb5acfd3e3d03a25db6a26b84f720ad0503196c627c21ddd48dd85b06a4",
    cert_sha256: "102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48",
    spki_pem: `-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEDkwUozv4pWJmWNtBKWB+TL9FGcRBJxb0
0NkXxJeABb3qvq79V7xmCC1xik+LYFLhUW7op8QiuE3oVwcbtY/Tlb6gz6HGPufI
DWvWOQHZHLvRh9OFfcFrXM6vI4/4wn29
-----END PUBLIC KEY-----
`,
    source: "https://github.com/NVIDIA/nvtrust/blob/78e7aa5fd4a3c7453ef09f2e7c1a24f3be7fc40d/guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/certs/verifier_device_root.pem",
    fetched: "2026-12-09",
  }),
]);

/** sha256 of the pinned NVIDIA device roots (SPKI DER). */
export const PINNED_NVIDIA_ROOT_SHA256: readonly string[] = Object.freeze(NVIDIA_DEVICE_ROOTS.map((r) => r.sha256));

/** True when `sha256` is a pinned NVIDIA device root. */
export const isPinnedNvidiaRoot = (sha256: string): boolean => PINNED_NVIDIA_ROOT_SHA256.includes(sha256);
