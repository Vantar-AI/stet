// NVIDIA GPU attestation verifier (src/tee-nvidia.ts): the real nvtrust Hopper report with real NVIDIA OCSP answers,
// a synthetic chain under a TEST root (scripts/make-nvidia-vectors.ts), and mutations. Pure: no network.
import { describe, expect, test } from "bun:test";
import { createHash, createPrivateKey, generateKeyPairSync, sign, X509Certificate } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { certExtensions } from "../src/der";
import { keyFingerprint } from "../src/keys";
import { splitPem } from "../src/tee";
import { PINNED_NVIDIA_ROOT_SHA256 } from "../src/tee-roots";
import { driverVersion, NVIDIA_ANY, NVIDIA_SIG_LEN, nvidiaEvidenceDigest, nvidiaGpuPolicyProblems, type NvidiaGpuEvidence, type NvidiaGpuPolicy, parseOcspResponse, parseSpdmReport, tokenRefusal, vbiosVersion, verifyNvidiaGpu } from "../src/tee-nvidia";

const V = join(import.meta.dir, "vectors", "attestation");
const HOP = join(V, "nvidia-hopper");
const TR = join(V, "nvidia-test-root");

// ---- the real vector ----
const report = Buffer.from(readFileSync(join(HOP, "hopperAttestationReport.txt"), "utf8").trim(), "hex");
const certs = splitPem(readFileSync(join(HOP, "hopperCertChain.txt"), "utf8"));
const ocsp = ["ocsp-gsp-brom.der", "ocsp-provisioner-ica.der", "ocsp-gh100-identity.der"].map((f) => readFileSync(join(HOP, f)));
const NONCE = Buffer.from("931d8dd0add203ac3d8b4fbde75e115278eefcdceac5b87671a748f32364dfcb", "hex");
// The real OCSP answers were fetched 2026-12-09 08:15:39Z..08:15:40Z with this nonce, valid 24 hours.
const AT = new Date("2026-12-09T09:00:00Z");
const parsed = parseSpdmReport(report);
const measurementsOf = (r: typeof parsed, idx: number[]) => Object.fromEntries(idx.map((i) => [String(i), [r.measurements.get(i + 1)!.toString("hex")]]));
// Non-zero measurement indexes of the sample (RIM index = SPDM block index - 1).
const ACTIVE = [1, 2, 3, 4, 5, 6, 7, 9, 11, 21, 22, 25, 26, 27, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40];
// Every block of the report: the non-zero ones with their value, the others "any" (as inactive RIM entries).
const fullMeasurements = (): NvidiaGpuPolicy["measurements"] => {
  const m: NvidiaGpuPolicy["measurements"] = {};
  for (const b of parsed.measurements.keys()) m[String(b - 1)] = NVIDIA_ANY;
  return { ...m, ...measurementsOf(parsed, ACTIVE) };
};
const policy: NvidiaGpuPolicy = { measurement_count: 64, measurements: fullMeasurements(), driver_versions: ["550.90.07"], vbios_versions: ["96.00.9f.00.01"] };
const ev = (over: Partial<NvidiaGpuEvidence> = {}): NvidiaGpuEvidence => ({ arch: "hopper", report, certs, ocsp, ...over });
const problems = (r: { problems: { problem: string }[] }) => [...new Set(r.problems.map((p) => p.problem))];
const flip = (b: Buffer, at: number) => {
  const c = Buffer.from(b);
  c[at]! ^= 0x01;
  return c;
};

// ---- the synthetic vector (test root) ----
const tReport = readFileSync(join(TR, "report.bin"));
const tCerts = splitPem(readFileSync(join(TR, "chain.pem"), "utf8"));
const tRoot = keyFingerprint(new X509Certificate(tCerts[4]!).publicKey.export({ type: "spki", format: "pem" }).toString());
const tOcsp = (brom = "ocsp-brom.der") => [brom, "ocsp-ica.der", "ocsp-identity.der"].map((f) => readFileSync(join(TR, f)));
const T_NONCE = Buffer.from("5e7e7e5700000000000000000000000000000000000000000000000000000001", "hex");
const T_AT = new Date(parseOcspResponse(readFileSync(join(TR, "ocsp-brom.der"))).thisUpdate.getTime() + 3600_000);
const tEv = (over: Partial<NvidiaGpuEvidence> = {}): NvidiaGpuEvidence => ({ arch: "hopper", report: tReport, certs: tCerts, ocsp: tOcsp(), ...over });

describe("the real nvtrust Hopper report", () => {
  test("parses: SPDM 1.1, 64 blocks of SHA-384, opaque fields, 96-byte signature", () => {
    expect(report.length).toBe(4117);
    expect(parsed.nonce.equals(NONCE)).toBe(true);
    expect(parsed.measurements.size).toBe(64);
    expect(parsed.signature.length).toBe(NVIDIA_SIG_LEN);
    expect(driverVersion(parsed.opaque.get(3)!)).toBe("550.90.07");
    expect(vbiosVersion(parsed.opaque.get(6)!)).toBe("96.00.9f.00.01");
    expect(certs.length).toBe(5);
  });

  test("verifies: signature, chain to the pinned root, FWID, real stapled OCSP, reference values", () => {
    const r = verifyNvidiaGpu(ev(), NONCE, policy, AT);
    expect(r.problems).toEqual([]);
    expect(r.ok).toBe(true);
    expect(r.arch).toBe("hopper");
    expect(r.root_sha256).toBe("a90c4eb5acfd3e3d03a25db6a26b84f720ad0503196c627c21ddd48dd85b06a4");
    expect(PINNED_NVIDIA_ROOT_SHA256).toContain(r.root_sha256!);
    expect(r.driver_version).toBe("550.90.07");
    expect(r.vbios_version).toBe("96.00.9f.00.01");
    expect(r.fwid).toBe("f5c384aebb579217a2c66b17ed0f28e6a9b8d639041acd7b4721cec004f7275494ba94bb5cdfdb3055ee051762b1f75d");
    expect(r.evidence_sha256).toBe(nvidiaEvidenceDigest(report));
  });

  test("a flipped signature byte fails", () => {
    for (const at of [report.length - 1, report.length - 50, report.length - NVIDIA_SIG_LEN]) expect(problems(verifyNvidiaGpu(ev({ report: flip(report, at) }), NONCE, policy, AT))).toEqual(["bad_signature"]);
  });

  test("a flipped byte in any signed part fails (header, nonce, measurement, opaque)", () => {
    // Nonce bytes: the report nonce no longer matches AND the signature fails.
    expect(problems(verifyNvidiaGpu(ev({ report: flip(report, 10) }), NONCE, policy, AT))).toEqual(["nonce_mismatch", "bad_signature"]);
    // A measurement value byte (block 2 value) and a responder nonce byte.
    for (const at of [37 + 8 + 55 + 4 + 3 + 5, report.length - NVIDIA_SIG_LEN - 422 - 2 - 5]) expect(problems(verifyNvidiaGpu(ev({ report: flip(report, at) }), NONCE, policy, AT))).toEqual(["bad_signature"]);
  });

  test("the high-s twin of the signature has the same evidence digest, and also verifies", () => {
    const n = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
    const twin = Buffer.from(report);
    const s = BigInt(`0x${twin.subarray(twin.length - 48).toString("hex")}`);
    Buffer.from((n - s).toString(16).padStart(96, "0"), "hex").copy(twin, twin.length - 48);
    expect(twin.equals(report)).toBe(false);
    expect(nvidiaEvidenceDigest(twin)).toBe(nvidiaEvidenceDigest(report));
    expect(verifyNvidiaGpu(ev({ report: twin }), NONCE, policy, AT).ok).toBe(true);
  });

  test("a wrong expected nonce fails (report and OCSP answers)", () => {
    const other = Buffer.alloc(32, 7);
    const r = verifyNvidiaGpu(ev(), other, policy, AT);
    expect(problems(r)).toEqual(["nonce_mismatch", "ocsp_nonce_mismatch"]);
    expect(verifyNvidiaGpu(ev(), Buffer.alloc(31), policy, AT).ok).toBe(false);
  });

  test("truncated, padded and empty reports fail as bad_evidence", () => {
    for (const r of [report.subarray(0, report.length - 1), report.subarray(0, 100), report.subarray(0, 37), Buffer.alloc(0), Buffer.concat([report, Buffer.from([0])])]) expect(problems(verifyNvidiaGpu(ev({ report: r }), NONCE, policy, AT))).toEqual(["bad_evidence"]);
  });

  test("wrong SPDM version, codes, params, block format fail as bad_evidence", () => {
    const set = (at: number, v: number) => {
      const c = Buffer.from(report);
      c[at] = v;
      return c;
    };
    const cases: [number, number, RegExp][] = [
      [0, 0x12, /request SPDM version 0x12/],
      [0, 0x10, /request SPDM version 0x10/],
      [37, 0x12, /response SPDM version 0x12/],
      [1, 0xe1, /not GET_MEASUREMENTS/],
      [38, 0x61, /not MEASUREMENTS/],
      [2, 0x00, /signature/],
      [3, 0x01, /all measurements/],
      [36, 0x01, /slot 0/],
      [37 + 4, 63, /block/], // number of blocks: one less than in the record
      [37 + 8 + 1, 0x02, /DMTF/], // block 1 measurement specification
      [37 + 8 + 4, 0x81, /raw bit stream/], // block 1 value type
      [37 + 8 + 55, 1, /out of order or twice/], // block 2 index = 1 again
    ];
    for (const [at, v, re] of cases) {
      const r = verifyNvidiaGpu(ev({ report: set(at, v) }), NONCE, policy, AT);
      expect(problems(r)).toEqual(["bad_evidence"]);
      expect(r.problems[0]!.detail).toMatch(re);
    }
  });

  test("an unknown or repeated opaque field fails", () => {
    // The first opaque field is VBIOS_VERSION (type 6): make it type 26 (not in nvtrust's table), or type 3 (repeat).
    const opaqueAt = report.length - NVIDIA_SIG_LEN - 422;
    expect(report.readUInt16LE(opaqueAt)).toBe(6);
    for (const [t, re] of [[26, /unknown opaque data field 26/], [3, /field 3 twice/]] as const) {
      const c = Buffer.from(report);
      c.writeUInt16LE(t, opaqueAt);
      const r = verifyNvidiaGpu(ev({ report: c }), NONCE, policy, AT);
      expect(problems(r)).toEqual(["bad_evidence"]);
      expect(r.problems[0]!.detail).toMatch(re);
    }
  });

  test("protected PCIe on is refused (PPCIe not supported in v1)", () => {
    const c = Buffer.from(report);
    expect(c[c.length - NVIDIA_SIG_LEN - 1]).toBe(0x55); // PROTECTED_PCIE_STATUS, the last opaque field
    c[c.length - NVIDIA_SIG_LEN - 1] = 0xaa;
    expect(problems(verifyNvidiaGpu(ev({ report: c }), NONCE, policy, AT))).toContain("ppcie_not_supported");
  });

  test("a chain to a different root fails: untrusted_root, and a mixed chain is bad_chain", () => {
    const r = verifyNvidiaGpu(ev({ certs: [...certs.slice(0, 4), tCerts[4]!] }), NONCE, policy, AT);
    expect(problems(r)).toEqual(expect.arrayContaining(["untrusted_root", "bad_chain"]));
    expect(r.ok).toBe(false);
    // The test root's own chain: not pinned.
    expect(problems(verifyNvidiaGpu(tEv(), T_NONCE, policy, T_AT))).toEqual(["untrusted_root"]);
  });

  test("chain order, count and leaf swaps fail", () => {
    expect(problems(verifyNvidiaGpu(ev({ certs: certs.slice(0, 4) }), NONCE, policy, AT))).toEqual(["bad_chain"]);
    expect(problems(verifyNvidiaGpu(ev({ certs: [...certs].reverse() }), NONCE, policy, AT))).toContain("bad_chain");
    const bromAsLeaf = verifyNvidiaGpu(ev({ certs: [certs[1]!, certs[1]!, ...certs.slice(2)] }), NONCE, policy, AT);
    expect(problems(bromAsLeaf)).toContain("bad_chain");
    expect(bromAsLeaf.problems.map((p) => p.detail)).toContain("the leaf is a CA certificate");
    expect(problems(verifyNvidiaGpu(ev({ certs: ["junk", ...certs.slice(1)] }), NONCE, policy, AT))).toEqual(["bad_chain"]);
  });

  test("the policy can narrow the roots but not widen them", () => {
    expect(nvidiaGpuPolicyProblems({ ...policy, root_sha256: [tRoot] })).toEqual([expect.stringMatching(/not a pinned NVIDIA root/)]);
    expect(problems(verifyNvidiaGpu(ev(), NONCE, { ...policy, root_sha256: [tRoot] }, AT))).toEqual(["no_policy"]);
    expect(verifyNvidiaGpu(ev(), NONCE, { ...policy, root_sha256: [...PINNED_NVIDIA_ROOT_SHA256] }, AT).ok).toBe(true);
    // With the test root as extra root, the policy may name it, and the real chain is then refused.
    expect(problems(verifyNvidiaGpu(ev(), NONCE, { ...policy, root_sha256: [tRoot] }, AT, [tRoot]))).toEqual(["untrusted_root"]);
  });

  test("a certificate outside its validity at the check time fails", () => {
    // The GPU certificates are valid from 2020-10-17 (BROM, leaf).
    const r = verifyNvidiaGpu(ev(), NONCE, policy, new Date("2020-01-01T00:00:00Z"));
    expect(problems(r)).toContain("cert_expired");
  });

  test("OCSP: missing, too few, wrong order, stale, before thisUpdate, max age", () => {
    expect(problems(verifyNvidiaGpu(ev({ ocsp: [] }), NONCE, policy, AT))).toEqual(["ocsp_missing"]);
    expect(problems(verifyNvidiaGpu(ev({ ocsp: ocsp.slice(0, 2) }), NONCE, policy, AT))).toEqual(["ocsp_missing"]);
    expect(problems(verifyNvidiaGpu(ev({ ocsp: [Buffer.alloc(0), ocsp[1]!, ocsp[2]!] }), NONCE, policy, AT))).toEqual(["ocsp_missing"]);
    const swapped = verifyNvidiaGpu(ev({ ocsp: [ocsp[1]!, ocsp[0]!, ocsp[2]!] }), NONCE, policy, AT);
    expect(problems(swapped)).toEqual(["ocsp_invalid"]);
    expect(swapped.problems[0]!.detail).toMatch(/for another certificate/);
    expect(problems(verifyNvidiaGpu(ev(), NONCE, policy, new Date("2026-12-10T08:15:41Z")))).toEqual(["ocsp_stale"]); // after nextUpdate
    expect(problems(verifyNvidiaGpu(ev(), NONCE, policy, new Date("2026-12-09T08:00:00Z")))).toEqual(["ocsp_stale"]); // before thisUpdate
    expect(problems(verifyNvidiaGpu(ev(), NONCE, { ...policy, ocsp_max_age_hours: 1 }, new Date("2026-12-09T10:00:00Z")))).toEqual(["ocsp_stale"]);
    expect(verifyNvidiaGpu(ev(), NONCE, { ...policy, ocsp_max_age_hours: 1 }, new Date("2026-12-09T09:00:00Z")).ok).toBe(true);
  });

  test("OCSP: a byte flipped at offset 200 or a truncated answer fails", () => {
    for (const i of [0, 1, 2]) {
      const bad = [...ocsp];
      bad[i] = flip(ocsp[i]!, 200); // inside the signed ResponseData
      expect(verifyNvidiaGpu(ev({ ocsp: bad }), NONCE, policy, AT).ok).toBe(false);
      bad[i] = ocsp[i]!.subarray(0, ocsp[i]!.length - 1);
      expect(problems(verifyNvidiaGpu(ev({ ocsp: bad }), NONCE, policy, AT))).toEqual(["ocsp_invalid"]);
    }
  });

  test("reference values: driver, VBIOS, a measurement, a missing index", () => {
    expect(problems(verifyNvidiaGpu(ev(), NONCE, { ...policy, driver_versions: ["550.90.08"] }, AT))).toEqual(["driver_not_allowed"]);
    expect(problems(verifyNvidiaGpu(ev(), NONCE, { ...policy, vbios_versions: ["96.00.9f.00.02"] }, AT))).toEqual(["vbios_not_allowed"]);
    const m = { ...policy.measurements, "2": ["00".repeat(48)] };
    expect(problems(verifyNvidiaGpu(ev(), NONCE, { ...policy, measurements: m }, AT))).toEqual(["measurement_not_allowed"]);
    // Two allowed values for one index: one matches.
    const m2 = { ...policy.measurements, "2": ["00".repeat(48), policy.measurements["2"]![0]!] };
    expect(verifyNvidiaGpu(ev(), NONCE, { ...policy, measurements: m2 }, AT).ok).toBe(true);
    // An index the report does not have (the policy lists 64 keys, one of them unknown to the report).
    const m3: NvidiaGpuPolicy["measurements"] = { ...policy.measurements, "70": ["00".repeat(48)] };
    delete m3["63"];
    const r3 = verifyNvidiaGpu(ev(), NONCE, { ...policy, measurements: m3 }, AT);
    expect(problems(r3)).toEqual(["measurement_not_allowed"]);
    expect(r3.problems.map((p) => p.detail)).toEqual(expect.arrayContaining([expect.stringMatching(/no measurement at RIM index 70/), expect.stringMatching(/RIM index 63 that the policy does not list/)]));
  });

  test("Blackwell and unknown architectures are refused", () => {
    const r = verifyNvidiaGpu(ev({ arch: "blackwell" as never }), NONCE, policy, AT);
    expect(problems(r)).toEqual(["unsupported_arch"]);
    expect(r.problems[0]!.detail).toMatch(/Blackwell/);
    expect(problems(verifyNvidiaGpu(ev({ arch: "x" as never }), NONCE, policy, AT))).toEqual(["unsupported_arch"]);
  });

  test("unknown evidence fields and bad policies fail closed", () => {
    expect(problems(verifyNvidiaGpu({ ...ev(), extra: 1 } as never, NONCE, policy, AT))).toEqual(["bad_evidence"]);
    expect(problems(verifyNvidiaGpu(ev({ report: report.toString("hex") as never }), NONCE, policy, AT))).toEqual(["bad_evidence"]);
    expect(problems(verifyNvidiaGpu(ev(), NONCE, undefined as never, AT))).toEqual(["no_policy"]);
    expect(problems(verifyNvidiaGpu(ev(), NONCE, { ...policy, measurements: {} }, AT))).toEqual(["no_policy"]);
    expect(problems(verifyNvidiaGpu(ev(), NONCE, { ...policy, extra: 1 } as never, AT))).toEqual(["no_policy"]);
    expect(problems(verifyNvidiaGpu(ev(), NONCE, { ...policy, ocsp_max_age_hours: 25 }, AT))).toEqual(["no_policy"]);
    expect(problems(verifyNvidiaGpu(ev(), NONCE, { ...policy, measurements: { "01": ["00".repeat(48)] } }, AT))).toEqual(["no_policy"]);
    expect(problems(verifyNvidiaGpu(ev(), NONCE, { ...policy, vbios_versions: ["96.00.9F.00.01"] }, AT))).toEqual(["no_policy"]);
    expect(problems(verifyNvidiaGpu(ev(), NONCE, policy, new Date("x")))).toEqual(["bad_evidence"]);
  });
});

describe("tokens are not evidence", () => {
  const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const jwt = (alg: string) => `${b64({ alg, typ: "JWT" })}.${b64({ "x-nvidia-overall-att-result": true })}.c2ln`;
  test("an nvtrust local-verifier JWT (HS256) is refused with its reason", () => {
    for (const t of [jwt("HS256"), JSON.stringify([["JWT", jwt("HS256")], { "GPU-0": jwt("HS256") }])]) {
      const r = verifyNvidiaGpu(ev({ report: Buffer.from(t) }), NONCE, policy, AT);
      expect(problems(r)).toEqual(["token_not_accepted"]);
      expect(r.problems[0]!.detail).toMatch(/HS256.*"secret"/);
    }
  });
  test("an NRAS token (ES384) and JSON are refused", () => {
    for (const t of [jwt("ES384"), JSON.stringify([["JWT", jwt("ES384")], {}]), '{"evidence":"x"}']) {
      const r = verifyNvidiaGpu(ev({ report: Buffer.from(t) }), NONCE, policy, AT);
      expect(problems(r)).toEqual(["token_not_accepted"]);
      expect(r.problems[0]!.detail).toMatch(/NRAS/);
    }
    expect(tokenRefusal(report)).toBeUndefined();
  });
});

describe("synthetic chain under a test root", () => {
  test("passes only with the test root named as an extra root", () => {
    expect(problems(verifyNvidiaGpu(tEv(), T_NONCE, policy, T_AT))).toEqual(["untrusted_root"]);
    const r = verifyNvidiaGpu(tEv(), T_NONCE, policy, T_AT, [tRoot]);
    expect(r.problems).toEqual([]);
    expect(r.root_sha256).toBe(tRoot);
    expect(PINNED_NVIDIA_ROOT_SHA256).not.toContain(tRoot);
  });
  test("OCSP revoked, no nonce, no nextUpdate fail; responder by name passes", () => {
    expect(problems(verifyNvidiaGpu(tEv({ ocsp: tOcsp("ocsp-brom-revoked.der") }), T_NONCE, policy, T_AT, [tRoot]))).toEqual(["ocsp_revoked"]);
    expect(problems(verifyNvidiaGpu(tEv({ ocsp: tOcsp("ocsp-brom-no-nonce.der") }), T_NONCE, policy, T_AT, [tRoot]))).toEqual(["ocsp_nonce_mismatch"]);
    expect(problems(verifyNvidiaGpu(tEv({ ocsp: tOcsp("ocsp-brom-no-next-update.der") }), T_NONCE, policy, T_AT, [tRoot]))).toEqual(["ocsp_stale"]);
    expect(parseOcspResponse(tOcsp()[2]!).responderId.byName).toBeDefined();
  });
  test("a real NVIDIA answer in the synthetic chain fails: its CertID is for another certificate", () => {
    // A real NVIDIA answer in the synthetic chain: CertID is for another certificate.
    expect(problems(verifyNvidiaGpu(tEv({ ocsp: [ocsp[0]!, ...tOcsp().slice(1)] }), T_NONCE, policy, T_AT, [tRoot]))).toEqual(["ocsp_invalid"]);
  });
  test("FWID mismatch: a leaf whose FWID is not the report's", () => {
    const r = verifyNvidiaGpu(tEv({ report: readFileSync(join(TR, "report-other-fwid.bin")), certs: splitPem(readFileSync(join(TR, "chain-other-fwid.pem"), "utf8")) }), T_NONCE, policy, T_AT, [tRoot]);
    expect(problems(r)).toEqual(["fwid_mismatch"]);
  });
  test("a report signed by a key that is not the leaf fails", () => {
    const { privateKey } = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
    const c = Buffer.from(tReport);
    sign("sha384", c.subarray(0, c.length - NVIDIA_SIG_LEN), { key: createPrivateKey(privateKey.export({ type: "pkcs8", format: "pem" })), dsaEncoding: "ieee-p1363" }).copy(c, c.length - NVIDIA_SIG_LEN);
    expect(problems(verifyNvidiaGpu(tEv({ report: c }), T_NONCE, policy, T_AT, [tRoot]))).toEqual(["bad_signature"]);
  });
});

describe("review F-002: the policy accounts for every measurement block", () => {
  test("a partial policy is refused (count does not match the listed indexes)", () => {
    const partial = { ...policy, measurements: { "1": policy.measurements["1"]! } };
    expect(nvidiaGpuPolicyProblems(partial)).toEqual([expect.stringMatching(/must list every block: 1 indexes for measurement_count 64/)]);
    expect(problems(verifyNvidiaGpu(ev(), NONCE, partial, AT))).toEqual(["no_policy"]);
  });
  test("a partial policy with a matching count fails on the unlisted blocks", () => {
    const r = verifyNvidiaGpu(ev(), NONCE, { ...policy, measurement_count: 1, measurements: { "1": policy.measurements["1"]! } }, AT);
    expect(problems(r)).toEqual(["measurement_not_allowed"]);
    expect(r.problems[0]!.detail).toMatch(/64 measurement blocks, the policy expects 1/);
    expect(r.problems.filter((p) => /does not list/.test(p.detail)).length).toBe(63);
  });
  test("every block is now checked: block 6 (RIM 5) with a value the policy does not allow fails", () => {
    const m = { ...policy.measurements, "5": ["11".repeat(48)] };
    const r = verifyNvidiaGpu(ev(), NONCE, { ...policy, measurements: m }, AT);
    expect(problems(r)).toEqual(["measurement_not_allowed"]);
    expect(r.problems[0]!.detail).toMatch(/RIM index 5/);
  });
  test("a full policy passes; \"any\" marks a block whose value is not checked, and the result lists them", () => {
    const r = verifyNvidiaGpu(ev(), NONCE, policy, AT);
    expect(r.ok).toBe(true);
    const anyIdx = [...Array(64).keys()].filter((i) => !ACTIVE.includes(i));
    expect(r.measurements_unchecked).toEqual(anyIdx);
    expect(r.measurements_unchecked!.length).toBe(64 - ACTIVE.length);
  });
  test("review R2-001: a policy where every index is \"any\" is refused", () => {
    const allAny: NvidiaGpuPolicy["measurements"] = {};
    for (let i = 0; i < 64; i++) allAny[String(i)] = NVIDIA_ANY;
    expect(nvidiaGpuPolicyProblems({ ...policy, measurements: allAny })).toEqual([expect.stringMatching(/at least one index: a policy where every index is "any" checks no measurement/)]);
    const r = verifyNvidiaGpu(ev(), NONCE, { ...policy, measurements: allAny }, AT);
    expect(problems(r)).toEqual(["no_policy"]);
    // One concrete list is enough; the other 63 are reported as unchecked.
    const oneList = { ...allAny, "1": policy.measurements["1"]! };
    const r1 = verifyNvidiaGpu(ev(), NONCE, { ...policy, measurements: oneList }, AT);
    expect(r1.ok).toBe(true);
    expect(r1.measurements_unchecked!.length).toBe(63);
    expect(r1.measurements_unchecked).not.toContain(1);
  });
  test("policy field checks", () => {
    expect(nvidiaGpuPolicyProblems({ ...policy, measurements: { ...policy.measurements, "0": "all" } })).toEqual([expect.stringMatching(/must be "any" or a non-empty list/)]);
    expect(nvidiaGpuPolicyProblems({ ...policy, measurement_count: undefined })).toEqual([expect.stringMatching(/measurement_count must be a whole number/)]);
  });
  test("the wrong measurement count fails", () => {
    const m: NvidiaGpuPolicy["measurements"] = { ...policy.measurements, "64": NVIDIA_ANY };
    const r = verifyNvidiaGpu(ev(), NONCE, { ...policy, measurement_count: 65, measurements: m }, AT);
    expect(r.problems.map((p) => p.detail)).toEqual(expect.arrayContaining([expect.stringMatching(/64 measurement blocks, the policy expects 65/), expect.stringMatching(/no measurement at RIM index 64/)]));
  });
});

describe("review F-004 / F-007: one check per test, with its detail", () => {
  const detail = (r: { problems: { detail: string }[] }) => r.problems.map((p) => p.detail);
  const withAnswer = (i: number, a: Buffer): Buffer[] => {
    const o: Buffer[] = [...ocsp];
    o[i] = a;
    return o;
  };
  const find = (b: Buffer, hex: string) => {
    const at = b.indexOf(Buffer.from(hex, "hex"));
    expect(at).toBeGreaterThan(0);
    return at;
  };
  test("OCSP signature: the last nonce byte flipped inside a real answer", () => {
    const a = Buffer.from(ocsp[1]!);
    const at = find(a, NONCE.toString("hex")) + 31;
    a[at]! ^= 1;
    const r = verifyNvidiaGpu(ev({ ocsp: withAnswer(1, a) }), NONCE, policy, AT);
    expect(problems(r)).toEqual(["ocsp_invalid"]);
    expect(detail(r)[0]).toMatch(/the signature does not verify/);
  });
  test("OCSP responder from a look-alike ICA (same name and SKI, other key)", () => {
    const r = verifyNvidiaGpu(tEv({ ocsp: tOcsp("ocsp-brom-lookalike-responder.der") }), T_NONCE, policy, T_AT, [tRoot]);
    expect(problems(r)).toEqual(["ocsp_invalid"]);
    expect(detail(r)[0]).toMatch(/is not issued by/);
  });
  test("OCSP responder outside its validity", () => {
    const r = verifyNvidiaGpu(tEv({ ocsp: tOcsp("ocsp-brom-expired-responder.der") }), T_NONCE, policy, T_AT, [tRoot]);
    expect(problems(r)).toEqual(["ocsp_stale"]);
    expect(detail(r)[0]).toMatch(/the OCSP responder for .* is valid .*2020/);
  });
  test("OCSP responderID byKey that is not the responder's key", () => {
    const a = Buffer.from(ocsp[0]!);
    a[find(a, "a2160414") + 4]! ^= 1;
    const r = verifyNvidiaGpu(ev({ ocsp: withAnswer(0, a) }), NONCE, policy, AT);
    expect(problems(r)).toEqual(["ocsp_invalid"]);
    expect(detail(r)[0]).toMatch(/responderID is not the responder's key/);
  });
  test("OCSP responderID byName that is not the responder's name", () => {
    const o = tOcsp();
    const a = Buffer.from(o[2]!);
    const at = a.indexOf(Buffer.from("Stet TEST OCSP Responder Root", "latin1"));
    expect(at).toBeGreaterThan(0);
    a[at]! ^= 0x20; // "s" for "S" in the responderID only (the first occurrence)
    const r = verifyNvidiaGpu(tEv({ ocsp: [o[0]!, o[1]!, a] }), T_NONCE, policy, T_AT, [tRoot]);
    expect(problems(r)).toEqual(["ocsp_invalid"]);
    expect(detail(r)[0]).toMatch(/responderID is not the responder's name/);
  });
  test("OCSP signature algorithm other than ecdsa-with-SHA384", () => {
    const a = Buffer.from(ocsp[0]!);
    const tbsEnd = find(a, "300a06082a8648ce3d040303"); // the first one after ResponseData is the response sigAlg
    a[tbsEnd + 11] = 0x02; // ecdsa-with-SHA256
    const r = verifyNvidiaGpu(ev({ ocsp: withAnswer(0, a) }), NONCE, policy, AT);
    expect(problems(r)).toEqual(["ocsp_invalid"]);
    expect(detail(r)[0]).toMatch(/signature must be ECDSA with SHA-384/);
  });
  test("OCSP producedAt after the check time", () => {
    const r = verifyNvidiaGpu(tEv({ ocsp: tOcsp("ocsp-brom-produced-later.der") }), T_NONCE, policy, T_AT, [tRoot]);
    expect(problems(r)).toEqual(["ocsp_stale"]);
    expect(detail(r)[0]).toMatch(/producedAt .* is after the check time/);
  });
  test("OCSP status unknown has its own problem code", () => {
    const r = verifyNvidiaGpu(tEv({ ocsp: tOcsp("ocsp-brom-unknown.der") }), T_NONCE, policy, T_AT, [tRoot]);
    expect(problems(r)).toEqual(["ocsp_unknown"]);
    expect(detail(r)[0]).toMatch(/is unknown/);
  });
  const variant = (i: number, file: string) => {
    const c = [...tCerts];
    c[i] = readFileSync(join(TR, file), "utf8");
    return verifyNvidiaGpu(tEv({ certs: c }), T_NONCE, policy, T_AT, [tRoot]);
  };
  test("a CA path length too short for the chain", () => {
    const r = variant(2, "ica-pathlen0.pem");
    expect(problems(r)).toEqual(["bad_chain"]);
    expect(detail(r)).toEqual([expect.stringMatching(/path length 0 is too short/)]);
  });
  test("a leaf with keyCertSign", () => {
    const r = variant(0, "leaf-keycertsign.pem");
    expect(problems(r)).toEqual(["bad_chain"]);
    expect(detail(r)).toEqual(["the leaf key usage must be digitalSignature and not keyCertSign"]);
  });
  test("a leaf with an unknown critical extension", () => {
    const r = variant(0, "leaf-critical-ext.pem");
    expect(problems(r)).toEqual(["bad_chain"]);
    expect(detail(r)).toEqual(["the leaf has an unknown critical extension 1.2.3.4"]);
  });
  test("a leaf with an extKeyUsage (the real NVIDIA leaf has none)", () => {
    // Review R2-002: check the parsed extensions, and show the same check sees the EKU of leaf-eku.pem.
    const hasEku = (pemText: string) => certExtensions(Buffer.from(new X509Certificate(pemText).raw)).has("2.5.29.37");
    expect(hasEku(certs[0]!)).toBe(false);
    expect(hasEku(readFileSync(join(TR, "leaf-eku.pem"), "utf8"))).toBe(true);
    expect(new X509Certificate(certs[0]!).toLegacyObject().ext_key_usage).toBeUndefined();
    const r = variant(0, "leaf-eku.pem");
    expect(problems(r)).toEqual(["bad_chain"]);
    expect(detail(r)).toEqual(["the leaf has an extKeyUsage: NVIDIA GPU leaves have none"]);
  });
});

describe("review R2-003: isolated checks (one problem, its detail)", () => {
  const one = (r: { problems: { problem: string; detail: string }[] }, problem: string, re: RegExp) => {
    expect(r.problems.map((p) => p.problem)).toEqual([problem]);
    expect(r.problems[0]!.detail).toMatch(re);
  };
  const brom = (file: string, at = T_AT, pol: NvidiaGpuPolicy = policy) => verifyNvidiaGpu(tEv({ ocsp: tOcsp(file) }), T_NONCE, pol, at, [tRoot]);
  const cert = (i: number, file: string) => {
    const c = [...tCerts];
    c[i] = readFileSync(join(TR, file), "utf8");
    return verifyNvidiaGpu(tEv({ certs: c }), T_NONCE, policy, T_AT, [tRoot]);
  };
  test("the synthetic baseline passes at T_AT (thisUpdate + 1 h)", () => {
    expect(verifyNvidiaGpu(tEv(), T_NONCE, policy, T_AT, [tRoot]).problems).toEqual([]);
  });
  test("OCSP thisUpdate after the check time (producedAt before it)", () => one(brom("ocsp-brom-thisupdate-later.der"), "ocsp_stale", /thisUpdate .* is after the check time/));
  test("OCSP after nextUpdate, inside the 24 h max age", () => one(brom("ocsp-brom-nextupdate-30min.der"), "ocsp_stale", /expired/));
  for (const f of ["serial", "namehash", "keyhash"]) test(`OCSP CertID with only the ${f} changed`, () => one(brom(`ocsp-brom-certid-${f}.der`), "ocsp_invalid", /is for another certificate/));
  test("OCSP CertID with only the hash algorithm changed", () => one(brom("ocsp-brom-certid-hashalg.der"), "ocsp_invalid", /CertID must use SHA-384/));
  test("OCSP answer without a responder certificate", () => one(brom("ocsp-brom-no-certs.der"), "ocsp_invalid", /need exactly 1 responder certificate, got 0/));
  test("OCSP responder with a P-256 key", () => one(brom("ocsp-brom-resp-p256.der"), "ocsp_invalid", /responder key .* is not P-384/));
  test("OCSP responder that is a CA", () => one(brom("ocsp-brom-resp-ca.der"), "ocsp_invalid", /responder .* is a CA/));
  test("OCSP responder without the OCSPSigning EKU", () => one(brom("ocsp-brom-resp-no-eku.der"), "ocsp_invalid", /is not for OCSP signing/));
  test("OCSP responder whose key usage lacks digitalSignature", () => one(brom("ocsp-brom-resp-ku.der"), "ocsp_invalid", /responder key .* may not sign/));
  test("OCSP responder with an unknown critical extension", () => one(brom("ocsp-brom-resp-critical-ext.der"), "ocsp_invalid", /unknown critical extension 1\.2\.3\.4/));
  test("chain: leaf without digitalSignature", () => one(cert(0, "leaf-no-digitalsignature.pem"), "bad_chain", /^the leaf key usage must be digitalSignature and not keyCertSign$/));
  test("chain: leaf with a P-256 key", () => one(cert(0, "leaf-p256.pem"), "bad_chain", /^the leaf key is not ECDSA P-384$/));
  test("chain: leaf with a name that is not GH100", () => one(cert(0, "leaf-wrong-name.pem"), "unsupported_arch", /not a Hopper \(GH100\) chain/));
  test("chain: certificate 1 is not a CA", () => {
    const r = cert(1, "brom-not-ca.pem");
    expect(r.problems.map((p) => p.detail)).toContain("certificate 1 (GH100 A01 GSP BROM (Stet TEST)) is not a CA certificate");
    expect(problems(r)).toEqual(["bad_chain"]);
  });
  test("chain: certificate 1 without keyCertSign", () => {
    // OpenSSL's checkIssued also refuses an issuer without keyCertSign, so "is not signed by" comes with it.
    const r = cert(1, "brom-no-keycertsign.pem");
    expect(r.problems.map((p) => p.detail)).toContain("certificate 1 (GH100 A01 GSP BROM (Stet TEST)) key usage lacks keyCertSign");
    expect(problems(r)).toEqual(["bad_chain"]);
  });
  test("chain: a certificate signed with ecdsa-with-SHA256", () => one(cert(2, "ica-sha256.pem"), "bad_chain", /^certificate 2 \(.*\) is not signed with ECDSA SHA-384$/));
  test("chain: the root is not self-signed", () => one(cert(4, "root-not-self-signed.pem"), "bad_chain", /^the root is not self-signed$/));
  test("policy: the index rule alone", () => {
    for (const bad of ["01", "-1", "254", "1.0", "a", " 1", "1e1"]) {
      const m: NvidiaGpuPolicy["measurements"] = { ...policy.measurements };
      const v = m["63"]!;
      delete m["63"];
      m[bad] = v;
      expect(nvidiaGpuPolicyProblems({ ...policy, measurements: m })).toEqual([`measurements index ${JSON.stringify(bad)} must be a RIM index 0..253 (decimal, no leading zeros)`]);
    }
    expect(nvidiaGpuPolicyProblems(policy)).toEqual([]);
  });
});

describe("review R2-004: evidence digest", () => {
  const n = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
  const withS = (s: bigint) => {
    const c = Buffer.from(report);
    Buffer.from(s.toString(16).padStart(96, "0"), "hex").copy(c, c.length - 48);
    return c;
  };
  const withR = (r: bigint) => {
    const c = Buffer.from(report);
    Buffer.from(r.toString(16).padStart(96, "0"), "hex").copy(c, c.length - 96);
    return c;
  };
  test("s >= n is hashed raw: s = n + 1 and s = n + 2 give different digests", () => {
    const d1 = nvidiaEvidenceDigest(withS(n + 1n));
    const d2 = nvidiaEvidenceDigest(withS(n + 2n));
    expect(d1).not.toBe(d2);
    expect(d1).toBe(createHash("sha256").update(withS(n + 1n)).digest("hex"));
    expect(nvidiaEvidenceDigest(withS(n))).not.toBe(nvidiaEvidenceDigest(withS(0n)));
  });
  test("r or s of 0, or r >= n, is hashed raw", () => {
    for (const b of [withS(0n), withR(0n), withR(n), withR(n + 5n)]) expect(nvidiaEvidenceDigest(b)).toBe(createHash("sha256").update(b).digest("hex"));
  });
});

test("review R2-005: no private key anywhere in test/vectors", () => {
  const hits: string[] = [];
  const walk = (dir: string) => {
    for (const f of readdirSync(dir)) {
      const full = join(dir, f);
      if (statSync(full).isDirectory()) walk(full);
      else if (readFileSync(full).includes(Buffer.from("PRIVATE KEY"))) hits.push(full);
    }
  };
  walk(join(import.meta.dir, "vectors"));
  expect(hits).toEqual([]);
});

test("the verifier is not wired: nvidia-cc stays refused at the certificate level", async () => {
  const { VERIFIED_PLATFORMS } = await import("../src/tee");
  expect(VERIFIED_PLATFORMS).toEqual(["sev-snp"]);
});
