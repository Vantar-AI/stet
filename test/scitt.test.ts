import { afterEach, beforeEach, expect, test } from "bun:test";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decode, encode, Tagged, type CborValue } from "../src/cbor";
import { parseSign1, signSign1, toBeSigned, verifySign1 } from "../src/cose";
import { generateEd25519 } from "../src/keys";
import { ensureKeys, folderPrivateKey, publicKeyPem, readReceipts, writeReceipt } from "../src/receipts";
import { exportStatements, SCITT_CONTENT_TYPE, statementFor, verifyStatements } from "../src/scitt";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));

// RFC 8949 Appendix A: the values our subset supports (no floats, no indefinite lengths).
const RFC8949: [CborValue, string][] = [
  [0, "00"],
  [1, "01"],
  [10, "0a"],
  [23, "17"],
  [24, "1818"],
  [25, "1819"],
  [100, "1864"],
  [1000, "1903e8"],
  [1000000, "1a000f4240"],
  [1000000000000, "1b000000e8d4a51000"],
  [18446744073709551615n, "1bffffffffffffffff"],
  [-18446744073709551616n, "3bffffffffffffffff"],
  [-1, "20"],
  [-10, "29"],
  [-100, "3863"],
  [-1000, "3903e7"],
  [false, "f4"],
  [true, "f5"],
  [null, "f6"],
  [new Tagged(0, "2013-03-21T20:04:00Z"), "c074323031332d30332d32315432303a30343a30305a"],
  [new Tagged(1, 1363896240), "c11a514b67b0"],
  [new Tagged(23, unhex("01020304")), "d74401020304"],
  [new Tagged(32, "http://www.example.com"), "d82076687474703a2f2f7777772e6578616d706c652e636f6d"],
  [new Uint8Array(), "40"],
  [unhex("01020304"), "4401020304"],
  ["", "60"],
  ["a", "6161"],
  ["IETF", "6449455446"],
  ['"\\', "62225c"],
  ["ü", "62c3bc"],
  ["水", "63e6b0b4"],
  ["𐅑", "64f0908591"],
  [[], "80"],
  [[1, 2, 3], "83010203"],
  [[1, [2, 3], [4, 5]], "8301820203820405"],
  [Array.from({ length: 25 }, (_, i) => i + 1), "98190102030405060708090a0b0c0d0e0f101112131415161718181819"],
  [new Map(), "a0"],
  [new Map([[1, 2], [3, 4]]), "a201020304"],
  [new Map<CborValue, CborValue>([["a", 1], ["b", [2, 3]]]), "a26161016162820203"],
  [["a", new Map([["b", "c"]])], "826161a161626163"],
  [new Map([["a", "A"], ["b", "B"], ["c", "C"], ["d", "D"], ["e", "E"]]), "a56161614161626142616361436164614461656145"],
];

test("CBOR: RFC 8949 Appendix A vectors encode and decode both ways", () => {
  for (const [v, h] of RFC8949) {
    expect(hex(encode(v))).toBe(h);
    expect(encode(decode(unhex(h))).toString("hex")).toBe(h);
  }
});

test("CBOR: map keys are sorted by their encoded bytes (RFC 8949 4.2.1), whatever the insertion order", () => {
  const m = new Map<CborValue, CborValue>([[15, 0], ["a", 0], [-1, 0], [3, 0], [1, 0], [100, 0]]);
  // 1 (01), 3 (03), 15 (0f), 100 (1864), -1 (20), "a" (6161)
  expect(hex(encode(m))).toBe("a6010003000f001864002000616100");
});

test("CBOR: the decoder rejects non-deterministic, indefinite, float, truncated and trailing input", () => {
  for (const bad of ["1817", "190017", "a203040102", "9f01ff", "5f4101ff", "f93c00", "fb3ff0000000000000", "62c3", "0000", "a20101010102", "61ff"]) {
    expect(() => decode(unhex(bad))).toThrow();
  }
  expect(() => encode(1.5)).toThrow();
});

test("COSE: the cose-wg EdDSA Sign1 example (eddsa-sig-01) reproduces byte for byte", () => {
  // https://github.com/cose-wg/Examples/blob/master/eddsa-examples/eddsa-sig-01.json (Unlicense), RFC 8032 test key 1.
  const d = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(d, "hex")]), format: "der", type: "pkcs8" });
  const payload = Buffer.from("This is the content.");
  const prot = new Map<CborValue, CborValue>([[1, -8], [3, 0]]);
  expect(hex(toBeSigned(encode(prot), payload))).toBe("846a5369676e61747572653145a2012703004054546869732069732074686520636f6e74656e742e");
  const out = signSign1(priv, prot, payload, new Map([[4, Buffer.from("11")]]));
  expect(hex(out)).toBe(
    "d28445a201270300a10442313154546869732069732074686520636f6e74656e742e58407142fd2ff96d56db85bee905a76ba1d0b7321a95c8c4d3607c5781932b7afb8711497dfa751bf40b58b3bcc32300b1487f3db34085eef013bf08f4a44d6fef0d",
  );
  expect(verifySign1(parseSign1(out), createPublicKey(priv))).toBe(true);
});

test("COSE: round trip, and a changed payload, header or key fails", () => {
  const k = generateEd25519();
  const priv = createPrivateKey(k.privatePem);
  const bytes = signSign1(priv, new Map<CborValue, CborValue>([[1, -8], [3, "text/plain"]]), Buffer.from("hello"));
  const s = parseSign1(bytes);
  expect(verifySign1(s, k.publicPem)).toBe(true);
  expect(verifySign1({ ...s, payload: Buffer.from("hellO") }, k.publicPem)).toBe(false);
  expect(verifySign1({ ...s, protectedBytes: encode(new Map<CborValue, CborValue>([[1, -8], [3, "text/html"]])) }, k.publicPem)).toBe(false);
  expect(verifySign1(s, generateEd25519().publicPem)).toBe(false);
  // alg must be -8 in the protected header
  expect(verifySign1({ ...s, protected: new Map([[1, -7]]) }, k.publicPem)).toBe(false);
  expect(() => parseSign1(encode(new Tagged(98, [])))).toThrow();
});

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "stet-scitt-"));
  ensureKeys(root);
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

const write = (n: number) => Array.from({ length: n }, (_, i) => writeReceipt(root, { kind: "read", agent: `agent:t${i % 2}`, tool: "search", facts: [] }));

test("export: one COSE_Sign1 per receipt, header per RFC 9943, payload = the exact JSONL line", () => {
  write(3);
  const lines = readReceipts(root).map((r) => r.line);
  const stmts = exportStatements(lines, folderPrivateKey(root), "agent:acme.com/bot");
  expect(stmts).toHaveLength(3);
  const s = parseSign1(stmts[1]!.bytes);
  expect(stmts[1]!.bytes[0]).toBe(0xd2); // tag 18
  expect(s.protected.get(1)).toBe(-8);
  expect(s.protected.get(3)).toBe(SCITT_CONTENT_TYPE);
  expect((s.protected.get(4) as Uint8Array).length).toBe(32);
  const claims = s.protected.get(15) as Map<CborValue, CborValue>;
  expect(claims.get(1)).toBe("agent:acme.com/bot");
  expect(claims.get(2)).toBe("agent:t1");
  expect(claims.get(6)).toBe(Math.floor(Date.parse(JSON.parse(lines[1]!).ts) / 1000));
  expect(s.unprotected.size).toBe(0);
  expect(Buffer.from(s.payload!).toString("utf8")).toBe(lines[1]!);
  const v = verifyStatements(stmts.map((x) => ({ name: x.id, bytes: x.bytes })), publicKeyPem(root), lines, true);
  expect(v).toMatchObject({ ok: true, count: 3, problems: [], issuer: ["agent:acme.com/bot"] });
});

test("export refuses a receipt that this key did not sign", () => {
  write(1);
  const line = readReceipts(root)[0]!.line;
  const other = createPrivateKey(generateEd25519().privatePem);
  expect(() => statementFor(line, other, "agent:x")).toThrow(/not signed by this key/);
  expect(() => statementFor(line.replace('"search"', '"get"'), folderPrivateKey(root), "agent:x")).toThrow(/not signed by this key/);
});

test("verify: tampered payload, header and key, a line changed in the log, a missing statement", () => {
  write(3);
  const lines = readReceipts(root).map((r) => r.line);
  const pub = publicKeyPem(root);
  const stmts = exportStatements(lines, folderPrivateKey(root), "agent:acme.com/bot");
  const items = stmts.map((x) => ({ name: x.id, bytes: x.bytes as Uint8Array }));
  const problemsOf = (its: typeof items, ls = lines, complete = true) => verifyStatements(its, pub, ls, complete).problems.map((p) => p.problem);

  // payload: one byte of the receipt changed inside the COSE structure
  const s0 = parseSign1(items[0]!.bytes);
  const edited = Buffer.from(Buffer.from(s0.payload!).toString("utf8").replace('"search"', '"zearch"'));
  const badPayload = encode(new Tagged(18, [s0.protectedBytes, new Map(), edited, s0.signature]));
  expect(problemsOf([{ name: "x", bytes: badPayload }, ...items.slice(1)])).toEqual(["scitt_bad_signature", "scitt_missing"]);

  // header: another issuer in the protected header, same signature
  const prot = new Map(s0.protected);
  prot.set(15, new Map<CborValue, CborValue>([[1, "agent:evil"], [2, "agent:t0"]]));
  const badHeader = encode(new Tagged(18, [encode(prot), new Map(), s0.payload!, s0.signature]));
  expect(problemsOf([{ name: "x", bytes: badHeader }, ...items.slice(1)])).toContain("scitt_bad_signature");

  // a value in the unprotected header is refused (RFC 9943: empty before registration)
  const unprot = encode(new Tagged(18, [s0.protectedBytes, new Map([[99, 1]]), s0.payload!, s0.signature]));
  expect(problemsOf([{ name: "x", bytes: unprot }, ...items.slice(1)])).toContain("scitt_bad_header");

  // key: verify with another key, and a statement signed by another key
  expect(verifyStatements(items, generateEd25519().publicPem, lines).problems.filter((p) => p.problem.startsWith("scitt_")).every((p) => p.problem === "scitt_wrong_key")).toBe(true);
  const otherKey = createPrivateKey(generateEd25519().privatePem);
  const forged = signSign1(otherKey, s0.protected, s0.payload!);
  expect(problemsOf([{ name: "x", bytes: forged }, ...items.slice(1)])).toContain("scitt_bad_signature");

  // the JSONL log was rewritten after export: the statement no longer matches its line
  const rewritten = [...lines];
  rewritten[2] = rewritten[2]!.replace('"search"', '"get"');
  expect(problemsOf(items, rewritten)).toEqual(["scitt_payload_mismatch", "bad_signature"]);

  // not CBOR / not deterministic / untagged
  expect(problemsOf([{ name: "x", bytes: Buffer.from("not cbor") }], lines, false)).toEqual(["scitt_bad_cose"]);
  expect(problemsOf([{ name: "x", bytes: Buffer.from(items[0]!.bytes).subarray(1) }], lines, false)).toEqual(["scitt_bad_cose"]);

  // a duplicate
  expect(problemsOf([...items, items[0]!])).toEqual(["scitt_duplicate"]);
});

test("CLI: export to a directory and verify it, then a tampered file fails", async () => {
  write(2);
  const cli = join(import.meta.dir, "..", "src", "cli.ts");
  const run = (args: string[]) => Bun.spawnSync(["bun", cli, ...args, "--root", root, "--json"], { env: { ...process.env, STET_STATE_DIR: join(root, "state") } });
  const noIssuer = run(["receipts", "export", "--format", "scitt"]);
  expect(noIssuer.exitCode).toBe(2);
  const out = join(root, "out");
  const ex = run(["receipts", "export", "--format", "scitt", "--out", out, "--issuer", "https://acme.example/agents/bot"]);
  expect(ex.exitCode).toBe(0);
  expect(JSON.parse(ex.stdout.toString())).toMatchObject({ ok: true, count: 2 });
  const files = readdirSync(out).sort();
  expect(files).toHaveLength(2);
  const ok = run(["receipts", "verify", "--format", "scitt", out, "--key", join(root, ".stet", "keys", "public.pem")]);
  expect(ok.exitCode).toBe(0);
  const f = join(out, files[0]!);
  const b = readFileSync(f);
  b[b.length - 1] = b[b.length - 1]! ^ 1;
  writeFileSync(f, b);
  const bad = run(["receipts", "verify", "--format", "scitt", out]);
  expect(bad.exitCode).toBe(1);
  expect(JSON.parse(bad.stdout.toString()).problems[0].problem).toBe("scitt_bad_signature");
}, 30_000);

test("F-6: unknown protected header labels (crit) and unknown CWT claims are refused, even when signed", () => {
  write(1);
  const line = readReceipts(root)[0]!.line;
  const priv = folderPrivateKey(root);
  const s = parseSign1(statementFor(line, priv, "agent:x"));
  const withLabel = (label: CborValue, value: CborValue, inClaims = false) => {
    const p = new Map(s.protected);
    if (inClaims) p.set(15, new Map([...(s.protected.get(15) as Map<CborValue, CborValue>), [label, value]]));
    else p.set(label, value);
    return signSign1(priv, p, s.payload!);
  };
  for (const bytes of [withLabel(2, [99]), withLabel(99, "x"), withLabel("note", "x"), withLabel(4, 1, true)]) {
    expect(verifyStatements([{ name: "x", bytes }], publicKeyPem(root), [line]).problems.map((p) => p.problem)).toEqual(["scitt_bad_header"]);
  }
});

test("F-5: verify --format scitt also checks the log's hash chain (a line dropped from log and statements)", () => {
  write(4);
  const cli = join(import.meta.dir, "..", "src", "cli.ts");
  const run = (args: string[]) => Bun.spawnSync(["bun", cli, ...args, "--root", root, "--json"], { env: { ...process.env, STET_STATE_DIR: join(root, "state") } });
  const out = join(root, "out");
  expect(run(["receipts", "export", "--format", "scitt", "--out", out, "--issuer", "agent:t"]).exitCode).toBe(0);
  const lines = readReceipts(root).map((r) => r.line);
  const cut = join(root, "cut.jsonl");
  writeFileSync(cut, [lines[0], lines[2], lines[3]].join("\n") + "\n");
  rmSync(join(out, readdirSync(out).sort()[1]!));
  const r = run(["receipts", "verify", "--format", "scitt", out, "--key", join(root, ".stet", "keys", "public.pem"), "--file", cut]);
  expect(r.exitCode).toBe(1);
  expect(JSON.parse(r.stdout.toString()).problems.map((p: { problem: string }) => p.problem)).toEqual(["broken_chain"]);
});

test("RFC 9162 consistency proofs: every pair of sizes up to 40 verifies, a changed old leaf does not", async () => {
  const { consistencyPath, merkleRoot, verifyConsistency } = await import("../src/merkle");
  for (let n = 1; n <= 40; n++) {
    const L = Array.from({ length: n }, (_, i) => `l${i}`);
    for (let m = 1; m <= n; m++) {
      const p = consistencyPath(L, m);
      expect(verifyConsistency(m, n, merkleRoot(L.slice(0, m)), merkleRoot(L), p)).toBe(true);
      if (m < n) {
        const F = [...L];
        F[m - 1] = "x";
        expect(verifyConsistency(m, n, merkleRoot(F.slice(0, m)), merkleRoot(L), p)).toBe(false);
      }
    }
  }
  expect(verifyConsistency(0, 1, "", "", [])).toBe(false);
});

test("N-3: consistency proofs for all 1 <= m <= n <= 70; changed, short, long and m±1 proofs fail; no 32-bit limits", async () => {
  const { consistencyPath, merkleRoot, verifyConsistency } = await import("../src/merkle");
  const A = Array.from({ length: 70 }, (_, i) => `a${i}`);
  for (let n = 1; n <= 70; n++) {
    const rn = merkleRoot(A.slice(0, n));
    for (let m = 1; m <= n; m++) {
      const rm = merkleRoot(A.slice(0, m));
      const p = consistencyPath(A.slice(0, n), m);
      expect(verifyConsistency(m, n, rm, rn, p)).toBe(true);
      if (m < n) {
        const B = A.slice(0, n);
        B[m - 1] = "X";
        expect(verifyConsistency(m, n, rm, merkleRoot(B), consistencyPath(B, m))).toBe(false); // a fork
        expect(verifyConsistency(m + 1, n, rm, rn, p)).toBe(false);
      }
      if (m > 1) expect(verifyConsistency(m - 1, n, rm, rn, p)).toBe(false);
      if (p.length) expect(verifyConsistency(m, n, rm, rn, p.slice(0, -1))).toBe(false);
      expect(verifyConsistency(m, n, rm, rn, [...p, rm])).toBe(false);
      if (p.length) expect(verifyConsistency(m, n, rm, rn, [rm, ...p])).toBe(false);
    }
  }
  // sizes above 2^32: no bitwise operators (2^32 + 1 is not a power of two)
  expect(verifyConsistency(2 ** 32 + 1, 2 ** 32 + 2, "0".repeat(64), "1".repeat(64), ["2".repeat(64)])).toBe(false);
  expect(verifyConsistency(1, 2 ** 53, "0".repeat(64), "1".repeat(64), [])).toBe(false);
}, 30_000);
