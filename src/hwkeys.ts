// Hardware-bound folder keys (since 0.13): the receipt key lives in a Secure Enclave, TPM or PKCS#11 token
// and never leaves it. Stet keeps a handle in .stet/keys/hardware.json and signs through a backend.
// SECURITY CODE (rope 1): this decides which key signs receipts. Format: AGENT-CERT.md, Hardware keys and attestation.
//
// Backends:
// - secure-enclave (macOS): a P-256 key made by CryptoKit in the Secure Enclave. The handle is the key's
//   dataRepresentation: a blob that only this Mac's Secure Enclave can use. Signing runs a small Swift helper
//   (source below), compiled once with swiftc into the Stet cache folder.
// - tpm, pkcs11: not implemented yet. The kinds are reserved so the file format does not change later.
import { spawnSync } from "node:child_process";
import { createHash, createPublicKey } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync, type Stats } from "node:fs";
import { homedir, platform, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { keyAlgOf, keyFingerprint, samePublicKey, type KeyAlg, type Signer } from "./keys";
import { makeDir, readKey, refuseLinks, writeInside } from "./safefs";

export const HARDWARE_KINDS = ["secure-enclave", "tpm", "pkcs11"] as const;
export type HardwareKind = (typeof HARDWARE_KINDS)[number];

/** .stet/keys/hardware.json: which hardware key is the folder key. Not secret, but bound to one device. */
export interface HardwareKeyFile {
  v: 1;
  type: "stet-hardware-key";
  kind: string; // a HardwareKind, or "test-fake" in tests
  alg: KeyAlg; // always p256 for the kinds above
  public_key: string; // SPKI PEM, the same as .stet/keys/public.pem
  key_sha256: string; // sha256 of the SPKI DER
  handle: string; // backend-specific, base64; secure-enclave: CryptoKit dataRepresentation (encrypted to this Secure Enclave)
  created: string;
}

/** A backend makes keys and signs with them. Tests register a fake one; real ones need the hardware. */
export interface CreateOptions {
  requirePresence?: boolean; // secure-enclave: every signature needs Touch ID or the password
}

export interface HardwareBackend {
  create(o?: CreateOptions): { publicPem: string; handle: string };
  sign(handle: string, data: Buffer): Buffer; // 64 bytes, raw r||s for P-256
}

export class HardwareUnavailable extends Error {}

const notImplemented = (kind: string, how: string): HardwareBackend => ({
  create() {
    throw new HardwareUnavailable(`--kind ${kind} is not implemented yet (${how}). Use --kind secure-enclave on a Mac, or a file key.`);
  },
  sign() {
    throw new HardwareUnavailable(`--kind ${kind} is not implemented yet: this folder's key cannot sign here`);
  },
});

/** Registered backends. Tests may add one ("test-fake"); never in production code. */
export const HARDWARE_BACKENDS: Record<string, HardwareBackend> = {
  "secure-enclave": {
    create: (o) => seCreate(o),
    sign: (handle, data) => seSign(handle, data),
  },
  tpm: notImplemented("tpm", "planned: tpm2-tools, a persistent ECC NIST P-256 key, TPM2_Sign with SHA-256"),
  pkcs11: notImplemented("pkcs11", "planned: a PKCS#11 module path and slot, CKM_ECDSA over a SHA-256 digest"),
};

export const hardwarePath = (keysDir: string) => join(keysDir, "hardware.json");

function shapeProblems(h: unknown): string[] {
  const x = h as Partial<HardwareKeyFile> | null;
  if (!x || typeof x !== "object") return ["not a JSON object"];
  const p: string[] = [];
  if (x.v !== 1 || x.type !== "stet-hardware-key") p.push("not a stet-hardware-key v1");
  if (typeof x.kind !== "string") p.push("kind missing");
  if (x.alg !== "p256") p.push("alg must be p256");
  if (typeof x.handle !== "string" || !x.handle) p.push("handle missing");
  if (typeof x.public_key !== "string") p.push("public_key missing");
  else {
    try {
      if (keyAlgOf(createPublicKey(x.public_key)) !== "p256") p.push("public_key must be P-256");
      else if (x.key_sha256 !== keyFingerprint(x.public_key)) p.push("key_sha256 does not match public_key");
    } catch {
      p.push("public_key is not a valid SPKI PEM");
    }
  }
  return p;
}

/** Read and check hardware.json. Throws on a bad file. */
export function readHardwareKeyFile(keysDir: string): HardwareKeyFile {
  const file = hardwarePath(keysDir);
  let h: HardwareKeyFile;
  try {
    h = JSON.parse(readKey(file)) as HardwareKeyFile;
  } catch (e) {
    throw new Error(`${file}: ${(e as Error).message}`);
  }
  const p = shapeProblems(h);
  if (p.length) throw new Error(`${file}: ${p.join("; ")}`);
  return h;
}

/**
 * Read hardware.json and give a Signer for it. Throws when the file is bad, the backend is missing, or
 * public.pem is not the hardware key (a swapped public.pem would make verifiers trust another key).
 */
export function loadHardwareSigner(keysDir: string): Signer {
  const file = hardwarePath(keysDir);
  const h = readHardwareKeyFile(keysDir);
  const pub = join(keysDir, "public.pem");
  if (!existsSync(pub) || !samePublicKey(readKey(pub), h.public_key)) throw new Error(`${pub} is not the public key in ${file}: restore it from hardware.json, never make a new key`);
  const backend = HARDWARE_BACKENDS[h.kind];
  if (!backend) throw new Error(`${file}: unknown hardware kind ${h.kind}`);
  return { alg: "p256", kind: h.kind, publicPem: h.public_key, signRaw: (data) => backend.sign(h.handle, data) };
}

/**
 * Make a hardware key and write hardware.json and public.pem. Refuses when the folder has a key and receipts
 * (a new key would break the receipt chain's signer). With `replace`, an old file key is renamed, not deleted.
 */
export function createHardwareKey(keysDir: string, kind: string, o: { hasReceipts: boolean; replace?: boolean; now?: string; requirePresence?: boolean }): HardwareKeyFile {
  const backend = HARDWARE_BACKENDS[kind];
  if (!backend) throw new Error(`--kind must be one of ${HARDWARE_KINDS.join(", ")}`);
  const priv = join(keysDir, "private.pem");
  const pub = join(keysDir, "public.pem");
  const hw = hardwarePath(keysDir);
  const has = existsSync(priv) || existsSync(hw);
  if (has && o.hasReceipts) throw new Error("this folder has a key and receipts: a new key would not match the old receipts. Use a new folder for the hardware key");
  if (has && !o.replace) throw new Error("this folder has a key already: pass --replace to move it aside (no receipts were signed with it)");
  if (o.requirePresence && kind !== "secure-enclave" && kind !== "test-fake") throw new Error("--require-presence works with --kind secure-enclave only");
  const made = backend.create({ requirePresence: o.requirePresence });
  const pem = createPublicKey(made.publicPem).export({ type: "spki", format: "pem" }).toString();
  const doc: HardwareKeyFile = { v: 1, type: "stet-hardware-key", kind, alg: "p256", public_key: pem, key_sha256: keyFingerprint(pem), handle: made.handle, created: o.now ?? new Date().toISOString() };
  const p = shapeProblems(doc);
  if (p.length) throw new Error(`the ${kind} backend returned a bad key: ${p.join("; ")}`);
  const root = resolve(keysDir, "..", ".."); // <root>/.stet/keys
  for (const f of [priv, pub, hw]) refuseLinks(root, f); // all, before the old keys are moved
  makeDir(root, keysDir);
  const stamp = doc.created.replace(/[:.]/g, "-");
  for (const f of [priv, pub, hw]) if (existsSync(f)) renameSync(f, `${f}.replaced-${stamp}`);
  writeInside(root, hw, JSON.stringify(doc, null, 2) + "\n", { mode: 0o600 });
  writeInside(root, pub, pem);
  return doc;
}

// ---------- macOS Secure Enclave (CryptoKit through a Swift helper) ----------

/**
 * The helper. stdin/stdout only; the handle never goes on the command line. Exit 3: no Secure Enclave.
 * `create [presence]`: the key may only sign (.privateKeyUsage), with `presence` only after Touch ID or the password.
 */
export const SE_HELPER_SOURCE = `// stet Secure Enclave helper (compiled by stet with swiftc). create [presence] | sign
import CryptoKit
import Foundation
import Security
func fail(_ m: String, _ code: Int32) -> Never { FileHandle.standardError.write((m + "\\n").data(using: .utf8)!); exit(code) }
guard SecureEnclave.isAvailable else { fail("no Secure Enclave on this machine", 3) }
let args = CommandLine.arguments
guard args.count == 2 || (args.count == 3 && args[1] == "create" && args[2] == "presence") else { fail("usage: stet-se create [presence] | sign", 2) }
do {
  if args[1] == "create" {
    var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
    if args.count == 3 { flags.insert(.userPresence) }
    var err: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &err) else { fail("access control: \\(String(describing: err))", 1) }
    let k = try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac)
    print(k.dataRepresentation.base64EncodedString())
    print(k.publicKey.derRepresentation.base64EncodedString())
  } else if args[1] == "sign" {
    let input = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self).split(separator: "\\n")
    guard input.count == 2, let blob = Data(base64Encoded: String(input[0])), let msg = Data(base64Encoded: String(input[1])) else { fail("bad input", 2) }
    let k = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob)
    print(try k.signature(for: msg).rawRepresentation.base64EncodedString())
  } else { fail("unknown command", 2) }
} catch { fail("\\(error)", 1) }
`;

const cacheDir = () => process.env.STET_CACHE_DIR ?? join(process.env.XDG_CACHE_HOME ?? join(homedir(), ".cache"), "stet");
const SWIFTC = ["/usr/bin/xcrun", "swiftc"] as const;

/**
 * Refuse a path another user could change (review F-4): it must not be a symlink, must be owned by this user,
 * and must not be writable by group or others.
 */
export function assertPrivatePath(path: string, what: string): void {
  const st = lstatSync(path);
  const uid = process.getuid?.();
  if (st.isSymbolicLink()) throw new HardwareUnavailable(`${what} ${path} is a symlink: refusing to use it`);
  if (uid !== undefined && st.uid !== uid) throw new HardwareUnavailable(`${what} ${path} is owned by another user: refusing to use it (set STET_CACHE_DIR to a private folder)`);
  if (st.mode & 0o022) throw new HardwareUnavailable(`${what} ${path} is writable by group or others: refusing to use it (set STET_CACHE_DIR to a private folder)`);
}

/**
 * Every parent folder of `path` up to /, like ssh StrictModes (review N-2): owned by root or this user, and not
 * writable by group or others unless it has the sticky bit (like /tmp). Else another user could rename the cache
 * folder away and put their own in its place. Checked on the path as written (a symlink in it must be owned by root
 * or this user) and on the real path.
 */
export function assertSafeParents(path: string, what: string): void {
  const uid = process.getuid?.();
  if (uid === undefined) return;
  const ok = (d: string, st: Stats) => {
    if (st.uid !== 0 && st.uid !== uid) throw new HardwareUnavailable(`${what} ${path} is inside ${d}, which another user owns: refusing to use it (set STET_CACHE_DIR to a private folder)`);
    if (!st.isSymbolicLink() && st.mode & 0o022 && !(st.mode & 0o1000)) throw new HardwareUnavailable(`${what} ${path} is inside ${d}, which group or others can write without the sticky bit: refusing to use it (set STET_CACHE_DIR to a private folder)`);
  };
  const walk = (start: string, stat: (p: string) => Stats) => {
    for (let d = start; ; d = dirname(d)) {
      ok(d, stat(d));
      if (dirname(d) === d) break;
    }
  };
  const parent = dirname(resolve(path));
  walk(parent, lstatSync);
  walk(realpathSync(parent), statSync);
}

const fileSha = (path: string) => createHash("sha256").update(readFileSync(path)).digest("hex");

/**
 * The compiled helper, built on first use in a fresh private temp folder with /usr/bin/xcrun swiftc, then moved
 * into the cache. The cache folders and the binary must be private to this user, and the binary must match the
 * sha256 in its 0600 sidecar file, checked before every run. The file name carries the source hash.
 */
export function seHelperPath(): string {
  if (platform() !== "darwin") throw new HardwareUnavailable("--kind secure-enclave needs macOS");
  const hash = createHash("sha256").update(SE_HELPER_SOURCE).digest("hex").slice(0, 16);
  const base = cacheDir();
  const dir = join(base, "bin");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  assertSafeParents(base, "the Stet cache folder");
  assertPrivatePath(base, "the Stet cache folder");
  assertPrivatePath(dir, "the Stet helper folder");
  const bin = join(dir, `stet-se-${hash}`);
  const sidecar = `${bin}.sha256`;
  if (existsSync(bin) || existsSync(sidecar)) {
    if (!existsSync(bin) || !existsSync(sidecar)) throw new HardwareUnavailable(`${bin}: the helper or its .sha256 file is missing: delete both to rebuild`);
    assertPrivatePath(bin, "the Secure Enclave helper");
    assertPrivatePath(sidecar, "the helper hash file");
    if (fileSha(bin) !== readFileSync(sidecar, "utf8").trim()) throw new HardwareUnavailable(`${bin} does not match its sha256 file: refusing to run it (delete both to rebuild)`);
    return bin;
  }
  const work = mkdtempSync(join(tmpdir(), "stet-se-build-"));
  try {
    const src = join(work, "stet-se.swift");
    const out = join(work, "stet-se");
    writeFileSync(src, SE_HELPER_SOURCE, { mode: 0o600 });
    const r = spawnSync(SWIFTC[0], [SWIFTC[1], "-O", src, "-o", out], { encoding: "utf8", timeout: 180_000, cwd: work });
    if (r.error || r.status !== 0) throw new HardwareUnavailable(`cannot compile the Secure Enclave helper with /usr/bin/xcrun swiftc (install the Xcode command line tools: xcode-select --install): ${r.error?.message ?? r.stderr.trim()}`);
    const bytes = readFileSync(out);
    const tmp = `${bin}.tmp-${process.pid}`;
    writeFileSync(tmp, bytes, { mode: 0o700, flag: "wx" });
    writeFileSync(`${sidecar}.tmp-${process.pid}`, createHash("sha256").update(bytes).digest("hex") + "\n", { mode: 0o600, flag: "wx" });
    renameSync(tmp, bin);
    renameSync(`${sidecar}.tmp-${process.pid}`, sidecar);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
  return seHelperPath();
}

function runHelper(args: string[], input?: string): string {
  const r = spawnSync(seHelperPath(), args, { input, encoding: "utf8", timeout: 120_000 });
  if (r.error) throw new HardwareUnavailable(`Secure Enclave helper: ${r.error.message}`);
  if (r.status === 3) throw new HardwareUnavailable("this Mac has no Secure Enclave");
  if (r.status !== 0) throw new Error(`Secure Enclave helper failed: ${r.stderr.trim()}`);
  return r.stdout;
}

function seCreate(o: CreateOptions = {}): { publicPem: string; handle: string } {
  const [handle, der] = runHelper(o.requirePresence ? ["create", "presence"] : ["create"]).trim().split("\n");
  if (!handle || !der) throw new Error("Secure Enclave helper: bad output");
  const publicPem = createPublicKey({ key: Buffer.from(der, "base64"), format: "der", type: "spki" }).export({ type: "spki", format: "pem" }).toString();
  return { publicPem, handle };
}

function seSign(handle: string, data: Buffer): Buffer {
  const sig = Buffer.from(runHelper(["sign"], `${handle}\n${data.toString("base64")}\n`).trim(), "base64");
  if (sig.length !== 64) throw new Error("Secure Enclave helper: the signature is not 64 bytes");
  return sig;
}
