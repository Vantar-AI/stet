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
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir, platform } from "node:os";
import { join } from "node:path";
import { keyAlgOf, keyFingerprint, type KeyAlg, type Signer } from "./keys";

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
export interface HardwareBackend {
  create(): { publicPem: string; handle: string };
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
    create: () => seCreate(),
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

/** Read hardware.json and give a Signer for it. Throws when the file is bad or the backend is missing. */
export function loadHardwareSigner(keysDir: string): Signer {
  const file = hardwarePath(keysDir);
  const h = JSON.parse(readFileSync(file, "utf8")) as HardwareKeyFile;
  const p = shapeProblems(h);
  if (p.length) throw new Error(`${file}: ${p.join("; ")}`);
  const backend = HARDWARE_BACKENDS[h.kind];
  if (!backend) throw new Error(`${file}: unknown hardware kind ${h.kind}`);
  return { alg: "p256", kind: h.kind, publicPem: h.public_key, signRaw: (data) => backend.sign(h.handle, data) };
}

/**
 * Make a hardware key and write hardware.json and public.pem. Refuses when the folder has a key and receipts
 * (a new key would break the receipt chain's signer). With `replace`, an old file key is renamed, not deleted.
 */
export function createHardwareKey(keysDir: string, kind: string, o: { hasReceipts: boolean; replace?: boolean; now?: string }): HardwareKeyFile {
  const backend = HARDWARE_BACKENDS[kind];
  if (!backend) throw new Error(`--kind must be one of ${HARDWARE_KINDS.join(", ")}`);
  const priv = join(keysDir, "private.pem");
  const pub = join(keysDir, "public.pem");
  const hw = hardwarePath(keysDir);
  const has = existsSync(priv) || existsSync(hw);
  if (has && o.hasReceipts) throw new Error("this folder has a key and receipts: a new key would not match the old receipts. Use a new folder for the hardware key");
  if (has && !o.replace) throw new Error("this folder has a key already: pass --replace to move it aside (no receipts were signed with it)");
  const made = backend.create();
  const pem = createPublicKey(made.publicPem).export({ type: "spki", format: "pem" }).toString();
  const doc: HardwareKeyFile = { v: 1, type: "stet-hardware-key", kind, alg: "p256", public_key: pem, key_sha256: keyFingerprint(pem), handle: made.handle, created: o.now ?? new Date().toISOString() };
  const p = shapeProblems(doc);
  if (p.length) throw new Error(`the ${kind} backend returned a bad key: ${p.join("; ")}`);
  mkdirSync(keysDir, { recursive: true });
  const stamp = doc.created.replace(/[:.]/g, "-");
  for (const f of [priv, pub, hw]) if (existsSync(f)) renameSync(f, `${f}.replaced-${stamp}`);
  writeFileSync(hw, JSON.stringify(doc, null, 2) + "\n", { mode: 0o600 });
  writeFileSync(pub, pem);
  return doc;
}

// ---------- macOS Secure Enclave (CryptoKit through a Swift helper) ----------

/** The helper. stdin/stdout only; the handle never goes on the command line. Exit 3: no Secure Enclave. */
export const SE_HELPER_SOURCE = `// stet Secure Enclave helper (compiled by stet with swiftc). create | sign
import CryptoKit
import Foundation
func fail(_ m: String, _ code: Int32) -> Never { FileHandle.standardError.write((m + "\\n").data(using: .utf8)!); exit(code) }
guard SecureEnclave.isAvailable else { fail("no Secure Enclave on this machine", 3) }
let args = CommandLine.arguments
guard args.count == 2 else { fail("usage: stet-se create|sign", 2) }
do {
  if args[1] == "create" {
    let k = try SecureEnclave.P256.Signing.PrivateKey()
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

/** The compiled helper, built on first use. The file name carries the source hash, so a changed source rebuilds. */
export function seHelperPath(): string {
  if (platform() !== "darwin") throw new HardwareUnavailable("--kind secure-enclave needs macOS");
  const hash = createHash("sha256").update(SE_HELPER_SOURCE).digest("hex").slice(0, 16);
  const dir = join(cacheDir(), "bin");
  const bin = join(dir, `stet-se-${hash}`);
  if (existsSync(bin)) return bin;
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const src = join(dir, `stet-se-${hash}.swift`);
  writeFileSync(src, SE_HELPER_SOURCE, { mode: 0o600 });
  const r = spawnSync("swiftc", ["-O", src, "-o", `${bin}.tmp`], { encoding: "utf8", timeout: 180_000 });
  if (r.error || r.status !== 0) throw new HardwareUnavailable(`cannot compile the Secure Enclave helper with swiftc (install the Xcode command line tools: xcode-select --install): ${r.error?.message ?? r.stderr.trim()}`);
  chmodSync(`${bin}.tmp`, 0o700);
  renameSync(`${bin}.tmp`, bin);
  return bin;
}

function runHelper(cmd: "create" | "sign", input?: string): string {
  const r = spawnSync(seHelperPath(), [cmd], { input, encoding: "utf8", timeout: 60_000 });
  if (r.error) throw new HardwareUnavailable(`Secure Enclave helper: ${r.error.message}`);
  if (r.status === 3) throw new HardwareUnavailable("this Mac has no Secure Enclave");
  if (r.status !== 0) throw new Error(`Secure Enclave helper failed: ${r.stderr.trim()}`);
  return r.stdout;
}

function seCreate(): { publicPem: string; handle: string } {
  const [handle, der] = runHelper("create").trim().split("\n");
  if (!handle || !der) throw new Error("Secure Enclave helper: bad output");
  const publicPem = createPublicKey({ key: Buffer.from(der, "base64"), format: "der", type: "spki" }).export({ type: "spki", format: "pem" }).toString();
  return { publicPem, handle };
}

function seSign(handle: string, data: Buffer): Buffer {
  const sig = Buffer.from(runHelper("sign", `${handle}\n${data.toString("base64")}\n`).trim(), "base64");
  if (sig.length !== 64) throw new Error("Secure Enclave helper: the signature is not 64 bytes");
  return sig;
}
