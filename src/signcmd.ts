// External root signer (since 0.20, plan-external-signer.md): the root key stays in a device (YubiKey, HSM, cloud
// KMS) and Stet signs through a command. A file key (--root-key) stays the default; this is an option.
// SECURITY CODE (rope 1): this decides what the root signs.
//
// Protocol:
// - Stet runs the command without a shell. The command gets the exact bytes to sign on stdin: the canonical JSON
//   of the document or log line, so a helper can show it to the person before they touch the key.
// - The command prints the Ed25519 signature as base64 (64 bytes) on stdout and exits 0. stderr goes to the terminal
//   (PIN prompts). A helper that needs a PIN reads it from /dev/tty, not from stdin.
// - Stet checks every signature against --root-pub before it writes anything (signBytes in keys.ts).
// - The command inherits the environment (a cloud KMS helper needs its credentials). Use a helper you trust.
// - On timeout Stet kills the command, not its children: a shell-script helper must `exec` the signing tool.
import { spawnSync } from "node:child_process";
import { keyFingerprint, publicKeyAlg, type Signer } from "./keys";

export const SIGN_CMD_TIMEOUT_MS = 60_000;

/**
 * Parse --root-sign-cmd: a JSON array of strings (["/path/to/helper","--slot","9c"]) or words split on whitespace.
 * There is no shell: quotes, $, |, ; and the like are refused in the word form, so nothing means more than it shows.
 */
export function parseSignCmd(cmd: string): string[] {
  const t = cmd.trim();
  let argv: unknown;
  if (t.startsWith("[")) {
    try {
      argv = JSON.parse(t);
    } catch {
      throw new Error("--root-sign-cmd: not a valid JSON array");
    }
    if (!Array.isArray(argv) || !argv.length || argv.some((a) => typeof a !== "string" || a.includes("\0"))) throw new Error("--root-sign-cmd: the JSON form must be a non-empty array of strings");
  } else {
    if (/["'`$|;&<>(){}\\*?~\n]/.test(t)) throw new Error("--root-sign-cmd runs without a shell: use plain words, or a JSON array for arguments with spaces or special characters");
    argv = t.split(/\s+/).filter(Boolean);
  }
  const a = argv as string[];
  if (!a.length || !a[0]) throw new Error("--root-sign-cmd is empty");
  // Review X-004: an absolute path, so PATH or the current folder cannot swap in another program.
  if (!a[0].startsWith("/")) throw new Error("--root-sign-cmd must start with an absolute path to the signer program");
  return a;
}

/** A Signer that runs an external command. `publicPem` is the root public key the command must sign for (--root-pub). */
export function commandSigner(cmd: string, publicPem: string, o: { timeoutMs?: number } = {}): Signer {
  const argv = parseSignCmd(cmd);
  if (publicKeyAlg(publicPem) !== "ed25519") throw new Error("--root-pub must be an Ed25519 public key (SPKI PEM)");
  const fp = keyFingerprint(publicPem);
  const timeout = o.timeoutMs ?? SIGN_CMD_TIMEOUT_MS;
  return {
    alg: "ed25519",
    kind: "command",
    publicPem,
    signRaw(data: Buffer): Buffer {
      const r = spawnSync(argv[0]!, argv.slice(1), {
        input: data,
        stdio: ["pipe", "pipe", "inherit"],
        timeout,
        killSignal: "SIGKILL",
        maxBuffer: 64 * 1024,
        env: { ...process.env, STET_SIGN_KEY_SHA256: fp },
      });
      if (r.error && (r.error as NodeJS.ErrnoException).code === "ETIMEDOUT") throw new Error(`the root signer command did not answer within ${Math.round(timeout / 1000)} s`);
      if (r.error) throw new Error(`could not run the root signer command ${argv[0]}: ${r.error.message}`);
      if (r.signal) throw new Error(`the root signer command was stopped (${r.signal})`);
      if (r.status !== 0) throw new Error(`the root signer command exited with ${r.status}: nothing was signed`);
      const s = r.stdout.toString("utf8").trim();
      // Exactly one encoding: 64 bytes, canonical base64, nothing else on stdout.
      if (!/^[A-Za-z0-9+/]{86}==$/.test(s) || Buffer.from(s, "base64").toString("base64") !== s) throw new Error("the root signer command must print one base64 Ed25519 signature (64 bytes) and nothing else");
      return Buffer.from(s, "base64");
    },
  };
}
