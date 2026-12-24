// Nonces of signed approvals and signed requests: each is good for one call. The folder's own place (.stet/approvals,
// .stet/on-behalf) counts always; the shared store (STET_NONCE_DIR, --nonce-dir) also, when there is one. Both, because
// a process without the flag, or an older Stet, looks only into the folder (since 0.24).
// SECURITY CODE: fail closed.
import { mkdirSync, realpathSync, unlinkSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { stetDir } from "./config";
import { makeDir } from "./safefs";

export type NonceKind = "approvals" | "on-behalf";
const NONCE = /^[0-9a-f]{32}$/;

const sharedDir = (kind: NonceKind): string | undefined => {
  const shared = process.env.STET_NONCE_DIR?.trim();
  return shared ? join(resolve(shared), kind) : undefined;
};

/** The places of this kind, made when they are missing: the folder's own first. A link in .stet throws. */
export function nonceDirs(root: string, kind: NonceKind): string[] {
  const own = join(stetDir(root), kind);
  makeDir(root, own);
  const shared = sharedDir(kind);
  if (!shared) return [own];
  mkdirSync(shared, { recursive: true }); // chosen by the person who runs the server
  return realpathSync(shared) === realpathSync(own) ? [own] : [own, shared];
}

/**
 * Reserve a nonce for one call: a new file (O_EXCL) in each place. True only when every place took it. False: used before.
 * A kill between the two leaves the folder's file: this folder never uses the nonce again, a replica with the same
 * store still can, once. No call went out before that, so it runs at most once in each case.
 */
export function takeNonce(root: string, kind: NonceKind, nonce: string, info: object): boolean {
  if (!NONCE.test(nonce)) return false;
  const text = JSON.stringify({ nonce, reserved_at: new Date().toISOString(), ...info }) + "\n";
  const taken: string[] = [];
  for (const dir of nonceDirs(root, kind)) {
    const file = join(dir, nonce);
    try {
      writeFileSync(file, text, { flag: "wx" });
      taken.push(file);
    } catch (e) {
      const used = (e as NodeJS.ErrnoException).code === "EEXIST";
      // An approval that another replica used stays used here too. A request may be given back there, so it is free here.
      if (!used || kind === "on-behalf") for (const f of taken) unlinkSync(f);
      if (used) return false;
      throw e;
    }
  }
  return true;
}

/** Give a nonce back: its call will not run. */
export function giveBackNonce(root: string, kind: NonceKind, nonce: string): void {
  if (!NONCE.test(nonce)) return;
  for (const dir of [sharedDir(kind), join(stetDir(root), kind)]) {
    try {
      if (dir) unlinkSync(join(dir, nonce));
    } catch {}
  }
}
