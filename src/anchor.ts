// State that must live OUTSIDE the fact folder, so that someone who can write to the folder
// (a teammate, a script, a compromised agent) cannot undo it:
//   - the pin of the folder's signing policy (.stet/people.yml + config risk.high_paths)
//   - the head of the receipt chain (count + hash of the last line), to detect deleted tail lines
// Location: STET_STATE_DIR, else $XDG_STATE_HOME/stet, else ~/.local/state/stet.
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig, stetDir } from "./config";
import { sha } from "./keys";
import { testMode } from "./spec";

export function stateDir(): string {
  if (process.env.STET_STATE_DIR) return process.env.STET_STATE_DIR;
  if (testMode()) return join(tmpdir(), `stet-state-test-${process.pid}`);
  return join(process.env.XDG_STATE_HOME || join(homedir(), ".local", "state"), "stet");
}

/** A stable id for a folder: the hash of its public key (no path, so a moved folder keeps its state). */
export function folderId(root: string): string | undefined {
  const pub = join(stetDir(root), "keys", "public.pem");
  return existsSync(pub) ? sha(readFileSync(pub, "utf8").trim()).slice(0, 32) : undefined;
}

// Cache key of a file: time and size (two writes in the same millisecond still differ by size, mostly).
const mtime = (p: string) => {
  if (!existsSync(p)) return "none";
  const s = statSync(p);
  return `${s.mtimeMs}:${s.size}:${s.ino}`;
};

// ---------- policy pin ----------

/**
 * sha256 over what decides who may sign: the people file, the high-risk paths and (since 0.20, only when on, so
 * older pins stay valid) mandate.require_signature. Turning that off then changes the policy like editing people.yml.
 */
export function policyHash(root: string): string {
  const people = join(stetDir(root), "people.yml");
  const text = existsSync(people) ? readFileSync(people, "utf8") : "";
  const cfg = loadConfig(root);
  return sha(`stet-policy-v1\n${text}\n${JSON.stringify(cfg.risk.high_paths)}${cfg.mandate.require_signature ? "\nmandate.require_signature" : ""}`);
}

const pinPath = (id: string) => join(stateDir(), "pins", `${id}.json`);

/** Record the current policy as the trusted one. Run by `stet person add` and `stet pin` (a person, not an agent). */
export function writePin(root: string): { path: string; policy_sha256: string } | undefined {
  const id = folderId(root);
  if (!id) return undefined;
  const p = pinPath(id);
  mkdirSync(join(stateDir(), "pins"), { recursive: true });
  const policy_sha256 = policyHash(root);
  writeFileSync(p, JSON.stringify({ v: 1, folder: id, policy_sha256, pinned_at: new Date().toISOString() }, null, 2) + "\n", { mode: 0o600 });
  pinCache.clear();
  return { path: p, policy_sha256 };
}

export type PinStatus = { state: "none" } | { state: "ok" } | { state: "changed"; expected: string; actual: string };

const pinCache = new Map<string, { key: string; status: PinStatus }>();

/** STET_POLICY_SHA256 (e.g. a CI secret) wins over the pin file. No pin and no env: nothing is enforced. */
export function pinStatus(root: string): PinStatus {
  const env = process.env.STET_POLICY_SHA256?.trim();
  const id = folderId(root);
  const file = id ? pinPath(id) : undefined;
  const key = [env, file, file && mtime(file), mtime(join(stetDir(root), "people.yml")), mtime(join(stetDir(root), "config.yml"))].join("|");
  const hit = pinCache.get(root);
  if (hit && hit.key === key) return hit.status;
  let expected = env;
  if (!expected && file && existsSync(file)) {
    try {
      expected = (JSON.parse(readFileSync(file, "utf8")) as { policy_sha256?: string }).policy_sha256;
    } catch {
      expected = "unreadable pin";
    }
  }
  const actual = expected ? policyHash(root) : "";
  const status: PinStatus = !expected ? { state: "none" } : expected === actual ? { state: "ok" } : { state: "changed", expected, actual };
  pinCache.set(root, { key, status });
  return status;
}

// ---------- receipt head ----------

export interface ReceiptHead {
  v: 1;
  folder: string;
  count: number;
  last_sha256: string;
  ts: string;
}

const headPath = (id: string) => join(stateDir(), "heads", `${id}.json`);

export function readHead(root: string): ReceiptHead | undefined {
  const id = folderId(root);
  if (!id || !existsSync(headPath(id))) return undefined;
  try {
    return JSON.parse(readFileSync(headPath(id), "utf8")) as ReceiptHead;
  } catch {
    return undefined;
  }
}

/** After each new receipt line. `countIfUnknown` is only called when the stored head does not end at `prev`. */
export function advanceHead(root: string, prev: string | null, line: string, countIfUnknown: () => number): void {
  const id = folderId(root);
  if (!id) return;
  const old = readHead(root);
  const count = old && prev && old.last_sha256 === prev ? old.count + 1 : countIfUnknown();
  mkdirSync(join(stateDir(), "heads"), { recursive: true });
  const head: ReceiptHead = { v: 1, folder: id, count, last_sha256: sha(line), ts: new Date().toISOString() };
  writeFileSync(headPath(id), JSON.stringify(head) + "\n", { mode: 0o600 });
}

// ---------- risk policy ----------

const globCache = new Map<string, RegExp>();
function globRe(g: string): RegExp {
  let re = globCache.get(g);
  if (!re) {
    const body = g
      .split("**/")
      .map((part) => part.split("**").map((p) => p.split("*").map((x) => x.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join("[^/]*")).join(".*"))
      .join("(?:.*/)?");
    re = new RegExp(`^${body}$`);
    globCache.set(g, re);
  }
  return re;
}

/** True when the folder's config says facts at this path are high risk (risk.high_paths globs). */
export function highRiskPath(root: string, rel: string): boolean {
  return loadConfig(root).risk.high_paths.some((g) => globRe(g).test(rel));
}
