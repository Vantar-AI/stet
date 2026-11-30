import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign as edSign, verify as edVerify } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { stetDir } from "./config";
import { validity } from "./spec";
import type { FactFile } from "./scan";

export interface FactRef {
  file: string;
  sha256: string;
  valid: boolean;
  reason?: string;
  expires?: string;
  checked_by?: string;
}

export interface Receipt {
  v: 1;
  id: string;
  ts: string;
  kind: "read" | "attest" | "sign";
  agent: string;
  tool: string;
  query?: string;
  facts: FactRef[];
  prev: string | null; // sha256 of the previous receipt line: a hash chain
  sig?: string; // ed25519 over canonical JSON of all other fields
}

function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v as object)
      .filter((k) => (v as Record<string, unknown>)[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v);
}

const sha = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");

function keyPaths(root: string) {
  const dir = join(stetDir(root), "keys");
  return { dir, priv: join(dir, "private.pem"), pub: join(dir, "public.pem") };
}

export function ensureKeys(root: string): { created: boolean; pub: string } {
  const k = keyPaths(root);
  if (existsSync(k.priv) && existsSync(k.pub)) return { created: false, pub: k.pub };
  mkdirSync(k.dir, { recursive: true });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  writeFileSync(k.priv, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  writeFileSync(k.pub, publicKey.export({ type: "spki", format: "pem" }));
  return { created: true, pub: k.pub };
}

export function factRef(f: FactFile, on?: string): FactRef {
  const v = validity(f.cert, on);
  return {
    file: f.path,
    sha256: sha(readFileSync(f.abs)),
    valid: v.valid,
    reason: v.valid ? undefined : v.reason,
    expires: f.cert?.expires,
    checked_by: f.cert?.checked_by,
  };
}

function receiptDir(root: string) {
  return join(stetDir(root), "receipts");
}

function lastLine(root: string): string | null {
  const dir = receiptDir(root);
  if (!existsSync(dir)) return null;
  const files = readdirSync(dir).filter((f) => f.endsWith(".jsonl")).sort();
  for (let i = files.length - 1; i >= 0; i--) {
    const lines = readFileSync(join(dir, files[i]!), "utf8").trim().split("\n").filter(Boolean);
    if (lines.length) return lines[lines.length - 1]!;
  }
  return null;
}

export function writeReceipt(root: string, r: Omit<Receipt, "v" | "id" | "ts" | "prev" | "sig">): Receipt {
  ensureKeys(root);
  const prevLine = lastLine(root);
  const body: Receipt = { v: 1, id: randomUUID(), ts: new Date().toISOString(), prev: prevLine ? sha(prevLine) : null, ...r };
  const key = createPrivateKey(readFileSync(keyPaths(root).priv));
  body.sig = edSign(null, Buffer.from(canonical(body)), key).toString("base64");
  const dir = receiptDir(root);
  mkdirSync(dir, { recursive: true });
  appendFileSync(join(dir, `${body.ts.slice(0, 10)}.jsonl`), JSON.stringify(body) + "\n");
  return body;
}

export function readReceipts(root: string): { line: string; receipt: Receipt }[] {
  const dir = receiptDir(root);
  if (!existsSync(dir)) return [];
  const out: { line: string; receipt: Receipt }[] = [];
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".jsonl")).sort()) {
    for (const line of readFileSync(join(dir, f), "utf8").split("\n").filter(Boolean)) {
      out.push({ line, receipt: JSON.parse(line) as Receipt });
    }
  }
  return out;
}

export interface VerifyResult {
  ok: boolean;
  count: number;
  problems: { id: string; problem: "bad_signature" | "broken_chain" }[];
}

export function verifyReceipts(root: string): VerifyResult {
  const { pub } = keyPaths(root);
  const all = readReceipts(root);
  if (!all.length) return { ok: true, count: 0, problems: [] };
  const key = createPublicKey(readFileSync(pub));
  const problems: VerifyResult["problems"] = [];
  let prevLine: string | null = null;
  for (const { line, receipt } of all) {
    const { sig, ...rest } = receipt;
    const okSig = !!sig && edVerify(null, Buffer.from(canonical(rest)), key, Buffer.from(sig, "base64"));
    if (!okSig) problems.push({ id: receipt.id, problem: "bad_signature" });
    if (receipt.prev !== (prevLine ? sha(prevLine) : null)) problems.push({ id: receipt.id, problem: "broken_chain" });
    prevLine = line;
  }
  return { ok: problems.length === 0, count: all.length, problems };
}
