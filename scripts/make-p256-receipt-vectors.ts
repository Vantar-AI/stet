// Regenerates test/vectors/receipts/p256 (since 0.13): receipts signed with an ECDSA P-256 folder key (ES256).
// Only the public key is kept; the private key is thrown away. ECDSA is randomized: a new run gives other
// signatures, all valid. high-s.jsonl holds the first line with s replaced by n - s (valid ECDSA, refused by Stet).
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, cpSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateP256, P256_N } from "../src/keys";
import { readReceipts, writeReceipt } from "../src/receipts";

const out = join(import.meta.dir, "..", "test", "vectors", "receipts", "p256");
const root = mkdtempSync(join(tmpdir(), "stet-vec-p256-"));
process.env.STET_STATE_DIR = join(root, "state");
mkdirSync(join(root, ".stet", "keys"), { recursive: true });
const k = generateP256();
writeFileSync(join(root, ".stet", "keys", "private.pem"), k.privatePem, { mode: 0o600 });
writeFileSync(join(root, ".stet", "keys", "public.pem"), k.publicPem);
const fact = { file: "pricing/pro-plan.md", sha256: "9f2c".padEnd(64, "0"), valid: true, expires: "2026-12-20", checked_by: "person:anna@acme.example" };
writeReceipt(root, { kind: "read", agent: "agent:support-bot", tool: "search", query: "pro plan price", facts: [fact] });
writeReceipt(root, { kind: "read", agent: "agent:support-bot", tool: "get", facts: [{ ...fact, valid: false, reason: "expired" }] });
const lines = readReceipts(root).map((r) => r.line);
mkdirSync(out, { recursive: true });
cpSync(join(root, ".stet", "keys", "public.pem"), join(out, "public.pem"));
writeFileSync(join(out, "valid.jsonl"), lines.join("\n") + "\n");
writeFileSync(join(out, "tampered.jsonl"), [lines[0], lines[1]!.replace('"tool":"get"', '"tool":"search"')].join("\n") + "\n");
const first = JSON.parse(lines[0]!) as { sig: string };
const sig = Buffer.from(first.sig, "base64");
const s = BigInt(`0x${sig.subarray(32).toString("hex")}`);
const high = Buffer.concat([sig.subarray(0, 32), Buffer.from((P256_N - s).toString(16).padStart(64, "0"), "hex")]);
writeFileSync(join(out, "high-s.jsonl"), lines[0]!.replace(first.sig, high.toString("base64")) + "\n");
rmSync(root, { recursive: true, force: true });
console.log(readFileSync(join(out, "valid.jsonl"), "utf8"));
