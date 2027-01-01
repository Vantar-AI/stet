// Regenerates test/vectors/receipts. Only the public key is kept; the private key is thrown away.
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readReceipts, writeReceipt } from "../src/receipts";
import { buildManifest } from "../src/build";

const out = join(import.meta.dir, "..", "test", "vectors", "receipts");
const root = mkdtempSync(join(tmpdir(), "stet-vec-"));
const fact = { file: "pricing/pro-plan.md", sha256: "9f2c".padEnd(64, "0"), valid: true, expires: "2026-12-20", checked_by: "person:anna@acme.example" };
process.env.STET_MANDATE = "https://acme.example/mandates/support-bot-2026";
writeReceipt(root, { kind: "read", agent: "agent:support-bot", tool: "search", query: "pro plan price", facts: [fact] });
delete process.env.STET_MANDATE;
writeReceipt(root, { kind: "read", agent: "agent:support-bot", tool: "get", facts: [{ ...fact, valid: false, reason: "expired" }] });
// A third line made with a build (0.12): the three build_* fields.
const buildFile = join(root, "build.json");
writeFileSync(buildFile, JSON.stringify(buildManifest(root, { model: { provider: "anthropic", id: "claude-sonnet-5-5-20261001" }, tools: [{ name: "search_kb", version: "1.0.0" }] }, "b".repeat(64))));
process.env.STET_BUILD = buildFile;
writeReceipt(root, { kind: "read", agent: "agent:support-bot", tool: "get", facts: [fact] });
delete process.env.STET_BUILD;
const lines = readReceipts(root).map((r) => r.line);
cpSync(join(root, ".stet", "keys", "public.pem"), join(out, "public.pem"));
writeFileSync(join(out, "valid.jsonl"), lines.join("\n") + "\n");
writeFileSync(join(out, "tampered.jsonl"), [lines[0], lines[1]!.replace('"tool":"get"', '"tool":"search"')].join("\n") + "\n");
writeFileSync(join(out, "broken-chain.jsonl"), lines[1] + "\n");
// Since 0.31.1: a false value before the signed one (bad_json).
writeFileSync(join(out, "key-twice.jsonl"), [...lines.slice(0, -1), `{"agent":"agent:evil.example/x",${lines.at(-1)!.slice(1)}`].join("\n") + "\n");
rmSync(root, { recursive: true, force: true });
console.log(readFileSync(join(out, "valid.jsonl"), "utf8"));
