// Regenerates test/vectors/receipts/gateway (since 0.13): a chain with one receipt signed by the folder (receipt)
// key and one act receipt signed by the gateway key (checked_by: gateway). Only public keys are kept.
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { recordAction } from "../src/act";
import { canonical, generateEd25519, privateKeyFromPem, sha } from "../src/keys";
import { readReceipts, writeReceipt } from "../src/receipts";

const out = join(import.meta.dir, "..", "test", "vectors", "receipts", "gateway");
mkdirSync(out, { recursive: true });
const root = mkdtempSync(join(tmpdir(), "stet-vec-gateway-"));
const gateway = generateEd25519();
const agent = "agent:acme.example/support-bot";
writeReceipt(root, { kind: "read", agent, tool: "search", facts: [] });
const args = { order: "A-1001", question: "when does it ship?" };
recordAction(root, { agent, tool: "answer", action: "answer", argsSha256: sha(canonical(args)), resultSha256: sha(canonical({ content: [{ type: "text", text: "tomorrow" }] })), outcome: "ok", decision: "allow", startedAt: new Date(Date.now() - 1000).toISOString(), signer: privateKeyFromPem(gateway.privatePem), checkedBy: "gateway" });
cpSync(join(root, ".stet", "keys", "public.pem"), join(out, "receipt.pub.pem"));
writeFileSync(join(out, "gateway.pub.pem"), gateway.publicPem);
writeFileSync(join(out, "chain.jsonl"), readReceipts(root).map((r) => r.line).join("\n") + "\n");
rmSync(root, { recursive: true, force: true });
console.log(`wrote ${out}`);
