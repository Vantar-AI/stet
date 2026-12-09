// Regenerates test/vectors/receipts/on-behalf (since 0.16): an act receipt made on behalf of another agent, with the
// requester's signed request (stet-on-behalf-request v1) in it. Only public keys are kept.
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { recordAction } from "../src/act";
import { canonical, keyFingerprint, sha } from "../src/keys";
import { makeOnBehalfRequest } from "../src/onbehalf";
import { folderPrivateKey, publicKeyPem, readReceipts } from "../src/receipts";

const out = join(import.meta.dir, "..", "test", "vectors", "receipts", "on-behalf");
mkdirSync(out, { recursive: true });
const caller = mkdtempSync(join(tmpdir(), "stet-vec-obo-caller-"));
const requester = mkdtempSync(join(tmpdir(), "stet-vec-obo-requester-"));
const agent = "agent:acme.example/helper";
const peer = "agent:peer.example/asker";
const args = { question: "when does order A-1001 ship?" };
const startedAt = new Date(Date.now() - 1000);
const request = makeOnBehalfRequest(folderPrivateKey(requester), { requester: peer, agent, action: "answer", argsSha256: sha(canonical(args)), executorKeySha256: keyFingerprint(publicKeyPem(caller)) }, new Date(startedAt.getTime() - 2000));
recordAction(caller, { agent, tool: "answer", action: "answer", argsSha256: sha(canonical(args)), outcome: "ok", decision: "allow", startedAt: startedAt.toISOString(), onBehalfOf: peer, onBehalfRequest: request });
cpSync(join(caller, ".stet", "keys", "public.pem"), join(out, "receipt.pub.pem"));
cpSync(join(requester, ".stet", "keys", "public.pem"), join(out, "requester.pub.pem"));
writeFileSync(join(out, "request.json"), JSON.stringify(request, null, 2) + "\n");
writeFileSync(join(out, "chain.jsonl"), readReceipts(caller).map((r) => r.line).join("\n") + "\n");
for (const d of [caller, requester]) rmSync(d, { recursive: true, force: true });
console.log(`wrote ${out}`);
