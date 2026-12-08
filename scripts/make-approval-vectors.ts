// Regenerates test/vectors/receipts/approval (since 0.13): one act receipt with a signed approval.
// Only public keys are kept; the private keys are thrown away. The other receipt vectors stay as they are.
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { makeApproval } from "../src/approval";
import { recordAction } from "../src/act";
import { generateEd25519, privateKeyFromPem, sha } from "../src/keys";
import { readReceipts } from "../src/receipts";

const out = join(import.meta.dir, "..", "test", "vectors", "receipts", "approval");
mkdirSync(out, { recursive: true });
const root = mkdtempSync(join(tmpdir(), "stet-vec-approval-"));
const person = generateEd25519();
const agent = "agent:acme.example/support-bot";
const mandate = {
  v: 1,
  type: "stet-mandate",
  agent,
  actions: ["issue_refund"],
  limits: [{ action: "issue_refund", max_per_action: "250.00", currency: "USD" }],
  human_approval_over: "100.00 USD",
  approvers: [{ id: "person:anna@acme.example", key: person.publicPem }],
  signed_by: "person:anna@acme.example",
};
writeFileSync(join(root, "mandate.json"), JSON.stringify(mandate, null, 2) + "\n");
const args = '{"order":"A-1001","amount":"150.00","currency":"USD"}';
const approval = makeApproval(privateKeyFromPem(person.privatePem), { agent, action: "issue_refund", amount: "150.00", currency: "USD", argsSha256: sha(args), by: "person:anna@acme.example", ttl: "15m" });
recordAction(root, { agent, action: "issue_refund", amount: "150.00", currency: "USD", args, result: '{"refund":"re_1"}', outcome: "ok", decision: "ask", approval, mandateFile: join(root, "mandate.json") });
cpSync(join(root, ".stet", "keys", "public.pem"), join(out, "public.pem"));
cpSync(join(root, "mandate.json"), join(out, "mandate.json"));
writeFileSync(join(out, "approver.pub.pem"), person.publicPem);
writeFileSync(join(out, "approval.json"), JSON.stringify(approval, null, 2) + "\n");
writeFileSync(join(out, "act-approval.jsonl"), readReceipts(root).map((r) => r.line).join("\n") + "\n");
rmSync(root, { recursive: true, force: true });
console.log(`wrote ${out}`);
