// Regenerates test/vectors/receipts/reason (since 0.31): three act receipts of a gateway. 1: denied, over the limit.
// 2: no valid approval, and one that did not count. 3: a person approved, and said why. bad-reason.jsonl: the same chain
// and one more line, signed, with a text where a code belongs (bad_act). Only public keys are kept.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { recordAction, type RecordInput } from "../src/act";
import { approvalIssues, makeApproval } from "../src/approval";
import { generateEd25519, keyFingerprint, privateKeyFromPem, sha } from "../src/keys";
import { readReceipts, writeReceipt } from "../src/receipts";

const out = join(import.meta.dir, "..", "test", "vectors", "receipts", "reason");
mkdirSync(out, { recursive: true });
const root = mkdtempSync(join(tmpdir(), "stet-vec-reason-"));
const [gateway, anna, owner] = [generateEd25519(), generateEd25519(), generateEd25519()];
const signer = privateKeyFromPem(gateway.privatePem);
const agent = "agent:acme.example/support-bot";
const ANNA = "person:anna@acme.example";
const mandate = {
  v: 1,
  type: "stet-mandate",
  agent,
  actions: ["issue_refund"],
  limits: [{ action: "issue_refund", max_per_action: "250.00", currency: "USD" }],
  human_approval_over: "100.00 USD",
  approvers: [{ id: ANNA, key: anna.publicPem }],
  signed_by: ANNA,
};
const mandateFile = join(root, "mandate.json");
writeFileSync(mandateFile, JSON.stringify(mandate, null, 2) + "\n");
const argsSha256 = sha('{"amount":"150.00","currency":"USD","order":"A-1001"}');
const call = { agent, action: "issue_refund", amount: "150.00", currency: "USD" };
const record = (i: Partial<RecordInput>) => recordAction(root, { ...call, tool: "issue_refund", argsSha256, outcome: "blocked", decision: "ask", signer, checkedBy: "gateway", mandateFile, ...i } as RecordInput);

record({ amount: "300.00", argsSha256: sha('{"amount":"300.00","currency":"USD","order":"A-1000"}'), decision: "deny", why: { reason_code: "mandate_deny", reason_rule: "over_action_limit" } });
// The owner signs in their own name: they are not an approver.
const own = makeApproval(privateKeyFromPem(owner.privatePem), { ...call, argsSha256, by: "person:owner@acme.example" });
const codes = approvalIssues(own, { ...call, tool: "issue_refund", args_sha256: argsSha256, executor_key_sha256: keyFingerprint(gateway.publicPem), at: new Date().toISOString() }, [{ id: ANNA, key: anna.publicPem }]).map((x) => x.code);
const why = { reason_code: "approval_required", reason_rule: "over_approval_amount", approvals_rejected: [{ sha256: sha(JSON.stringify(own)), approver: own.approver, nonce: own.nonce, codes }] };
record({ why });
const approval = makeApproval(privateKeyFromPem(anna.privatePem), { ...call, argsSha256, by: ANNA, reason: "goodwill, ticket 4711" });
record({ why, approval, outcome: "ok", resultSha256: sha('{"refund":"re_1"}') });

const text = () => readReceipts(root).map((r) => r.line).join("\n") + "\n";
writeFileSync(join(out, "chain.jsonl"), text());
writeReceipt(root, { kind: "act", agent, tool: "issue_refund", facts: [], action: "issue_refund", outcome: "blocked", decision: "deny", checked_by: "gateway", reason_code: "The amount is over the limit" }, signer);
writeFileSync(join(out, "bad-reason.jsonl"), text());
writeFileSync(join(out, "mandate.json"), JSON.stringify(mandate, null, 2) + "\n");
writeFileSync(join(out, "gateway.pub.pem"), gateway.publicPem);
rmSync(root, { recursive: true, force: true });
console.log(`wrote ${out}`);
