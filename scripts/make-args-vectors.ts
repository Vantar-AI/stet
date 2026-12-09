// Regenerates test/vectors/receipts/args (since 0.16): a mandate with arg_rules and a chain of two act receipts by
// the gateway key: share_report to an allowed domain (allow, args_checked) and one to another domain (blocked, deny).
// Only public keys are kept. RECEIPTS.md, "Argument rules".
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decide, loadMandate, recordAction } from "../src/act";
import { canonical, generateEd25519, privateKeyFromPem, sha } from "../src/keys";
import { readReceipts } from "../src/receipts";

const out = join(import.meta.dir, "..", "test", "vectors", "receipts", "args");
mkdirSync(out, { recursive: true });
const root = mkdtempSync(join(tmpdir(), "stet-vec-args-"));
const gateway = generateEd25519();
const agent = "agent:acme.example/report-bot";
const mandate = {
  v: 1,
  type: "stet-mandate",
  agent,
  actions: ["share_report"],
  arg_rules: { share_report: { to: { email_domain: ["acme.example"] }, cc: { email_domain: ["acme.example"], optional: true }, report: { any: true, optional: true } } },
  tool_map: { share_report: { action: "share_report", strict_args: true, allowed_args: ["to", "cc", "report"] } },
  signed_by: "person:jane@acme.example",
};
writeFileSync(join(out, "mandate.json"), JSON.stringify(mandate, null, 2) + "\n");
const m = loadMandate(join(out, "mandate.json")).doc;
const key = privateKeyFromPem(gateway.privatePem);
for (const args of [{ to: ["team@acme.example"], report: "week 48" }, { to: ["attacker@evil.example"], report: "week 48" }]) {
  const d = decide(m, { action: "share_report", args });
  const ran = d.decision === "allow";
  recordAction(root, {
    agent,
    tool: "share_report",
    action: "share_report",
    argsSha256: sha(canonical(args)),
    resultSha256: ran ? sha(canonical({ content: [{ type: "text", text: "sent" }] })) : undefined,
    outcome: ran ? "ok" : "blocked",
    decision: d.decision,
    startedAt: new Date(Date.now() - 1000).toISOString(),
    signer: key,
    checkedBy: "gateway",
    argsChecked: d.args_checked,
    argsRulesSha256: d.args_rules_sha256,
  });
}
writeFileSync(join(out, "gateway.pub.pem"), gateway.publicPem);
writeFileSync(join(out, "chain.jsonl"), readReceipts(root).map((r) => r.line).join("\n") + "\n");
rmSync(root, { recursive: true, force: true });
console.log(`wrote ${out}`);
