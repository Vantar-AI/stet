// Regenerates test/vectors/receipts/sums (since 0.28): a mandate with approval_sum_by and a chain of act receipts by the
// folder key. valid.jsonl: 800 to one account, 800 to another one, and a second 800 to the first one that waited (blocked).
// split.jsonl: the second 800 ran without a person (unapproved). Only public keys are kept; the secret of sum_keys is not.
// RECEIPTS.md, "Sums for approvals".
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkAction, recordAction } from "../src/act";
import { publicKeyPem, readReceiptLines } from "../src/receipts";

const out = join(import.meta.dir, "..", "test", "vectors", "receipts", "sums");
mkdirSync(out, { recursive: true });
const agent = "agent:acme.example/payments";
const mandateFile = join(out, "mandate.json");
writeFileSync(mandateFile, JSON.stringify({
  v: 1, type: "stet-mandate", agent, actions: ["payout"],
  limits: [{ action: "payout", currency: "EUR", max_per_action: "5000.00", max_per_day: "20000.00", approval_over: "1000.00", approval_sum_by: ["iban"] }],
  signed_by: "person:jane@acme.example",
}, null, 2) + "\n");
for (const [name, checked] of [["valid", true], ["split", false]] as const) {
  const root = mkdtempSync(join(tmpdir(), "stet-vec-sums-"));
  for (const args of [{ iban: "DE89370400440532013000", ref: "INV-1" }, { iban: "GB82WEST12345698765432", ref: "INV-2" }, { iban: "DE89 3704 0044 0532 0130 00", ref: "INV-1 part 2" }]) {
    const call = { action: "payout", amount: "800.00", currency: "EUR" };
    const decision = checkAction(root, { ...call, args }, mandateFile).decision;
    const ran = !checked || decision === "allow";
    recordAction(root, { agent, ...call, args: JSON.stringify(args), mandateFile, outcome: ran ? "ok" : "blocked", decision: ran ? "allow" : decision });
  }
  writeFileSync(join(out, `${name}.jsonl`), readReceiptLines(root).map((l) => l + "\n").join(""));
  writeFileSync(join(out, `${name}.public.pem`), publicKeyPem(root));
  rmSync(root, { recursive: true, force: true });
}
console.log(`wrote ${out}`);
