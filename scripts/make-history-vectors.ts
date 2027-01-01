// Regenerates test/vectors/receipts/history (since 0.32): one mandate with history rules, and logs by folder keys. Each case in
// manifest.json has the problems that a verifier must find, by the number of the line (from 1). Only public keys are kept.
// RECEIPTS.md, "History rules".
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { recordAction } from "../src/act";
import { publicKeyPem, readReceiptLines } from "../src/receipts";

// The heads of these logs are for nobody: not in the state folder of the person who runs this.
const state = (process.env.STET_STATE_DIR = mkdtempSync(join(tmpdir(), "stet-vec-state-")));
const agent = "agent:acme.example/payments";
const JANE = "person:jane@acme.example";
const A = "DE89370400440532013000";
const B = "GB82WEST12345698765432";
const MIN = 60_000;
type Step = { iban?: string; at?: number; outcome?: "ok" | "error" | "unknown" | "blocked"; decision?: "allow" | "ask" };
const ask = { decision: "ask" } as const;
const CASES: { name: string; note: string; steps: Step[]; problems: Record<string, string> }[] = [
  { name: "first-approved", note: "a person approved the first payment to each account; the same account in another form is not new", steps: [{ iban: A, outcome: "blocked", ...ask }, { iban: A, ...ask }, { iban: "de89 3704 0044 0532 0130 00" }, { iban: B, ...ask }], problems: {} },
  { name: "first-alone", note: "the second account was paid the first time, and no person approved it", steps: [{ iban: A, ...ask }, { iban: B }], problems: { 2: "unapproved" } },
  { name: "first-failed", note: "the approved payment failed: the account is still new", steps: [{ iban: A, outcome: "error", ...ask }, { iban: A }], problems: { 2: "unapproved" } },
  { name: "first-unknown", note: "nobody knows if the approved payment worked: the account is still new", steps: [{ iban: A, outcome: "unknown", ...ask }, { iban: A }], problems: { 2: "unapproved" } },
  { name: "window-moves", note: "a call that began exactly 60 minutes before is out of the window", steps: [{ at: 0 }, { at: 30 }, { at: 60 }], problems: {} },
  { name: "window-full", note: "three calls began in less than 60 minutes", steps: [{ at: 0 }, { at: 30 }, { at: 59 }], problems: { 3: "over_limit" } },
  { name: "window-errors", note: "a call that failed or has no known result is in the window, a stopped one is not", steps: [{ at: 0, outcome: "error" }, { at: 1, outcome: "blocked" }, { at: 2, outcome: "unknown" }, { at: 3 }], problems: { 4: "over_limit" } },
];
const out = join(import.meta.dir, "..", "test", "vectors", "receipts", "history");
mkdirSync(out, { recursive: true });
const mandateFile = join(out, "mandate.json");
writeFileSync(mandateFile, JSON.stringify({
  v: 1, type: "stet-mandate", agent, actions: ["payout", "mail.send"],
  limits: [{ action: "payout", currency: "EUR", max_per_action: "5000.00" }],
  history: [{ action: "payout", first_time_by: ["iban"] }, { action: "mail.send", max_calls: 2, per_minutes: 60 }],
  signed_by: JANE,
}, null, 2) + "\n");
const base = Date.now() - 180 * MIN;
for (const { name, steps } of CASES) {
  const root = mkdtempSync(join(tmpdir(), "stet-vec-history-"));
  for (const { iban, at, outcome = "ok", decision = "allow" } of steps) {
    const ran = outcome !== "blocked";
    recordAction(root, {
      agent, mandateFile, outcome, decision: ran || iban ? decision : "deny",
      ...(iban ? { action: "payout", amount: "800.00", currency: "EUR", args: JSON.stringify({ iban }) } : { action: "mail.send", args: "{}", startedAt: new Date(base + at! * MIN).toISOString() }),
      ...(ran && decision === "ask" ? { approvedBy: JANE } : {}),
    });
  }
  writeFileSync(join(out, `${name}.jsonl`), readReceiptLines(root).map((l) => l + "\n").join(""));
  writeFileSync(join(out, `${name}.public.pem`), publicKeyPem(root));
  rmSync(root, { recursive: true, force: true });
}
writeFileSync(join(out, "manifest.json"), JSON.stringify({ note: "Each log is checked with the public key beside it and with mandate.json. `problems`: the line (from 1) and the problem that stet agent verify --receipts names for it; {} means none.", mandate: "mandate.json", cases: CASES.map(({ name, note, problems }) => ({ log: `${name}.jsonl`, public_key: `${name}.public.pem`, note, problems })) }, null, 2) + "\n");
rmSync(state, { recursive: true, force: true });
console.log(`wrote ${out}`);
