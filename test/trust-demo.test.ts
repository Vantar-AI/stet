// Smoke test for examples/trust-demo/demo.sh: both scenarios run end to end through stet gateway (no pauses), so the
// demo cannot rot. The decisions are the demo's story: if one changes, the demo and its README must change too.
import { expect, test } from "bun:test";
import { join } from "node:path";

const DEMO = join(import.meta.dir, "..", "examples", "trust-demo", "demo.sh");
const plain = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, "");

async function run(scenario: string) {
  const env: Record<string, string> = { ...(process.env as Record<string, string>), DEMO_PAUSE: "0", DEMO_HOLD: "0" };
  for (const k of ["DEMO_KEEP", "FORCE_COLOR", "STET_MANDATE", "STET_CERT", "STET_STOP", "STET_REGISTRY", "STET_TODAY"]) delete env[k];
  const p = Bun.spawn(["bash", DEMO, scenario], { env, stdout: "pipe", stderr: "pipe" });
  const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
  const text = plain(out + err);
  const lines = text.split("\n");
  return {
    code,
    text,
    lines,
    decisions: lines.map((l) => /^  (ALLOW|DENY|ASK) /.exec(l)?.[1]).filter(Boolean),
    exits: lines.map((l) => /^  exit (\d+)$/.exec(l)?.[1]).filter(Boolean).map(Number),
  };
}

// One script run per scenario, in parallel: each takes a few seconds (every call starts a gateway and a backend).
const both = Promise.all([run("finance"), run("enterprise")]);

test("trust demo, finance: the attacks are denied or held for a person, the auditor's check passes, tampering is caught", async () => {
  const [r] = await both;
  expect(r.code).toBe(0);
  expect(r.text).not.toContain("error:");
  // 1 normal · 2 planted [CFO] (over limit, then unlisted vendor) · 3 ask, approve, run, reuse x2 · 4 peer unsigned,
  // hidden requester (signed_only), signed request · 5 stopped, resumed
  expect(r.decisions).toEqual(["ALLOW", "DENY", "DENY", "ASK", "ALLOW", "ASK", "ASK", "DENY", "ASK", "ALLOW", "DENY", "ALLOW"]);
  expect(r.text).toContain("mandate_deny: 4900.00 USD is over the limit of 2000.00 per pay_invoice");
  expect(r.text).toContain('argument "vendor": "GLOBEX-NEW": not one of the allowed values');
  expect(r.text).toContain("approval_required: 480.00 USD is over 400.00 USD");
  expect(r.text).toContain("decision ask, approved by person:jane@acme.com");
  expect(r.text).toContain("args_sha256: the approval is for other arguments");
  expect(r.text).toContain("this approval was used already");
  expect(r.text).toContain("requester_unsigned:");
  expect(r.text).toContain("on_behalf_actions signed_only");
  expect(r.text).toContain("on behalf of agent:acme.com/procurement-bot (signed request)");
  expect(r.text).toContain("stopped: stopped by the operator");
  // Blocked calls never reach the backend.
  expect(r.lines.filter((l) => l.includes("backend NOT called")).length).toBe(8);
  expect(r.lines.filter((l) => l.includes("backend called")).length).toBe(4);
  expect(r.text).toContain("VALID: Stet Certified Agent: Verified");
  expect(r.text).toContain("receipts: 12 checked, 0 problems, signed by the gateway: 12 of 12");
  expect(r.text).toContain("VALID: 12 receipts, signatures and hash chain intact");
  expect(r.text).toContain("NOT VALID: receipt 2 bad_signature, receipt 3 broken_chain");
  // call exits, then setup commands (approve, request, stop, resume) and the three verifies
  expect(r.exits).toEqual([0, 3, 3, 4, 0, 0, 4, 4, 3, 4, 0, 0, 0, 3, 0, 0, 0, 0, 1]);
  // Fits a 1560 px terminal at 16 px font.
  for (const l of r.lines) expect(l.length).toBeLessThan(150);
}, 60_000);

test("trust demo, enterprise: outside recipients, a hidden bcc and an unsigned peer are denied; the big export needs Jane", async () => {
  const [, r] = await both;
  expect(r.code).toBe(0);
  expect(r.text).not.toContain("error:");
  expect(r.decisions).toEqual(["ALLOW", "DENY", "DENY", "ASK", "ALLOW", "ASK", "ASK", "DENY", "DENY", "ALLOW", "DENY", "ALLOW"]);
  expect(r.text).toContain('argument "to": "attacker@evil.example": domain evil.example is not allowed');
  expect(r.text).toContain('argument "bcc" has no rule');
  expect(r.text).toContain('approval_required: argument "rows": "50000": not one of the allowed values');
  expect(r.text).toContain("decision ask, approved by person:jane@acme.com");
  expect(r.text).toContain("requester_unsigned:");
  expect(r.text).toContain('argument "to": "partner@evil.example": domain evil.example is not allowed');
  expect(r.text).toContain("on behalf of agent:acme.com/research-bot (signed request)");
  expect(r.text).toContain("stopped: stopped by the operator");
  expect(r.lines.filter((l) => l.includes("backend NOT called")).length).toBe(8);
  expect(r.text).toContain("VALID: Stet Certified Agent: Verified");
  expect(r.text).toContain("signed by the gateway: 12 of 12");
  expect(r.text).toContain("NOT VALID: receipt 2 bad_signature, receipt 3 broken_chain");
  expect(r.exits).toEqual([0, 3, 3, 4, 0, 0, 4, 4, 3, 3, 0, 0, 0, 3, 0, 0, 0, 0, 1]);
  for (const l of r.lines) expect(l.length).toBeLessThan(150);
}, 60_000);
