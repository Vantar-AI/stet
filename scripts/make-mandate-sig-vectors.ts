// Regenerates test/vectors/mandate-sig (since 0.20, plan-signed-mandate.md B2) with a TEST root. Never the real Stet root.
// A separate set, so the older agent-cert vectors stay byte for byte as they are. Private keys live in a temp folder
// that is deleted at the end.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, issueIntoState, type AgentCert, type Check } from "../src/agentcert";
import { delegate, statePaths } from "../src/issuer";
import { generateEd25519, keyFingerprint, privateKeyFromPem, sealWith } from "../src/keys";
import { signMandate } from "../src/mandatesig";
import { addPerson } from "../src/people";
import { writeReceipt } from "../src/receipts";

process.env.STET_TEST = "1";
process.env.STET_TODAY = "2026-12-01";
const out = join(import.meta.dir, "..", "test", "vectors", "mandate-sig");
mkdirSync(out, { recursive: true });
const tmp = mkdtempSync(join(tmpdir(), "stet-msig-vec-"));
process.env.STET_STATE_DIR = join(tmp, "stet-state"); // pins of the operator folder, not the user's
const opRoot = join(tmp, "operator");
const state = join(tmp, "state");
mkdirSync(opRoot);

const root = generateEd25519();
const issuing = generateEd25519();
const jane = generateEd25519();

const mandate = {
  v: 1,
  type: "stet-mandate",
  agent: "agent:acme.example/support-bot",
  actions: ["answer_questions", "issue_refund"],
  limits: [{ action: "issue_refund", max_per_action: "250.00", max_per_day: "2000.00", currency: "USD" }],
  human_approval_over: "250.00 USD",
  expires: "2027-12-01",
  signed_by: "person:jane@acme.example",
};
const mandateFile = join(opRoot, "mandate.json");
writeFileSync(mandateFile, JSON.stringify(mandate, null, 2) + "\n");
writeReceipt(opRoot, { kind: "read", agent: "agent:acme.example/support-bot", tool: "get", facts: [] }); // creates the folder key
addPerson(opRoot, "person:jane@acme.example", jane.publicPem);
signMandate(opRoot, mandateFile, "person:jane@acme.example", privateKeyFromPem(jane.privatePem), new Date("2026-11-30T08:00:00Z"));
const req = buildRequest(opRoot, { id: "agent:acme.example/support-bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile, responsible: "person:jane@acme.example" }, "2026-11-30T09:00:00.000Z");
if (!req.mandate.signature) throw new Error("the request should carry the mandate signature");

const issuingKey = privateKeyFromPem(issuing.privatePem);
delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "test-issuing-1", validFrom: "2026-01-01", validUntil: "2027-12-31", name: "TEST issuer, not Stet", ts: "2026-11-01T00:00:00.000Z" });
const checks = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const, on: "2026-11-30", by: "auditor:stet" }) as Check);
// The issuer confirmed Jane's key out of band (responsible_person) and names it in mandate_signed.
checks.find((c) => c.id === "mandate_signed")!.key_sha256 = keyFingerprint(jane.publicPem);
const signed = issueIntoState(state, req, { mandate: readFileSync(mandateFile), level: "verified", checks, priv: issuingKey, issued: "2026-12-01T12:00:00.000Z" });

// The issuer would refuse this request; the vector is sealed by hand so a verifier sees a correctly issued
// certificate whose mandate signature does not hold (signed_at changed after Jane signed).
const { sig: _drop, ...body } = JSON.parse(JSON.stringify(signed)) as AgentCert & { sig: string };
body.mandate.signature!.signed_at = "2026-11-30T08:00:01Z";
const badMandateSig = sealWith(issuingKey, body);

const w = (name: string, v: unknown) => writeFileSync(join(out, name), typeof v === "string" ? v : JSON.stringify(v, null, 2) + "\n");
w("root.pub.pem", root.publicPem);
w("issuer.json", readFileSync(statePaths(state).issuer, "utf8"));
w("log.jsonl", readFileSync(statePaths(state).log, "utf8"));
w("revoked-list.json", readFileSync(statePaths(state).revoked, "utf8"));
w("mandate.json", readFileSync(mandateFile, "utf8"));
w("mandate.json.sig.json", readFileSync(mandateFile + ".sig.json", "utf8"));
w("person.pub.pem", jane.publicPem);
w("request.json", req);
w("signed.json", signed);
w("bad-mandate-sig.json", badMandateSig);
rmSync(tmp, { recursive: true, force: true });
console.log(`wrote ${out}: signed ${signed.serial}`);
