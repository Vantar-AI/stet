// Regenerates test/vectors/agent-cert with a TEST root. Never the real Stet root.
// Only public keys are kept; every private key lives in a temp folder that is deleted at the end.
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, issueIntoState, type AgentCert } from "../src/agentcert";
import { delegate, revokeCert, statePaths, type IssuerDoc } from "../src/issuer";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
import { readReceipts, writeReceipt } from "../src/receipts";
import { buildManifest, writeManifest, type BuildInput } from "../src/build";

process.env.STET_TEST = "1";
process.env.STET_TODAY = "2026-12-01";
const out = join(import.meta.dir, "..", "test", "vectors", "agent-cert");
mkdirSync(out, { recursive: true });
const tmp = mkdtempSync(join(tmpdir(), "stet-agent-vec-"));
const opRoot = join(tmp, "operator");
const otherRoot = join(tmp, "other");
const state = join(tmp, "state");
const rogueState = join(tmp, "rogue-state");
mkdirSync(opRoot);
mkdirSync(otherRoot);

const root = generateEd25519();
const issuing = generateEd25519();
const wrongRoot = generateEd25519();
const rogue = generateEd25519();

// Operator side: mandate, receipts under it, then the signed request.
const mandate = {
  v: 1,
  type: "stet-mandate",
  agent: "agent:acme.example/support-bot",
  actions: ["answer_questions", "issue_refund"],
  limits: [{ action: "issue_refund", max_per_action: "250.00", max_per_day: "2000.00", currency: "USD" }],
  counterparties: "customers of acme.example",
  human_approval_over: "250.00 USD",
  expires: "2027-12-01",
  signed_by: "person:jane@acme.example",
};
const mandateFile = join(out, "mandate.json");
writeFileSync(mandateFile, JSON.stringify(mandate, null, 2) + "\n");
process.chdir(out); // receipts record the mandate as a relative path, never a local absolute path
process.env.STET_MANDATE = "mandate.json";
const fact = { file: "policies/refunds.md", sha256: "7a1e".padEnd(64, "0"), valid: true, expires: "2026-12-20", checked_by: "person:jane@acme.example" };
writeReceipt(opRoot, { kind: "read", agent: "agent:acme.example/support-bot", tool: "get", facts: [fact] });
writeReceipt(opRoot, { kind: "read", agent: "agent:acme.example/support-bot", tool: "search", query: "refund policy", facts: [fact] });
writeReceipt(otherRoot, { kind: "read", agent: "agent:acme.example/support-bot", tool: "get", facts: [fact] });
delete process.env.STET_MANDATE;
const req = buildRequest(
  opRoot,
  {
    id: "agent:acme.example/support-bot",
    name: "Acme support bot",
    operator: "Acme Example Inc.",
    domain: "acme.example",
    mandateFile,
    mandateUri: "https://acme.example/.well-known/stet-mandates/support-bot.json",
    purpose: "Answers customer questions and issues refunds",
    autonomy: "human_approves_over_limit",
    jurisdiction: "US-DE",
    registrationId: "0000000",
    contact: "security@acme.example",
    responsible: "person:jane@acme.example",
  },
  "2026-11-30T09:00:00.000Z",
);

// Issuer side with the test root.
const rootKey = privateKeyFromPem(root.privatePem);
const issuingKey = privateKeyFromPem(issuing.privatePem);
delegate(state, rootKey, { publicPem: issuing.publicPem, role: "issuing", keyId: "test-issuing-1", validFrom: "2026-01-01", validUntil: "2027-12-31", name: "TEST issuer, not Stet", ts: "2026-11-01T00:00:00.000Z" });
const checks = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const, on: "2026-11-30", by: "auditor:stet" }));
const valid = issueIntoState(state, req, { mandate: readFileSync(mandateFile), level: "verified", checks, priv: issuingKey, issued: "2026-12-01T12:00:00.000Z", registry: "https://registry.test" });
const expired = issueIntoState(state, req, { mandate: readFileSync(mandateFile), level: "verified", checks, priv: issuingKey, issued: "2026-08-01T12:00:00.000Z" });
const revoked = issueIntoState(state, req, { mandate: readFileSync(mandateFile), level: "verified", checks, priv: issuingKey, issued: "2026-12-01T13:00:00.000Z" });
revokeCert(state, issuingKey, revoked.serial, "mandate_breach", "2026-12-02T08:00:00.000Z");

// A certificate from a key that chains to another root: copy its key document into the issuer file.
delegate(rogueState, privateKeyFromPem(wrongRoot.privatePem), { publicPem: rogue.publicPem, role: "issuing", keyId: "rogue-issuing-1", validFrom: "2026-01-01", validUntil: "2027-12-31", ts: "2026-11-01T00:00:00.000Z" });
const wrong = issueIntoState(rogueState, req, { mandate: readFileSync(mandateFile), level: "verified", checks, priv: privateKeyFromPem(rogue.privatePem), issued: "2026-12-01T12:00:00.000Z", serial: "sac_2026_000099" });
const issuer = JSON.parse(readFileSync(statePaths(state).issuer, "utf8")) as IssuerDoc;
const rogueIssuer = JSON.parse(readFileSync(statePaths(rogueState).issuer, "utf8")) as IssuerDoc;
issuer.keys.push(rogueIssuer.keys[0]!);

// Build fingerprint (0.12): a certificate with agent.build, and receipts for each verify row.
const buildRoot = join(tmp, "build-op");
mkdirSync(join(buildRoot, "prompts"), { recursive: true });
writeFileSync(join(buildRoot, "prompts", "system.md"), "You answer refund questions for Acme.\n");
const bInput = (o: Partial<BuildInput> = {}): BuildInput => ({ model: { provider: "anthropic", id: "claude-sonnet-5-5-20261001" }, prompts: ["prompts/system.md"], tools: [{ name: "issue_refund", version: "2.3.1" }], code: { commit: "5".repeat(40) }, ...o });
const bReqInput = { id: "agent:acme.example/support-bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile, responsible: "person:jane@acme.example" };
const mandateSha = buildRequest(buildRoot, bReqInput, "2026-11-30T09:00:00.000Z").mandate.sha256;
const bFile = (name: string, i: BuildInput) => writeManifest(buildRoot, buildManifest(buildRoot, i, mandateSha), join(tmp, `${name}.build.json`));
const certified = bFile("certified", bInput());
const otherModel = bFile("other-model", bInput({ model: { provider: "anthropic", id: "claude-opus-5-5-20261001" } }));
const otherCode = bFile("other-code", bInput({ code: { commit: "6".repeat(40) } }));
const bReq = buildRequest(buildRoot, { ...bReqInput, buildFile: certified }, "2026-11-30T09:00:00.000Z");
const withBuild = issueIntoState(state, bReq, { mandate: readFileSync(mandateFile), level: "verified", checks, priv: issuingKey, issued: "2026-12-01T14:00:00.000Z" });
const bReceipts = (name: string, builds: (string | null)[]) => {
  const r = join(tmp, `rc-${name}`);
  mkdirSync(r);
  // the same receipt key as the certificate: copy the operator keys
  mkdirSync(join(r, ".stet"), { recursive: true });
  Bun.spawnSync(["cp", "-R", join(buildRoot, ".stet", "keys"), join(r, ".stet", "keys")]);
  for (const b of builds) {
    // null: no build at all (an agent without agent.build); "missing": STET_BUILD names a file that is gone (build_error)
    if (b === "missing") process.env.STET_BUILD = join(tmp, "no-such-build.json");
    else if (b) process.env.STET_BUILD = b;
    else delete process.env.STET_BUILD;
    writeReceipt(r, { kind: "read", agent: "agent:acme.example/support-bot", tool: "get", facts: [fact] });
  }
  delete process.env.STET_BUILD;
  return readReceipts(r).map((x) => x.line).join("\n") + "\n";
};
const buildVectors = {
  "build-same.jsonl": bReceipts("same", [certified, certified]),
  "build-changed.jsonl": bReceipts("changed", [certified, otherModel]),
  "build-retest.jsonl": bReceipts("retest", [certified, otherCode]),
  "build-unreported.jsonl": bReceipts("unreported", [null]),
  "build-error.jsonl": bReceipts("error", [certified, "missing"]),
};

const tampered: AgentCert = JSON.parse(JSON.stringify(valid));
tampered.mandate.summary!.limits![0]!.max_per_action = "25000.00";

const w = (name: string, v: unknown) => writeFileSync(join(out, name), typeof v === "string" ? v : JSON.stringify(v, null, 2) + "\n");
w("root.pub.pem", root.publicPem);
w("wrong-root.pub.pem", wrongRoot.publicPem);
w("issuer.json", issuer);
w("request.json", req);
w("valid.json", valid);
w("tampered.json", tampered);
w("expired.json", expired);
w("revoked.json", revoked);
w("revoked-list.json", readFileSync(statePaths(state).revoked, "utf8"));
w("wrong-root.json", wrong);
w("log.jsonl", readFileSync(statePaths(state).log, "utf8"));
w("receipts.jsonl", readReceipts(opRoot).map((r) => r.line).join("\n") + "\n");
w("receipts-other-key.jsonl", readReceipts(otherRoot).map((r) => r.line).join("\n") + "\n");
w("build-valid.json", withBuild);
for (const [name, lines] of Object.entries(buildVectors)) w(name, lines);
w("stet-agent.json", { v: 1, type: "stet-agent-list", domain: "acme.example", agents: [{ id: valid.agent.id, serial: valid.serial }] });
w("checks.yml", "# checks.yml for stet issuer issue (evidence stays private, only its hash goes in)\n" + checks.map((c) => `- id: ${c.id}\n  result: pass\n  on: ${c.on}\n  by: ${c.by}`).join("\n") + "\n");
rmSync(tmp, { recursive: true, force: true });
console.log(`wrote ${out}: valid ${valid.serial}, expired ${expired.serial}, revoked ${revoked.serial}, wrong root ${wrong.serial}`);
