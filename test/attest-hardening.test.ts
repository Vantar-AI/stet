// 0.14 F3: attestation hardening from the part E review (M-1 nonce_sha256 in the certificate, M-2 nonce subject,
// M-3 issuer state lock). AGENT-CERT.md, Freshness and One use per report.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certShapeProblems, issueIntoState, makeAttestNonce, renewIntoState, type AgentRequest } from "./helpers/agentcert";
import { buildManifest } from "../src/build";
import { delegate, LOCK_FILE, readLogLines, statePaths, withStateLock } from "../src/issuer";
import { generateEd25519, keyFingerprint, privateKeyFromPem, sealWith, sha } from "../src/keys";
import { folderPrivateKey } from "../src/receipts";
import { attestBinding, hardwareShapeProblems, makeAttestation, nonceSha256, nonceShapeProblems, type AttestNonce, type AttestPolicy } from "../src/tee";
import { makeChain, makeReport, MEASUREMENT } from "./helpers/snp";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
const ISSUED = "2026-12-10T00:00:00.000Z";

let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-f3-"));
  process.env.STET_STATE_DIR = join(tmp, "state");
  process.env.STET_TODAY = "2026-12-10";
  delete process.env.STET_MANDATE;
  delete process.env.STET_BUILD;
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_TODAY;
});

function operator(dir: string, id = "agent:acme.example/bot"): AgentRequest {
  mkdirSync(join(dir, ".stet", "keys"), { recursive: true });
  const k = generateEd25519();
  writeFileSync(join(dir, ".stet", "keys", "private.pem"), k.privatePem);
  writeFileSync(join(dir, ".stet", "keys", "public.pem"), k.publicPem);
  const mandate = join(dir, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: id, actions: ["answer_questions"], signed_by: "person:jane@acme.example" }));
  const buildFile = join(dir, "build.json");
  writeFileSync(buildFile, JSON.stringify(buildManifest(dir, { model: { provider: "anthropic", id: "claude-test-20261001" }, tools: [{ name: "search_kb", version: "1.0.0" }] }, sha(readFileSync(mandate)))));
  return buildRequest(dir, { id, operator: "Acme Example Inc.", domain: "acme.example", mandateFile: mandate, buildFile });
}

/** The request with a fresh SEV-SNP report (fake chain) bound to its key, build and nonce. */
function attested(dir: string, req: AgentRequest, chain: ReturnType<typeof makeChain>, nonce?: AttestNonce) {
  const binding = attestBinding(req.agent.receipt_key, req.agent.build!.sha256, nonce?.nonce);
  const report = makeReport({ reportData: Buffer.concat([binding, Buffer.alloc(32)]), chipId: chain.chipId, tcb: chain.tcb }, chain.vcek.privateKey);
  const { sig: _s, ...body } = req;
  const attestation = makeAttestation("sev-snp", report, chain.pems, req.agent.receipt_key, req.agent.build!.sha256, nonce);
  return sealWith(folderPrivateKey(dir), { ...body, attestation }) as AgentRequest;
}

/** The fake chain's ARK: not a pinned AMD root, so tests name it as an extra root (--trust-extra-root). */
const arkOf = (chain: ReturnType<typeof makeChain>) => keyFingerprint(new X509Certificate(chain.pems[2]!).publicKey.export({ type: "spki", format: "pem" }).toString());

function policyFor(chain: ReturnType<typeof makeChain>, extra: Record<string, unknown> = {}): AttestPolicy {
  const arkSha = keyFingerprint(new X509Certificate(chain.pems[2]!).publicKey.export({ type: "spki", format: "pem" }).toString());
  return { v: 1, type: "stet-attest-policy", "sev-snp": { ark_sha256: [arkSha], measurements: [MEASUREMENT.toString("hex")], min_tcb: chain.tcb, ...extra } };
}

function issuerState() {
  const state = join(tmp, "issuer");
  const root = generateEd25519();
  const k = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: k.publicPem, role: "issuing", keyId: "t-1", validFrom: "2026-01-01", validUntil: "2099-12-31", ts: "2026-01-01T00:00:00.000Z" });
  return { state, root, key: privateKeyFromPem(k.privatePem), keyPem: k.privatePem };
}

// ---------- M-1 ----------

test("M-1: hardware.nonce_sha256 only with --record-nonce (review B-1); a nonce in any certificate counts as used", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const req = operator(op);
  const chain = makeChain();
  const pol = policyFor(chain, { requires_nonce: true });
  // Default: nothing new in the certificate (0.13 verifiers reject unknown fields); the log still records the nonce.
  const n0 = makeAttestNonce(is.state, is.key, "2026-12-09T12:00:00.000Z");
  const c0 = issueIntoState(is.state, attested(op, req, chain, n0), { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: pol, extraRoot: arkOf(chain), issued: ISSUED });
  expect(c0.hardware!.nonce_sha256).toBeUndefined();
  expect(JSON.parse(readLogLines(is.state).at(-1)!).attest_nonce).toBe(n0.nonce);
  expect(() => issueIntoState(is.state, attested(op, req, chain, n0), { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: pol, extraRoot: arkOf(chain), issued: ISSUED })).toThrow(/nonce_reused \(log line/);
  const nonce = makeAttestNonce(is.state, is.key, "2026-12-09T12:00:00.000Z");
  const cert = issueIntoState(is.state, attested(op, req, chain, nonce), { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: pol, extraRoot: arkOf(chain), recordNonce: true, issued: ISSUED });
  expect(cert.hardware!.nonce_sha256).toBe(sha(Buffer.from(nonce.nonce, "hex")));
  expect(nonceSha256(nonce.nonce)).toBe(cert.hardware!.nonce_sha256!);
  expect(certShapeProblems(cert)).toEqual([]);
  // Without a nonce there is no nonce_sha256.
  const plain = issueIntoState(is.state, attested(op, req, chain), { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: policyFor(chain), extraRoot: arkOf(chain), recordNonce: true, issued: ISSUED });
  expect(plain.hardware!.nonce_sha256).toBeUndefined();
  // The log loses its last lines (a truncated copy still verifies as a prefix): the certificates still count.
  const log = statePaths(is.state).log;
  const lines = readLogLines(is.state);
  writeFileSync(log, lines.slice(0, 1).map((l) => `${l}\n`).join("")); // keeps only the key line
  const again = attested(op, req, chain, nonce); // a new report with the same nonce
  expect(() => issueIntoState(is.state, again, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: pol, extraRoot: arkOf(chain), issued: ISSUED })).toThrow(new RegExp(`nonce_reused \\(${cert.serial} used this nonce`));
  // Shape.
  expect(hardwareShapeProblems({ ...cert.hardware, nonce_sha256: "x" }).join()).toContain("nonce_sha256");
});

// ---------- M-2 ----------

test("M-2: a nonce bound to an agent id and/or receipt key is refused for another subject (nonce_wrong_subject)", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const req = operator(op);
  const op2 = join(tmp, "op2");
  const req2 = operator(op2, "agent:acme.example/other");
  const chain = makeChain();
  const pol = policyFor(chain, { requires_nonce: true });
  const issue = (r: AgentRequest) => issueIntoState(is.state, r, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: pol, extraRoot: arkOf(chain), recordNonce: true, issued: ISSUED });
  const at = "2026-12-09T12:00:00.000Z";
  // Bound to the agent id.
  const forAgent = makeAttestNonce(is.state, is.key, at, { agent: req.agent.id });
  expect(forAgent.agent).toBe(req.agent.id);
  expect(nonceShapeProblems(forAgent)).toEqual([]);
  expect(() => issue(attested(op2, req2, chain, forAgent))).toThrow(/nonce_wrong_subject.*agent:acme.example\/bot/);
  // Bound to the receipt key.
  const forKey = makeAttestNonce(is.state, is.key, at, { receiptKeySha256: keyFingerprint(req.agent.receipt_key) });
  expect(() => issue(attested(op2, req2, chain, forKey))).toThrow(/nonce_wrong_subject.*receipt key/);
  // Both, for the right subject: issued, and the certificate records the nonce.
  const both = makeAttestNonce(is.state, is.key, at, { agent: req.agent.id, receiptKeySha256: keyFingerprint(req.agent.receipt_key) });
  expect(issue(attested(op, req, chain, both)).hardware!.nonce_sha256).toBe(nonceSha256(both.nonce));
  // The subject is covered by the issuer's signature: changing it breaks the nonce.
  const moved = { ...makeAttestNonce(is.state, is.key, at, { agent: req.agent.id }), agent: req2.agent.id };
  expect(() => issue(attested(op2, req2, chain, moved))).toThrow(/nonce_invalid/);
  // Shape and arguments.
  expect(nonceShapeProblems({ ...forAgent, agent: "bot" }).join()).toContain("nonce.agent");
  expect(nonceShapeProblems({ ...forAgent, receipt_key_sha256: "x" }).join()).toContain("receipt_key_sha256");
  expect(() => makeAttestNonce(is.state, is.key, at, { agent: "bot" })).toThrow(/--agent/);
});

test("M-2 CLI: issuer attest-nonce --agent --receipt-key; agent attest refuses a nonce for another agent", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const req = operator(op);
  const { writeRequest } = require("./helpers/agentcert") as typeof import("./helpers/agentcert");
  writeRequest(op, req);
  const pub = join(op, ".stet", "keys", "public.pem");
  const run = (args: string[], cwd = tmp, stdin?: string) => {
    const p = Bun.spawnSync(["bun", CLI, ...args], { cwd, env: { ...process.env }, stdin: stdin === undefined ? "ignore" : Buffer.from(stdin) });
    return { code: p.exitCode, out: p.stdout.toString(), err: p.stderr.toString() };
  };
  const n1 = run(["issuer", "attest-nonce", "--key", "-", "--state", is.state, "--agent", req.agent.id, "--receipt-key", pub, "--out", join(tmp, "n1.json"), "--json"], tmp, is.keyPem);
  expect(n1.code).toBe(0);
  const nonce = JSON.parse(readFileSync(join(tmp, "n1.json"), "utf8")) as AttestNonce;
  expect(nonce).toMatchObject({ agent: req.agent.id, receipt_key_sha256: keyFingerprint(req.agent.receipt_key) });
  expect(run(["agent", "attest", "--binding", "--nonce", join(tmp, "n1.json"), "--json"], op).code).toBe(0);
  const n2 = run(["issuer", "attest-nonce", "--key", "-", "--state", is.state, "--agent", "agent:acme.example/other", "--out", join(tmp, "n2.json")], tmp, is.keyPem);
  expect(n2.code).toBe(0);
  const wrong = run(["agent", "attest", "--binding", "--nonce", join(tmp, "n2.json"), "--json"], op);
  expect(wrong.code).toBe(2);
  expect(wrong.out + wrong.err).toContain("is for agent:acme.example/other");
}, 30_000);

// ---------- M-3 ----------

test("M-3: two concurrent issues of the same evidence: exactly one succeeds", async () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const chain = makeChain();
  const req = attested(op, operator(op), chain);
  writeFileSync(join(tmp, "req.json"), JSON.stringify(req));
  writeFileSync(join(tmp, "policy.json"), JSON.stringify(policyFor(chain)));
  writeFileSync(join(tmp, "ark.pem"), chain.pems[2]!);
  writeFileSync(join(tmp, "checks.yml"), CHECKS.map((c) => `- id: ${c.id}\n  result: pass\n`).join(""));
  const spawn = () =>
    Bun.spawn(["bun", CLI, "issuer", "issue", join(tmp, "req.json"), "--mandate", join(op, "mandate.json"), "--level", "verified", "--checks", join(tmp, "checks.yml"), "--key", "-", "--state", is.state, "--attest-policy", join(tmp, "policy.json"), "--trust-extra-root", join(tmp, "ark.pem"), "--json"], {
      env: { ...process.env },
      stdin: new Blob([is.keyPem]),
      stdout: "pipe",
      stderr: "pipe",
    });
  const procs = [spawn(), spawn(), spawn()];
  const codes = await Promise.all(procs.map((p) => p.exited));
  const errs = await Promise.all(procs.map((p) => new Response(p.stderr).text()));
  const outs = await Promise.all(procs.map((p) => new Response(p.stdout).text()));
  expect(codes.filter((c) => c === 0).length).toBe(1);
  for (const [i, c] of codes.entries()) if (c !== 0) expect(outs[i]! + errs[i]!).toContain("evidence_reused");
  // One certificate, one issue line, a valid chain, no lock left behind.
  const lines = readLogLines(is.state).map((l) => JSON.parse(l));
  expect(lines.filter((l) => l.event === "issue").length).toBe(1);
  expect(lines.map((l) => l.seq)).toEqual(lines.map((_, i) => i));
  expect(existsSync(join(is.state, LOCK_FILE))).toBe(false);
}, 60_000);

test("M-3: the state lock waits for a live holder, breaks a stale one, and is reentrant", () => {
  const state = join(tmp, "s");
  mkdirSync(state);
  const lock = join(state, LOCK_FILE);
  // A live holder (this process id, fresh): the caller waits, then gives up.
  writeFileSync(lock, JSON.stringify({ pid: process.pid, host: hostname(), ts: Date.now(), token: "live" }));
  expect(() => withStateLock(state, () => 1, { timeoutMs: 150 })).toThrow(/is locked by another stet process/);
  expect(JSON.parse(readFileSync(lock, "utf8")).token).toBe("live"); // never removed
  // A dead process on this host: stale.
  writeFileSync(lock, JSON.stringify({ pid: 2 ** 22 + 12345, host: hostname(), ts: Date.now(), token: "dead" }));
  expect(withStateLock(state, () => 2, { timeoutMs: 150 })).toBe(2);
  expect(existsSync(lock)).toBe(false);
  // L-1: on this host a live holder keeps its lock however old.
  writeFileSync(lock, JSON.stringify({ pid: process.pid, host: hostname(), ts: Date.now() - 10 * 3_600_000, token: "slow" }));
  expect(() => withStateLock(state, () => 0, { timeoutMs: 150, staleMs: 10 })).toThrow(/locked/);
  expect(JSON.parse(readFileSync(lock, "utf8")).token).toBe("slow");
  rmSync(lock);
  // Too old (another host, so its process cannot be checked): stale.
  writeFileSync(lock, JSON.stringify({ pid: 1, host: "elsewhere", ts: Date.now() - 10_000, token: "old" }));
  expect(withStateLock(state, () => 3, { timeoutMs: 150, staleMs: 5_000 })).toBe(3);
  // Fresh from another host: not stale.
  writeFileSync(lock, JSON.stringify({ pid: 1, host: "elsewhere", ts: Date.now(), token: "remote" }));
  expect(() => withStateLock(state, () => 4, { timeoutMs: 150 })).toThrow(/locked/);
  rmSync(lock);
  // Reentrant: issue holds the lock and appendLog takes it again. The lock is gone after, also after an error.
  expect(withStateLock(state, () => withStateLock(state, () => 5))).toBe(5);
  expect(() => withStateLock(state, () => {
    throw new Error("boom");
  })).toThrow("boom");
  expect(existsSync(lock)).toBe(false);
}, 30_000);

test("M-3: renew holds the lock too (a renewal with a used report is refused)", () => {
  const is = issuerState();
  const op = join(tmp, "op");
  const chain = makeChain();
  const req = attested(op, operator(op), chain);
  const pol = policyFor(chain);
  const cert = issueIntoState(is.state, req, { level: "verified", checks: CHECKS, priv: is.key, attestPolicy: pol, extraRoot: arkOf(chain), issued: ISSUED });
  expect(() => renewIntoState(is.state, cert.serial, req, { reason: "scheduled", checks: CHECKS, priv: is.key, attestPolicy: pol, extraRoot: arkOf(chain), issued: "2026-12-11T00:00:00.000Z" })).toThrow(/evidence_reused/);
  const fresh = attested(op, req, chain);
  expect(renewIntoState(is.state, cert.serial, fresh, { reason: "scheduled", checks: CHECKS, priv: is.key, attestPolicy: pol, extraRoot: arkOf(chain), issued: "2026-12-11T00:00:00.000Z" }).cert.hardware).toBeDefined();
  expect(existsSync(join(is.state, LOCK_FILE))).toBe(false);
});

test("L-1/L-2: a slow live holder in another process keeps its lock: the second caller waits, even with a tiny staleMs", async () => {
  const state = join(tmp, "slow");
  mkdirSync(state);
  const marker = join(tmp, "holder-done");
  const issuerTs = join(import.meta.dir, "..", "src", "issuer.ts");
  const script = `const { withStateLock } = await import(${JSON.stringify(issuerTs)});
withStateLock(${JSON.stringify(state)}, () => { console.log("held"); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1500); require("node:fs").writeFileSync(${JSON.stringify(marker)}, "x"); });`;
  const holder = Bun.spawn(["bun", "-e", script], { stdout: "pipe", stderr: "pipe" });
  const reader = holder.stdout.getReader();
  const first = await reader.read();
  expect(new TextDecoder().decode(first.value)).toContain("held");
  const t0 = Date.now();
  // staleMs 1: an age rule would break the live lock at once; on this host only a gone process counts.
  const sawMarker = withStateLock(state, () => existsSync(marker), { staleMs: 1, timeoutMs: 10_000 });
  expect(sawMarker).toBe(true);
  expect(Date.now() - t0).toBeGreaterThan(500);
  expect(await holder.exited).toBe(0);
  expect(existsSync(join(state, LOCK_FILE))).toBe(false);
}, 30_000);
