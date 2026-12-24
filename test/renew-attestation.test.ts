// Regression (review of PR #42, finding 4): a minor build_change renewal must not carry the old certificate's
// `attestation` check forward. That check was true for the old build only.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, issueIntoState, renewIntoState, type AgentRequest } from "./helpers/agentcert";
import { buildManifest } from "../src/build";
import { delegate } from "../src/issuer";
import { generateEd25519, keyFingerprint, privateKeyFromPem, sealWith, sha } from "../src/keys";
import { folderPrivateKey } from "../src/receipts";
import { attestBinding, makeAttestation } from "../src/tee";
import { makeChain, makeReport, MEASUREMENT } from "./helpers/snp";

const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
const ISSUED = "2026-12-10T00:00:00.000Z";
let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-renew-att-"));
  process.env.STET_STATE_DIR = join(tmp, "state");
  process.env.STET_TODAY = "2026-12-10";
  delete process.env.STET_MANDATE;
  delete process.env.STET_BUILD;
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_TODAY;
});

/** An operator folder whose build differs only in the code commit (a minor change). Keys are kept across calls. */
function operator(dir: string, commit: string): AgentRequest {
  mkdirSync(join(dir, ".stet", "keys"), { recursive: true });
  let k: { privatePem: string; publicPem: string };
  try {
    k = { privatePem: readFileSync(join(dir, ".stet", "keys", "private.pem"), "utf8"), publicPem: readFileSync(join(dir, ".stet", "keys", "public.pem"), "utf8") };
  } catch {
    k = generateEd25519();
    writeFileSync(join(dir, ".stet", "keys", "private.pem"), k.privatePem);
    writeFileSync(join(dir, ".stet", "keys", "public.pem"), k.publicPem);
  }
  const mandate = join(dir, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.example/bot", actions: ["answer_questions"], signed_by: "person:jane@acme.example" }));
  const build = buildManifest(dir, { model: { provider: "some-host", id: "open-model-20261001", revision: `sha256:${"1".repeat(64)}` }, tools: [{ name: "search_kb", version: "1.0.0" }], code: { commit } } as never, sha(readFileSync(mandate)));
  const buildFile = join(dir, "build.json");
  writeFileSync(buildFile, JSON.stringify(build));
  return buildRequest(dir, { id: "agent:acme.example/bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile: mandate, buildFile });
}

function setup() {
  const state = join(tmp, "issuer");
  const root = generateEd25519();
  const k = generateEd25519();
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: k.publicPem, role: "issuing", keyId: "t-1", validFrom: "2026-01-01", validUntil: "2099-12-31", ts: "2026-01-01T00:00:00.000Z" });
  const chain = makeChain();
  const ark = keyFingerprint(new X509Certificate(chain.pems[2]!).publicKey.export({ type: "spki", format: "pem" }).toString());
  const attestPolicy = { v: 1 as const, type: "stet-attest-policy" as const, "sev-snp": { ark_sha256: [ark], measurements: [MEASUREMENT.toString("hex")], min_tcb: chain.tcb } };
  const op = join(tmp, "op");
  const attested = (rq: AgentRequest) => {
    const rep = makeReport({ reportData: Buffer.concat([attestBinding(rq.agent.receipt_key, rq.agent.build!.sha256), Buffer.alloc(32)]), chipId: chain.chipId, tcb: chain.tcb }, chain.vcek.privateKey);
    const { sig: _s, ...body } = rq;
    return sealWith(folderPrivateKey(op), { ...body, attestation: makeAttestation("sev-snp", rep, chain.pems, rq.agent.receipt_key, rq.agent.build!.sha256) }) as AgentRequest;
  };
  const key = privateKeyFromPem(k.privatePem);
  const cert = issueIntoState(state, attested(operator(op, "a".repeat(40))), { level: "verified", checks: CHECKS, priv: key, attestPolicy, extraRoot: ark, issued: ISSUED });
  expect(cert.hardware).toBeDefined();
  return { state, key, ark, attestPolicy, op, attested, cert };
}

test("minor build_change renew without --attest-policy drops the old attestation check", () => {
  const s = setup();
  const req2 = operator(s.op, "b".repeat(40));
  const { cert: r, change } = renewIntoState(s.state, s.cert.serial, req2, { reason: "build_change", checks: [{ id: "behavior_retest", result: "pass" }], priv: s.key, issued: "2026-12-11T00:00:00.000Z" });
  expect(change).toBe("minor");
  expect(r.hardware).toBeUndefined();
  expect(r.checks.some((c) => c.id === "attestation")).toBe(false);
  for (const id of ["entity", "domain", "behavior_retest"]) expect(r.checks.some((c) => c.id === id)).toBe(true); // other checks still carried
});

test("minor build_change renew with a fresh report has exactly one attestation check, the new one", () => {
  const s = setup();
  const req2 = s.attested(operator(s.op, "b".repeat(40)));
  const { cert: r } = renewIntoState(s.state, s.cert.serial, req2, { reason: "build_change", checks: [{ id: "behavior_retest", result: "pass" }], priv: s.key, attestPolicy: s.attestPolicy, extraRoot: s.ark, issued: "2026-12-11T00:00:00.000Z" });
  const att = r.checks.filter((c) => c.id === "attestation");
  expect(att.length).toBe(1);
  expect(att[0]!.evidence_sha256).toBe(r.hardware!.evidence_sha256);
  expect(att[0]!.evidence_sha256).not.toBe(s.cert.hardware!.evidence_sha256);
});
