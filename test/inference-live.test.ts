// Live check of contrast/1 against a real Contrast deployment (Privatemode), opt-in only:
//   STET_INFERENCE_TOKEN=<api key> STET_LIVE_INFERENCE=1 bun test test/inference-live.test.ts
// It fetches a fresh document with a real Stet inference binding as the nonce and verifies it end to end through
// verifyInference, with a policy built from the answer (its deployment and measurement) and the pinned AMD roots only.
// The token comes from the environment and is never printed.
import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest } from "../src/agentcert";
import { buildManifest } from "../src/build";
import { inferenceBinding, makeInferenceAttestation, verifyInference, type InferencePolicy } from "../src/inference";
import { CONTRAST_MAX_DOCUMENT_BYTES, parseContrast } from "../src/inference-contrast";
import { fetchInferenceDocument } from "../src/inference-fetch";
import { generateEd25519, sha } from "../src/keys";
import { isPinnedArk } from "../src/tee-roots";

const LIVE = process.env.STET_LIVE_INFERENCE === "1";
const URL_ = process.env.STET_LIVE_INFERENCE_URL ?? "https://api.privatemode.ai/privatemode/v1/attest";
const HEADERS = (process.env.STET_LIVE_INFERENCE_HEADERS ?? "Privatemode-Version: v1.66.0").split("\n").filter(Boolean);
const PROVIDER = "org:privatemode.ai";
// The coordinator policy hash (HOST_DATA) of the deployment captured on 2026-12-09 (Contrast v1.27.0). Pinned here,
// not taken from the report under test: a new value means the provider rotated its coordinator policy.
const COORDINATOR_HOST_DATA = process.env.STET_LIVE_INFERENCE_HOST_DATA ?? "ba3025e15306f546c9e159e78c977e085e1ac110d25d3c89d925355067b30fd6";
const GPT_OSS = "a19e31d4c7da198b4905539ac00e55b93f377ecc4048e287810b2cf3a197cb29"; // the model disk of gpt-oss-120b

test.skipIf(!LIVE)(
  "live: a fresh contrast/1 document bound to a Stet binding verifies against the pinned AMD roots",
  async () => {
    const dir = mkdtempSync(join(tmpdir(), "stet-live-"));
    try {
      mkdirSync(join(dir, ".stet", "keys"), { recursive: true });
      const k = generateEd25519();
      writeFileSync(join(dir, ".stet", "keys", "private.pem"), k.privatePem);
      writeFileSync(join(dir, ".stet", "keys", "public.pem"), k.publicPem);
      const mandate = join(dir, "mandate.json");
      writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.example/bot", actions: ["answer_questions"], signed_by: "person:jane@acme.example" }));
      const build = buildManifest(dir, { model: { provider: "privatemode", id: "gpt-oss-120b", revision: `sha256:${GPT_OSS}` } }, sha(readFileSync(mandate)));
      writeFileSync(join(dir, "build.json"), JSON.stringify(build));
      const req = buildRequest(dir, { id: "agent:acme.example/bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile: mandate, buildFile: join(dir, "build.json") });
      const binding = inferenceBinding(req.agent.receipt_key, build.sha256, PROVIDER);

      const doc = await fetchInferenceDocument({ url: URL_, binding, maxDocumentBytes: CONTRAST_MAX_DOCUMENT_BYTES, token: process.env.STET_INFERENCE_TOKEN || undefined, headers: HEADERS });
      const parsed = parseContrast(doc);
      const measurement = parsed.report.subarray(0x90, 0xc0).toString("hex");
      const hostData = parsed.report.subarray(0xc0, 0xe0).toString("hex"); // shown only; the policy below uses the pinned value
      console.log(`live: ${doc.length} bytes, deployment ${parsed.deployment_sha256}, measurement ${measurement}, host_data ${hostData}, ${parsed.models.length} models`);
      expect(parsed.expectedReportData(binding).equals(parsed.report.subarray(0x50, 0x90))).toBe(true);
      if (hostData !== COORDINATOR_HOST_DATA) throw new Error(`the provider rotated its coordinator policy: HOST_DATA is ${hostData}, pinned ${COORDINATOR_HOST_DATA}. Check the new coordinator policy (INFERENCE.md, Adapter contrast/1), then set STET_LIVE_INFERENCE_HOST_DATA or update the pin.`);

      const entry = makeInferenceAttestation(PROVIDER, "contrast/1", doc, req.agent.receipt_key, build);
      const policy = { v: 1, type: "stet-inference-policy", providers: { [PROVIDER]: { adapter: "contrast/1", deployments: [{ deployment_sha256: parsed.deployment_sha256, measurements: [measurement], models: [GPT_OSS], host_data: COORDINATOR_HOST_DATA, report_data_from_measured_code: true }], platforms: { "sev-snp": { requires_nonce: false } } } } } as InferencePolicy;
      const r = verifyInference(entry, { receiptKeyPem: req.agent.receipt_key, buildSha256: build.sha256, build, policy, at: new Date() });
      console.log(`live: verifyInference ok=${r.ok} root ${r.root_sha256} problems ${JSON.stringify(r.problems)}`);
      expect(r.problems).toEqual([]);
      expect(r).toMatchObject({ ok: true, model_sha256: GPT_OSS, deployment_sha256: parsed.deployment_sha256, measurement });
      expect(isPinnedArk(r.root_sha256!)).toBe(true);
      expect(r.host_data).toBe(COORDINATOR_HOST_DATA);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
  120_000,
);
