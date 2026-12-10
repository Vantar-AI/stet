# Stet inference receipts v1 (draft 2)

Stet Standard. (c) Vantar Group LLC. You may implement this format. "Stet" and "Stet Certified" are trademarks of Vantar Group LLC. See [TRADEMARKS.md](TRADEMARKS.md).

Status: DRAFT 2 (10.12.2026), spec only. No Stet release verifies it yet. Draft 1 had an independent review (22 findings, F-001 to F-022); draft 2 answers them, see [Review log](#review-log). Plan: [plan-inference-receipt.md](plan-inference-receipt.md).

[Attested inference](INFERENCE.md) proves where an agent's model runs. It does not prove that a given answer came from there. An inference receipt closes part of that gap: it proves that an attested signing workload sent these output bytes for these input bytes, labelled with this model, for this one call of this one agent.

## The rule

An answer is proven only by a signature from the place that made it. A signature from the agent, from a proxy on the agent's side or from Stet is a claim, not a proof.

## Proof levels

Each model call in a Stet receipt log has exactly one level. A verifier never shows a lower level as a higher one.

| `proof` | What it proves | Who signs | Status |
|---|---|---|---|
| `enclave` | An attested signing workload in a listed deployment sent these output bytes for these input bytes, for this call of this agent, and labelled them with this model hash | A signer key made inside that workload, bound into its own hardware report | This document |
| `tls-transcript` | The server of a named domain sent these output bytes for these input bytes. Not which model ran. | A TLS transcript proof (notary based) | Research. Not defined here. A verifier refuses it until a release defines it. |
| `self` | The agent operator says this call went to a provider | The agent's receipt key | Works today |

The format does not depend on a provider. A provider, or a deployment that anyone runs from a published image, is a signer for one level.

## Model calls in the receipt log (kind `infer`)

A model call is not a tool call, so it gets its own receipt kind `infer` (not `act`). It is not checked against the mandate's `actions`. A mandate can name allowed providers later; not in v1.

```json
{"v":1,"kind":"infer","ts":"…","started_at":"…","provider":"org:privatemode.ai",
 "call_nonce":"<64 hex>","input_sha256":"<64 hex>","output_sha256":"<64 hex>",
 "outcome":"ok","inference_receipt":{…},"signer_evidence_sha256":"<64 hex>",
 "prev":"…","sig":"…"}
```

| Field | Rule |
|---|---|
| `started_at`, `ts` | When the agent sent the request, and when it had the full answer. |
| `call_nonce` | 32 random bytes, hex, new for each call. Unique in the log; a second use is `call_nonce_reused`. |
| `input_sha256`, `output_sha256` | As defined in [Hashes](#hashes). The agent computes them itself. |
| `outcome` | `ok`, `error` (the provider answered with an error) or `unknown` (cancelled, timeout). Only `ok` can be `enclave`. |
| `inference_receipt` | The provider's receipt as a parsed JSON object (never a string). Optional. |
| `signer_evidence_sha256` | sha256 of the signer evidence document the receipt names. The document is stored next to the log (`.stet/inference-signers/<sha256>.json`) and goes into every export. |

The agent sends the request binding to the provider in the header `Stet-Request-Binding: <64 hex>`:

`request_binding = sha256(canonical JSON {"agent_key_sha256": <sha256 of the agent's receipt key SPKI DER>, "call_nonce": …, "type": "stet-request-binding", "v": 1})`

The verifier recomputes it from the log's key and `call_nonce`. So a receipt made for another agent, or for another call, never matches (F-001).

## Signer key and signer evidence

The signing workload is the code inside the provider's deployment that sees the request after the provider's transport decryption and the answer before its encryption.

1. At start the workload makes a key pair in its own memory: Ed25519 or ECDSA P-256. The key is never derived from a recoverable secret (no seed, no mesh or workload secret, no key that a recovery or seed-share holder can rebuild). It is never exported, logged or written to disk, and it signs only `stet-inference-receipt` objects that the workload built itself. A restart makes a new key.
2. The workload gets a hardware report from its own TEE with:
   `report_data = sha256(canonical JSON {"deployment_sha256": …, "models": [<sorted>], "signer_key_sha256": <sha256 of the signer key SPKI DER>, "type": "stet-inference-signer", "v": 1}) || 32 zero bytes`
3. It publishes the signer evidence document:

```json
{"v":1,"type":"stet-inference-signer","platform":"sev-snp",
 "report":"<base64 raw report>","certs":["<PEM VCEK>","<PEM ASK>","<PEM ARK>"],
 "deployment_sha256":"<64 hex>","models":["<64 hex>"],
 "signer_key":"<canonical base64 of the SPKI DER>"}
```

Each replica has its own key and its own document. There is no agent nonce in this report: the per-call link is `request_binding` inside each signed receipt. So restarts and replicas need no new certificate (F-007).

On Contrast and other confidential-container stacks, each pod runs in its own confidential VM. The signer's own report carries in `HOST_DATA` the policy hash of the signing pod, not of the coordinator. The issuer's policy must name that pod policy hash (F-004, F-005).

## The receipt

```json
{
  "type": "stet-inference-receipt",
  "v": 1,
  "signer_key_sha256": "<64 hex>",
  "deployment_sha256": "<64 hex>",
  "model_sha256": "<64 hex>",
  "input_sha256": "<64 hex>",
  "output_sha256": "<64 hex>",
  "request_binding": "<64 hex>",
  "request_id": "<[A-Za-z0-9._-], 1 to 128 chars>",
  "time": "<RFC 3339 UTC, when the output ended>",
  "sig": "<base64>"
}
```

- All fields are required. Unknown fields and keys that appear twice are refused (`bad_inference_receipt`). The canonical JSON is at most 4 KiB.
- `sig` is over the canonical JSON without `sig`, as in [RECEIPTS.md, Signature](RECEIPTS.md#signature). The SPKI decides the algorithm.
- The workload computes `input_sha256` and `output_sha256` itself from the bytes it handled. It copies only `request_binding` from the caller, and only into this signed receipt, never into report data. A request without `Stet-Request-Binding` gets no receipt.
- `time` comes from the host clock. A SEV-SNP guest has no trusted clock, so `time` is a hint that the verifier checks against the agent's own times, not a proof of time.

### Hashes

One rule for both sides, so the agent and the workload hash the same thing (F-010, F-011):

- **Input:** sha256 of the request body after any `Content-Encoding` is removed and after the provider's own end-to-end encryption is removed. The agent hashes the body before its provider client encrypts it. A provider whose client changes the body in any other way (re-serialising JSON, adding fields) cannot offer `enclave`.
- **Output, not streamed:** sha256 of the response body after `Content-Encoding` and provider encryption are removed.
- **Output, streamed (SSE):** the events in order, each as `[event, data]` (`event` = the event field or `""`, `data` = the data lines joined with LF). Comments, `id`, `retry` and the receipt event are left out. The hash is sha256 of the canonical JSON array of these pairs.
- A cancelled stream has no receipt and stays `self` (`outcome: unknown`).

### Delivery

The provider chooses one and says which in its documentation:

1. Not streamed: header or HTTP trailer `Stet-Inference-Receipt: <base64 of the canonical receipt JSON>`.
2. Streamed: a last event `event: stet-receipt` with the receipt JSON as data.
3. `GET <base>/stet/receipts/<request_id>` with the same API credential as the call, for at least 24 hours. No receipt without the credential (F-012).

Signer evidence: `GET <base>/stet/signers/<signer_key_sha256>`, public.

## Certificate (opt-in)

The issuer lists the signing workloads it accepts, per `inference` entry, in one new field:

`signers: {"measurements": [<allowed launch measurements>], "host_data": [<allowed signer pod policy hashes>], "deployment_sha256": …, "models": [...]}`

- The field is written only when the operator's request opts in (`--inference-receipts`), because 0.15 verifiers refuse unknown fields in `inference` entries (schema `additionalProperties: false`). Minimum verifier: named at release (F-008).
- The issuer sets it only after its own finding `signer_key_from_measured_code: true` per signing workload: points 1 to 3 of [Signer key](#signer-key-and-signer-evidence) hold, checked from a reproducible build or published source (F-003, F-018).

## Verify

`stet agent verify --receipts` reports `answer_proven: "enclave"` for an `infer` receipt only when all of these hold. Else `self`, with the reason.

1. The `infer` receipt itself is valid in the log (signature, chain).
2. The certificate is the agent's own, was valid at the receipt's `ts`, was not revoked before it, and has `signers` (F-014).
3. The signer evidence verifies to a pinned AMD root; its measurement and `HOST_DATA` are in `signers`; its report data matches the formula; `signer_key_sha256` in the receipt is the hash of its key.
4. The receipt signature verifies with that key.
5. `deployment_sha256` and `model_sha256` equal the entry; `model_sha256` equals the model the agent's build pins.
6. `request_binding` equals the value recomputed from the log key and `call_nonce`.
7. `input_sha256` and `output_sha256` equal the `infer` receipt's values.
8. `started_at` minus 300 s ≤ `time` ≤ `ts` plus 300 s.
9. No other `infer` receipt in the log names the same (`signer_key_sha256`, `request_id`) or the same `call_nonce` (`inference_receipt_reused`, F-002).

Revocation: an issuer that learns of a leaked signer key or a bad deployment revokes the certificate with reason `inference_signer_compromise` and `revoked_at`. Receipts after `revoked_at` stay `self`.

## Errors

`bad_inference_receipt`, `bad_signer_evidence`, `signer_not_listed`, `receipt_sig`, `receipt_deployment_mismatch`, `receipt_model_mismatch`, `receipt_input_mismatch`, `receipt_output_mismatch`, `receipt_binding_mismatch`, `receipt_time`, `inference_receipt_reused`, `call_nonce_reused`, `unknown_proof_level`.

## Privatemode (proposal for Edgeless Systems)

A proposal, not something Privatemode does today. On 10.12.2026 Edgeless confirmed that a Privatemode client gets an attested session, not a proof per output, and that an attestation with input and output hashes is possible.

1. **Where to sign.** In the pod inside the Contrast deployment that removes Privatemode's request encryption and forwards to the inference server. Not in `privatemode-proxy`: it runs on the client's machine.
2. **Key.** Made in that pod at start, as in [Signer key](#signer-key-and-signer-evidence). Not a Contrast workload secret: those come from the coordinator's seed, which the seed-share owners can recover outside any TEE.
3. **Evidence.** The pod's own SEV-SNP report with the `stet-inference-signer` report data. Its `HOST_DATA` is the pod's own policy hash, which Edgeless publishes with each release.
4. **Hashes.** Over the decrypted request and the plain answer, as in [Hashes](#hashes). `privatemode-proxy` hashes the request before it encrypts it, and passes `Stet-Request-Binding` through.
5. **Delivery.** A trailer or a last stream event, passed through by `privatemode-proxy`.
6. **Model.** `model_sha256` = the dm-verity root hash of the model disk, the value the policies pin today.

## What this does not prove

- That the model made the answer. Only that the attested signing workload sent these bytes and labelled them with this model hash. A cache, a router error or a fallback inside the deployment can be what it sent. The signer code review must check this.
- That the answer is correct or safe.
- Who runs the hardware ([INFERENCE.md, Provider identity](INFERENCE.md#provider-identity)).
- When exactly the answer was made: `time` comes from the host.
- That the agent made no other calls. Calls without a valid receipt stay `self`.
- What a third party must still trust: the AMD root, the issuer's review of the signing workload (`signer_key_from_measured_code`), and the provider's own GPU and worker attestation inside the deployment.
- Short answers (yes/no, templates) can be guessed from their hash. Keep receipts and logs as private as the answers.

## Limits of v1

- One pinned model per agent build, so `enclave` only for calls to that model (F-021).
- `tls-transcript` is not defined.
- Mandate rules for model calls (allowed providers) are not in v1.

## Review log

Draft 1 review (independent agent, 10.12.2026): 9 high, 9 medium, 4 low. Draft 2 changes:

| Finding | Change |
|---|---|
| F-001 receipt not bound to an agent | `request_binding` required, recomputed from agent key + `call_nonce` |
| F-002 receipt counted many times | reuse checks (`inference_receipt_reused`, `call_nonce_reused`) |
| F-003 key recoverable from Contrast seed | key made in the pod, never from a recoverable secret |
| F-004 key hash outside signed bytes | key hash in the signer's own report data |
| F-005 `host_data` named the coordinator | signer pod's own report, its own policy hash |
| F-006 long-lived key across deployments | new key per start, bound to one deployment in its report |
| F-007 replicas and restarts | per-replica signer evidence, no agent nonce in it, no renew |
| F-008 cert field breaks 0.15 verifiers | `signers` only on opt-in, minimum verifier named at release |
| F-009 time not tied to call | window against `started_at`/`ts`, host-clock note, revocation reason |
| F-010 input hash mismatch | one hash rule; new kind `infer` instead of `args_sha256` |
| F-011 stream byte boundaries | hash of normalised event pairs, cancel = no receipt |
| F-012 GET leaks receipts | same API credential, `request_id` charset |
| F-013 claims too strong | "does not prove" rewritten, trust points listed |
| F-014 wrong certificate | agent's own cert, valid at `ts` |
| F-015 name clash | `signer_key_sha256` |
| F-016 key not named | `signer_key_sha256` in receipt, unknown level refused |
| F-017 mandate clash | own kind `infer`, not checked against `actions` |
| F-018 key rules | `signer_key_from_measured_code` finding |
| F-019 string vs object | always a parsed object |
| F-020 PEM parsing | canonical base64 DER |
| F-021 one model | stated as a limit |
| F-022 header timing | trailers allowed, 4 KiB on canonical JSON |

A second review round runs on draft 2 before the spec goes to Edgeless.
