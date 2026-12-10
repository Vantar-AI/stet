# Plan: proof that an answer came from a model (inference receipts)

Status: PLAN, no code. Rope 1 (signing code). Written 10.12.2026.

## The problem

Stet 0.15 attested inference proves: "this agent's model runs in an attested deployment listed for provider X". It does not prove that a given answer came from that deployment. The agent could call another endpoint afterwards (INFERENCE.md and the `/stet/notes` article already say so).

Felix (Edgeless Systems / Privatemode) confirmed on 10.12.: a Privatemode user gets an attested TLS session, not a certificate per output. His idea: Privatemode issues, on request, an attestation with the hash of the input and the output. He takes it to his team.

## The rule

An answer is only proven by a signature from the place that made it. A signature from the agent, the proxy or Stet is only a claim.

## Three proof levels

Every answer in a Stet receipt gets exactly one level. A certificate never shows a lower level as a higher one.

| `proof` | Example providers | What it proves | Who signs |
|---|---|---|---|
| `enclave` | Privatemode, Lucid, other TEE clouds, our own image | Model M in an attested enclave made this output for this input | A key inside the enclave; its public key is in a hardware report (SEV-SNP today) |
| `tls-transcript` | OpenAI, Anthropic, Google, Groq | The server of api.example.com sent this output. Not which model ran. | A TLS transcript proof (TLSNotary-style), no help from the provider needed |
| `self` | any | The agent operator says this came from X | The agent's own Stet receipt (works today) |

The format is independent of any provider. A provider is only a signer that fits one level.

## How `enclave` works

1. The enclave creates a signing key at start. It puts the sha256 of the public key into the report data, together with its deployment hash and model hashes (report data rule of INFERENCE.md still holds: the measured code computes it, the caller chooses nothing but the nonce).
2. For each request the enclave signs a receipt: `{type: "stet-inference-receipt", v: 1, input_sha256, output_sha256, model_sha256, deployment_sha256, time, request_id}`. The enclave computes both hashes itself.
3. Stet verifies: report valid to a pinned root -> receipt key is the one in the report -> signature valid -> model is the one the agent's build pins.
4. The link to the agent: the agent's own act receipt has `result_sha256` (RECEIPTS.md). It must equal `output_sha256` in the enclave receipt. Then the answer the agent used is the answer the enclave made.

One hardware report per deployment start, not per answer. So it is cheap for the provider.

## Order (Malte 10.12.: start; build without outside dependency, and Privatemode integration wanted)

1. Spec `INFERENCE-RECEIPT.md` (draft in this PR), with a Privatemode section as a proposal for Edgeless.
2. `enclave` verifier with test keys (`generic/2` + later `contrast/2`).
3. TLS transcript spike (running 10.12., note in `~/Business/VantarGroup/Projects/Stet/Research/2026-12-10_TLS-Transcript/`). Also checks a Privatemode integration without their help.
4. Own signer image only if Privatemode says no and the TLS route fails.

Two Privatemode tracks run side by side: (a) Edgeless builds receipt signing into their mesh (spec section "Privatemode"), (b) we prove Privatemode answers ourselves through the TLS route, if the spike says go.

## TLS spike result (10.12.)

Verdict: go with conditions. Note: `~/Business/VantarGroup/Projects/Stet/Research/2026-12-10_TLS-Transcript/note.md`.
- OpenAI, Anthropic, Google sign no API replies (confirmed in docs).
- TLSNotary v0.1.0-beta.1: TLS 1.2 only (all 4 hosts still accept 1.2, can end any day); MPC mode 3 to 13 s per small call; streamed 2,000-token answer not benchmarked anywhere.
- Notary must run in our own attested enclave in MPC mode; proxy mode lets the operator forge.
- Privatemode: reply encryption is symmetric (AES-256-GCM from HPKE), so client decryption alone proves nothing; TLS proof + key reveal is close to `enclave` strength. Open question for Felix: does any non-enclave server part copy client bytes into the response?
- Simpler path found: an "attested relay". Our own open-source enclave makes the API call itself and signs request and response hashes. Works with TLS 1.3, streaming, any size, no ZK code. Cost: the relay sees prompt and API key. Same receipt format as `enclave`, with `proof: relay` (server of domain X sent these bytes, checked by an attested relay).

Decision for Malte: test the attested relay first (CPU confidential VM, no GPU), or the TLSNotary test (Rust tooling + 1 test API key, about 1 day)?

## To do

### PR 1: spec only (no code)
- [x] `INFERENCE-RECEIPT.md` draft (10.12.): the 3 levels, the receipt object, canonical JSON (RECEIPTS.md rules), hash rules for input and output (exact bytes: request body as sent, full answer text after streaming ends), key binding in report data, error codes.
- [x] Draft decision: input = exact request body bytes after transport decryption; streamed output = exact event-stream bytes without the receipt event. Malte/Felix to confirm.
- [ ] Opt-in only (rule from 08.12.: new certificate or receipt fields are opt-in; name the minimum verifier version).
- [ ] Short section "What this does not prove" (provider identity, GPU checks through the coordinator, `tls-transcript` does not prove the model).
- [x] Review round 1 (10.12.): 22 findings, all answered in draft 2.
- [x] Review round 2 (10.12.): 4 high, 8 medium, 5 low, answered in draft 3. The 4 high fixes depend on Privatemode internals (marked [provider]).
- [ ] Ask Felix the questions below, then review round 3, then send the spec.

### Questions for Felix (call)
1. Is there a pod in the mesh that sees the decrypted request and the plain answer, and could hold a signing key made at start (not a workload secret)?
2. Can that pod read the deployment (manifest hash) from the coordinator over the mesh, and the model disk hash from the worker's mesh identity?
3. Can the pod policy deny exec, attach, debug containers and other report-device access in that pod?
4. Is request encryption whole-body, byte for byte? Can a 32-byte binding travel inside the encrypted request?
5. Does any server part outside the enclave copy client bytes into the response? (matters for the TLS route too)
6. Contrast version: is HOST_DATA the initdata hash, and what does initdata hold besides the policy?
7. Can a pod get a fresh SEV-SNP report every 48 hours (re-attest with a beacon)?
8. Are Privatemode workers SEV-SNP only, or also TDX?

### PR 2: `enclave` verifier with test keys
- [ ] `src/inference-receipt.ts`: verify an enclave receipt against an attestation document (reuse `generic/1` + `contrast/1` checks).
- [ ] Match `output_sha256` to the agent's act receipt `result_sha256`; new verify output `answer_proven: enclave | tls-transcript | self`.
- [ ] Test vectors: fake SEV-SNP chain like the existing tests, good and bad cases (wrong key, wrong model, key not in report, swapped output, replayed receipt).
- [ ] 2 independent review rounds before merge (each round on signing code found real bugs so far).
- [ ] No release until a real signer exists (Privatemode or our own image).

### Research spike: `tls-transcript` (1 to 2 days, no product code)
- [ ] First check: do OpenAI, Anthropic or Google sign API replies today? (I believe not; confirm on their docs.)
- [ ] TLSNotary (and similar: Opacity, Reclaim) against api.openai.com: does it work with streaming, how slow is it for a 2,000-token answer, who runs the notary (us, several notaries, a notary in a TEE)?
- [ ] Check Privatemode's own request encryption: if only the enclave and the client hold the reply key, a transcript proof against Privatemode gives `enclave` strength without their help.
- [ ] Result: a 1-page note in `~/Business/VantarGroup/Projects/Stet/Research/` with go / no-go.

### Later, only if Privatemode says no or is slow: our own signer image
- [ ] Open-source reproducible image: open model + receipt signer, on a confidential GPU VM.
- [ ] Before any spend: real VM prices, what it returns and when (Rule 4).

## Decisions for Malte
1. Approve the 3-level model and the order (spec -> enclave verifier -> TLS spike -> own image only if needed)?
2. Send the spec to Felix before the call, or talk first?
3. Run the TLS spike now, or after Privatemode answers?

## Out of scope
- Prices or tiers for this level (prices are on request, never in plan files).
- NVIDIA composite (plan-nvidia-cc.md), TDX.
