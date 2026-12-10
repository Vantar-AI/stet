# Stet inference receipts v1 (draft)

Stet Standard. (c) Vantar Group LLC. You may implement this format. "Stet" and "Stet Certified" are trademarks of Vantar Group LLC. See [TRADEMARKS.md](TRADEMARKS.md).

Status: DRAFT, spec only. No Stet release verifies it yet. Plan: [plan-inference-receipt.md](plan-inference-receipt.md).

[Attested inference](INFERENCE.md) proves where an agent's model runs. It does not prove that a given answer came from there. An inference receipt closes that gap. It is a small signed object for one model call: the hash of the input, the hash of the output and the model. A Stet verifier links it to the agent's own receipt for the same call.

## The rule

An answer is proven only by a signature from the place that made it. A signature from the agent, from a proxy on the agent's side or from Stet is a claim, not a proof.

## Proof levels

Each model call in a Stet receipt chain has exactly one level. A verifier never shows a lower level as a higher one.

| `proof` | What it proves | Who signs | Status |
|---|---|---|---|
| `enclave` | This output was made for this input by a model in an attested deployment, with this model hash | A receipt key inside the deployment, bound into a hardware report | This document |
| `tls-transcript` | The server of a named domain sent these output bytes for these input bytes. It does not prove which model ran. | A TLS transcript proof (notary based) | Research, see the plan. Not defined here yet. |
| `self` | The agent operator says this call went to a provider | The agent's receipt key (an `act` receipt, [RECEIPTS.md](RECEIPTS.md#actions-kind-act-since-012)) | Works today |

The format does not depend on a provider. A provider, or a deployment that anyone runs from a published image, is a signer for one level.

## Receipt key

The measured code of the deployment makes a key pair at start, inside the deployment. The private key never leaves it. Allowed keys: Ed25519 or ECDSA P-256, as in [RECEIPTS.md, Signature](RECEIPTS.md#signature). The SPKI public key decides the algorithm.

The key is bound into the hardware report with the report data. This is the `generic/1` formula of [INFERENCE.md](INFERENCE.md#provider-neutral-document-generic1) with one more field, as a new adapter `generic/2`:

`report_data = sha256(canonical JSON {"deployment_sha256": …, "models": [<sorted>], "nonce": <binding, 64 hex>, "receipt_key_sha256": <sha256 of the receipt key SPKI DER, 64 hex>, "type": "stet-inference-report-data", "v": 2}) || 32 zero bytes`

The `generic/2` document is the `generic/1` document with `"v": 2` and one more field `receipt_key` (SPKI PEM). The [report data rule](INFERENCE.md#report-data-rule-normative) still holds, with one addition: the measured code reads `receipt_key_sha256` from its own key, never from the caller.

So the existing flow does not change. The operator asks for an attestation document with the 32-byte binding as nonce. The issuer checks it as today. The certificate's `inference` entry then also carries `receipt_key_sha256`. One hardware report per certificate, not one per answer.

A deployment may make a new key at each start. Then each start needs a new attestation, and receipts signed by a key that no certificate names do not verify (`receipt_key_unknown`). A provider that runs many replicas either shares one key across replicas inside the attested mesh (for example through the Contrast coordinator's secrets), or gets one `inference` entry per key. The draft allows at most 16 receipt keys per entry.

## The receipt

```json
{
  "type": "stet-inference-receipt",
  "v": 1,
  "deployment_sha256": "<64 hex>",
  "model_sha256": "<64 hex: the model that answered>",
  "input_sha256": "<64 hex>",
  "output_sha256": "<64 hex>",
  "request_binding": "<64 hex, optional>",
  "request_id": "<provider id, 1 to 128 chars>",
  "time": "<RFC 3339 UTC, when the output ended>",
  "sig": "<base64>"
}
```

| Field | Rule |
|---|---|
| `deployment_sha256` | The deployment of the attested report. Must equal the certificate entry. |
| `model_sha256` | The model hash that served this request. Must be in the deployment's model list and equal the model the agent's build pins. |
| `input_sha256` | sha256 of the request body bytes exactly as the measured code received them, after any transport decryption. |
| `output_sha256` | Not streamed: sha256 of the response body bytes exactly as sent. Streamed: sha256 of the event stream bytes exactly as sent, from the first byte to the last, without the receipt itself. |
| `request_binding` | Optional, chosen by the caller in a request header (`Stet-Request-Binding: <64 hex>`). The measured code copies it, nothing else. It ties the receipt to one call of one agent. It is caller data in the signed receipt, never in the report data. |
| `request_id` | The provider's own id for the call, for support and logs. |
| `time` | Set by the measured code. A verifier rejects a receipt whose time is before the certificate's `verified_on` or after its expiry. |
| `sig` | Over the canonical JSON of the object without `sig`, as in [RECEIPTS.md, Signature](RECEIPTS.md#signature). |

Unknown fields are refused. The measured code computes both hashes itself from the bytes it handled. It takes no hash from the caller.

### Delivery

The provider chooses one, and says which in its documentation:

1. Not streamed: response header `Stet-Inference-Receipt: <base64 of the canonical receipt JSON with sig>`.
2. Streamed: a last event `event: stet-receipt` with the receipt JSON as data. The output hash covers the stream up to, but not including, this event.
3. Any mode: `GET <base>/stet/receipts/<request_id>` returns the receipt JSON for at least 24 hours.

## Link to the agent

The agent records the call as an `act` receipt ([RECEIPTS.md](RECEIPTS.md#actions-kind-act-since-012)) with `args_sha256` = the hash of the request body bytes it sent, and `result_sha256` = the hash of the response bytes it received (for a stream: the same bytes the provider hashed). The `act` receipt gets two new optional fields: `inference_receipt` (the provider's receipt as it came) and `request_binding` (the 32 random bytes, hex, the agent sent in `Stet-Request-Binding`).

`stet agent verify --receipts` then reports per call:

- `answer_proven: "enclave"` when all of these hold: the receipt signature verifies with a receipt key named in a valid certificate's `inference` entry; `deployment_sha256` and `model_sha256` match that entry; `output_sha256` equals `result_sha256`; `input_sha256` equals `args_sha256`; `request_binding`, if present, equals the `request_binding` field of the `act` receipt (32 random bytes the agent chose for this call and sent in the header); the time is inside the certificate's validity.
- `answer_proven: "self"` for an `act` receipt without an inference receipt, or with one that does not verify (the reason is shown).

`input_sha256` equals `args_sha256` only if no layer between the agent and the measured code changes the body. When the provider's own client changes it (for example a proxy that encrypts the body), the agent hashes the body before that layer, and the provider's documentation must say that the measured code hashes the body after it removes that layer.

New fields are opt-in, and verifiers before the release that adds them ignore `inference_receipt`. Minimum verifier: named at release.

## Errors

`bad_inference_receipt` (format, unknown field, size over 4 KiB), `receipt_key_unknown`, `receipt_sig`, `receipt_deployment_mismatch`, `receipt_model_mismatch`, `receipt_output_mismatch`, `receipt_input_mismatch`, `receipt_binding_mismatch`, `receipt_time`.

## Privatemode (proposal for Edgeless Systems)

This section is a proposal, not something Privatemode does today. On 10.12.2026 Edgeless confirmed that a Privatemode client gets an attested session, not a proof per output, and that an attestation with input and output hashes is possible.

How it could fit Privatemode's design (Contrast coordinator, `privatemode-proxy` on the client side):

1. **Where to sign.** In the workload inside the attested mesh that sees the decrypted request and the plain response: the component that removes Privatemode's request encryption and forwards to the inference server. Not in `privatemode-proxy`, because it runs on the client's machine.
2. **Key.** One receipt key per deployment, handed to the workload as a mesh secret by the coordinator, so all replicas share it. Its SPKI hash goes into the attestation document, for example as one more field next to the manifest. A `contrast/2` adapter in Stet then reads it from there, and the coordinator policy hash (`host_data`) still names the workload that signs.
3. **Hashes.** `input_sha256` over the decrypted request body, `output_sha256` over the plain response bytes. `privatemode-proxy` already decrypts the response, so it can hand the plain bytes and the receipt to the client unchanged, and the agent hashes the same bytes.
4. **Delivery.** Header or last stream event as above. `privatemode-proxy` passes it through.
5. **Model.** `model_sha256` = the dm-verity root hash of the model disk that served the call, the same value the coordinator policy pins today.

What Stet adds for Privatemode customers: an answer that a third party (an auditor, a customer, a court) can check without trusting Privatemode's word or the agent operator's word, only the AMD root.

## What this does not prove

- That the model's answer is correct or safe.
- Who runs the hardware ([INFERENCE.md, Provider identity](INFERENCE.md#provider-identity)).
- That the agent used this answer as it was. Only that the bytes it recorded are the bytes the deployment sent.
- That the agent made no other calls. Calls without an inference receipt stay `self`.
- For `tls-transcript` (later): which model ran.
