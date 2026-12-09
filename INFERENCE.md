# Stet attested inference v1

Stet Standard. (c) Vantar Group LLC. You may implement this format. "Stet" and "Stet Certified" are trademarks of Vantar Group LLC. See [TRADEMARKS.md](TRADEMARKS.md).

Many agents do not run their model themselves. They call an inference provider. Some providers run the model inside confidential computing hardware and give out a signed hardware report for it. Attested inference lets a Stet certificate say, checked by the issuer: "this agent's model runs at provider X, in this attested deployment, and it is the model the agent's build pins".

Stet is neutral here. It trusts only the hardware vendors' roots that it pins in code (AMD today). It does not trust a provider's word, and no provider gets other terms than another. Any provider can produce the provider-neutral document below and needs no code in Stet. A provider with its own document format gets a thin adapter that only parses that format; the checks stay the same for everyone.

Status: draft v1 (stet 0.15, unreleased). Schemas: [`schema/inference-policy.v1.schema.json`](schema/inference-policy.v1.schema.json), the `inference` part in [`schema/agent-cert.v1.schema.json`](schema/agent-cert.v1.schema.json). Certificate rules and limits: [AGENT-CERT.md, Attested inference](AGENT-CERT.md#attested-inference-since-015). Code: `src/inference.ts`. Tests: `test/inference.test.ts`.

## Flow

```bash
stet issuer attest-nonce --key - --state <dir> --agent agent:acme.com/bot --out nonce.json      # issuer (optional, for freshness)
stet agent attest-inference --binding --provider org:inference.example --nonce nonce.json        # operator: the 32-byte binding
#   the operator asks the provider for an attestation document, with the binding as the provider's nonce
stet agent attest-inference --provider org:inference.example --adapter generic/1 --evidence doc.json --nonce nonce.json
stet issuer issue request.json … --inference-policy inference-policy.json                       # issuer verifies, sets `inference`
stet agent verify agent:acme.com/bot                                                              # anyone
```

Stet makes no network call for this. The operator fetches the provider's document with the provider's own tools.

## Binding

`binding = sha256(canonical JSON {"build_sha256": agent.build.sha256, "nonce": <issuer nonce, hex>, "provider": "org:<domain>", "receipt_key_sha256": sha256 of agent.receipt_key SPKI DER, "type": "stet-inference-binding", "v": 1})`, 32 bytes. `nonce` is there only when the operator uses `--nonce`. Canonical JSON is the one of [RECEIPTS.md](RECEIPTS.md#signature).

The operator gives these 32 bytes to the provider as the attestation nonce. The hardware report must then carry them, directly or through a hash the provider's format defines. So the report proves: it was made for this agent's receipt key, this build and this provider, and (with a nonce) after the nonce's time.

## Provider-neutral document (`generic/1`)

A provider that can put 64 bytes of its choice into the report data emits this JSON document:

```json
{
  "v": 1,
  "type": "stet-inference-evidence",
  "platform": "sev-snp",
  "report": "<base64 of the raw platform report (sev-snp: the 1184-byte attestation report)>",
  "certs": ["<PEM VCEK>", "<PEM ASK>", "<PEM ARK>"],
  "deployment_sha256": "<64 hex: the measurement of the deployment that serves the model>",
  "models": ["<64 hex: a model hash the deployment proves>", "…"]
}
```

| Field | Rule |
|---|---|
| `v`, `type` | `1`, `stet-inference-evidence`. Unknown fields are refused. |
| `platform` | `sev-snp`, `tdx`, `nvidia-cc` or `tpm`. Stet 0.15 verifies `sev-snp` only; the others are refused (`unsupported_platform`). |
| `report` | Canonical base64 of the raw report. |
| `certs` | PEM certificates, leaf first. `sev-snp`: VCEK, ASK, ARK (AMD KDS). |
| `deployment_sha256` | 64 lowercase hex. What it measures is the provider's choice (for example a manifest hash or the hash of the deployment's policy), but it must change when the code that serves the model changes, and the provider publishes the values (see [Registry](#how-a-provider-gets-on-the-registry-allowlist)). |
| `models` | 1 to 64 distinct model hashes, 64 lowercase hex each (for example the dm-verity root hash of the model disk, or the sha256 of the weights). The deployment must only serve these. |

The report data is:

`report_data = sha256(canonical JSON {"deployment_sha256": …, "models": [<models, sorted>], "nonce": <binding, 64 hex>, "type": "stet-inference-report-data", "v": 1}) || 32 zero bytes` (64 bytes; `sev-snp`: `REPORT_DATA` at offset 0x50).

So the hardware vendor's signature covers the binding, the deployment and the model list. Nothing in the document is trusted without that signature: the certificates are checked up to a pinned root.

## Adapters

An adapter turns a provider's own document into the same five things: the platform, the raw report, the certificates, the deployment hash with its model list, and a function that gives the 64-byte report data the report must carry for a given 32-byte binding. It is pure code: no network, no clock, no keys. It never decides trust; the core checks everything after it. Adapters ship with a Stet release (the table is frozen at run time). An adapter id is `<name>/<major>`; a format change gets a new major.

| Adapter | Document |
|---|---|
| `generic/1` | `stet-inference-evidence` v1 above |

A provider-specific adapter is added only for a provider whose format cannot carry the generic report data, and under the same rules: the format must be documented in public so anyone can check the adapter.

## Issuer checks

`stet issuer issue|renew … --inference-policy policy.json`. Without the flag the entries in the request are ignored. With it, issuance fails unless every entry passes:

```json
{ "v": 1, "type": "stet-inference-policy",
  "providers": {
    "org:inference.example": {
      "adapter": "generic/1",
      "deployments": ["<64 hex>"],
      "platforms": { "sev-snp": { "measurements": ["<96 hex>"], "min_tcb": { "bl": 3, "tee": 0, "snp": 8, "ucode": 115 }, "requires_nonce": true, "max_age_days": 2 } } } } }
```

The policy is strict: no unknown fields, lowercase hex of the exact length, at least one provider, one deployment and one platform per provider. A platform entry is a `stet-attest-policy` `sev-snp` entry ([AGENT-CERT.md, Issuer checks](AGENT-CERT.md#issuer-checks-sev-snp)): `measurements` are the provider's launch measurements, `ark_sha256` can only narrow the pinned AMD roots, another root needs `--trust-extra-root`. A policy that names a root that is neither pinned nor the extra root is not valid as a whole.

For each entry in `inference_attestations` (at most 4, one per provider, no report and no nonce twice in a request or shared with the hardware attestation):

1. The provider is in the policy (`provider_not_in_policy`), the adapter exists in this Stet version and is the one the policy names (`unknown_adapter`).
2. The adapter parses the document (`bad_evidence`). `evidence_sha256` is the normal-form hash of the report inside it.
3. The platform is verified by this Stet version (`unsupported_platform`) and the policy has an entry for it (`no_policy`). With `requires_nonce`, the entry carries a nonce (`nonce_missing`).
4. The report passes every SEV-SNP check of the hardware attestation (chain to a pinned root, signature, chip, TCB, guest policy, VMPL, measurement): `bad_chain`, `untrusted_root`, `cert_expired`, `bad_signature`, `chip_mismatch`, `tcb_mismatch`, `tcb_too_old`, `debug_allowed`, `migration_agent_allowed`, `vmpl_mismatch`, `measurement_not_allowed`, `unsupported_product`.
5. The report data is the adapter's report data for the inference binding of this request (`inference_binding_mismatch`).
6. The deployment is in the policy's `deployments` for this provider (`deployment_not_allowed`).
7. The request carries the build manifest of `agent.build` (`build_manifest`, hashes match), and its `model.revision` is a sha256 digest (`model_not_in_build`). That digest is in the deployment's model list (`model_not_in_deployment`).
8. The report and the nonce were not used before in the issuer state, in a hardware or an inference part, unless `allow_evidence_reuse` (`evidence_reused`, `nonce_reused`); the nonce is this issuer's, not newer than the issue time, at most `max_age_days` old, and for this agent and receipt key (`nonce_invalid`, `nonce_expired`, `nonce_wrong_subject`).

More than 4 entries: `too_many_inference`.

**Model rule.** `model_sha256` in the certificate is `agent.build.model.revision` without its `sha256:` prefix. A revision of the form `sha256:<64 hex>` or `<64 hex>` binds; a short commit or a date does not, so such a build cannot get attested inference. The operator pins the provider's model hash (the one the provider lists in `models`) as the build's `model.revision`.

## How a provider gets on the registry allowlist

The Stet registry will serve a signed default list of providers and deployments. Issuers may narrow it; they never widen it without a flag. One public rule for every provider, with no special terms:

1. The provider's evidence verifies with an adapter in a Stet release (`generic/1` needs no adapter).
2. The provider publishes, at a stable public URL on its own domain, each deployment hash and launch measurement it serves, and the model hashes each deployment proves.
3. Each published value can be checked by a third party: either a reproducible build (public source and build instructions that give the same measurement), or a signed statement by the hardware or cloud vendor that names the measurement.
4. The provider publishes when it rolls out a new deployment and keeps old values listed while they serve traffic.

A provider that stops meeting the rule is removed from the default list. (The signed list is not served yet in 0.15: until then the issuer writes its own `--inference-policy`.)

## Limits

- True on `verified_on`. A provider ships new deployments; a new deployment needs a new attestation at renew.
- It proves the provider's deployment at issue time, not that every later request went there. The agent could call another endpoint afterwards.
- Stet trusts the provider's own worker and GPU attestation through the attested deployment: the report covers the deployment that checks its workers, not each GPU. Stet does not see GPU evidence in 0.15.
- It proves the attested code, not the provider's honesty about anything outside it.
