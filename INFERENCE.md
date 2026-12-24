# Stet attested inference v1

Stet Standard. (c) Vantar Group LLC. You may implement this format. "Stet" and "Stet Certified" are trademarks of Vantar Group LLC. See [TRADEMARKS.md](TRADEMARKS.md).

Many agents do not run their model themselves. They call an inference provider. Some providers run the model inside confidential computing hardware and give out a signed hardware report for it. Attested inference lets a Stet certificate say, checked by the issuer: "this agent's model runs in a hardware-attested deployment that the issuer lists for provider X, and it is the model the agent's build pins". It does not prove that the hardware belongs to provider X (see [Provider identity](#provider-identity)).

Stet is neutral here. It trusts only the hardware vendors' roots that it pins in code (AMD today). It does not trust a provider's word, and no provider gets other terms than another. Any provider can produce the provider-neutral document below and needs no code in Stet. A provider with its own document format gets a thin adapter that only parses that format; the checks stay the same for everyone.

Status: draft v1 (stet 0.15, unreleased). Schemas: [`schema/inference-policy.v1.schema.json`](schema/inference-policy.v1.schema.json), the `inference` part in [`schema/agent-cert.v1.schema.json`](schema/agent-cert.v1.schema.json). Certificate rules and limits: [AGENT-CERT.md, Attested inference](AGENT-CERT.md#attested-inference-since-015). Code: `src/inference.ts`, adapters `src/inference-contrast.ts`, operator fetch `src/inference-fetch.ts`. Tests: `test/inference.test.ts`, `test/inference-contrast.test.ts`, opt-in live check `test/inference-live.test.ts` (`STET_LIVE_INFERENCE=1`).

## Flow

```bash
stet issuer attest-nonce --key - --state <dir> --agent agent:acme.com/bot --out nonce.json      # issuer (optional, for freshness)
stet agent attest-inference --binding --provider org:inference.example --nonce nonce.json        # operator: the 32-byte binding
#   the operator asks the provider for an attestation document, with the binding as the provider's nonce
stet agent attest-inference --provider org:inference.example --adapter generic/1 --evidence doc.json --nonce nonce.json
stet issuer issue request.json … --inference-policy inference-policy.json                       # issuer verifies, sets `inference`
stet agent verify agent:acme.com/bot                                                              # anyone
```

The issuer makes no network call for this: it checks the document in the request. The operator gets the document with the provider's own tools, or lets Stet fetch it (see [Fetch](#fetch-operator-side)).

## Binding

`binding = sha256(canonical JSON {"build_sha256": agent.build.sha256, "nonce": <issuer nonce, hex>, "provider": "org:<domain>", "receipt_key_sha256": sha256 of agent.receipt_key SPKI DER, "type": "stet-inference-binding", "v": 1})`, 32 bytes. `nonce` is there only when the operator uses `--nonce`. Canonical JSON is the one of [RECEIPTS.md](RECEIPTS.md#signature).

The operator gives these 32 bytes to the provider as the attestation nonce. The hardware report must then carry them, directly or through a hash the provider's format defines. So the report proves: it was made for this agent's receipt key, this build and this provider, and (with a nonce) after the nonce's time.

## Provider-neutral document (`generic/1`)

A provider whose measured code fills the report data as the [report data rule](#report-data-rule-normative) says emits this JSON document:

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

The hardware vendor's signature covers these 64 bytes. The certificates are checked up to a pinned root. The signature proves that the measured code wrote this report data. It does not prove that `deployment_sha256` and `models` are true: they are only as true as the measured code that computes the report data. The next rule is what makes them true.

## Report data rule (normative)

A deployment can be listed (in an issuer's policy or on the registry) only when its measured code meets this rule:

1. The measured code computes the report data itself, from its own deployment state and its own model state (the deployment hash and the model hashes it serves), with the formula of its adapter (`generic/1`: above).
2. The only caller input to the report data is the 32-byte binding (the nonce). The measured code takes no other bytes from the caller for the report data, and it has no path that puts caller bytes into the report data in another way (for example a "raw report data" or "user data" call).
3. A third party can check points 1 and 2: from a reproducible build of the attesting component, or from its published source with the measurement it gives.

If the measured code lets a caller choose the 64 bytes, anyone who can run that image can compute the report data for any listed deployment and model, and the report proves nothing about them. The issuer records its finding per deployment with `report_data_from_measured_code: true` in its policy. A deployment without it is refused.

**The measured code is the measurement and the workload identity together.** On a plain confidential VM the launch measurement covers the whole guest, so it names the code. On confidential-container stacks (Kata Containers, Confidential Containers, Contrast) it does not: the launch measurement covers only the pod VM image (firmware, kernel, initrd), the same for every pod on that runtime. Which container runs, and so which code computes the report data, is fixed by the pod's policy, whose hash the host puts into `HOST_DATA` (sev-snp bytes 0xC0..0xDF, signed with the report). There, points 1 to 3 hold only for the pair (measurement, `HOST_DATA`), and the deployment must name `host_data` in the issuer's policy. Without it, anyone can run the public runtime image on their own hardware with a pod of their choosing that computes the listed formula, and the report verifies.

## Adapters

An adapter turns a provider's own document into the same five things: the platform, the raw report, the certificates, the deployment hash with its model list, and a function that gives the 64-byte report data the report must carry for a given 32-byte binding. It is pure code: no network, no clock, no keys. It never decides trust; the core checks everything after it. Adapters ship with a Stet release (the table is frozen at run time). An adapter id is `<name>/<major>`; a format change gets a new major.

| Adapter | Document |
|---|---|
| `generic/1` | `stet-inference-evidence` v1 above |
| `contrast/1` | The attestation document of a Contrast coordinator ([below](#adapter-contrast1)) |

A provider-specific adapter is added only for a provider whose format cannot carry the generic report data, and under the same rules: the format must be documented in public so anyone can check the adapter. An adapter is named after the format, not after a provider: any deployment that emits the format can use it.

## Adapter `contrast/1`

[Contrast](https://github.com/edgelesssys/contrast) runs confidential containers. Its coordinator is a measured SEV-SNP VM. It holds a manifest (the hashes of the allowed workload policies and the reference values of the worker VMs) and attests each worker against it before the worker gets a mesh certificate. `contrast/1` reads the coordinator's attestation document. Stet implements the data format below; it contains no Contrast code. The first user is Privatemode (see [Example](#example-privatemode)); any Contrast-based deployment can use the adapter.

The document is JSON (the decoded `AttestationDoc`), at most 4 MiB:

| Field | Rule |
|---|---|
| `version` | The coordinator version, for example `v1.27.0`. Recorded only. |
| `raw_attestation_doc` | Canonical base64 (at most 64 KiB) of a go-sev-guest `sevsnp.Attestation` protobuf: the SEV-SNP report and the VCEK, ASK and ARK certificates (DER). |
| `attestation_type` | `[1, 3, 9901, 2, 1]` (SEV-SNP). Other types are refused. |
| `manifests` | Exactly one manifest, canonical base64 of its JSON. |
| `policies` | The workload policies, canonical base64 each (1 to 256). |
| `root_ca`, `mesh_ca` | The coordinator's CA certificates, canonical base64 of PEM (at most 16 KiB each). |

No other field, no key twice (at any depth), valid UTF-8.

**Report.** Stet reads the protobuf strictly: varint and length-delimited fields only, known field numbers only, each field once (extras repeated), minimal varints, nothing left over. It rebuilds the raw 1184-byte report as go-sev-guest `ReportToAbiBytes` does (reserved bytes zero; the bytes after r and s in the signature field must be zero) and checks it with the same SEV-SNP code as every other report. If the rebuild differed in one byte from what the chip signed, the AMD signature would fail. A VLEK certificate is refused (VCEK only). `extras` in the certificate chain (for example a CRL the host adds) are read and not used: the checks are the ones of [AGENT-CERT.md, Issuer checks](AGENT-CERT.md#issuer-checks-sev-snp).

**Deployment.** `deployment_sha256 = sha256(manifest bytes)`. The manifest is the deployment: it lists every policy the coordinator accepts and the reference values (launch measurement, TCB, chip IDs) of the worker VMs.

**Report data.** The coordinator computes it itself from its state:

```
transition  = sha256( sha256(manifest) || 32 zero bytes )
report_data = sha256( binding || transition || sha256(root_ca) || sha256(mesh_ca) ) || 32 zero bytes
```

`binding` is the 32-byte inference binding, sent as the coordinator's nonce. The CA certificates are the PEM bytes as sent. The only caller input is the nonce, so a coordinator image meets the [report data rule](#report-data-rule-normative) when its published source computes the report data this way (the issuer still records its finding per deployment).

**One manifest only.** A coordinator that was given a new manifest sends the whole history, and its report data then chains the transitions. `contrast/1` reads only a coordinator with exactly one manifest (previous transition = 32 zero bytes) and refuses a history (`bad_evidence`). A provider that updates its manifest starts a new coordinator, or a later adapter version reads histories.

**Models.** The models come only from the policies, and only from policies the manifest lists:

1. Each policy's sha256 must be a key of `manifest.Policies`, each listed policy must be sent, none twice. Otherwise `bad_evidence`. A manifest key with non-ASCII characters, or another key that differs from `Policies` only in case, is refused (the coordinator reads JSON keys with Unicode case folding).
2. A policy text is a Kata agent policy: `version = '0.1.0'`, `algorithm = 'sha256'`, one `policy.rego` string (TOML basic string; only the escapes that mean the same in JSON are read). Anything else is refused.
3. `policy_data` is defined once in the Rego text, as `policy_data := {…}` at the end, strict JSON. A Rego raw string (backtick) before it is refused: it could hide that line from Rego.
4. A model is a container argument (`policy_data.containers[].OCI.Process.Args[]`) that is exactly 64 lowercase hex, in a container whose image is pinned by digest (`@sha256:<64 hex>`). The list is deduplicated and sorted, 1 to 64 models.

The Rego text must contain only printable ASCII, newline and tab (so this reader and Rego see the same lines). Every line that assigns to `policy_data` or a ref of it counts as a definition, at any indent (Rego ignores indentation): `policy_data := …`, `policy_data.x := …`, `policy_data[…] = …`, `policy_data.x if`, `contains` or `{`. A read in a rule body (`policy_data.x == y`) does not count.

In a Privatemode deployment these arguments are the dm-verity root hashes of the model disks (the disk mounter gets the root hash as its last argument, the worker's kernel refuses a disk that does not match it). The adapter's list is only a candidate list: it is the union over all listed policies, it cannot know what a 64-hex argument means in another deployment, and it reads `policy_data`, not the Rego rules that enforce it (a rule that ignores `Args` makes an argument prove nothing). The issuer's reviewed `models` list is what counts. So for `contrast/1` the issuer policy must list `models` for each deployment (a deployment without `models` makes the policy invalid). The issuer lists only models it checked in the deployment's policies, and checks that the Rego rules enforce `policy_data` (container arguments compared exactly). The model the operator pins must be in both lists.

**Coordinator identity: measurement plus `host_data` (required).** The launch measurement proves only the pod VM image. On Contrast it is the same image for the coordinator and for the workers (in the captured document the report's measurement is also the manifest's worker reference value). `HOST_DATA` is the sha256 of the coordinator's own Kata policy, which pins the coordinator container image by digest. Only the two together identify the coordinator, so for `contrast/1` every deployment in the issuer policy must name `host_data`, and the report's `HOST_DATA` must equal it (`host_data_mismatch`). A policy without it is not valid.

How the issuer gets `host_data`: it is the coordinator policy hash of the Contrast release the deployment runs (the value `contrast verify --coordinator-policy-hash` checks; Contrast publishes it with each release). The issuer can cross-check it in a document: one policy the manifest lists has the role `coordinator`, its sha256 is `HOST_DATA`, and its container image is the release's coordinator image, pinned by digest (captured document: `ba3025e1…0fd6`, image `ghcr.io/edgelesssys/contrast/coordinator:v1.27.0@sha256:790c4f…`). The issuer also checks that this coordinator release computes the report data as above (report data rule) before it sets `report_data_from_measured_code: true`.

**What Stet trusts here.** The AMD report signs three things: the measurement (the pod VM image), `HOST_DATA` (the coordinator policy, so the coordinator container) and the report data (the coordinator's state: manifest and CAs, bound to the binding). Together they prove that this coordinator release holds this manifest. The coordinator attests the GPU worker VMs (SEV-SNP or TDX) against the manifest's reference values, and each worker's Kata agent enforces its policy, which pins the model disk. Stet does not see the worker or GPU evidence: it trusts that step through the attested coordinator, as in [Limits](#limits).

## Fetch (operator side)

```bash
STET_INFERENCE_TOKEN=<api key> stet agent attest-inference --provider org:<domain> --adapter <adapter> \
  --fetch https://<provider>/<attest path> [--header "Name: value"]... [--nonce nonce.json]
```

Stet computes the inference binding and POSTs `{"Nonce": "<base64 of the 32 bytes>"}`. The answer must be exactly `{"AttestationDoc": "<canonical base64 of the document>"}`. Then the entry goes into `request.json` as with `--evidence`. Rules:

- https only, no user name or password in the URL, no redirects, a 60-second timeout. The host must be a public domain name that resolves to public addresses only. Known gap: the name is resolved for this check and again by `fetch` (a DNS-rebinding window), and an `HTTPS_PROXY` in the environment is not checked. Both only touch the operator's own request to a URL the operator chose; the document is verified the same way whatever served it, and the issuer never fetches.
- The token comes only from `STET_INFERENCE_TOKEN` (printable ASCII, no spaces) and is sent as `Authorization: Bearer <token>` (no flag, never printed). Without the variable no `Authorization` header is sent.
- `--header "Name: value"` adds a header (repeatable, at most 16). `Authorization`, `Cookie`, `Host`, `Content-Type`, `Content-Length`, `Accept` and the hop-by-hop headers cannot be set.
- The answer is read up to the adapter's size limit (4/3 of it in base64, plus 4 KiB), then the adapter checks the document as for `--evidence`.

The fetch is operator-side only. The issuer never fetches: it checks the document in the request.

### Example: Privatemode

Privatemode runs its models in a Contrast deployment. On 2026-12-09 its coordinator sent a document with 8 policies and 7 model disks (about 2 MB):

```bash
STET_INFERENCE_TOKEN=<Privatemode API key> stet agent attest-inference --provider org:privatemode.ai --adapter contrast/1 \
  --fetch https://api.privatemode.ai/privatemode/v1/attest --header "Privatemode-Version: v1.66.0" --nonce nonce.json
```

The `Privatemode-Version` header is required by that endpoint (older client versions are refused). The test vector `test/vectors/inference/contrast-privatemode-2026-12-09/` holds a captured document: its report verifies against the pinned AMD Genoa root.

## Issuer checks

`stet issuer issue|renew … --inference-policy policy.json`. Without the flag the entries in the request are ignored. With it, issuance fails unless every entry passes:

```json
{ "v": 1, "type": "stet-inference-policy",
  "providers": {
    "org:inference.example": {
      "adapter": "generic/1",
      "deployments": [
        { "deployment_sha256": "<64 hex>", "measurements": ["<96 hex: launch measurements that serve this deployment>"],
          "models": ["<64 hex, optional>"], "host_data": "<64 hex, optional>", "report_data_from_measured_code": true } ],
      "platforms": { "sev-snp": { "ark_sha256": ["<pinned AMD ARK>"], "min_tcb": { "bl": 3, "tee": 0, "snp": 8, "ucode": 115 }, "max_age_days": 2 } } } } }
```

The policy is strict: no unknown fields, no key twice in one object (at any depth; also in the `generic/1` document), lowercase hex of the exact length, at least one provider, one deployment and one platform per provider, each deployment once.

- A deployment is a tuple: `deployment_sha256`, the launch `measurements` that serve it, optional `models` (the issuer accepts only these models there; required with adapter `contrast/1`), optional `host_data` (the report's `HOST_DATA` must be exactly this; required with adapter `contrast/1`; on any confidential-container stack set it, see the [report data rule](#report-data-rule-normative); `stet issuer issue|renew` prints a warning for every deployment without it), and the certificate entry and the issuer log line record the checked `host_data`, and `report_data_from_measured_code: true` (the [report data rule](#report-data-rule-normative); required). The report's measurement must be one of that deployment's measurements: a measurement listed for another deployment of the same provider does not count.
- A platform entry has the settings of a `stet-attest-policy` `sev-snp` entry ([AGENT-CERT.md, Issuer checks](AGENT-CERT.md#issuer-checks-sev-snp)) without `measurements` (they belong to each deployment): `ark_sha256`, `vmpl`, `min_tcb`, `requires_nonce`, `max_age_days`, `allow_live_update`, `allow_migrate_ma`, `allow_evidence_reuse`, `allow_debug`. They hold for every deployment of the provider.
- `requires_nonce` is `true` when left out (unlike the attest policy): a provider report has no time of its own. `requires_nonce: false` must be written, and issue and renew then print a warning, as for a missing `min_tcb`.
- `ark_sha256` can only narrow the pinned AMD roots; another root needs `--trust-extra-root`. With `--trust-extra-root`, every provider entry must name `ark_sha256`, so the extra root counts only where the issuer names it. A policy that names a root that is neither pinned nor the extra root is not valid as a whole.

For each entry in `inference_attestations` (at most 4, one per provider, no report and no nonce twice in a request or shared with the hardware attestation):

1. The provider is in the policy (`provider_not_in_policy`), the adapter exists in this Stet version and is the one the policy names (`unknown_adapter`).
2. The adapter parses the document (`bad_evidence`). `evidence_sha256` is the normal-form hash of the report inside it.
   The document is at most the adapter's size limit (`generic/1`: 64 KiB decoded, `contrast/1`: 4 MiB), with at most 8 certificates of at most 16384 characters each; the whole request is at most 16 MiB (`bad_evidence`, or refused before reading).
3. The platform is verified by this Stet version (`unsupported_platform`) and the policy has an entry for it (`no_policy`). Unless `requires_nonce: false`, the entry carries a nonce (`nonce_missing`).
4. The deployment is in the policy's `deployments` for this provider (`deployment_not_allowed`).
5. The report passes every SEV-SNP check of the hardware attestation (chain to a pinned root, signature, chip, TCB, guest policy, VMPL), and its measurement is one of that deployment's `measurements`: `bad_chain`, `untrusted_root`, `cert_expired`, `bad_signature`, `chip_mismatch`, `tcb_mismatch`, `tcb_too_old`, `debug_allowed`, `migration_agent_allowed`, `vmpl_mismatch`, `measurement_not_allowed`, `unsupported_product`. When the deployment names `host_data`, the report's `HOST_DATA` is that value (`host_data_mismatch`).
6. The report data is the adapter's report data for the inference binding of this request (`inference_binding_mismatch`).
7. The request carries the build manifest of `agent.build` (`build_manifest`, hashes match), and its `model.revision` is `sha256:<64 hex>` (`model_not_in_build`). That digest is in the deployment's attested model list and, when the deployment entry has `models`, in that list too (`model_not_in_deployment`).
8. The report and the nonce were not used before in the issuer state, in a hardware or an inference part, unless `allow_evidence_reuse` (`evidence_reused`, `nonce_reused`); the nonce is this issuer's, not newer than the issue time, at most `max_age_days` old, and for this agent and receipt key (`nonce_invalid`, `nonce_expired`, `nonce_wrong_subject`).

More than 4 entries: `too_many_inference`.

**Model rule.** `model_sha256` in the certificate is `agent.build.model.revision` without its `sha256:` prefix. Only a revision of the form `sha256:<64 hex>` binds. Plain 64 hex does not (it can be a SHA-256 git commit, not a model digest); nor does a short commit or a date. Such a build cannot get attested inference. The operator pins the provider's model hash (the one the provider lists in `models`) as the build's `model.revision`.

## How a provider gets on the registry allowlist

The Stet registry will serve a signed default list of providers and deployments. Issuers may narrow it; they never widen it without a flag. One public rule for every provider, with no special terms:

1. The provider's evidence verifies with an adapter in a Stet release (`generic/1` needs no adapter).
2. The provider publishes, at a stable public URL on its own domain, each deployment hash and launch measurement it serves, and the model hashes each deployment proves.
3. Each published measurement can be checked by a third party: either a reproducible build (public source and build instructions that give the same measurement), or a signed statement by the hardware or cloud vendor that names the measurement.
4. A third party can check that each listed deployment meets the [report data rule](#report-data-rule-normative): a reproducible build or the published source of the attesting component (the code that fills the report data). A vendor statement about the measurement alone is not enough for this point.
5. The provider publishes when it rolls out a new deployment and keeps old values listed while they serve traffic.

A provider that stops meeting the rule is removed from the default list. (The signed list is not served yet in 0.15: until then the issuer writes its own `--inference-policy`.)

## Provider identity

The report proves that an allowed measurement ran on genuine AMD hardware and wrote this report data. It does not prove who runs the hardware. Any SEV-SNP host that runs a listed measurement (for example the same reproducible image, started by someone else) gives a report that verifies for every provider whose entry lists that deployment. So in 0.15 `inference[].provider` means "a deployment the issuer lists for this provider", not "proven to run at this provider". The label says so: "attested inference (deployment listed for inference.example)". `inference_attested` in the verify output lists the providers in the same sense.

Later versions may bind the identity, each as its own change: a VLEK-signed report (AMD certifies a key per cloud provider), a provider-signed statement over the report (a key the provider publishes on its domain), or a binding of the provider's TLS key into the report data. None of these is in 0.15.

## Limits

- True on `verified_on`. A provider ships new deployments; a new deployment needs a new attestation at renew.
- It proves the provider's deployment at issue time, not that every later request went there. The agent could call another endpoint afterwards.
- Stet trusts the provider's own worker and GPU attestation through the attested deployment: the report covers the deployment that checks its workers, not each GPU. Stet does not see GPU evidence in 0.15.
- It proves the attested code, not the provider's honesty about anything outside it.
