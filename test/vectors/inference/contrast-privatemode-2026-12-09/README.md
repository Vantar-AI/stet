# contrast/1 test vector: a real Contrast coordinator document (Privatemode, 2026-12-09)

- `doc.json`: the decoded `AttestationDoc` of `POST https://api.privatemode.ai/privatemode/v1/attest`
  (header `Privatemode-Version: v1.66.0`), captured on 2026-12-09. Contrast coordinator v1.27.0, one manifest,
  8 policies, SEV-SNP report version 5 signed by an AMD Genoa chip (VCEK valid from 2026-11-30).
- `nonce.hex`: the 32-byte nonce sent with that request (not a Stet binding: the capture was a format spike).

Facts the tests check (`test/inference-contrast.test.ts`):

- deployment (sha256 of the manifest): `28bf838e62995e6296828ef78ae82c4f7aa25a189d177ded1c362d943a815c6c`
- coordinator launch measurement: `2659c09dff68c5d4bf5dc69eeec8b9c4877ef10871b4624a98b21bb936b89cbf34d73a6584fbb4b20beb2b634ce75e4e`
- the report data is the coordinator formula over `nonce.hex` (INFERENCE.md, Adapter contrast/1)
- the AMD signature verifies against the pinned Genoa ARK (`tee-roots.ts`), no extra root
- 7 model disks (dm-verity root hashes), cross-checked against the provider's public `models.yaml`

The document is public attestation data (no secrets). Do not reformat it: the tests read its fields, and a tamper test
edits its JSON.
