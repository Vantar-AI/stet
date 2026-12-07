# Stet receipts v1

Stet Standard. (c) Vantar Group LLC. You may implement this format. 'Stet' and 'Stet Certified' are trademarks of Vantar Group LLC.

A receipt is one signed line that says: this agent, at this time, used these facts, in this state, under this permission. Receipts chain together, so a deleted or edited line is detectable. Anyone with the public key can verify them. No Stet code is needed.

Status: draft v1. Schema: [`schema/receipt.v1.schema.json`](schema/receipt.v1.schema.json). Test vectors: [`test/vectors/receipts/`](test/vectors/receipts/).

## Format

JSON Lines. One receipt per line, UTF-8, written in order. Stet writes them to `.stet/receipts/YYYY-MM-DD.jsonl`.

Since 0.12 each receipt names the agent build it was made with, when there is one: from `STET_BUILD` (path to a `build.json`), else recomputed from `agent.build` in `.stet/config.yml`, else `.stet/agent/build.json`. A manifest whose hashes do not match its content is ignored, so the receipt has no build fields.

```json
{"v":1,"id":"…","ts":"2026-12-01T10:00:00Z","kind":"read","agent":"agent:support-bot","tool":"search","query":"pro plan price",
 "facts":[{"file":"pricing/pro-plan.md","sha256":"…","valid":true,"expires":"2026-12-20","checked_by":"person:anna@acme.example"}],
 "mandate":"https://acme.example/mandates/support-bot-2026",
 "prev":"<sha256 of the previous line>","sig":"<ed25519, base64>"}
```

| Field | Required | Meaning |
|---|---|---|
| `v` | yes | Always `1` |
| `id` | yes | Unique id |
| `ts` | yes | ISO 8601 time |
| `kind` | yes | `read`, `attest`, `sign` or `deal` (since 0.10) |
| `deal_sha256` | for `deal` | the deal it offers, accepts or cancels ([DEALS.md](DEALS.md)) |
| `agent` | yes | `agent:<id>` or `person:<id>` |
| `tool` | yes | What was called: `search`, `get`, `fetch`, `attest`, `sign`, or an MCP tool |
| `query` | no | For `search`: by default `hmac-sha256:<hex>`, a keyed hash of the search text (see [Search text](#search-text)). For `get`: the file. For `fetch`: the URL. |
| `facts` | yes | Every fact served or changed: `file`, `sha256` of the file at that moment, `valid`, and `reason`, `expires`, `checked_by` when known |
| `mandate` | no | Id or URI of the permission the agent acted under |
| `mandate_sha256` | no | Hash of the mandate document, when it was a local file |
| `build_sha256` | no | The agent build this receipt was made with (since 0.12): `sha256` of the `stet-build` manifest ([AGENT-CERT.md](AGENT-CERT.md#build-fingerprint-since-012-draft)) |
| `build_material_sha256` | no | `material_sha256` of that build |
| `build_prompts_sha256` | no | `prompts_sha256` of that build |
| `build_error` | no | (0.12) `agent.build` is set, but the build could not be computed, for example an unpinned model or a missing prompt file. The value is the error code. The receipt is still written; a verifier treats it as `build_changed`. |
| `prev` | yes | sha256 (hex) of the previous line exactly as written, `null` for the first line |
| `sig` | yes | Ed25519 signature, base64 |

Unknown fields are not allowed in v1. New fields need a new version. Exceptions, all optional: `deal_sha256` (0.10) and the three `build_*` fields (0.12). Verifiers before those versions still check the signature and the chain of such lines, because both cover the whole object.

## Signature

1. Take the receipt object without `sig`.
2. Drop fields whose value is undefined.
3. Write canonical JSON: object keys sorted by UTF-16 code unit (the same order as RFC 8785, JCS), no whitespace, strings and numbers as `JSON.stringify` writes them, arrays in order.
4. Sign the UTF-8 bytes with Ed25519. Base64 the 64-byte signature into `sig`.

The public key is an Ed25519 key in SPKI PEM (`.stet/keys/public.pem`). Commit or publish the public key. Never the private key.

## Verify (for auditors and other tools)

For each line, in order:

1. Parse it as JSON. Failure: `bad_json`.
2. Check `sig` against the canonical JSON of all other fields. Failure: `bad_signature`.
3. Check that `prev` equals the sha256 of the previous raw line (`null` for the first). Failure: `broken_chain`.

```bash
stet receipts verify --file receipts.jsonl --key public.pem
```

The test vectors give a known public key, a valid log, a log with one changed field (`bad_signature`), and a log with the first line removed (`broken_chain`).

A signature has exactly one encoding: 86 base64 characters plus `==`, and it must decode and encode back to the same text. Other forms fail.

**Deleted tail lines.** A hash chain cannot show that the last lines were removed. Since 0.7, `stet` keeps the head of the chain (`count` and the sha256 of the last line) outside the folder, in `$STET_STATE_DIR/heads/<folder id>.json` (default `~/.local/state/stet`). `stet receipts verify` then reports `truncated` when the chain is shorter than the head or its line at that position differs. An auditor gets the same protection by keeping a copy of a recent head, or the hash of a recent line.

## Search text

Search text can hold personal data ("refund for order 123 of jane@…"). Stet does not write it in clear text by default. `query` holds `hmac-sha256:<hex>`: HMAC-SHA256 of the NFC-normalized text, with a key derived from the folder's private key (`sha256("stet-hmac-v1:query:" + PKCS#8 DER)`). Only the folder that wrote the receipts can recompute it, so an outsider cannot guess short queries. The owner finds receipts for a known text with `stet receipts query "<text>"`, and can show an auditor the text and the matching line.

Config `receipts.query`: `hmac` (default), `plain` (clear text, for local debugging), or `none` (left out). The value is a string in every case, so v1 verifiers are unaffected.

## Mandates

A mandate is the permission an agent acts under: who it acts for, what it may do, and limits. Stet does not define the mandate format. It records which mandate was used, so a receipt links facts and permission in one signed line. Set it with `--mandate <id|uri|file>` or `STET_MANDATE`. When it is a local file, Stet also records its sha256.

## What a receipt does not prove

- That the facts were true. It proves which facts, in which certificate state, and who checked them.
- What the model did with the facts. Pair receipts with model and runtime attestation for that.
- Anything if the private key leaked. Rotate keys and keep the old public keys to verify old logs.

## Proof for one receipt (since 0.10)

The hash chain proves the order, but to check one receipt you need all lines before it. To give an insurer or auditor one receipt only:

1. `stet receipts checkpoint` signs `{v, type: "stet-receipt-checkpoint", size, root, last, ts}` with the folder key. `root` is the Merkle tree hash of the first `size` lines as in RFC 9162 section 2.1 (leaf = SHA-256(0x00 || raw line), node = SHA-256(0x01 || left || right)). `last` is the sha256 of line `size`.
2. `stet receipts prove <receipt-id>` writes `{v, type: "stet-receipt-proof", receipt, index, path, checkpoint}`. It reuses the newest checkpoint that still matches the log, or signs a new one.
3. `stet receipts verify-proof proof.json --key public.pem` checks the checkpoint signature, the receipt signature, and that the path leads from the receipt to the root.

A checkpoint does not stop someone with the private key from signing a different log later. Publishing checkpoints in a public log closes that gap.

