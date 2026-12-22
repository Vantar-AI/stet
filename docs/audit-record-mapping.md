# Stet act receipts as audit-record-contract records

Status: draft, Stet 0.13. Written on 2026-12-08 against the **Tamper-Evident Audit Record Contract** 1.0.0, canonical form `audit-record-contract/1`, at commit [`ddead4dca28e736012d70b669b9ef80c37cceaee`](https://github.com/notboatanchor/audit-record-contract/tree/ddead4dca28e736012d70b669b9ef80c37cceaee). Called "the contract" below; section numbers (§) are the contract's.

The contract is by Scott Rhodes (Notboatanchor Labs LLC), Syed Maaz Ahmed (Interlock) and Alfredo Metere (Enclawed LLC), Apache-2.0. It started as MCP SEP-3004. The first independent implementation that reported conformance in public is the Living Agents Protocol's Python library by Athar Nouman ([LAP example](https://github.com/atharnouman/living-agents-protocol/tree/main/examples/audit-record-contract), [issue #4](https://github.com/notboatanchor/audit-record-contract/issues/4)). This export follows the way LAP reported: both known-answer digests, all 30 vectors, and the gaps.

The signed JSONL receipt log ([RECEIPTS.md](../RECEIPTS.md)) stays the source of truth. A record is a second, unsigned view of one `act` receipt. It is bound to its receipt by `receipt_sha256`, the sha256 of the exact receipt line. The records form their own SHA-256 chain, as §2.4 asks. That chain shows edits, insertions and deletions inside the record set. It does not show who wrote the records: anyone can write a new record set and seal it again. Only the receipts' signatures show who wrote them. Check records against the receipts (`--file`, below) when that matters.

## Commands

```bash
stet receipts export --format audit-record [--file receipts.jsonl --key public.pem] [--gateway-key gateway.pub.pem] [--out records.jsonl] [--principal <id>]
stet receipts verify --format audit-record records.jsonl [--manifest records.manifest.json] [--strict] [--file receipts.jsonl --key public.pem [--principal <id>]]
```

Export reads the folder's log (or `--file`), checks every signature and the Stet hash chain first (and, for the folder's log, the head kept outside the folder), and refuses a log that does not verify. It writes one record per `act` receipt, one segment, to `--out` (default `.stet/audit-records.jsonl`), and the §2.7 attestation manifest next to it (`records.manifest.json`). The output is deterministic: the same log gives the same bytes. Each line is the canonical form of the whole record, `event_hash` included.

`--principal <id>` puts the same `principal_id` on every record, for example a pseudonymous id (the contract's Privacy Considerations: the mapping to a person lives outside the record). The receipts still name the agent; `receipt_sha256` points to them.

## Verify

`stet receipts verify --format audit-record <file>` runs:

1. §2.6 step 1: for each record, the SHA-256 of the canonical form of the protected body equals `event_hash` (`bad_hash`). A value the canonical form refuses (a number, an array, a control character, an unpaired surrogate, a string over 8192 UTF-16 code units, a key that is not printable ASCII) also fails the record.
2. §2.6 step 2: the first record has `previous_hash: null`, each later one has the `event_hash` of the record before it (`broken_chain`).
3. C-REC-1: every core field with its type; `outcome` from the closed list; `occurred_at` in the `Date.toISOString()` form; digests as 64 lowercase hex; `extensions` with at least one known type id, the registration's REQUIRED fields not null, closed vocabularies, value types (`bad_record`, `bad_extension`); `event_id` unique (`duplicate_event_id`).
4. C-REC-7: the manifest (`--manifest`, else `<file>.manifest.json` when it exists) declares the four fields, `sha-256` (or `sha256`) and `audit-record-contract/1` (`bad_manifest`). No manifest: warning `manifest_missing`.
5. With `--file receipts.jsonl` (and `--key`, unless run in the folder): the receipt log verifies (`receipt_log`); each record carries exactly one extension, `stet-mandate`, and is the export of a receipt in that log, field for field, in log order (`receipt_missing`, `receipt_mismatch`); `principal_id` is the receipt's `agent`, or the `--principal` given to verify; every `act` receipt of the log has a record (`receipt_not_exported`, §2.9). This is the step that catches a record set that was rewritten and sealed again: added, changed, reordered or dropped records.

The output has `chain_ok` (the §2.6 verdict alone) and `ok` (everything checked). Exit code 1 when `ok` is false. Without `--strict`, `ok` is not a C-REC-1 conformance verdict while a proposed type id is present: the output says so.

**Type ids that are not registered yet.** `stet-mandate` is proposed (below), and `delegated-authority` (LAP) is accepted in [issue #5](https://github.com/notboatanchor/audit-record-contract/issues/5) but enters §2.2 only at the next tag. By default both give the warning `extension_proposed` and their fields are still checked. With `--strict` they fail C-REC-1 as `unregistered extension type`, as the reference verifier does today. Any other unknown type id always fails.

## Which receipts

Only `kind: "act"` receipts become records. A `read`, `attest`, `sign` or `deal` receipt has no `decision` and no `outcome` that maps to the contract's dispositions, and no `action` for the extension's REQUIRED fields. Export counts and skips them (`skipped` in the output). The record chain is continuous over the exported records; the Stet chain over all receipts stays in the receipt log.

## Core fields (§2.1)

| Record field | From the receipt | Note |
|---|---|---|
| `event_id` | `id` | a UUID, unique in the log |
| `occurred_at` | `ts`, written as `Date.toISOString()` | Stet writes `ts` in this form already. See "Recorder clock" below |
| `principal_id` | `agent` (for example `agent:acme.com/bot`), or `--principal` | the governed identity: the agent, as in LAP |
| `event_type` | always `tool_call` | the one value `stet-mandate` recognizes |
| `tool_name` | `tool` | the framework's tool name; `stet act record` defaults it to the action |
| `outcome` | `outcome` (see the next table) | |
| `extensions` | `{"stet-mandate": {...}}` | |
| `previous_hash` | `null` for the first record, else the previous record's `event_hash` | not the receipt's `prev` (that hashes the receipt line) |
| `event_hash` | computed (§2.4) | |

## Outcome binding (§2.1.1)

The core `outcome` says what happened to the call. The Stet `decision` and `outcome` stay in the extension as evidence.

| Stet `outcome` | Record `outcome` | Why |
|---|---|---|
| `ok` | `allowed` | the call ran |
| `error` | `allowed` | the call ran and the tool answered with an error. The contract's `error` means that the governance evaluation failed, not the tool |
| `unknown` | `allowed` | the call was sent, its result is not known. The contract's author gave the same reading for LAP's "result never stored" case ([issue #5](https://github.com/notboatanchor/audit-record-contract/issues/5)): the decision was made and the call went through |
| `blocked` | `denied` | the call did not run |

The `decision` (`allow`, `ask`, `deny`) does not change the core outcome. A call that ran against a `deny` (observe mode) is `allowed` with `decision: "deny"`: the record states what happened, the extension shows that the mandate said no. `stet agent verify --receipts` reports such a call as `unapproved`.

## The `stet-mandate` extension (proposed)

All values are JSON strings, as in `runtime-security`. Numbers are strings (`"150.00"`). Hashes are 64 lowercase hex without a prefix (the field name says the algorithm). REQUIRED fields are never `null`. Stet's export always writes every OPTIONAL field: `null` means the receipt has no value for it (the contract's presence rule: absent means "not recorded", `null` means "recorded, no value").

| Field | Req. | From the receipt | Values |
|---|---|---|---|
| `receipt_id` | yes | `id` | |
| `receipt_sha256` | yes | sha256 of the exact receipt line (the next receipt's `prev`) | hex |
| `receipt_key_sha256` | yes | sha256 (SPKI DER) of the key that signed the receipt: the receipt key, or the gateway key | hex |
| `action` | yes | `action` | the mandate's action name |
| `decision` | yes | `decision` | `allow`, `ask`, `deny` |
| `call_outcome` | yes | `outcome` | `ok`, `error`, `blocked`, `unknown` |
| `checked_by` | yes | `checked_by`, else `agent` | `agent`, `gateway` |
| `mandate` | no | `mandate` | id, URI or file name |
| `mandate_sha256` | no | `mandate_sha256` | hex |
| `amount` | no | `amount` | decimal string |
| `currency` | no | `currency` | ISO 4217 |
| `approved_by` | no | `approved_by`: the signed approval counted, or (no `approval`) the name `stet act record --approved-by` wrote, unsigned | `person:<email>` |
| `approval_signer` | no | `approval.approver` | `person:<email>` |
| `approval_key_sha256` | no | `approval.key_sha256` | hex |
| `approval_sha256` | no | sha256 of the approval's canonical JSON, `sig` included (the [Signature](../RECEIPTS.md#signature) rules) | hex |
| `args_sha256` | no | `args_sha256` | hex |
| `result_sha256` | no | `result_sha256` | hex |
| `started_at` | no | `started_at` | ISO time in UTC |

Outcome binding: `call_outcome` `ok`, `error`, `unknown` to `allowed`; `blocked` to `denied` (the table above). Verify reports a record that breaks the binding.

`event_type` vocabulary: `tool_call`, one record for every `act` receipt.

## What is lost or changed

1. **Signatures.** The record carries no signature: not the receipt's `sig`, not the approval's `sig`. `receipt_sha256` and `approval_sha256` commit to them. To check who signed, use the receipt log.
2. **Receipt fields not carried:** `v`, `kind`, `facts` (always `[]` for `act`), `prev`, `build_sha256`, `build_material_sha256`, `build_prompts_sha256`, `build_error`, the approval's other fields (`agent`, `action`, `amount`, `currency`, `args_sha256`, `approved_at`, `expires_at`, `nonce`). All of them are inside `receipt_sha256`.
3. **Tool errors.** A core-only reader sees `allowed` for a call whose tool answered with an error, and for a call with an unknown result. `call_outcome` keeps the difference.
4. **Mandate violations.** A core-only reader sees `allowed` for a call that ran against `deny`, or an `ask` that ran without a valid approval. `decision`, `approved_by` and `approval_*` keep the difference.
5. **`deferred` and `error` are never written.** Stet has no held call: when enforced, an `ask` without approval is `blocked` (`denied`), and the agent asks again with an approval. In observe mode the call runs and is `allowed` (item 4). A failed check (expired mandate, kill switch, certificate status that cannot be read) gives `deny` (fail closed), so it is `denied`, not `error`.
6. **`checked_by: "gateway"`** is copied from the receipt. When the receipt key signed it (a gateway that runs without its own key), it is only a claim; `receipt_key_sha256` shows which key signed. GATEWAY.md calls this `gateway_unproven`. Since 0.24 a drill record (`tool_name` `stet agent drill`, `call_outcome` `blocked`) can carry it too: a receipt with `drill` is written by `stet agent drill` with the gateway key in its own process, and no gateway process checked it. The export has no field for the `drill` member yet (a new field would change the proposed extension): tell a drill record by its `tool_name` and `receipt_sha256`.
7. **Other receipt kinds** are not exported (above).
8. **Normalization.** A value that the canonical form would change (not NFC, or leading or trailing U+0020) is refused at export, so a record never says something other than its receipt. In practice Stet's own fields are ASCII.

## Where Stet does not meet the contract yet

1. **Registration (C-REC-1).** `stet-mandate` is not a registered type id. A strict verifier, the reference verifier included, rejects these records with `unregistered extension type: stet-mandate`, and passes them in every other check. A registration request is drafted, not filed.
2. **Recorder clock (§2.1).** `occurred_at` "MUST NOT be settable by the governed caller". A receipt with `checked_by: "gateway"`, signed by the gateway key and run as RECEIPTS.md and GATEWAY.md say, has its time from the gateway, outside the agent. Every other `act` receipt is written by `stet act record`, which the agent's own hook runs: a compromised agent controls `ts` (RECEIPTS.md, Limits of signed approvals). For those records the condition holds only when the agent is honest.
3. **Append-only store (§2.5).** Stet's commands only append. The receipt log is a file: the store does not refuse an edit, it makes it visible (signatures, hash chain, the head kept outside the folder, the witness log). The record file is a plain export with no store. The manifest's `storage_mechanism` says so.
4. **Emission (§2.9).** The export adds no records for failed emissions. A failed receipt write shows only as Stet shows it today (the `stet act record` exit code, the gateway's own handling).
5. **Anchoring (§2.8)** is not used (`anchor_witness` absent). Stet's witness log anchors the receipt log, not the record set.

## Canonical form: where this implementation is stricter than the reference verifier

Written from §2.3, zero dependencies (`src/auditrecord.ts`). Same output as the reference canonicalizer for every conforming record: both known-answer digests and all 30 vectors pass. It refuses some input that the reference canonicalizer at `ddead4d` hashes:

- bare numbers and arrays (§2.3 excludes them; the contract's author agreed in [issue #4](https://github.com/notboatanchor/audit-record-contract/issues/4) to make the reference refuse them at the next tag);
- object keys that are not printable ASCII, or that contain `"` or `\` (§2.2: registry vocabulary is ASCII);
- `outcome` outside `allowed`, `denied`, `deferred`, `error` (the reference does not check the list; the C-REC-5 fixtures use `recorded`, issue #4);
- `occurred_at` not in the millisecond `Z` form, digests that are not lowercase hex, `anchor_witness` that is not absent or null, a duplicate `event_id`.

One case it does not catch: a JSON line with a duplicate key. `JSON.parse` keeps the last value. Another parser may keep the first one, and then two verifiers give different verdicts for the same bytes. The contract does not say what to do with duplicate keys in the JSON text.

## Run the vectors

The 30 vectors are copied unchanged into [`test/vectors/audit-record-contract/`](../test/vectors/audit-record-contract/) with the upstream `LICENSE` (Apache-2.0) and `NOTICE`. Only the import of the verifier is redirected, by a Stet adapter file, to `src/auditrecord.ts`:

```bash
bun test/vectors/audit-record-contract/run.ts    # 30 vectors — 30 passed, 0 failed
bun test test/auditrecord.test.ts                # the vectors, both known-answer digests, export, verify, tamper
```

Three vectors (`V-REC5-*`) check their own fixtures and call no verifier function. They pass for any implementation. Removing one rule at a time from `src/auditrecord.ts` (control characters, NFC, key sort, unpaired surrogates) makes the matching vectors fail.

Cross-checks done on 2026-12-08: the reference verifier at `ddead4d` (`validateSkeleton`, `validateExtensions`, `verifyRecordHash`, `verifyChainSegment`, `validateManifest`) over a Stet export of 4 `act` receipts recomputes all 4 hashes, verifies the chain and accepts the manifest, and reports only `unregistered extension type: stet-mandate`. Stet's verifier over LAP's `lap-chain.jsonl` (7 records) recomputes all 7 hashes and verifies the chain, with the warning `extension_proposed` for `delegated-authority`.

## Relation to `delegated-authority`

LAP's `delegated-authority` registration (accepted in issue #5) is meant to be format-neutral and names payment mandates as a possible format. Its REQUIRED fields (`authority_format`, `authority_verified`, `decision_code`, `action`, `resource`) and OPTIONAL fields (`amount`, `unit`, `request_hash`, `response_hash`, `receipt_signature`) overlap with `stet-mandate`. Open: whether Stet should also write `delegated-authority` data next to `stet-mandate` in the same record (the contract allows several extensions per record), instead of a new type id or in addition to it. Not done here because its field set is still moving.
