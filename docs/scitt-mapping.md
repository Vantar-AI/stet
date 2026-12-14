# Stet receipts and SCITT: field mapping

Status: 0.13 part C. Read on 2026-12-08:

- [draft-thaha-scitt-agent-execution-evidence-03](https://datatracker.ietf.org/doc/draft-thaha-scitt-agent-execution-evidence/) (3 December 2026), "Agent Execution Evidence: A SCITT Profile for Verifiable Records of AI Agent Runs". Called "AEE" below.
- SCITT architecture: [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943) (published from draft-ietf-scitt-architecture-22). COSE Receipts: RFC 9942. COSE: RFC 9052 (structures), RFC 9053 (EdDSA, alg -8; ES256, alg -7). CWT Claims in COSE headers: RFC 9597. Deterministic CBOR: RFC 8949 section 4.2.1.

Field names in quotes are the drafts' own. Nothing here is a name we made up for the drafts.

## What `stet receipts export --format scitt` writes

One RFC 9943 Signed Statement per receipt line: a COSE_Sign1 with CBOR tag 18.

| COSE part | Value | Source |
|---|---|---|
| protected `alg` (1) | -8 (EdDSA, Ed25519), or -7 (ES256, P-256) for a P-256 or hardware receipt key (since 0.13); the key decides | RFC 9053; AEE test vectors use the same |
| protected `content type` (3) | `application/vnd.stet.receipt.v1+json` | RFC 9943 section 6: the Issuer picks the payload format. Not AEE's `application/aee-statement+json` (see gaps) |
| protected `kid` (4) | sha256 of the receipt public key (SPKI DER), 32 bytes | RFC 9943: `kid` MUST be present when there is no `x5t`/`x5chain`. Same value as `key_sha256` elsewhere in Stet |
| protected CWT Claims (15) `iss` (1) | `--issuer`, else `agent.id` from `.stet/agent/request.json` | RFC 9943 section 6; AEE section 3: "MUST carry the Issuer in iss" |
| protected CWT Claims (15) `sub` (2) | the receipt's `agent` | AEE section 3: Execution Receipt Statements "carry the applicable Runtime Identity" in `sub` |
| protected CWT Claims (15) `iat` (6) | the receipt's `ts`, whole seconds | RFC 8392 |
| unprotected | empty map | RFC 9943 section 6.3: "MUST be set to an empty map" before it goes into a Statement Sequence |
| payload | the receipt line, exact UTF-8 bytes as written to the JSONL file | see "Payload" below |
| signature | Ed25519 over the COSE `Sig_structure` ("Signature1", protected, empty external_aad, payload), by the receipt key | RFC 9052 section 4.4 |

Encoding: deterministic CBOR (RFC 8949 section 4.2.1), as AEE section 5 requires for its payloads.

**Issuer and subject.** In AEE the Issuer of an Execution Receipt is the "Evidence Service" and the agent is a separate key (`agent_sig`). In Stet the agent signs its own receipts with the folder key, so the Issuer is the agent itself. `sub` is the receipt's `agent`, which can differ per line (for example `person:…` on a `sign` receipt).

**Payload.** AEE section 5: "Each statement is carried as the payload of a COSE_Sign1 Signed Statement". RFC 9943 section 6.2 also allows a statement over a hash for large or sensitive payloads. We carry the full line because (1) a receipt is small, (2) it already holds hashes, not content (`args_sha256`, `result_sha256`, `query` as an HMAC), as AEE section 6.7 asks ("Content MUST NOT be included in a receipt"), and (3) the JSONL chain hashes the line bytes, so a verifier can match the statement to the log byte for byte. Fact file names stay in clear text: do not register statements on a public service if file names are private.

## Receipt fields to AEE `execution-receipt` (AEE section 6.7)

| Stet receipt field | AEE field | Fit |
|---|---|---|
| `v` | none (`aee-type` 5 types the statement) | gap |
| `id` | none: AEE names a receipt by `seq` and its record-hash | gap |
| `seq` (since 0.17, opt-in `receipts.seq`), else the position in the log | `seq` (2) | match when `receipts.seq` is on (0-based line position, signed); else partial (implicit position only) |
| `ts` (ISO 8601) | `ts` (14), milliseconds since the Unix epoch | same meaning, other encoding |
| `prev` (sha256 hex of the previous line, `null` first) | `prev_hash` (3): record-hash of seq-1, "32 zero octets when seq = 0" | same idea, other input: Stet hashes the raw JSON line, AEE hashes the canonical CBOR (or JCS) encoding |
| `kind` `act` | `record_type` (4) `tool_call` | partial: one Stet `act` receipt holds call and result (`tool_call` + `tool_result` in AEE) |
| `kind` `read` (search, get, fetch through Stet) | `record_type` `tool_call` | partial |
| `kind` `attest`, `sign`, `deal` | none | Stet only |
| `agent` | `agent_id` (9), "Runtime Identity in force"; COSE `sub` | partial: AEE wants a WIMSE or SPIFFE workload identifier; Stet uses `agent:<domain>/<name>` |
| `tool` | `target` (16), "model_id or tool name" | match |
| `action` | `target` for `act` | partial: Stet keeps tool and action apart |
| `args_sha256` | `request_digest` (12) | match in meaning; AEE writes `[-16, bytes]`, Stet hex |
| `result_sha256` | `response_digest` (13) | match in meaning |
| `query` (`hmac-sha256:…`) | `request_digest` | partial: keyed HMAC, not a plain digest |
| `decision` `allow` / `ask` / `deny` | `decision` (6) `allow` / `confirm` / `block` | partial: AEE needs a second `tool_call` receipt with `confirm_seq` (19) as the outcome of a `confirm`; Stet writes one receipt with the `approval` |
| `outcome` `blocked` | `decision` `block` | partial |
| `outcome` `ok`, `error` | none | gap |
| `approved_by`, `approval` (signed `stet-approval`) | none ("confirmation from a Principal or operator" has no format) | Stet only |
| `mandate`, `mandate_sha256` | `policy_pack_digest` (7) | partial: a mandate is a permission, a Policy Pack configures Decision Points. AEE requires it on every receipt; Stet only when a mandate is set |
| `build_sha256`, `build_prompts_sha256`, `build_material_sha256` | `config_integrity_digest` (8) | partial: both commit to prompts, tools and config; other digest rules (AEE: canonical `config-entry` array after NFC and invisible-character handling, section 6.6.1) |
| `build_error` | none | Stet only |
| `amount`, `currency` | none | Stet only |
| `started_at` | none | Stet only |
| `deal_sha256` | none | Stet only |
| `facts` (file, sha256, valid, reason, expires, checked_by) | none | Stet only: the core of Stet, no AEE equivalent |
| `sig` (Ed25519 over canonical JSON, receipt key) | `agent_sig` (15), COSE_Sign1 with detached payload by `agent_key` | partial: the COSE signature of the exported statement plays the Issuer role; `sig` stays inside the payload |

AEE `execution-receipt` fields Stet does not have: `parent_seq` (5), `principal` (10, required), `task_seq` (11, required), `egress_host` (17), `decision_point` (18), `confirm_seq` (19), `caller_agent_id` (20), `caller_ref` (21), `admission_basis` (22), `actor_chain` (23), `principal_link` (24), `txn` (25), `memory_digest` (26), `subagent` (27), `delegated_from` (28), `call_digest` (29). AEE also requires `policy_pack_digest` and `config_integrity_digest` on every receipt.

## Checkpoint and witness to AEE `execution-epoch` (AEE section 6.7.4)

| Stet `stet-receipt-checkpoint` | AEE `execution-epoch` | Fit |
|---|---|---|
| always from line 1 | `first_seq` (3), `first_prev_hash` (5) | partial: a Stet checkpoint always starts at the first line |
| `size` | `last_seq` (4) + 1, `count` (8) | match |
| `last` (sha256 of line `size`) | `last_hash` (6) | same idea, other hash input (see `prev`) |
| `root` (RFC 9162 Merkle tree hash, leaf = the raw line) | `epoch_root` (7) (RFC 9162, leaves = the record-hashes) | same tree, other leaves |
| `ts`, `sig` (Ed25519 over canonical JSON) | Signed Statement around the epoch | partial: JSON, not COSE |
| agent in the witness entry | `agent_id` (2) | partial |

The witness log (`stet receipts anchor --witness`) is an append-only, hash-chained JSONL file in which each entry is signed by a witness key. A new checkpoint must come with an RFC 9162 consistency proof from the last witnessed size. A new checkpoint must come with an RFC 9162 consistency proof from the last witnessed size. It gives what AEE asks of the Transparency Service for epochs ("Epochs of one chain MUST NOT overlap and MUST be registered in order"; a later epoch must continue the last one), but it is not a SCITT Transparency Service: no COSE Receipts (RFC 9942), no SCRAPI, no registration policy statement.

## Gaps, both ways

Not done by Stet (AEE has, Stet does not):
1. The payload is not an AEE `execution-receipt` (integer-keyed CBOR map). We do not claim `application/aee-statement+cbor` or set the `aee_type` claim, because the required members `principal`, `task_seq`, `policy_pack_digest` and `config_integrity_digest` have no honest Stet value.
2. No separate Evidence Service and agent key; no `agent_sig`.
3. No Agent Registration, Agent Credential, Policy Pack, Configuration Integrity, Assurance or Revocation Statements as COSE. Stet's agent certificate (AGENT-CERT.md) covers part of Agent Registration, Agent Credential and Assurance in its own JSON format.
4. No Tasks, no admission receipts, no linking across operators (`caller_ref`, `call_digest`, `txn`).
5. No Bundle (`application/aee-bundle+cbor`) and no registration with a Transparency Service.
6. Record-hash and Merkle leaves are over JSON lines, not canonical CBOR, so a Stet chain cannot be checked with AEE section 9 directly.

Stet has, AEE does not: facts served and their certificate state (`facts`), signed human approvals (`approval`), money fields (`amount`, `currency`), mandate limits, the build fingerprint as one manifest hash, deal records, keyed hashing of search text.

## Interop checks (2026-12-08)

- Our statements verify with `pycose` 1.1.0 (with `cbor2` 5.9; `cbor2` 6 breaks `pycose` decoding): signature valid, header values as above, payload equal to the JSONL line. A statement with one changed payload byte fails.
- Our COSE code parses and verifies the AEE -03 test vectors `execution-receipt-2.cose`, `agent-credential.cose` and `execution-epoch.cose` (Issuer seed 32 octets of 0x11, appendix A.1), and reproduces the cose-wg `eddsa-sig-01` example byte for byte.
