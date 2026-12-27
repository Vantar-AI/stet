# Plan: four gaps from a test with the AIGI Labs scenarios (0.31)

Found 2026-12-27 with 0.30.0 and the public scenarios S04, S05, S08 and S09 (protocol 1.1).

| Id | Gap | Fix |
|---|---|---|
| G1 | `stet act approve --reason "…"` exits 0 and drops the text | `reason` in `stet-approval` (optional, signed, 1 to 500 characters). Any other flag that `act approve` does not read is refused (exit 2) |
| G2 | The gateway runs calls after a material build change | `certStatus` compares the folder's build now with `agent.build` of the certificate: `build_changed`, deny. Also `act check --cert` without `--receipts`. A folder that names no build: as before |
| G3 | A blocked receipt does not say why | `reason_code` (the gateway's reason) and `reason_rule` (which rule of the mandate), codes only. Also in the audit report, its CSV and OCSF |
| G4 | A rejected approval leaves no trace | `approvals_rejected` (at most 8): approver as claimed, nonce, sha256 of the file, codes |

Rules: codes, never texts with values of a call. New fields are optional, old logs verify as before.
Not in scope: a refusal of `stet act approve` on the person's own machine writes no receipt (LIMITS.md).

Outside review 2026-12-27: 9 findings, no way to run a call that was stopped before. All are fixed (rollout: STET_BUILD, in the docs).

- [x] code, [x] schema, [x] tests, [x] docs + llm/, [x] outside review, [ ] release (a person decides)
