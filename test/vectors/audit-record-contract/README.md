# audit-record-contract vectors

Source: https://github.com/notboatanchor/audit-record-contract, commit `ddead4dca28e736012d70b669b9ef80c37cceaee` (release 1.0.0, canonical form `audit-record-contract/1`). Copyright 2026 Notboatanchor Labs LLC, Apache-2.0: see `LICENSE` and `NOTICE` in this folder.

| File | Origin |
|---|---|
| `vectors.ts`, `run.ts` | upstream `vectors/`, unchanged |
| `LICENSE`, `NOTICE` | upstream, unchanged |
| `audit-record-contract.ts` | Stet's adapter, not upstream: it points the vectors' import at `src/auditrecord.ts` |

Run: `bun test/vectors/audit-record-contract/run.ts` (expected: `30 vectors — 30 passed, 0 failed`) or `bun test test/auditrecord.test.ts`.
