# Plan B: signed mandate (17.12.2026)

Problem (outside review): a mandate's `signed_by` is a plain string. `act check --mandate` and `stet gateway` accept any local file. The site said "a named person signs the mandate", the code did not check it.
Rope: 1 (signing). Two steps; B1 now, B2 after Malte reviews B1.

## B1: detached signature, checked locally (this PR)
- New file next to the mandate: `<mandate>.sig.json`
  `{ v: 1, type: "stet-mandate-sig", mandate_sha256, signed_by, signed_at, key_sha256, sig }`, Ed25519 over the canonical JSON without `sig` (`sealWith`).
  Detached, so the mandate bytes and so `mandate.sha256` in certificates, receipts and builds do not change.
- `stet mandate sign <mandate.json> --by person:<email> --key <private.pem>|-`
  Refuses when `signed_by` in the mandate is not `--by`, or when the folder's `.stet/people.yml` lists another key for that person (same rule as `stet sign`). Without people.yml it always refuses (no `--unkeyed`: a new feature has no old users to keep).
- `stet mandate verify <mandate.json> [--pub <person.pub.pem>]` → `signed` | `unsigned` | `bad` (+ why). Key from people.yml (or `--pub`, which counts only as "key given by the caller").
- Enforcement in `stet act check` and `stet gateway`:
  - a `.sig.json` exists and does not verify (wrong hash, wrong person, bad sig, person not in people.yml) → deny `mandate_bad_signature` (gateway: refuses to start).
  - `.stet/config.yml` `mandate: { require_signature: true }` and no valid signature → deny `mandate_unsigned`.
  - default (no sig file, not required): as today, so nobody breaks.
- `stet init` writes `require_signature: false` with a comment; docs: RECEIPTS.md + START path 3 + SECURITY table row.
- Tests: sign/verify round trip, tampered mandate, wrong signer, person not listed, required + missing, act check and gateway decisions.

## B2: the certificate carries it (next, needs spec + vectors)
- `agent init` puts `{ signed_by, key (SPKI), sig }` of the mandate signature into the request; the issuer's `mandate_signed` check verifies it instead of trusting a statement; the certificate's mandate part carries it; `agent verify` checks it (reason `mandate_bad_signature`); web verifier parity + new test vectors; AGENT-CERT.md section.

## Not in scope
Delegated mandates narrower than the parent (LIMITS.md), hardware keys for persons.
