# Plan: status key for the revocation list (since 0.20)

From the key custody decision (17.12.2026, approved by Malte: "do all three"). Rope 1 (signing code).

## Goal

The revocation list is re-signed every 12 h by a key that cannot sign certificates or log lines, on a server
(matproof-prod), with `next_update` 48 h. The issuing key leaves the Mac and is used only for issue, renew and revoke.

## Design

- New key role `status` (`KeyRole = "issuing" | "auditor" | "status"`), delegated by the root like the others
  (`stet issuer delegate --role status`, `stet issuer keygen --status`).
- A status key may sign ONLY a revocation list:
  - `verifyRevocations`: roles `issuing`, `status`.
  - `refreshRevocations` (`stet issuer refresh-status`): roles `issuing`, `status`. It re-signs the entries the
    issuing key wrote; it never adds or removes one (it reads the current list from the state folder).
  - `revokeCert`: `issuing` only (unchanged).
  - Certificates: `verifyCert` passes `roles: ["issuing", "auditor"]` to `trustedKey` (today: any role; this must
    land before any status key exists). Log lines: already `issuing`, `auditor`. Issuer side (`signerFor` default):
    already `issuing`, `auditor`. Tester notes: already `issuing`, `auditor`.
- Log head in the list (new, optional field `log_head: { count, sha256 }` = number of log lines and sha256 of the last
  line). `refresh-status` writes it. A verifier that has the log and a list with `log_head` checks that the log has at
  least `count` lines and that line `count` hashes to `sha256`; else `bad_revocation_list` ("the log is older than the
  revocation list"). Effect: the 48 h freshness also covers the log, so a registry cannot serve a fresh list with an
  old log that lacks a `revoke` line.
- What a stolen status key can do: sign a fresh-looking list that drops entries, with an old log head. A `revoke`
  line in a newer log still counts. Limit: the same as today's replay window, but the key cannot issue anything.
  Response: the root revokes the status key in `stet-issuer.json`, delegate a new one.

## Compatibility

- Verifiers 0.19 and older reject a list signed by a `status` key (unknown role): for them every certificate
  checked against the registry gets `bad_revocation_list`. Today the registry has 0 certificates, so nobody is hit.
- Order: publish 0.20 (npm + web bundle) first, then delegate the status key and switch the registry job.
  SPEC: "Minimum verifier for registries with a status key: 0.20".
- `log_head` is ignored by older verifiers (the list body is signed as a whole; old code reads only known fields).

## Files

- `src/issuer.ts`: KeyRole, KEY_ROLES, delegate message, keygen, verifyRevocations roles, refreshRevocations roles +
  log_head, `RevocationList.log_head`, new `logHeadProblem(list, logLines)`.
- `src/agentcert.ts`: `verifyCert` roles on line ~1210, log_head check where the log is verified.
- `src/killswitch.ts`: the same log_head check (it calls verifyCert, check it is covered).
- `src/cli.ts`: `--status` for keygen, `--role status` for delegate, help text.
- `AGENT-CERT.md` (Trust chain, Revocation), `SECURITY.md`, `LIMITS.md`.
- `test/status-key.test.ts`: a status key refreshes the list; a status key cannot revoke, issue, renew, sign a log
  line or a certificate (forged certificate signed by a status key is `bad_signature`/untrusted); log_head mismatch
  fails; old lists without log_head still verify.
- `ops/stet-status-refresh.sh` (new, not deployed): the server job for matproof-prod, with an Uptime Kuma push.
- `KEY-MANAGEMENT.md` (draft, merged after the YubiKey ceremony) and `ops/ROOT-CEREMONY.md` (runbook).

## Not in this PR (Malte)

- Buy 2 YubiKeys, run the root ceremony, delegate the status key, move the issuing key into 1Password,
  deploy the job to matproof-prod.
