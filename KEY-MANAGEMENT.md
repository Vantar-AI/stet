# Key management (DRAFT: target state, true after ops/ROOT-CEREMONY.md is done)

Who holds which Stet key, where, and what happens when one is lost. Public keys and fingerprints are in
`/.well-known/stet-issuer.json` on the registry; the root fingerprints are pinned in `src/trust.ts`.

| Key | Role | Where | Signs | Validity | If lost or stolen |
|---|---|---|---|---|---|
| Root A | root | YubiKey A (PIV, Ed25519, not exportable), Vantar Group LLC | key documents, key revocations, tester list, root rotation | 10 years | Root B signs a rotation; next release unpins A |
| Root B | root | YubiKey B, in a safe | the same, backup only | 10 years | Root A signs a rotation |
| Issuing | issuing | 1Password (Vantar vault), read through stdin only at issue time | certificates, revocations, log lines | 1 year | Root revokes it; all active certificates are re-issued with a new key |
| Status | status (since 0.20) | matproof-prod, file mode 0600 | the revocation list only, every 12 h, `next_update` 48 h | 90 days | Root revokes it and delegates a new one; it cannot issue anything |
| Auditor | auditor | each licensed auditor | their clients' certificates | 1 year | Root revokes it (also at license end) |

Hardware is optional. Any issuer may keep its root key in a file (`--root-key`) or in a device (`--root-sign-cmd`,
AGENT-CERT.md, Where the root key lives). Vantar uses two YubiKeys for its own root because the registry root is the
top of the trust chain.

Rules:

- The root never touches a server or CI. It signs only key documents, key revocations, the tester list and root rotations.
- One public key has one role (`stet issuer delegate` refuses a key that is delegated already).
- Keys are never removed from `stet-issuer.json`, only revoked. After a revocation the log lines from before it still
  verify (since 0.24). The certificates of that key do not, whatever the reason and the day they were signed: issue
  them again with another key. The key holder writes the day in a certificate, so "signed before" proves nothing.
- For a planned change of key, do not revoke. Delegate the new key, sign with it, and let the old key reach
  `not_after`: its certificates stay valid until they expire.
- For the issuing key: sign nothing with the old key on its last day, and let the job run once after its last line. Else
  the job stops (since 0.24), and an issuing key must sign the list once (AGENT-CERT.md, before a key signs the list).
- A status key lives 90 days, not longer. A thief who also shows people an old copy of the registry can deceive a new
  machine until the key's last day plus 31 days, also after the root revoked it. Two weeks before the end, make a new
  key and delegate it, then change the key file of the job while the old key is still valid:
  `stet issuer delegate --pub status-2.pub.pem --role status --key-id status-2 --valid-until <today + 90 days> --root-sign-cmd <cmd> --root-pub <pem> --state <dir>`
- Do not revoke a live key that has log lines before most users have version 0.24, except after a leak. Older verifiers
  refuse the whole log after it (`not_in_log`), so for them every certificate of the registry fails. After a leak that
  is the right result: revoke at once. `stet issuer revoke-key` prints this warning and names the certificates.
- Every key event is a line in the public issuance log.
- `op read` output is never redirected with `2>&1`.
- After a revoke on the issuer machine: push the registry state, then run the server job once by hand.

Ceremony record: (filled in after the ceremony: date, device serials, fingerprints.)
