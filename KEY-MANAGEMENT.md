# Key management (DRAFT: target state, true after ops/ROOT-CEREMONY.md is done)

Who holds which Stet key, where, and what happens when one is lost. Public keys and fingerprints are in
`/.well-known/stet-issuer.json` on the registry; the root fingerprints are pinned in `src/trust.ts`.

| Key | Role | Where | Signs | Validity | If lost or stolen |
|---|---|---|---|---|---|
| Root A | root | YubiKey A (PIV, Ed25519, not exportable), Vantar Group LLC | key documents, key revocations, tester list, root rotation | 10 years | Root B signs a rotation; next release unpins A |
| Root B | root | YubiKey B, in a safe | the same, backup only | 10 years | Root A signs a rotation |
| Issuing | issuing | 1Password (Vantar vault), read through stdin only at issue time | certificates, revocations, log lines | 1 year | Root revokes it; all active certificates are re-issued with a new key |
| Status | status (since 0.20) | matproof-prod, file mode 0600 | the revocation list only, every 12 h, `next_update` 48 h | 1 year | Root revokes it and delegates a new one; it cannot issue anything |
| Auditor | auditor | each licensed auditor | their clients' certificates | 1 year | Root revokes it (also at license end) |

Hardware is optional. Any issuer may keep its root key in a file (`--root-key`) or in a device (`--root-sign-cmd`,
AGENT-CERT.md, Where the root key lives). Vantar uses two YubiKeys for its own root because the registry root is the
top of the trust chain.

Rules:

- The root never touches a server or CI. It signs only key documents, key revocations, the tester list and root rotations.
- One public key has one role (`stet issuer delegate` refuses a key that is delegated already).
- Keys are never removed from `stet-issuer.json`, only revoked, so old certificates and log lines still verify.
- Every key event is a line in the public issuance log.
- `op read` output is never redirected with `2>&1`.
- After a revoke on the issuer machine: push the registry state, then run the server job once by hand.

Ceremony record: (filled in after the ceremony: date, device serials, fingerprints.)
