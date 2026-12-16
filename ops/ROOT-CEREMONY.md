# Root key ceremony (runbook, DRAFT)

Status: not done. Owner: Malte. Decision: `~/Business/VantarGroup/Projects/Stet/Ops/2026-12-17_Stet-Key-Custody-Decision_v1.md` (approved 17.12.2026).

## Before the ceremony

1. **Stet code: external signer.** A YubiKey never gives out its private key, so `stet` must sign through the device.
   Needed: `--root-sign-cmd "<command>"` on `issuer delegate`, `issuer revoke-key`, `issuer tester add|remove`, and a
   new `issuer root-rotate`. Stet writes the canonical bytes to the command's stdin, reads a base64 Ed25519 signature,
   and checks it against `--root-pub` before it writes anything. Not built yet: next PR after the status key.
2. **Hardware.** 2 × YubiKey 5 series, firmware 5.7 or later (Ed25519 in PIV). Check with `ykman info`.
3. **Tools.** `ykman` and `yubico-piv-tool` (Ed25519 support). Test the exact sign command on a test key first and
   write it into this file. Do not trust this draft's command line until it signed a test vector that
   `bun -e` verified with node:crypto.
4. **Machine.** A fresh macOS user with no network during key generation, or an offline machine. Screen recording on.

## Ceremony

1. Record date, place, people, device serials (`ykman list --serials`).
2. On YubiKey A and B: set a new PIN, PUK and management key. Store PUK and management key on paper in the safe.
3. Generate an Ed25519 key in slot 9c on each device (on-device; it cannot be copied or exported).
   Export only the public keys: `root-a.pub.pem`, `root-b.pub.pem`. Note their sha256 (`stet` prints them).
4. With the OLD root (1Password, `op read ... | stet ...`, never `2>&1`): sign a root rotation statement naming both
   new roots (needs `issuer root-rotate` from step 1 above). The statement goes into the issuance log.
5. Release a Stet version that pins old + A + B in `src/trust.ts`. The old root stays pinned until every key document
   it signed has expired, then a later release drops it.
6. Delegate the status key with root A (`--role status`, valid 1 year). Put the status private key on matproof-prod
   (mode 0600), install `ops/stet-status-refresh.sh` with runner.sh every 12 h, run `/opt/cron-jobs/kuma_sync.py`.
7. Move the issuing key: into 1Password item `stet-issuing-2026-1`, delete `~/.stet-issuer/issuing.private.pem`,
   remove the launchd job `xyz.vantar.stet-refresh`.
8. After the release is live: delete the old root from 1Password, shred its paper backup. YubiKey B goes to the safe.
9. Write the record (step 1 plus all fingerprints, no private data) into `KEY-MANAGEMENT.md` and merge it.

## If something goes wrong

- A YubiKey is lost: the other one still signs. Revoke-key is not needed for a root; rotate the lost root out in the
  next release (both A and B sign the statement while both exist; after a loss, the remaining one does).
- The status key leaks: root revokes it (`issuer revoke-key status-1 --reason key_compromise`), delegate a new one.
- The issuing key leaks: root revokes it, re-issue all active certificates with a new issuing key, log the incident.
