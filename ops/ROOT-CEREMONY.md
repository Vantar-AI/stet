# Root key ceremony (runbook, DRAFT)

Status: not done. Owner: Malte. Decision: `~/Business/VantarGroup/Projects/Stet/Ops/2026-12-17_Stet-Key-Custody-Decision_v1.md` (approved 17.12.2026).

## Before the ceremony

0. **No issuance during a root change.** The root signer holds the state lock while it waits for a touch.
1. **Stet code: external signer.** Done in 0.20: `--root-sign-cmd <cmd> --root-pub <pem>` on `issuer delegate`,
   `issuer revoke-key` and `issuer tester add|remove` (AGENT-CERT.md, Where the root key lives). Still needed: a small
   helper script for the YubiKey that reads the bytes on stdin, signs with slot 9c and prints base64. Write and test it
   on a test YubiKey key before the ceremony (step 3 below).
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
4. Move to the new root: option B, fresh start (Malte, 17.12.2026). Make a new state folder; delegate the new
   issuing and status keys with root A. The old state and its log stay archived, not served.
5. Release a Stet version that pins the new root(s) in `src/trust.ts`.
6. Delegate the status key with root A (`--role status`, valid 90 days: KEY-MANAGEMENT.md, Rules). Put the status private key on matproof-prod
   (mode 0600), install `ops/stet-status-refresh.sh` with runner.sh every 12 h, run `/opt/cron-jobs/kuma_sync.py`.
7. Move the issuing key: into 1Password item `stet-issuing-2026-1`, delete `~/.stet-issuer/issuing.private.pem`,
   remove the launchd job `xyz.vantar.stet-refresh`. Do this before you rely on the status-key job of step 6: as long
   as a job signs with the issuing key, a stolen Mac session signs more than the list, and two jobs write the same state.
   Check with `launchctl list | grep stet` that nothing is left, then run the status-key job once by hand.
8. After the release is live: delete the old root from 1Password, shred its paper backup. YubiKey B goes to the safe.
9. Write the record (step 1 plus all fingerprints, no private data) into `KEY-MANAGEMENT.md` and merge it.

## Keeping the two YubiKeys (Malte, 17.12.2026)

- A and B are two separate root keys, both pinned. Never keep them in the same place: A with Malte, B in a safe in
  another location (bank box or family in Germany).
- A lost key does not leak the root: it needs the PIN, and PIV locks after 3 wrong tries.
- Once a year: sign a test with each key (`stet issuer` dry run in a scratch state) to prove both still work.
- PIN, PUK and management key: on paper in the safe with B, never in 1Password next to the issuing key.
- Losing both: no new delegation or key revocation is possible. The issuing key works until it expires (1 year);
  recovery is a new root and a release every user must install.

## If something goes wrong

- A YubiKey is lost: the other one still signs. Revoke-key is not needed for a root; rotate the lost root out in the
  next release (both A and B sign the statement while both exist; after a loss, the remaining one does).
- The status key leaks: root revokes it (`issuer revoke-key status-1 --reason key_compromise`), delegate a new one.
- The issuing key leaks: root revokes it, re-issue all active certificates with a new issuing key, log the incident.

## Root move: decided B (Malte, 17.12.2026)

Decision: B, fresh start, while the registry has 0 certificates. A root change format is not built yet. Today `issuer.json` has one `root`, and every root-signed log line is checked against
it. A new root in `issuer.json` would make the old root's log lines fail. Options:

| Option | What | Effort | Effect |
|---|---|---|---|
| A. Import | Import the current root private key into YubiKey A and B (`ykman piv keys import`). No new pin. | none | The key existed as a file before, so it can never be proven "generated in hardware" (no Part 2 attestation). Old copies must be destroyed. |
| B. Fresh start (recommended while the registry has 0 certificates) | New root generated on the YubiKeys. New issuer state, new log, pinned in the next release; the old root is unpinned. | small: a release and a new state | Verifiers before that release reject the new registry until users update. Allows Part 2 attestation later. |
| C. Rotation format | Root lines carry the root fingerprint; `issuer.json` keeps the old roots with a rotation signed by the old root. | larger: new format, verifier change, review | Old logs stay valid. Needed once real certificates exist. |
