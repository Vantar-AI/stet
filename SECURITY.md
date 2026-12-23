# Security

## Report a problem

Email malte@vantar.xyz with "stet security" in the subject, or open a private advisory on GitHub (Security → Report a vulnerability). Please do not open a public issue for a vulnerability. We answer within 3 working days.

## What Stet protects

| Attack | Protection | Since |
|---|---|---|
| Change a fact's text, price or expiry after it was checked | `content_sha256`; with `people.yml`, the person's signature covers text and fields | 0.3 / 0.6 |
| Pretend a person signed | `.stet/people.yml` + Ed25519 key per person (`bad_signer`); `stet sign` refuses without it (`NEEDS_PEOPLE`) | 0.6 / 0.19 |
| Raise a mandate's limits after the responsible person approved it | `stet mandate sign`: signature by the person's listed key over the mandate's sha256; `act check` and `gateway` deny a broken one (`mandate_bad_signature`), and an unsigned one with `mandate.require_signature` (`mandate_unsigned`). People file and flag are covered by the policy pin; set `STET_REQUIRE_MANDATE_SIGNATURE=1` outside the folder so an agent that can write the folder cannot turn it off | 0.20 |
| A typo or a second copy of a key in a mandate removes a limit without notice (`limit` for `limits`, `limits` twice, two limits for one action) | Strict mandate parser for every reader: unknown fields, duplicate keys, wrong types and duplicate limits make the mandate invalid at load; unknown fields in a certificate's `mandate` and `mandate.summary` are `bad_format` | 0.24 |
| An exception in the mandate check lets a call through or loses its receipt | `decide` denies on any internal error; the gateway blocks with `internal_error` and writes the receipt, also for arguments it cannot hash; `stet act check --observe` does not exit 0 for it | 0.24 |
| Receipts of another agent, or an approval given to another agent, shown with this agent's certificate | `agent_mismatch` in `stet agent verify --receipts` (receipts with an approval or a signed request); `certificate_other_key` and `certificate_other_agent` in `stet report --audit` | 0.24 |
| A file that is almost a Stet mandate becomes a certificate without a summary, and every receipt then verifies | `stet agent init` refuses a near-mandate; a certificate without a summary gives `mandate_not_checkable` for `act` receipts (a warning for formats `other` and `ap2-intent-mandate`, a problem for `stet-mandate-v1`) | 0.24 |
| Delete or edit `people.yml`, or `risk.high_paths` | Policy pinned outside the folder or in `STET_POLICY_SHA256` (`policy_changed`) | 0.7 |
| Lower a price fact to `risk: low` | Agents cannot (`RISK_DOWNGRADE`); `risk.high_paths` overrides the file (`risk_policy`); high risk needs `content_sha256` (`no_hash`) | 0.6.1 / 0.7 |
| Read `.stet/keys/private.pem` or other files through MCP or the CLI | Only `.md` files inside the folder; no dot-folders; no symlinks out | 0.6.1 |
| Change or remove receipt lines | Hash chain + Ed25519; head kept outside the folder detects deleted tail lines (`truncated`) | 0.2 / 0.7 |
| Re-encode a signature | One encoding per signature | 0.7 |
| Revoked agent certificate shown as valid | Online check fails closed (`status_unchecked`); revoke entries in the signed log count | 0.7 |
| A revocation list signed to last for years (stolen status key, or a mistake), with a missing or malformed time, or dated in the future | Every verifier refuses a list whose `updated` or `next_update` is not an ISO UTC time, whose `next_update` is not later than `updated` or more than 31 days later, and a status-key list without `next_update` (`bad_revocation_list`); the kill switch denies a list dated more than 5 minutes ahead (`status_stale`) and never stores it | 0.24 |
| Make the kill switch forget a revocation it has seen: one check against another registry, a mirror or another spelling of the registry with an old signed snapshot, a damaged cache file | The cache is written only after the fetched files verify, in one step; the newest list and log are compared per issuer state (same root, same log line 0) over every cache file of the folder, also when a fresh cache answers without the network; a cache file with a name Stet writes that cannot be used is a deny (`status_unchecked`). Not covered: a folder that never saw the revocation, and someone who can delete `.stet/cache` | 0.24 |
| Deny a folder for good with one forged registry answer (an unsigned extra key in the issuer document) | Only root-signed key documents and key revocations are compared and stored | 0.24 |
| A STOP file the agent's user cannot see reads as "not stopped"; a FIFO at the STOP path hangs the check | Only a clean "does not exist" is not stopped; any other state denies (`stop_unreadable`), and only a regular file is read | 0.24 |
| A stopped agent, or one with a revoked certificate, still reads resources and prompts through the gateway | While stopped, or while the last certificate status is not good, the gateway forwards only `initialize`, `ping`, `tools/list`, cancels, and answers to requests the server still has open. The certificate status for this is the last one read, so the first message after a revocation can pass | 0.24 |
| Fake trust root | Root pinned in code; `STET_TRUST_ROOTS` and `STET_TODAY` work only in test mode | 0.4 / 0.7 |
| Another company's `stet.json` replaced | Signature, hashes, origin; first key per origin kept (`key_changed`); https only; 2 MB cap; MCP refuses private addresses | 0.2 / 0.7 |
| Supply chain | Build in CI, npm provenance, staged publish approved with 2FA, actions pinned by SHA, frozen lockfile | 0.4 / 0.7 |

## What Stet does not protect (by design)

- **Someone with the folder's private key** can sign receipts, `stet.json` and behaviour reports. Keep `private.pem` out of git (the default `.gitignore` does this) and readable only by the service user.
- **Someone with write access to the folder** can make low-risk facts valid (agent attestations are not signed) and can edit the config TTLs. High-risk facts need a listed person's key.
- **Someone who can write the state folder** (`~/.local/state/stet` or `STET_STATE_DIR`) can change the pin and the receipt head. Run the server as a user that agents cannot act as, or set `STET_POLICY_SHA256` from outside.
- **A wrong check.** Stet proves who checked what, when, against which source. It does not prove the content is true.
- **Prompt injection in fact text.** Valid facts are served as written. The gate checks certificates, not content.
- **Rollback of a signed fact** to an older signed version that has not expired. Keep facts in git and review changes.
- **Behaviour reports are self-attested** when the operator runs them. An auditor's own run or a pinned auditor key is needed for the `audited` level.
- **Revocation freshness.** An attacker who serves an old log and an old revocation list together can hide a recent revocation from a verifier that uses that registry. Use the registry named in the certificate (a warning shows otherwise). Since 0.20 the list names the log head it was signed for, so the window is the list's `next_update` (48 h on the Stet registry once its status key runs), and the key that re-signs the list (role `status`) cannot issue certificates.
- **DNS rebinding** between the address check and the request in `stet fetch` through MCP.
