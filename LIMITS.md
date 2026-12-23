# Limits

What Stet proves, and what it does not. Each line links to the section with the details.
If you find a limit that is not on this page, report it ([SECURITY.md](SECURITY.md)).

## A valid certificate proves

- A key that chains to the pinned Stet root (or a licensed auditor key) signed it, and it is not expired.
- It is in the public issuance log and not revoked, when the verifier could read the log and the revocation list. Online, a verifier that cannot read them says `status_unchecked`, not valid ([AGENT-CERT.md](AGENT-CERT.md)).
- Which checks passed for this agent, by whom, and on which day.

## A certificate does not prove

- That the agent is safe or always stays inside its mandate ([AGENT-CERT.md, What a certificate does not prove](AGENT-CERT.md#what-a-certificate-does-not-prove)).
- Anything about the model's output outside the behaviour report. That report is a sample on one day.
- Which build really runs, at `proof: declared`. The operator reports the build ([Limits of `declared`](AGENT-CERT.md#limits-of-declared)).
- Anything after the issuing key leaked. The root then revokes the key, and the log shows when.
- **Self-declared** certificates are signed by the operator. Stet did not check them, and they never show the Stet mark.

## Receipts and actions

- Only actions that go through `stet act` or `stet gateway` have receipts. An agent can act outside them, and Stet does not see that.
- With agent-side hooks, the agent signs its own receipts. A compromised agent can leave a call out or record a well-formed lie. Verify finds broken rules (`over_limit`, `ts_backwards`, a reused nonce), not a lie that follows them. A gateway outside the agent closes more of this ([RECEIPTS.md, Limits of signed approvals](RECEIPTS.md), [GATEWAY.md](GATEWAY.md)).
- The daily limit in `stet act check` is not atomic. Two calls at the same moment both see the old sum. Verify still finds the overrun afterwards.
- A kill-switch drill (`stet agent drill`, since 0.24) tests that the Stet check path in that folder denies: the STOP file stops the probe, or the signed revocation list is verified and fresh. A drill record is the statement of whoever holds the signing key (with no gateway key: the agent itself). Stet checks signature and form, not that the stop was set. `time_to_deny_ms` is measured inside the drill process. With the gateway key, the record is written by `stet agent drill` in its own process: no running gateway checked it. A drill does not prove that every tool call of the agent goes through Stet, that a hook obeys the check, or how fast the issuer publishes a revocation ([GATEWAY.md, Kill-switch drill](GATEWAY.md#kill-switch-drill-since-024)).
- A receipt does not prove that the facts were true, or what the model did with them ([RECEIPTS.md, What a receipt does not prove](RECEIPTS.md#what-a-receipt-does-not-prove)).
- Since 0.24 a mandate is parsed strictly: a key twice, an unknown field, a wrong type, an amount with more than 8 decimals or two limits for one action make the mandate invalid at load ([AGENT-CERT.md, Strict mandate parsing](AGENT-CERT.md#strict-mandate-parsing-since-024)). Stet does not check that the mandate says what the person meant: a limit that is too high but well formed is accepted. A certificate issued before 2027-02-01 may still carry an unknown field in a limit entry or two limits for one action (0.23 copied them); the verifier accepts it with a warning ([Certificates issued before 0.24](AGENT-CERT.md#certificates-issued-before-024)). A certificate without a mandate summary (formats `ap2-intent-mandate`, `other`) proves which document was agreed, not that the calls were inside it: `stet agent verify --receipts` says so in the warning `mandate_not_checkable`.
- Not enforced or not covered yet: `counterparties` is text only, no check uses it. The mandate's `expires` is not in the certificate summary, so `stet agent verify --receipts` does not check it. The daily limit is per folder: replicas of one agent with separate folders each have their own sum. Reserved nonce files (`.stet/approvals/`, `.stet/on-behalf/`) are never removed. The gateway does not authenticate its client: who may reach it is a network decision.
- The mandate signature (`stet mandate sign`, since 0.20) proves that a key approved exactly this mandate. `act check` and the gateway check that key against the folder's `.stet/people.yml`. In a certificate, that the key belongs to the person in `signed_by` rests on the issuer's `responsible_person` check (for a self-declared certificate, on the operator's word). An older signed mandate with higher limits verifies until its `expires`: keep mandates in git and renew the certificate when the mandate changes.
- Delegation chains are covered only at receipt level. Since 0.15 an `act` receipt made on behalf of another agent can be checked against that agent's mandate (`on_behalf` mode `both`, [RECEIPTS.md](RECEIPTS.md)). A certificate does not check that a delegated mandate is narrower than its parent. Other formats cover this (for example AMEP, invariant I1).

## Hardware and attested inference

- Hardware attestation is AMD SEV-SNP only. Intel TDX and TPM are not verified, and NVIDIA GPU reports are not wired into certificates yet.
- Attestation proves which code ran with the key on the day it was checked, not that the decisions were right ([AGENT-CERT.md, Limits](AGENT-CERT.md#limits)).
- Attested inference proves the provider's deployment at issue time, not that every later request went there. It does not prove who runs the hardware: the label says "deployment listed for" ([INFERENCE.md, Limits](INFERENCE.md#limits)).
- No revocation of AMD keys (CRL) yet.

## Status and the log

- Revocation is only as fresh as the revocation list. A list past its `next_update` gives the warning `status_stale`. No list counts for longer than 31 days after its `updated` (since 0.24, [AGENT-CERT.md, Revocation](AGENT-CERT.md#revocation)).
- The kill switch needs a clock that is right to 5 minutes. A slow clock makes the current list look future-dated (deny); a clock ahead of the list's `next_update` makes it look stale (deny). Both fail closed.
- The stop is local and unrecorded: `stet act stop` writes a file, `stet act resume` deletes it, and neither is a receipt. Someone who can write the folder can delete the file. With hooks, a call that `stet act check` stopped has no receipt unless the hook records it ([RECEIPTS.md, Kill switch](RECEIPTS.md#kill-switch-since-013)).
- A stopped gateway, and a gateway whose last certificate status was not good (since 0.24), lets only `initialize`, `ping`, `tools/list`, cancels, and answers to requests the server still has open reach the upstream. The certificate status is checked for each `tools/call`; for other messages the gateway uses the last status it has and reads it again in the background, so the first message after a revocation can still pass ([GATEWAY.md, Limits](GATEWAY.md#limits)).
- The rollback memory is the folder's own: `.stet/cache/status.json` and `status-<16 hex>.json`, compared per issuer state (same root and same log line 0). A new folder, or one whose cache was deleted, has none: a replayed snapshot from before a revocation then passes until its `next_update`. A cache file that is damaged, or written by a newer Stet, denies until a person looks at it. In the gateway the certificate status is not read per message: between two reads (at most 5 seconds apart under load) a message other than `tools/call` can still pass ([RECEIPTS.md, Kill switch](RECEIPTS.md#kill-switch-since-013)).
- The log has no signed head yet. Someone who serves an old issuer document with an older log prefix can show an accreditation the root has since removed. Reading the newest `revoked.json` and log narrows this.
- `--act` (since 0.23) splits a past action into authorization and applicability. Applicability is only as good as the list and log you hold now and the list the gateway named then: a receipt without `status` gives `unknown`, and a later `key_compromise` revocation gives `unknown`, never `pass`. The action time is the signer's claim: with only the agent's receipt key (no gateway key), a stolen key can sign a back-dated receipt that a check before the revocation cannot tell apart. It does not prove the action itself was right, only that the authority for it held.

## Tester evidence

- A tester statement proves who signed which numbers about which build. It does not prove that the test was good or that the tester is independent ([EVIDENCE.md, Limits](EVIDENCE.md#limits)).

## The web verifier

The page at [vantar.xyz/stet/verify](https://www.vantar.xyz/stet/verify) runs the same check code as `stet agent verify`, built for the browser (`scripts/build-web-verifier.ts`, parity tests in `test/web-verifier.test.ts`). Differences:

- It trusts the pinned Stet root only. A test root cannot be set.
- The pasted certificate is not sent anywhere. The page reads the public registry `https://stet.vantar.xyz`. For a certificate whose format, signature and issuer hold, it also tries the URLs that certificate names (the operator domain's agent list, the Web Bot Auth key directory, tester statements), like the CLI. A forged certificate makes none of these fetches.
- Browsers block reads from most other domains. So the operator domain check usually gives "domain not checked", and a certificate with a Web Bot Auth key may fail where the CLI passes. Tester evidence is never checked on the page, so an Audited certificate with tester statements always shows as not valid there. Run `stet agent verify` for the full check.
- Its crypto code accepts only the key encodings Stet writes. Where Node would accept other encodings (for example a compressed P-256 key), the page says invalid. Ed25519 uses the same cofactorless check as OpenSSL.
- It uses the clock of your computer, as the CLI uses the clock of its machine.
- It trusts the page it runs on. A script that runs earlier on the same page (for example from a browser extension) can change built-in JavaScript objects and so change the result. For a decision that matters, run the CLI.
- It does not check receipts.
