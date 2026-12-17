# Plan: external root signer, hardware optional (rope 1)

Status: DRAFT, waits for Malte's approval. No code before approval.

## Goal

1. Any issuer can keep the root key where they want. A file key stays the default and works as today.
2. A hardware key (YubiKey, HSM, cloud KMS) is an option, not a requirement.
3. A hardware root that is proven by the device maker gives an extra trust level that verifiers can see.

## Part 1: external signer (needed for Vantar's YubiKey ceremony)

- New flag `--root-sign-cmd "<command>"` as an alternative to `--root-key`. Exactly one of the two is required.
- Commands: `issuer delegate`, `issuer revoke-key`, `issuer tester add|remove`, and the new `issuer root-rotate`.
- Stet writes the canonical bytes to the command's stdin and reads a base64 Ed25519 signature from stdout.
- Stet needs `--root-pub <pem>` with the command. It verifies every signature against that key before it writes a file. A wrong or broken signature: nothing is written, exit code non-zero.
- The command runs without a shell (`argv` split, no `sh -c`), with a timeout (60 s, for the PIN and the touch).
- `src/issuer.ts`: the functions take a `RootSigner = (bytes) => Buffer` in place of `KeyObject`. `loadPrivateKey` becomes one signer, the command another.
- `issuer root-rotate --to <new root pub>`: the old root signs a rotation document for the new root. Needed to move off the current file root.
- Docs: `ops/ROOT-CEREMONY.md` gets a tested `ykman`/`yubico-piv-tool` wrapper script. `KEY-MANAGEMENT.md` says: hardware is optional for issuers; Vantar uses 2 YubiKeys for its own registry root.

## Part 2: hardware as an extra trust level (later, after Part 1 ships)

- Key documents in `issuer.json` get an optional `key_storage: {kind, proof}`, the same shape as `agent.key_storage` (since 0.14).
- `proof: "declared"`: the issuer says so, nobody checked. Shown as a claim.
- `proof: "attested"`: the key document carries the YubiKey PIV attestation certificate. The verifier checks the chain to the pinned Yubico PIV root and that the attested public key is the root or delegated key.
- `stet agent verify` and the web verifier show for example "issuer key in hardware (attested: YubiKey)". It never changes `valid`. A buyer or a policy can require it (`require_issuer_hardware: true`).
- Verifiers before this version reject an unknown field (fail closed). So it ships in a minor release, and issuers add it only after that.
- HSM and cloud KMS attestation (for example AWS CloudHSM, Google Cloud KMS) follow the same field later.

## Tests

- Part 1: signer command that signs right, signs with a wrong key, prints garbage, hangs (timeout), exits non-zero. File key path unchanged (all old tests pass). Round trip: rotate root, old verifiers with the new pin.
- Part 2: real Yubico attestation vectors (from a real device in the ceremony), wrong chain, attested key not equal to the key document key, missing field = no claim.

## Review

- Independent review agent before the release tag (security code).

## Order

1. Malte approves this plan.
2. Part 1 code, review, release 0.20 (with B2 and the status key).
3. YubiKey ceremony for Vantar's root.
4. Part 2 with the real attestation from step 3.
