# Stet certificate spec v0.1

A **fact file** is any Markdown file. Its **certificate** is a `stet:` block in the YAML frontmatter. Other frontmatter keys are left alone.

```yaml
---
title: Pro plan price
stet:
  status: checked            # checked | unconfirmed | pending_sign
  source: https://example.com/pricing   # URL or path the fact can be checked against
  checked_by: agent:claude   # agent:<id> or person:<id>
  checked_on: 2026-11-30     # YYYY-MM-DD
  expires: 2026-12-30        # YYYY-MM-DD, the certificate is invalid after this day
  risk: high                 # low (default) | high
  owner: anna@example.com    # who signs high-risk facts
  subject: pro-plan-price    # optional: facts with the same subject must agree
  value: USD 49 per month    # optional: compared across facts with the same subject
  superseded_by: pricing-2027.md   # optional: never serve this fact, serve that one
  note: "confirmed: matched the live pricing page"
---
Pro plan: USD 49 per month.
```

## Validity

A fact is **valid** on day D when all of these hold:

1. it has a certificate and no `superseded_by`
2. `status` is `checked`
3. `source` is set
4. `expires` is set and `expires >= D`
5. if `risk: high`, `checked_by` is a `person:`

Everything else is invalid, with one reason: `no_cert`, `superseded`, `unconfirmed`, `no_source`, `no_expiry`, `expired`, `needs_sign`.

## Who may set what

| Action | Who | Result |
|---|---|---|
| `attest --result confirmed\|changed` | agent or person | low risk: `checked`, expires in `ttl_days.low` (90). High risk by an agent: `pending_sign`. |
| `attest --result refuted` | agent or person | `unconfirmed`, expiry unchanged |
| `sign` | person only | `checked`, expires in `ttl_days.high` (30) for high risk |

Evidence is required for every attest. A source is required unless the result is `refuted`.

## Receipts

Every read through `stet get`, `stet search` or MCP, and every attest or sign, appends one line to `.stet/receipts/YYYY-MM-DD.jsonl`:

```json
{"v":1,"id":"…","ts":"2026-11-30T10:00:00Z","kind":"read","agent":"agent:claude-code","tool":"search","query":"pro price",
 "facts":[{"file":"pricing.md","sha256":"…","valid":true,"expires":"2026-12-30","checked_by":"person:anna@example.com"}],
 "prev":"<sha256 of previous line>","sig":"<ed25519, base64>"}
```

- `facts` lists what was served, with the content hash at that moment.
- `prev` chains the lines, so a deleted or edited line breaks the chain.
- `sig` is Ed25519 over the canonical JSON (sorted keys) of all other fields. The key lives in `.stet/keys/`. Commit `public.pem`, never `private.pem`.
- `stet receipts verify` checks every signature and the chain.

## Checks (`stet check`)

| Code | Level | Meaning |
|---|---|---|
| NO_CERT | info (error with `--strict`) | nobody has checked this fact |
| BAD_FRONTMATTER / BAD_CERT | error | YAML or certificate does not parse |
| EXPIRED / NO_EXPIRY / NO_SOURCE | error | cannot be trusted |
| NEEDS_SIGN | error | high risk, no person signed |
| CONFLICT | error | same `subject`, different `value`, both valid |
| SUPERSEDED_TARGET_MISSING | error | `superseded_by` points nowhere |
| EXPIRING | warn | expires within `expiring_days` (7) |
| UNCONFIRMED | warn | marked unconfirmed |
| STALE_MARKER | warn | text says SUPERSEDED/OUTDATED/DEPRECATED but the certificate is valid |
