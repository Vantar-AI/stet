# Deals between agents

Status: draft v1 (stet 0.10.0).

Two agents close a deal: a buyer agent orders 40 units at USD 12 from a supplier agent. Both agents sign the same terms with their receipt keys. Later one side may want out. Stet never deletes or revokes a deal. The side that wants out signs a cancel record. The deal, the cancel records and both certificates are the evidence an insurer, a payment provider or a court reads.

Stet does not move or refund money. The payment provider does that. Stet shows who agreed to what, under which mandate, and who asked to cancel.

## Deal (`stet-deal` v1)

```json
{
  "v": 1, "type": "stet-deal", "id": "deal_20261205_a1b2c3d4e5f6",
  "terms": {
    "action": "place_order", "amount": "480.00", "currency": "USD",
    "items": [{ "ref": "sku-118", "qty": 40, "unit": "12.00" }],
    "facts": [{ "origin": "supplier.example", "file": "pricing/sku-118.md", "sha256": "…" }],
    "payment": { "provider": "stripe", "ref": "pi_…" },
    "cancel": { "mode": "window", "hours": 24 }
  },
  "parties": [
    { "role": "buyer", "agent": "agent:acme.com/buyer", "cert": "sac_2026_000004", "cert_sha256": "…", "mandate_sha256": "…", "ts": "…", "sig": "…" },
    { "role": "seller", "agent": "agent:supplier.example/sales", "cert": "sac_2026_000009", "cert_sha256": "…", "mandate_sha256": "…", "ts": "…", "sig": "…" }
  ]
}
```

| Field | Rule |
|---|---|
| `terms.action` | A mandate action, for example `place_order` |
| `terms.amount`, `currency` | Decimal string and ISO currency. Compared exactly with each mandate's `max_per_action` |
| `terms.facts` | Optional. The facts (with hashes) the price came from |
| `terms.payment` | Optional. The payment reference, so the deal can be matched to the money |
| `terms.cancel` | `mutual` (default): cancelled only when both sign. `window` with `hours`: inside the window one side is enough. The business picks it per deal |
| `parties[].sig` | Ed25519 over canonical JSON of `{v, type, id, terms, party}`, where `party` is this party's own `{role, agent, cert, cert_sha256, mandate_sha256, ts}`, with the `receipt_key` of the party's certificate. No party field can be edited later. |
| `parties[].cert_sha256` | sha256 of the canonical certificate the party used |

The deal hash (`deal_sha256`) is the sha256 of canonical `{v, type, id, terms}`. Each party also writes a receipt with `kind: "deal"` and this hash, so the deal sits in both receipt chains.

## Cancel records

```json
{ "v": 1, "type": "stet-deal-cancel", "deal_sha256": "…", "agent": "agent:acme.com/buyer", "reason": "ordered by mistake", "ts": "…", "sig": "…" }
{ "v": 1, "type": "stet-deal-accept-cancel", "deal_sha256": "…", "agent": "agent:supplier.example/sales", "cancel_sha256": "…", "ts": "…", "sig": "…" }
```

## Status

| Status | When |
|---|---|
| `valid` | Both signatures match, both certificates match, the action and amount fit both mandates, no cancel |
| `cancelled` | A cancel, and the other party accepted it, or the cancel came inside the window |
| `disputed` | A cancel that the other party did not accept, outside a window (or with `mutual`) |
| `invalid` | `bad_sig`, `missing_party`, `cert_mismatch`, `mandate_mismatch`, `action_not_in_mandate`, `over_mandate`, `currency_mismatch`, `cert_not_valid_at_deal`, `bad_cancel`, `bad_disclosure`, `limit_hidden` (AGENT-CERT.md, Hidden fields) |

- A deal over either party's limit is invalid even when both signed.
- With `--online`, each certificate is checked on the deal date. A certificate revoked after the deal: the deal stands, with a warning that shows the revocation time. Revoked or expired before: invalid.
- A self-declared certificate is accepted with a warning: Stet did not check that operator.

## Commands

```
stet deal offer --terms terms.json            # buyer signs
stet deal accept offer.json                   # seller adds its signature
stet deal cancel deal.json --reason "…"       # one side asks to cancel
stet deal accept-cancel deal.json cancel.json # the other side agrees
stet deal bundle deal.json cancel.json --certs buyer.json,seller.json
stet deal verify bundle.json --online
```

MCP: `stet_deal_offer`, `stet_deal_accept`, `stet_deal_verify`.

## What verify checks on each certificate

- The certificate in the bundle must hash to `cert_sha256` and must itself be genuine: signed by a trusted Stet issuer key (or, if self-declared, by its own `receipt_key`) and inside its validity dates on the party's `ts`. An edited copy of a real certificate fails with `cert_not_valid_at_deal`.
- A limit in the mandate that is not a plain decimal (`"500.00"`) fails with `bad_format`.
- A cancel signed by each party counts as both agreeing: `cancelled`.

## Known limits

- Times are what each agent claims. An agent could backdate a cancel. A public, timestamped log of deal hashes will close this.
- Stet checks the limit per action. It does not add up deals against a daily limit across counterparties.
