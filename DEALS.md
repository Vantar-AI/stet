# Deals between agents

Status: draft. v1 since stet 0.10, v2 since 0.24. Schema of v2: [`schema/deal.v2.schema.json`](schema/deal.v2.schema.json). Test vectors: [`test/vectors/deal/`](test/vectors/deal/).

Two agents close a deal: a buyer agent orders 40 units at USD 12 from a supplier agent. Both agents sign the same terms with their receipt keys. Later one side may want out. Stet never deletes or revokes a deal. The side that wants out signs a cancel record. The deal, the cancel records and both certificates are the evidence an insurer, a payment provider or a court reads.

Stet does not move or refund money. The payment provider does that. Stet shows who agreed to what, under which mandate, and who asked to cancel.

## Deal (`stet-deal` v2, since 0.24)

A v2 offer names the agent it is for. Make every new deal as v2: `stet deal offer --to <their certificate>`. Without `--to` the offer is v1, as before 0.24, and Stet says that any agent can accept it.

```json
{
  "v": 2, "type": "stet-deal", "id": "deal_20261205_a1b2c3d4e5f6",
  "terms": {
    "action": "place_order", "amount": "480.00", "currency": "USD",
    "items": [{ "ref": "sku-118", "qty": 40, "unit": "12.00" }],
    "facts": [{ "origin": "supplier.example", "file": "pricing/sku-118.md", "sha256": "…" }],
    "payment": { "provider": "stripe", "ref": "pi_…" },
    "cancel": { "mode": "window", "hours": 24 }
  },
  "to": { "agent": "agent:supplier.example/sales", "cert_sha256": "…" },
  "parties": [
    { "role": "buyer", "agent": "agent:acme.com/buyer", "cert": "sac_2026_000004", "cert_sha256": "…", "mandate_sha256": "…", "ts": "…", "approval": { "type": "stet-approval", "…": "…" }, "sig": "…" },
    { "role": "seller", "agent": "agent:supplier.example/sales", "cert": "sac_2026_000009", "cert_sha256": "…", "mandate_sha256": "…", "ts": "…", "sig": "…" }
  ]
}
```

| Field | Rule |
|---|---|
| `id` | `deal_<YYYYMMDD>_<12 hex>`, made by the party that offers. Any other shape is refused: the id names the deal files on both sides |
| `terms.action` | A mandate action, for example `place_order` |
| `terms.amount`, `currency` | Decimal string and ISO currency. Compared exactly with each mandate's `max_per_action` and `max_per_day` |
| `terms.facts` | Optional. The facts (with hashes) the price came from |
| `terms.payment` | Optional. The payment reference, so the deal can be matched to the money |
| `terms.cancel` | `mutual` (default): cancelled only when both sign. `window` with `hours`: inside the window one side is enough. The business picks it per deal |
| `to` | v2, always: the id and the certificate hash (sha256 of the canonical certificate) of the party that the offer is for. The name alone is not enough: anyone can make a self-declared certificate with it |
| `parties[].cert_sha256` | sha256 of the canonical certificate the party used |
| `parties[].approval` | v2: the signed yes of a person ([RECEIPTS.md](RECEIPTS.md), Signed approvals), when the party's mandate asks for one |
| `parties[].sig` | Signature over canonical JSON (below) with the `receipt_key` of the party's certificate. No party field can be edited later |

In v2 a field that no signature covers makes the deal `bad_format`. The terms may have more fields: both signatures cover all of them.

What each party signs. `party` is its own entry without `sig`:

| | First party | Second party | Deal hash (`deal_sha256`) |
|---|---|---|---|
| v1 | `{v, type, id, terms, party}` | `{v, type, id, terms, party}` | sha256 of `{v, type, id, terms}` |
| v2 | `{v, type, id, terms, to, party}` | `{v, type, id, terms, to, deal_sha256, party}` | sha256 of what the first party signed |

In v2 the hash names one offer: both certificates, the terms and the time of the offer. The same terms offered again are another deal, and a cancel record of the first one says nothing about the second. In v1 two offers with the same id and terms have the same hash.

Each party also writes a receipt with `kind: "deal"` and this hash, so the deal sits in both receipt chains.

stet 0.23 and before refuse a v2 deal (`bad_format`). They never call it valid.

## Before Stet signs (since 0.24)

A signed deal is an action of the agent. `stet deal offer`, `stet deal accept` and the MCP tools sign only what [`stet act check`](RECEIPTS.md) allows. The steps, in this order:

1. The STOP file. A stopped agent signs no offer, no acceptance and no agreement to a cancel. It can still ask for a cancel.
2. The certificate: its status when it is from an issuer, and the one of `STET_CERT`; the key of this folder; the dates. A revoked certificate signs nothing, also when the registry cannot be read now and this folder or this machine saw the revocation before. When nobody can tell the status, `--cert` and `STET_CERT` refuse; for the certificate in `.stet/agent/` the answer says it (`own_certificate_status`).
3. The mandate: action, amount, today's sum, `arg_rules` on the terms, `expires`. An action with a `certified_agent` or a `payee_list` rule, or with a `history` rule, cannot be used for a deal. `--mandate <file>` or `STET_MANDATE` gives the file, which must have the hash in the certificate. Without them the copy in `.stet/agent/mandate.json` counts, when it has that hash. Else the mandate summary in the certificate decides; it does not have the end date of the mandate, and the answer says so (`mandate_end`). A certificate with hidden fields, or a folder that needs a signed mandate, needs the file.
4. For a v2 deal: the finished deal in memory, checked with the rules of `stet deal verify` as if this side had signed it. When verify would call it invalid, nothing is signed, no person is asked and no amount is counted. The other party writes the time of its offer. So an offer that is dated before the first day of this agent's certificate is refused: both certificates must be good on both days. After the signature the same rules run once more, before the signature leaves.
5. A person, when the mandate asks for one.
6. The amount is reserved ([RECEIPTS.md, Reserved amounts](RECEIPTS.md#reserved-amounts-since-024)), so two deals at the same moment cannot both use the last of a daily limit.
7. Two receipts: an `act` receipt (tool `stet_deal_offer` or `stet_deal_accept`, `args_sha256` = hash of the draft) and the `deal` receipt. When the log cannot be written, no signature leaves.

Refused: exit 3. A person must approve: exit 4. Over MCP both are an error with the reason. An offer counts for the daily limit when it is signed, also when nobody accepts it. A later tool call with the same action counts again: give the payment its own action in the mandate.

### When a person must approve

Stet writes the draft to `.stet/deals/<id>.<hash>.draft.json` (or `.accept-draft.json`) and prints the `stet act approve` command for it. The other party chooses the id of an offer, so the hash of the draft is in the file name, and the command names the full hash (`--args-sha256`): when the file is not the one that Stet asked about, nothing is approved. Read the file that the command names. The draft is all that the agent is about to sign, except the time:

```json
{ "v": 1, "type": "stet-deal-draft", "deal": { "v": 2, "type": "stet-deal", "id": "…", "terms": {}, "to": {} }, "party": { "role": "buyer", "agent": "…", "cert_sha256": "…" } }
```

For an acceptance it also has `first_party`: the entry of the first party without `sig`. `args_sha256` of the approval is the sha256 of the canonical draft. So a yes holds for this deal, this role and this certificate, once. In a v2 deal the approval, with the id of the person who approved, is part of the signed deal, so the other party sees it.

```
stet deal offer --terms terms.json --to seller.json          # exit 4: the draft and the command
stet act approve … --out approval.json                       # a person, with the person's key
stet deal offer --draft .stet/deals/<id>.<hash>.draft.json --approval approval.json
stet deal accept offer.json --certs buyer.json --approval approval.json   # the same for an acceptance
```

When the mandate lists no `approvers`, a person runs the command with `--approved-by person:<email>`. That is a name without a signature: MCP does not take it, and `stet deal verify` says that nobody can check it. Whoever has a shell in this folder, also the agent, can type this name. For a real control list `approvers` in the mandate.

### Before an acceptance

- A v2 offer needs the first party's certificate (`--certs`). Stet checks the first party as `stet deal verify` does, and signs nothing when the offer does not hold: signature, certificate, mandate, limits, approval. A certificate from an issuer needs `--issuer <stet-issuer.json>` (no network) or `--online`.
- The deal is complete at the acceptance, so the first party's certificate must be good today too, not only on the day that its offer names. An expired one is refused. A revoked or renewed one is refused with `--online`; without it the answer says that nobody asked.
- A v1 offer without `--certs` is still signed, with `offer_signature: "not_checked"` and the point `offer`. Give the certificate.
- An offer with a time in the future is not signed. `stet deal offer --to` refuses a certificate that is not good today.
- An offer is accepted once per folder: two folders with the same key and certificate do not know of each other. The signed deal is in `.stet/deals/<id>.json`; the same command gives it back (`already_signed`) and makes no second signature, also when two run at once. `--out` is a copy. An id stands for one offer: another one with the same id is refused.

## Cancel records

```json
{ "v": 1, "type": "stet-deal-cancel", "deal_sha256": "…", "agent": "agent:acme.com/buyer", "reason": "ordered by mistake", "ts": "…", "sig": "…" }
{ "v": 1, "type": "stet-deal-accept-cancel", "deal_sha256": "…", "agent": "agent:supplier.example/sales", "cancel_sha256": "…", "ts": "…", "sig": "…" }
```

Both agree when the other party accepts this very cancel (`cancel_sha256`), or signs a cancel of its own. The order of the records says nothing.

## Status

| Status | When |
|---|---|
| `valid` | Both signatures match, both certificates match, the deal fits both mandates, no cancel |
| `cancelled` | Both parties agreed to cancel, or one side cancelled inside the window and the checker gave the time when it received the cancel (`--cancel-received`) |
| `disputed` | A cancel that the other party did not accept (with `mutual`, or outside the window, or inside it by the clock of the one that cancels only); an agreement to a cancel that is not there; a certificate that was revoked later because its key was stolen |
| `invalid` | One of the reasons below |

| Reason | Meaning |
|---|---|
| `bad_format` | Not a deal, an unsigned field, a time that is not UTC, or a limit that is not a decimal |
| `missing_party`, `wrong_party` | Only one side signed; or (v2) another agent or certificate than `to` signed |
| `bad_sig`, `bad_cancel` | A signature does not match the deal or the record |
| `cert_mismatch`, `mandate_mismatch` | The certificate or the mandate is not the one that the party named |
| `cert_not_valid_at_deal` | A certificate did not hold on the day when its party signed, or (v2) on the day of the offer or on the day when the deal was complete, the day of the later signature |
| `issuer_not_given` | The certificate is from an issuer, and there is no `--online` and no `--issuer <stet-issuer.json>`: nobody knows whose signature it is |
| `action_not_in_mandate`, `over_mandate`, `currency_mismatch` | Outside a mandate: every limit for the action must hold, also the limit of a whole day; in v2 also `arg_rules` |
| `bad_time` | v2: the acceptance is dated before the offer, or a signature is dated in the future (more than 5 minutes) |
| `approval_missing` | v2: the mandate asks a person, and the party has no good approval for this deal |
| `bad_disclosure`, `limit_hidden` | [AGENT-CERT.md](AGENT-CERT.md), Hidden fields |

- A deal over either party's limit is invalid even when both signed.
- With `--online`, each certificate is checked on the deal date. That is the very certificate the party signed with, found by its `cert_sha256`: another certificate with the same serial does not answer for it, and does not count for a cancel record.
- Revoked after the deal: the deal stands, with a warning that shows the time, when the reason leaves the key good. Revoked later for `key_compromise` (or an unknown reason): `disputed`, because who has the key can write any time. Revoked or expired before: invalid.
- A self-declared certificate is accepted, and said: Stet did not check that operator.
- v1 deals keep their status from before 0.24 where the format cannot show more: a cancel inside the window by the sender's clock is `cancelled`, and a missing approval is a point, not a reason.

## Not checked (since 0.24)

`valid` says that nothing in the files is wrong. `not_checked` (and the first line of `stet deal verify`) says what this check could not see:

| Code | Meaning |
|---|---|
| `counterparty` | v1: each side signed the terms, not who the other side is. Ask both |
| `certificate_status` | No `--online`, or a self-declared certificate |
| `approval` | A person must approve by the mandate, and nobody can check that one did (v1, no `approvers`, or a hidden field) |
| `no_limit` | The mandate has no limit for the action, or the certificate has no summary |
| `counterparties_text` | The mandate says in words with whom the agent may deal |
| `arg_rules` | v1: the mandate does not allow these terms by its argument rules |
| `cancel_time` | A cancel inside the window by the clock of the one that cancels |
| `deal_time` | v1: the acceptance is dated before the offer, or a signature is dated in the future |
| `certificate_dates` | v1: a certificate was good when its party signed, but not on the day of the offer or not on the day when the deal was complete |
| `unsigned_field` | v1: the file has a field that nobody signed |

`stet deal offer` and `stet deal accept` have the same list for what they could not check before the signature. There it also has `own_certificate_status`, `mandate_end`, `daily_sum` (since 0.28: the mandate adds up calls with `approval_sum_by` or allows a call once with `once_by`, and a deal file does not show the other calls), `offer` (no certificate of the first party) and `limit_hidden`: this agent's certificate hides fields, so others see that the deal is inside its mandate only when it shows them (`stet agent present --reveal`).

`--strict` (MCP: `strict: true`) fails for each of them: use it when a program decides. A deal file never shows a daily total, the real time, or a cancel that nobody gave you. A file with a key twice is refused.

## Commands

```
stet deal offer --terms terms.json --to seller.json   # buyer signs an offer for this seller
stet deal accept offer.json --certs buyer.json        # seller checks the buyer, then adds its own signature
stet deal cancel deal.json --reason "…"               # one side asks to cancel
stet deal accept-cancel deal.json cancel.json         # the other side agrees
stet deal bundle deal.json cancel.json --certs buyer.json,seller.json
stet deal verify bundle.json --online --strict
```

MCP: `stet_deal_offer`, `stet_deal_accept`, `stet_deal_verify`.

## What verify checks on each certificate

- The certificate in the bundle must hash to `cert_sha256` and must itself be genuine: signed by a trusted Stet issuer key (or, if self-declared, by its own `receipt_key`) and inside its validity dates on the party's `ts`, on the day of the offer and on the day of the later signature (v1: `certificate_dates` for the last two). An edited copy of a real certificate fails with `cert_not_valid_at_deal`.
- A limit in the mandate that is not a plain decimal (`"500.00"`) fails with `bad_format`.

## Known limits

- Times are what each agent claims. An agent could backdate a cancel. A public, timestamped log of deal hashes will close this.
- The two parties write the times. When both lie together, they can date a deal back. A late time of the second party also moves the end of the cancel window.
- An offer that nobody accepts counts for the daily limit until midnight UTC.
- `stet deal verify` cannot add up the deals of a day: only the agent's own folder knows them. The gate checks today's sum before it signs. One deal over the limit of a whole day is always `over_mandate`.
- The gate runs in the agent's folder, with the agent's key. A person who has the key can sign without it. `stet deal verify` then finds a deal over the limits or without an approval, but not a broken daily sum.
- `to` says which certificate, not that the agent behind it is honest or that the operator exists: check the certificate.
