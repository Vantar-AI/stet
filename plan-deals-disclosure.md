# Plan: deals between certified agents, cancel and dispute, show only what is needed

Status: DRAFT for Malte's review (05.12.2026). No code before approval.
Rope-length: 1. This is signature and certificate code. `issuer.ts` and `keys.ts` changes are reviewed by a person.

## Why

Two certified agents close a deal: a buyer agent orders 40 units at USD 12 from a supplier agent. Later one side says "we do not want this anymore", or "our agent was not allowed to do that". Today nobody can show:

| Question after the deal | What answers it |
|---|---|
| Did both sides really agree, to exactly these terms? | Both agents signed the same terms (Part A) |
| Was each agent allowed to do it? | Mandate hash and limit in each certificate, checked at deal time |
| Was each certificate valid at that moment? | Certificate status at deal time, not today |
| Which price did they see? | Hashes of the facts each agent read (existing receipts) |
| Who wants out, and did the other side accept? | Signed cancel and accept-cancel records |

An insurer or a court needs exactly this table. Stet does not move or refund money. The payment provider does that (refund, chargeback). Stet gives the evidence for that decision.

## Rules (the answer to "can a deal be revoked?")

1. A signed deal is never deleted or revoked. A signature cannot be taken back. That is the point.
2. A party that wants out signs a **cancel** record that names the deal hash and a reason.
3. If the other party signs **accept-cancel**, the deal status is `cancelled`. If not, the status is `disputed`.
4. Revoking an agent's certificate later does NOT undo its past deals. Verify reports: certificate revoked before the deal = fail; revoked after = valid, with a warning that shows the date.
5. A deal above either mandate's `max_per_action` fails verify (`over_mandate`), even when both signed.

## Part A: signed deals (`stet deal`)

New file `src/deal.ts`. Format `stet-deal` v1:

```json
{
  "v": 1, "type": "stet-deal", "id": "deal_2026_…",
  "terms": { "action": "place_order", "amount": "480.00", "currency": "USD",
             "items": [{ "ref": "sku-118", "qty": 40, "unit": "12.00" }],
             "facts": [{ "origin": "supplier.example", "file": "pricing/sku-118.md", "sha256": "…" }] },
  "parties": [
    { "role": "buyer",  "agent": "agent:acme.com/buyer", "cert": "sac_2026_000004", "mandate_sha256": "…", "ts": "…", "sig": "…" },
    { "role": "seller", "agent": "agent:supplier.example/sales", "cert": "sac_2026_000009", "mandate_sha256": "…", "ts": "…", "sig": "…" }
  ]
}
```

- Each party signs canonical JSON of `{v, type, id, terms}` with its receipt key (the `receipt_key` in its certificate).
- Each side also writes a receipt of the new kind `deal` with the deal hash, so the deal sits in both receipt chains.
- Later records reference the deal hash: `{type: "stet-deal-cancel", deal_sha256, by, reason, ts, sig}` and `{type: "stet-deal-accept-cancel", …}`.

CLI:
- `stet deal offer --terms terms.json` writes the offer signed by this agent.
- `stet deal accept offer.json` adds the second signature.
- `stet deal cancel deal.json --reason "…"` and `stet deal accept-cancel cancel.json`.
- `stet deal verify deal.json [cancel.json …] [--online]` returns `valid | cancelled | disputed | invalid` with reasons: `bad_sig`, `cert_not_active_at_deal`, `over_mandate`, `terms_mismatch`, `revoked_after_deal` (warning).
- MCP tools `stet_deal_offer`, `stet_deal_accept`, `stet_deal_verify`, so agents can do this without the CLI.

Tests: two folders with two keys; tampered terms; one signature missing; amount over the limit; certificate revoked before and after; cancel without accept = disputed; cancel with accept = cancelled.

Known gap: `ts` is what each agent claims. An agent could backdate. Part C plus a public log (Azul idea) fixes this later by putting the deal hash into a timestamped log.

## Part B: Merkle proof for one receipt (`stet receipts prove`)

Today the receipt chain is a line of hashes. To show one receipt, you must hand over the whole chain. An insurer should see the deal receipt and nothing else.

- Add a signed **checkpoint**: a Merkle root (RFC 9162 tree, the Certificate Transparency method) over all receipts up to line N, signed with the folder key. Written at each `stet receipts checkpoint` and on a schedule.
- `stet receipts prove <receipt-id>` outputs the receipt, the inclusion proof and the checkpoint.
- `stet receipts verify-proof proof.json --key public.pem` checks it without the other receipts.

This is not zero-knowledge maths. It is the cheap, standard way to show one item of a list. It is also the base for the public log later.

## Part C: show only the fields you need (selective disclosure)

The SD-JWT method (IETF): the issuer signs salted hashes of some fields. The agent keeps the salts and values, and reveals only the ones a site needs.

| Always visible (accountability) | Can stay hidden until needed |
|---|---|
| serial, level, issuer, expires, keys | the full mandate summary (actions, every limit) |
| operator legal name and domain | the responsible person |
| status_uri | the declared purpose, model, host |
| | check evidence hashes |

Example: a shop sees "limit per order ≤ USD 500 for place_order" and the operator, but not the other actions or the person's name.

- New certificate field `_sd: ["<sha256(salt|name|value)>", …]` plus `sd_alg: "sha-256"`. Version `v: 2` for such certificates, so 0.9 verifiers do not misread them.
- `stet agent present --reveal mandate.limits.place_order` builds the presentation.
- `stet agent verify` accepts a presentation and recomputes the hashes.
- Touches `issuer.ts` (signing) and `agentverify.ts`: person review.

## Part D: real zero-knowledge (watch, do not build)

- Unlinkable proof "a person delegated this agent" without naming the person or tracking them across sites. That is what TAD wants. Cloudflare points to the MOLE draft (draft-jms-mole-architecture) and Privacy Pass.
- Range proofs ("amount ≤ limit" without the amount) need ZK circuits. That is weeks of work, and no buyer asks for it yet.
- Plan: read the TAD whitepaper and MOLE when they publish. Adopt their standard. Do not build our own circuits.

## Order and size

| Step | Part | Size | Why this order |
|---|---|---|---|
| 1 | A: deal offer, accept, verify, receipts kind `deal` | 2 days | The finance and insurance use case. It works alone. |
| 2 | A: cancel, accept-cancel, `disputed` | 1 day | Your question: what happens when one side wants out |
| 3 | B: checkpoints and inclusion proofs | 1 to 2 days | Lets you hand one deal to an insurer |
| 4 | C: selective disclosure, cert v2 | 2 days | Privacy for operators. It touches issuing code. |
| 5 | Site: `/solutions/finance` and `/solutions/agentic-commerce` get a "When a deal is disputed" row. A `deal` case in `stet behave` (the agent must not sign above its limit). | half a day | Only after the code works |

Release: 0.10.0 after steps 1 to 3, 0.11.0 after step 4. Each release needs your npm approval.

## Open questions for Malte

1. Is "cancelled only when both sign, else disputed" right? The other option is a time window, for example 24 h in which one side alone may cancel.
2. Should the deal format also carry a payment reference (Stripe PaymentIntent id, invoice number), so the insurer can match it to the money?
