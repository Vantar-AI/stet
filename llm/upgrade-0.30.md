# Stet: upgrade from 0.29 to 0.30

What it is for: update Stet, and let an agent order only from agents with a good certificate.

You must change nothing. Facts, keys, receipts, mandates and certificates of older versions are read as before.

## 1. Update and look

```sh
# NOT RUN IN THE TEST: it installs from npm
npm i -g @stetdev/stet@latest
```

```sh
stet --version
# exit 0
stet init
# exit 0
```

## 2. What is new

**A rule for the seller.** An agent that buys from another agent can forget to check it, or a text can talk it out of the check. Now the mandate can ask for the certificate. This is the part to add:

```json
{
  "arg_rules": {
    "place_order": {
      "seller": { "certified_agent": "verified" },
      "item": { "any": true }
    }
  }
}
```

- The person who writes the mandate decides if the rule is in it. An agent must not add it or take it out.
- `stet gateway` and `stet act check` then look up the agent in `seller` before each order. Revoked, expired, self-declared, not in the registry, or no answer: denied.
- `audited` in place of `verified` asks for the higher level. With `"on_fail": "ask"` a person can approve one order.
- An action with this rule cannot be used for a deal (`stet deal`).

**A faster check of receipts.** `stet receipts verify` and all checks of a receipt log read each public key once. In a test with 8,651 receipts it took 0.5 seconds in place of 2.8. The result is the same.

## 3. What is different

- **An older version of Stet refuses a mandate or a certificate with the new rule** (the certificate as `bad_format`). So the other side needs 0.30 too. Add the rule to a certificate only when those who check it have updated.
- **The certificate of another agent** (`--for`): when the one in the cache is revoked, expired or replaced, Stet asks the registry once more. Until 0.29, an agent with a new certificate could stay denied.
