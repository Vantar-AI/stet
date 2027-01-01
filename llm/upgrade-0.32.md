# Stet: upgrade from 0.31 to 0.32

What it is for: update Stet, and let it look at who is paid, and how often.

Facts, keys, receipts, mandates and certificates of older versions are read as before. **Nothing changes until a person puts one of the new rules into the mandate.**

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

**The first payment to a new account waits for a person, and a loop stops.** Two rules in the mandate:

```json
{
  "history": [
    { "action": "payout", "first_time_by": ["iban"], "approval_days": 90 },
    { "action": "payout", "max_calls": 20, "per_minutes": 60 }
  ]
}
```

`approval_days` can be left out. Then an approval has no end. `stet mandate new` writes the rules with `--first-time-by iban --approval-days 90 --max-calls 20/60`.

**A list of payees that a person signs.** `"arg_rules": { "payout": { "iban": { "payee_list": "suppliers", "on_fail": "ask" } } }`: an account that is not on the list waits for a person. The person changes the list with `stet payee add`, and the mandate stays the same. Two things come first:

- **The list must be there and signed.** Without it each of these payments is denied. So the person runs `stet payee add` before the mandate has the rule.
- **Each other argument of the action needs a rule too**, for example `"invoice": { "any": true }`. A call with an argument that has no rule is denied.

**You can stop a payee at once.** `stet payee block "<account>" --list suppliers` needs no signature, because it can only stop a payment.

**Try a new mandate first.** This mandate has no calls in the log yet, so the answer says that there was nothing to compare (exit 1):

```sh
stet mandate new new.json --agent agent:example.com/payments --by person:owner@example.com --action payout --amount-actions payout --max-per-action 500.00 --max-per-day 2000.00 --currency EUR --first-time-by iban --max-calls 20/60
# exit 0
stet act replay --mandate new.json
# exit 1
```

In a folder with receipts it shows which calls the new mandate would have stopped, and which it would have let through. It changes nothing.

## 3. Before you use a new rule

- **Update each place that reads the mandate first**: the gateway, the hooks, and those who check your receipts or your certificate. Stet 0.31 and older refuse a mandate with a new rule, so no call gets an allow.
- **`first_time_by` starts with no known payee.** Payments from before the rule do not name their payee, so each payee waits for a person once. Many payees at one time: put them on a payee list (`stet payee add --from <file>`), and a person signs once.
- **`stet gateway` needs `approvers`** in the mandate. Without them nobody can approve the first payment, so it stays blocked.
- **`@stetdev/eve` 0.1.1 does not have the new rules.** It refuses a mandate with one of them.
