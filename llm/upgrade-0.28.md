# Stet: upgrade from 0.27 to 0.28

What it is for: update Stet, and use new rules for agents that pay.

Facts, keys, receipts, mandates and certificates of older versions are read as before.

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

## 2. What can look different

| What you see | Why | What to do |
|---|---|---|
| A payment waits for a person: `nobody knows if it worked` | The same payment (same action and arguments) was sent in the last 24 hours, and its result is not known. Before, it ran a second time | A person looks into the payment system, then approves the call or not. Do not change an argument to get through |
| A program sends two equal payments at the same moment, and the second one waits | The first one has no result yet | Give each payment its own reference, or make the second one after the first |
| You use the hook files of Stet (`stet_hooks.py`, `stet_guardrails.py`) | They now give the arguments to the check. The old files do not, so this rule and `approval_sum_by` do not work with them | Update your copy: they are not part of the npm command |
| Without `approvers` in the mandate, such a payment stays stopped for 24 hours | Nobody can approve in the gateway | Put `approvers` into the mandate. This is a decision of a person |
| `requester_cert_missing` and `receipts_unchecked` in place of `requester_not_allowed` and `bad_receipts` | The certificate of the agent that asked was not given. Nothing says that the call was wrong. The result is still not valid | Give `--for-cert <file>` |
| A note at the top of the audit report about bank payments | Not each payment matched. The result line is only about the log | Look at the payments that the report lists |
| `The yes of … does not count` with `--approved-by` | An earlier call for the same thing is in the log, and Stet cannot tell if the person knew of it | Ask the person again with the new reason. Then give `--asked-at` with the `asked_at` of that answer. The hook files of 0.28 do this |

## 3. New: payments that belong together

An agent that pays one invoice in five parts stays under `human_approval_over` each time. A limit can add up the calls of a day with the same account. A person decides on the amount and the argument:

```sh
cat > mandate.json <<EOF
{
  "v": 1,
  "type": "stet-mandate",
  "agent": "agent:example.com/payments",
  "signed_by": "person:owner@example.com",
  "actions": ["payout"],
  "limits": [{ "action": "payout", "currency": "EUR", "max_per_action": "5000.00", "max_per_day": "20000.00", "approval_over": "1000.00", "approval_sum_by": ["iban"] }]
}
EOF
stet act check --action payout --amount 800.00 --currency EUR --mandate mandate.json --args '{"iban": "DE89370400440532013000", "ref": "INV-1"}'
# exit 0
# shows "decision": "allow"
stet act record --action payout --amount 800.00 --currency EUR --mandate mandate.json --agent agent:example.com/payments --decision allow --args '{"iban": "DE89370400440532013000", "ref": "INV-1"}'
# exit 0
stet act check --action payout --amount 800.00 --currency EUR --mandate mandate.json --args '{"iban": "DE89 3704 0044 0532 0130 00", "ref": "INV-1 part 2"}'
# exit 4
# shows today with the same
```

- A mandate with these fields is another file: the person signs it again, then `stet agent init` and a new certificate.
- Receipts from before do not name the value. Under the new certificate `stet agent verify --receipts` says `args_unchecked` for them. This is right: nobody added them up. Check them with the old certificate, so make the last report with it before you change.
- Update Stet on each machine first. Stet 0.27 and before refuse such a mandate, and nothing is allowed there.
- Name an argument that the agent cannot change without a result: the account, not the reference.

## 4. New: pay each invoice once

Two copies of an agent can take the same invoice. The second payment is a normal one for Stet, until the mandate says which arguments name a payment:

```sh
cat > once.json <<EOF
{
  "v": 1,
  "type": "stet-mandate",
  "agent": "agent:example.com/payments",
  "signed_by": "person:owner@example.com",
  "actions": ["transfer"],
  "limits": [{ "action": "transfer", "currency": "EUR", "max_per_action": "5000.00", "max_per_day": "20000.00", "once_by": ["iban", "invoice"] }]
}
EOF
stet act record --action transfer --amount 480.00 --currency EUR --mandate once.json --agent agent:example.com/payments --decision allow --args '{"iban": "DE89370400440532013000", "invoice": "INV-7"}'
# exit 0
stet act check --action transfer --amount 480.00 --currency EUR --mandate once.json --args '{"iban": "DE89370400440532013000", "invoice": "INV-7"}'
# exit 4
# shows was made already
stet act check --action transfer --amount 480.00 --currency EUR --mandate once.json --args '{"iban": "DE89370400440532013000", "invoice": "INV-8"}'
# exit 0
```

- All values together name the payment: two suppliers can have the same invoice number.
- Receipts from before do not name the payment. Under the new certificate they are `args_unchecked`, as in section 3. And for 24 hours after your last old payment, each payment asks a person.
- `--approver` in `stet mandate new --once-by iban,invoice` names who can approve a second payment. Without one it stays blocked in the gateway.
- It looks at every receipt in the folder. Do not move old receipt files away.
- A payment that failed can be made again. After a good or unknown result a person must approve.

## 5. Also new

| Task | How |
|---|---|
| One action in EUR and in USD | One limit for each currency. `approval_over` gives each its own amount for approvals |
| Find a payment to another account than the call named | `stet report --audit --ledger <file> --map …,account=<column> --ledger-args <args.jsonl>` |
| Give the file of an agent from the registry to a deal | `stet deal offer --to <file>` takes it as it is |
