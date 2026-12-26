# Stet: what a buyer or an auditor will ask

What it is for: answer the 16 questions about your agent before somebody asks them, and set your own rule for the agents of others.

## 1. See where you stand

A mandate says what the agent may do. A person decides the values.

```sh
mkdir pay && cd pay
stet init
# exit 0
```

```sh
# PERSON ONLY: two people make their keys. Jane signs the mandate, Ben approves large payments
stet person keygen --out ~/.stet-jane
# exit 0
stet person keygen --out ~/.stet-ben
# exit 0
stet person add person:jane@example.com --pub ~/.stet-jane/person.pub.pem
# exit 0
stet pin
# exit 0
stet mandate new mandate.json --agent agent:example.com/pay --by person:jane@example.com --action payment.send --amount-actions payment.send --max-per-action 500 --max-per-day 2000 --currency EUR --approval-over "250.00 EUR" --approver person:ben@example.com=$HOME/.stet-ben/person.pub.pem
# exit 0
stet mandate sign mandate.json --by person:jane@example.com --key ~/.stet-jane/person.pem
# exit 0
```

```sh
stet agent init --id agent:example.com/pay --operator "Example Inc" --domain example.com --mandate mandate.json --responsible person:jane@example.com
# exit 0
stet ready --offline
# exit 0
# shows "ready": true
# shows "not_checked"
```

For each question: `answer`, `findings` (who says so, and why) and `next` (what closes the gap). `order.ready` says if everything for the level Verified is there. `--lang de` gives German text.

## 2. Test yourself against the rule of a buyer

```sh
stet ready --offline --rule payments
# exit 1
# shows "fits": false
# shows "missing"
```

The examples are `payments`, `accounting` and `customer-service`. A buyer can give you their own file. The rule is judged as a buyer sees you, without your log. Before you have a certificate from Stet, most answers are only the word of the company, and a rule for payments does not accept that.

## 3. Answer what no record can show

```sh
stet agent self-declare
# exit 0
cat > answers.json <<EOF
[{ "id": "people_review", "answer": "yes", "on": "$(date -u +%F)", "note": "Finance reviews 20 payments each week." }]
EOF
```

```sh
# PERSON ONLY: the person who signed the mandate signs the answers of the company
stet answers sign answers.json --by person:jane@example.com --key ~/.stet-jane/person.pem --out signed-answers.json
# exit 0
```

```sh
stet ready --offline --answers signed-answers.json
# exit 0
# shows Finance reviews 20 payments each week.
```

Write only what is true today. An LLM may collect the text, but it must not sign, and it must not answer "yes" for a person.

Answers are bound to one certificate. After a new certificate the person signs again.

## 4. You are the buyer

```sh
stet agent verify .stet/agent/self-declared.json --offline --require payments
# exit 1
# shows "fits": false
```

Exit 0 only when the certificate is valid and the rule is met. Exit 1: not valid or not met, and `rule.missing` says why. Exit 2: nothing was decided.

Your own rule, for example `our-rule.json`:

```json
{ "v": 1, "type": "stet-rule", "name": "our agents", "need": [{ "id": "company_known", "accept": ["stet"] }, { "id": "stop_tested", "accept": ["stet", "independent"], "max_age_days": 90 }], "auditors": ["audit-firm.example"] }
```

`accept` says whose word is enough: `company`, `records`, `stet`, `independent`, `other`. A company counts as `independent` only when it is in your `auditors`, or when Stet accredited it as a tester.

## 5. You are the auditor

Compare the payments of the bank or the ERP with the receipts of the agent:

```sh
printf 'date;amount;currency;ref\n%s;9900,00;EUR;Consulting May\n' "$(date -u +%F)" > bank.csv
stet report --audit --from "$(date -u +%F)" --to "$(date -u +%F)" --questions --ledger bank.csv --map date=date,amount=amount,currency=currency,ref=ref,decimal=comma --paper paper.md
# exit 1
# shows "no_receipt"
# shows Consulting May
```

When the file has the account of the receiver, add `account=<column>` to `--map`, and give the arguments of the calls with `--ledger-args <args.jsonl>`. Then a payment to another account than the call named is shown.

Give only the payments of the agent: the file of its account, or of its user in the ERP. A payment that a person made has no receipt, and it is shown. Read each one.

The working paper is a list of evidence. It is not an audit opinion.
