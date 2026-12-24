# Answers for buyers and auditors

A certificate says who runs an agent and what it may do. A buyer or an auditor asks more: can somebody stop it, does a second person approve, does the log hold every payment? Since 0.26 Stet has a fixed list of 16 questions for this, and says for each one: the answer, who stands behind it, and what closes the gap.

`stet ready` is a **readiness check**. It is not an audit, and no output of Stet is an audit opinion. Stet gives no score: one weak point is not made good by many strong ones.

## The answers

| Answer | Meaning |
|---|---|
| `yes` | At least one source says yes, and no source says no |
| `no` | At least one source says no. A yes of another source does not cover it, and both are shown |
| `not_checked` | Nobody checked it, or the records do not show it |
| `does_not_apply` | Stet or another company says that the question does not apply. The company itself cannot say this |

## Who stands behind an answer

| Source | Meaning |
|---|---|
| `company` | The company says so, or it named the build itself |
| `records` | Calculated from signed records by the person who runs the command |
| `stet` | Checked by Stet for a certificate, or signed with an issuing key of Stet |
| `independent` | An accredited tester, or a company that **you** name as an auditor |
| `other` | A third party that you did not name |

`records` holds for the person who has the log. A buyer who only has the certificate does not see the log, so for the buyer these questions stay `not_checked` until Stet or an auditor calculates and signs them. The key of Stet never gives `independent`: Stet cannot be the auditor of its own certificates.

## The questions

`stet answers questions` prints the list, `--lang de` prints it in German, and `--json` has the sources of each question. The list has a version and a checksum. An answer names both, so nobody can move it to another question.

The questions follow what auditors and standards ask (IDW PS 861, IDW PH 9.315DE.3, the SEC Chief Accountant staff statement of 2026-12-03, ISA 500, AIUC-1). Stet chose them and wrote them in its own words. These bodies do not review or endorse Stet. We read the two IDW documents only in public summaries.

## A company: `stet ready`

```bash
stet ready                       # the 16 answers from this folder, and what closes each gap
stet ready --rule payments       # and: what a buyer with this rule would still miss
stet ready --lang de
```

It reads the certificate, or the request when there is no certificate yet, the receipts of the last 90 days and the signed answers of the company. It writes nothing. The rule is judged as a buyer sees the agent, without your log: what only your log shows is missing there until Stet or an auditor signs it. It also says if everything for the level Verified is there.

## A buyer: rules

```bash
stet agent verify agent:acme.example/pay --require payments
stet agent verify agent:acme.example/pay --require our-rule.json --answers their-answers.json
```

Exit 0 only when the certificate is valid **and** the rule is met. `payments`, `accounting` and `customer-service` are examples to start from. Your own rule is a file ([schema](schema/rule.v1.schema.json)):

```json
{
  "v": 1,
  "type": "stet-rule",
  "name": "our payment agents",
  "need": [
    { "id": "company_known", "accept": ["stet"] },
    { "id": "amounts_limited", "accept": ["stet", "independent"] },
    { "id": "stop_tested", "accept": ["stet", "independent"], "max_age_days": 90 }
  ],
  "auditors": ["audit-firm.example"]
}
```

- `accept`: whose word is enough for this question.
- `max_age_days`: the answer must have a date, and not be older. A signed "yes" to questions 11 and 15 ends after 90 and 92 days also without it, because the question names that time.
- With a rule, a certificate counts only when its revocation was looked up. Offline, without a revocation list or with one that is more than 24 hours past its next update, the rule is not met.
- `--rule` and `--require` are the same flag, in `ready`, `agent verify` and `report --audit`.
- `auditors`: domains whose signed answers count as `independent` for you. Nobody else can put a domain there.
- An unknown question, source or field is an error (exit 2), never a rule that is met. One `no` of any source fails the point.

## Signed answers

Some things no record can show: who reviews samples, where an approver keeps the key. A person says it and signs.

```bash
stet answers sign answers.json --by person:jane@acme.example --key jane.pem
```

`answers.json` is a list:

```json
[{ "id": "people_review", "answer": "yes", "on": "2026-12-24", "note": "Finance reviews 20 payments each week. Jane Doe acts when the agent fails." }]
```

| Signer | Key | Counts as |
|---|---|---|
| `person:<email>` | the key that signed the mandate in the certificate, by the same person | `company` |
| `stet` | an issuing key, delegated by the Stet root (`--key-id`) | `stet` |
| `org:<domain>` | a key in `https://<domain>/.well-known/stet-evidence-keys.json`. Not a domain of the company, not a domain of Stet | `independent` when the reader names the domain. Else `other`, and only when the reader gives the keys with `--evidence-keys`: Stet asks no address that only the company chose |

The file ([schema](schema/answers.v1.schema.json)) names the certificate by its hash, lives at most 90 days, and never longer than the certificate. It stands beside the certificate, so the format of the certificate does not change and older verifiers go on.

The company publishes its answers as a list at `https://<its domain>/.well-known/stet-answers.json`. `stet agent verify --require` reads it for a valid Stet certificate. For a self-declared certificate Stet does not ask the company's domain: you pass the file with `--answers`. The keys of another company are read from its domain only when you name it (`--auditors`, or `auditors` in your rule).

A signed answer is a promise of the signer about facts. Stet checks who signed, not whether it is true.

## An auditor

`stet report --audit --questions` answers the questions from the log, `--paper` writes a working paper, `--ledger` compares payments with receipts, and `--answers-draft` writes what the log shows as a file to sign. See [AUDITORS.md](AUDITORS.md#payments-against-receipts).

## Draft from documents

```bash
stet answers draft policy.md contract.txt --model-cmd "/usr/local/bin/your-model --json" --out answers.json
```

A model that **you** choose reads your documents and proposes answers for questions 6, 13, 14 and 16. Stet starts the program without a shell, gives it the text on stdin, and sends nothing anywhere itself. Where your program sends the text is your decision.

A document can hold text that gives orders to the model. So a proposal counts only with a quote that Stet finds word for word in the named document, and only as a draft: the quote can still be taken out of context. A person compares it with the document, then signs.

## Limits

- The list is a start for questions, not a complete audit program.
- The answers about the log hold only for what is in the log. Question 10 is the one that finds what is missing, and only with the books of the company.
- "The company is known" is what Stet checked on the day of the certificate.
- The names of approvers and their keys come from the mandate. That two keys belong to two people is a statement of the company.
- Question 5 looks at each action that moves money. When some can wait for a person and others cannot, the answer is "not checked", and Stet or an auditor says if that is enough. A rule for arguments (`on_fail: ask`) counts as it stands: Stet does not judge how strict it is.
- The company chooses which signed answers it publishes. An auditor who later signs a "no" must tell the buyers: the company can leave that file out. Ask the auditor when it matters.
- A signer cannot take a signed answer back. It ends with its last day (at most 90 days), with the certificate, or when the signer takes the key off its domain.
