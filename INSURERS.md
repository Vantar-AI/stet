# For insurers and brokers

An application for AI cover asks what an agent may do, who can stop it, and what stays in the log. This page says which of these questions Stet answers, how you check the answer, and which questions it does not answer.

**Stet does not measure risk.** A certificate is not a rating, not an audit opinion, and not a promise about losses. No insurer has reviewed or endorsed this page.

## What you can check yourself

You need no account. Each check runs on your computer, against files that the applicant serves or sends.

| Question on an application | What answers it | How you check it | What it does not show |
|---|---|---|---|
| Who runs this agent? | `operator` in the certificate | `stet agent verify agent:<domain>/<name>` | At self-declared: only that the domain names the agent. Stet did not check the company |
| What may it do, and what not? | `mandate`: the list of actions. Everything else is denied | The same command shows the mandate | That each tool call goes through the check. The applicant must show the setup |
| Are there transaction limits? | `limits`: per call and per day, with a currency | The same | Money that leaves through a system without the check |
| Are there approval gates? | `human_approval_over` and `approvers`. A signed approval belongs to one call | `stet agent verify <certificate> --receipts <log>` | That the person read what they approved |
| Is there an audit log, and can someone change it? | Signed receipts in a chain. A changed, missing or moved line in the middle is found | The same. For a cut at the end: `--witness`, see [RECEIPTS.md](RECEIPTS.md) | Calls that went around Stet. How long the applicant keeps the log |
| Did the agent stay inside its limits? | Each receipt is compared with the mandate | The same: `action_outside_mandate`, `over_limit`, `unapproved` | Whether a call inside the limits was a good decision |
| Can someone stop it at once? | `stet act stop`, and a revoked certificate for Verified and Audited | Ask for a receipt of a stop test | How fast a person notices the problem |
| Who tested it, and how? | Signed statements of testers ([EVIDENCE.md](EVIDENCE.md)) | The same command lists them | More than the test on that day |

`stet agent verify <agent> --require <your-rule.json>` checks an agent against your own list of needs, with exit code 0 or 1. [ANSWERS.md](ANSWERS.md) has the 16 questions and the format of a rule.

## The four strengths of a certificate

| What you see | Who stands behind it | Good for |
|---|---|---|
| Self-declared | The applicant alone | A clear written statement, signed and dated |
| Self-declared, and the domain confirms it (since 0.29) | The applicant, and who controls the website of this domain | The same, and that the website of this domain names the key. A stranger can buy a domain that looks like the one of the applicant: compare it letter by letter. **Nobody checked the content** |
| Verified | Stet checked the company, the responsible person, the domain, the key, the signed mandate and the receipt chain | The identity, and that the controls exist |
| Audited | The same, plus a review of receipts, limits, facts and behaviour, and a test by an accredited tester | The controls worked in the sample that was looked at |

Do not give a self-declared certificate the same weight as a Verified one. `stet agent verify` ends with exit code 1 for it, unless you ask for less with `--accept domain-confirmed`.

## After a loss

The receipts can help to find what happened: which action, which amount, when, under which mandate, who approved, and what the outcome was. They hold hashes of the arguments, not the data. The applicant must keep the original data to match them.

- Ask for the whole log, not for a part of it. `stet receipts prove` gives a proof for one line when the rest must stay private.
- A signed receipt shows what the key of the agent signed. If somebody took that key, they could sign too. A gateway with its own key, outside the agent, is stronger ([GATEWAY.md](GATEWAY.md)).
- `unknown` as an outcome means that nobody knows if the call did its work, for example after a timeout. It counts toward the daily limit.

## What Stet does not answer

- Whether the output of the model is right, fair or lawful.
- How often the agent fails, or how large a loss can be.
- Data protection, security of the company, and people risk.
- Whether a policy covers an event. That is in the policy.

[LIMITS.md](LIMITS.md) has the full list. Questions: hello@vantar.xyz.
