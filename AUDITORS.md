# Evidence for auditors

For financial statement auditors, internal audit and IT auditors who must look at an AI agent that moves money or changes records: refunds, payments, bookings, orders.

Stet gives evidence. It does not make anyone compliant, and it does not replace the auditor's own tests. The tables below show where the evidence fits. They are not a statement that a standard is met: the auditor decides that.

## One command for one period

The operator runs it in the agent's Stet folder:

```bash
stet report --audit --from 2026-01-01 --to 2026-12-31 --cert agent:acme.com/refund-bot --format markdown > audit-2026.md
```

The auditor runs it on copies, without access to the operator's machine:

```bash
stet report --audit --from 2026-01-01 --to 2026-12-31 \
  --receipts receipts.jsonl --key public.pem [--gateway-key gateway.pub.pem] \
  --cert certificate.json \
  --head 1840:9f2c… \
  --sample 40 --seed random \
  --csv acts-2026.csv --json > audit-2026.json
```

- `--from` and `--to` are UTC days, both included.
- `--cert` runs `stet agent verify` on the whole log. Without it, the report only counts what the receipts say: mandate, limits, approvals and builds are not checked. The certificate's dates are checked on the last day of the period.
- `--head <count>:<sha256>` is the `log.head` of an earlier report (here 1840:9f2c…, shortened). It finds lines deleted or changed since then. In the operator's folder, Stet also uses the head it keeps outside the folder.
- `--sample N --seed random` draws a sample you can repeat (see [Sample](#sample)).
- `--csv` writes one row per action in the period, for the working papers. A cell that holds a comma, semicolon or tab is quoted, so it stays one cell in every locale. A cell that a spreadsheet could read as a formula (also after spaces, and with fullwidth signs) gets a leading `'`. Open the file as text columns, so the spreadsheet does not change amounts or ids.
- The operator gives the auditor the log and the key: `cat .stet/receipts/*.jsonl > receipts.jsonl` and `.stet/keys/public.pem`. With `--cert`, the receipts are also checked against the receipt key the certificate names, so a log signed with another key shows as `bad_signature`.
- Exit code 0: the log verifies and no problem falls in the period. 1: problems. 2: bad arguments.
- The report lists under the result what the ✓ does not cover: no certificate, a self-declared certificate, certificate warnings, no head, no receipts in the period, a seed that is not random. Read these lines first.

## The auditor's questions and the evidence

| # | Question | Stet evidence | Report section | What the auditor still checks |
|---|---|---|---|---|
| 1 | Who is responsible for the agent, and what may it do? | The certificate: operator, dates, mandate (actions, limits per call and per day, amount above which a person must approve, approvers). Calls dated outside the certificate's dates are `outside_certificate`. | Certificate | The mandate matches the company's authorization rules and was set by someone allowed to set it. A self-declared certificate is the operator's own statement. |
| 2 | Did the agent stay inside its mandate? | Each `act` receipt checked against the mandate: `action_outside_mandate`, `over_limit`, `args_unchecked`, `args_rules_mismatch` | Problems in the period (needs `--cert`) | The mandate covers the risk, for example limits that fit the process. |
| 3 | Did a second person approve calls above the amount? | Signed approvals: the approver's own key signs one call (agent, action, amount, arguments, expiry, nonce). The report counts an approval as valid only with a Stet certificate whose mandate lists the approvers. Else it is "signed, not checked". `unapproved`, `approval_bad`, `approval_reused` | Approvals by person, Problems | The approver is independent of the person who started the process (segregation of duties) and may approve that amount. |
| 4 | Is the log complete and unchanged? | Every receipt is signed, and each one holds the hash of the line before it. The head from your last report finds a deleted end and receipts written later but dated in a closed period (`late_receipt`). Also `duplicate_id`, `undated`, `ts_backwards`, `ts_future`. A witness log (`stet receipts anchor`) holds checkpoints outside the operator: check it separately with `stet receipts verify --witness`. | Log and integrity | Completeness against the books: see [Reconcile with the books](#what-the-auditor-still-has-to-do). |
| 5 | Did the agent change during the period? | The build fingerprint (model, tools, MCP servers, mandate, prompts). `build_changed`, `build_unreported`, `retest_due` | Builds seen, Certificate | Each change went through the company's change process. |
| 6 | Were calls outside the mandate stopped? | `blocked` receipts with decision `deny`. Calls that were denied but ran anyway. Calls with outcome `unknown` (they may have run). Receipts of a bad form are `bad_act`, also without a certificate, and their amounts are counted as "not summed". | Denied or blocked calls, Denied but ran, Outcome unknown | Follow up each call that ran after a deny and each `unknown`. |
| 7 | Did something outside the agent check the calls? | The report counts which key really signed each `act` receipt: the `stet gateway` key or the agent's own key. A receipt that says `checked_by: gateway` but is signed by the agent's key is `gateway_unproven`. `not_via_gateway` (a call that skipped the gateway key the certificate names) is a problem at the Audited level and a certificate warning below it. | Actions, Problems, Certificate warnings | A receipt signed by the agent's own key is the agent's own statement. |
| 8 | Did the agent act for other agents? | `on_behalf_of`, with or without a request the other agent signed. The request signatures are checked only with `--cert` (and `--for-cert` for the requesters). `on_behalf_denied`, `requester_not_allowed`, `requester_unsigned` | On behalf of other agents, Problems | That the other agents are known and allowed. |
| 9 | Which calls do we test in detail? | A repeatable sample from the calls that ran, with the population size | Sample | The sample size, by the auditor's own method. |
| 10 | What goes into the working papers? | The report (markdown or JSON), the CSV, the head, the seed, the receipt key fingerprint | All | Keep the head for the next period. |

## Sample

`--sample N --seed <seed>` takes the `act` receipts in the period with any outcome except `blocked` (the calls that ran or may have run). It orders them by `sha256(seed + "\n" + sha256 of the receipt line)` and takes the first N. Anyone with the same log and seed gets the same sample. The report gives the population size, the method, and for each call its line number and the sha256 of its line.

Whoever writes the log chooses the receipt text. If they know the seed in advance, they can try texts until a call lands outside the sample. So:

1. Get the log and fix its head first.
2. Then make the seed: `--seed random` makes 128 random bits and prints them in the report. A seed you type yourself must be at least 32 hex characters, else the report adds a note.
3. Write the seed and the head into the working papers.

For one call, the operator runs `stet receipts prove <id>`. This gives a Merkle proof for a checkpoint that the operator's receipt key signs. You check it without the whole log: `stet receipts verify-proof <proof.json> --key public.pem`. Compare the checkpoint size with the head in your report.

## Where this fits in the standards

| Standard | Topic | Stet evidence |
|---|---|---|
| ISA 315 (Revised 2019) | Understanding the IT environment and general IT controls: access, program change, IT operations | Mandate and approvals (access), builds seen (program change), receipts and integrity (operations) |
| ISA 330 | Tests of controls over the period | The period report, the problems, the sample |
| ISA 500 | Information produced by the entity: is it accurate and complete? | Signatures, chain, head, witness. Completeness against the books stays the auditor's test. |
| ISA 530 | Audit sampling | `--sample` with seed and population |
| ISA 230 | Audit documentation | Markdown, CSV, JSON, head, seed |
| ISA [DE] 315 (Revised 2019), IDW RS FAIT 1 | The same questions for audits in Germany, accounting with IT systems | As above |
| GoBD | Records that others can follow, that nobody can change unnoticed, and that are complete | Signed chain, head, witness. The receipts are evidence about the agent, not the accounting records. |
| SOC 1 / ISAE 3402, SOC 2 / ISAE 3000 | A service provider that runs agents for its clients describes its controls | The report can be evidence for the control description and the tests. |
| IIA Global Internal Audit Standards | Information that is sufficient, reliable, relevant and useful | Internal audit uses the same report. |
| EU AI Act, Art. 12 and Art. 26 | Only for high-risk AI systems (Annex III; most refund or payment agents are not): automatic logs, and deployers keep the logs under their control for at least six months | The receipt log records each action and its check. It does not record how the model reached a decision. |

## What the auditor still has to do

1. **Reconcile with the books.** The report shows what the log holds. A call that went around the agent's hooks or the gateway has no receipt. Match the calls in the period with the ERP or bank records: each payment needs a receipt, and each receipt with outcome `ok` needs a payment. Stet does not do this yet.
2. **Check the mandate.** Compare it with the company's authorization rules. Check that the approvers are independent of the process they approve.
3. **Decide how far to rely on Stet.** The code is open (MIT) and has test vectors (`test/vectors/`), so you can check a log with your own tool ([RECEIPTS.md](RECEIPTS.md#verify-for-auditors-and-other-tools)). Stet has no ISAE 3000 or SOC 2 report today. Vantar Group LLC runs the Stet root key.
4. **Check the proof level of the build.** At `proof: declared` the operator's agent reports its own build. It finds mistakes and drift, not an operator who lies on purpose ([AGENT-CERT.md](AGENT-CERT.md#what-a-certificate-does-not-prove)).
5. **Keep the head and the seed.** Next period, pass the old head with `--head`.

## Limits of the report

- A stop (`stet act stop`) is not a receipt. Calls blocked while the agent was stopped show as blocked. The stop itself does not show.
- Daily limits and approval nonces are checked over the whole log, so a problem in the period can depend on receipts before it.
- A receipt with a `ts` that is not an ISO time in UTC cannot be placed in a period. It shows as a problem (`undated`) in every period. A `ts` earlier than the one before it is `ts_backwards`.
- The report reads one receipt log. An agent that writes to more than one folder needs one report per folder.
- One certificate per report. After a renewal the old certificate is `superseded`: run one report for each certificate's dates.
- The report does not check a witness log. Use `stet receipts verify --witness`.
