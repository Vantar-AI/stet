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
  --head 1840:9f2c…:2025-12-31 \
  --sample 40 --seed random \
  --csv acts-2026.csv --json > audit-2026.json
```

- `--from` and `--to` are UTC days, both included.
- `--cert` runs `stet agent verify` on the whole log. It reads the issuer, revocation list and log from `--registry`, `STET_REGISTRY` or the Stet registry, never from an address in the certificate file. Without it, the report only counts what the receipts say: mandate, limits, approvals and builds are not checked. The certificate is checked as of the last day of the period, and each call dated outside the certificate's dates is `outside_certificate`. A certificate that was renewed (`superseded`) covers the calls up to its renewal day: later calls are `outside_certificate` (check them with the new certificate). When the renewal day is not known, `superseded` stays a problem.
- `--head <count>:<sha256>:<day>` is the head an earlier report prints (here 1840:9f2c…:2025-12-31, shortened). The day is the last day of that report's period. The head finds lines deleted or changed since then, and receipts written after it but dated in that closed period (`late_receipt`, since 0.24 also when the periods of the two reports overlap). Make each report after its period has ended: a report made earlier prints its head without the day, and then the next report cannot check back-dating. In the operator's folder, Stet also uses the head it keeps outside the folder.
- `--key <public.pem>` also works in the operator's folder (since 0.24, before it was ignored there): then only that key counts, not the one in the folder. Give the gateway's key too when there is one (`--gateway-key`); the report says when the folder has one that was not used.
- `--sample N --seed random` draws a sample you can repeat (see [Sample](#sample)).
- `--csv` writes one row per action in the period, for the working papers. Agent text is written in one line: line breaks, tabs and invisible characters become `?`. A cell that holds a comma or semicolon is quoted. A cell, or a piece of a cell after a semicolon, that a spreadsheet could read as a formula (also after spaces or quotes, and with fullwidth signs) gets a leading `'`: Excel with a semicolon list separator can split a quoted cell, and then no piece starts a formula. `--csv` only creates a new file: it refuses a file or link that is already there. Open the file as text columns, so the spreadsheet does not change amounts or ids.
- The operator gives the auditor the log and the keys: `cat .stet/receipts/*.jsonl > receipts.jsonl`, `.stet/keys/public.pem`, and `.stet/keys/gateway.pub.pem` when `stet gateway` signs (pass it with `--gateway-key`). With `--cert`, the receipts are also checked against the receipt key the certificate names, so a log signed with another key shows as `bad_signature`.
- Exit code 0: the log verifies and no problem falls in the period. 1: problems. 2: bad arguments.
- The report lists under the result what the ✓ does not cover: no certificate, a self-declared certificate, certificate warnings, no head, no receipts in the period, a seed that is not random. Read these lines first.

## The auditor's questions and the evidence

| # | Question | Stet evidence | Report section | What the auditor still checks |
|---|---|---|---|---|
| 1 | Who is responsible for the agent, and what may it do? | The certificate: operator, dates, mandate (actions, limits per call and per day, amount above which a person must approve, approvers). Calls dated outside the certificate's dates are `outside_certificate`. | Certificate | The mandate matches the company's authorization rules and was set by someone allowed to set it. A self-declared certificate is the operator's own statement. |
| 2 | Did the agent stay inside its mandate? | Each `act` receipt checked against the mandate: `action_outside_mandate`, `over_limit`, `args_unchecked`, `args_rules_mismatch` | Problems in the period (needs `--cert`) | The mandate covers the risk, for example limits that fit the process. |
| 3 | Did a second person approve calls above the amount? | Signed approvals: the approver's own key signs one call (agent, action, amount, arguments, expiry, nonce). The report counts an approval as valid only with a Stet certificate whose mandate lists the approvers. Else it is "signed, not checked". `unapproved`, `approval_bad`, `approval_reused` | Approvals by person, Problems | The approver is independent of the person who started the process (segregation of duties) and may approve that amount. |
| 4 | Is the log complete and unchanged? | Every receipt is signed, and each one holds the hash of the line before it. The head from your last report finds a deleted end and receipts written later but dated in the period that report closed (`late_receipt`). Receipts dated between two report periods get a note. Also `duplicate_id`, `undated`, `ts_backwards`, `ts_future`. A witness log (`stet receipts anchor`) holds checkpoints outside the operator: check it separately with `stet receipts verify --witness`. | Log and integrity | Completeness against the books: see [Reconcile with the books](#what-the-auditor-still-has-to-do). |
| 5 | Did the agent change during the period? | The build fingerprint (model, tools, MCP servers, mandate, prompts). `build_changed`, `build_unreported`, `retest_due` | Builds seen, Certificate | Each change went through the company's change process. |
| 6 | Were calls outside the mandate stopped? | `blocked` receipts with decision `deny`. Calls that were denied but ran anyway. Calls with outcome `unknown` (they may have run). Receipts of a bad form are `bad_act` (also an amount with more than 18 digits before the point), also without a certificate, and their amounts are counted as "not summed". A receipt kind Stet does not know is `bad_kind`; with `--cert`, a receipt in the period for another agent is `agent_mismatch`. Since 0.24, a certificate that names another key than the one that signed the log is `certificate_other_key`: it counts whatever the period is, also when no receipt falls in the period (before, such a report said ok next to a certificate block that said invalid). The same holds for `certificate_other_agent` (0.24): a receipt with a signed approval or a signed on-behalf request, anywhere in the log, names another agent than the certificate, so the certificate is another agent's, also when it has the same key; or every `act` receipt of the whole log names another agent id than the certificate. Another agent name on only some receipts without those, or a free name that is not an agent id, is a note (`agent_name_differs`): older logs were recorded with free names. `mandate_not_checkable` (0.24): the certificate has no mandate summary, so its `act` receipts were not compared with the mandate. For the formats `other` and `ap2-intent-mandate` (stored by hash only, as documented) this is a note and a certificate warning (and `certificate.mandate_checked` is `false`, shown in the certificate line as "receipts compared with the mandate: NO"), and the report does not fail for it: ask the operator for the mandate document and check its hash. For `stet-mandate-v1` without a summary it is a problem. | Denied or blocked calls, Denied but ran, Outcome unknown | Follow up each call that ran after a deny and each `unknown`. |
| 6a | Was the kill switch tested? | (0.24) The last drill receipt up to the end of the period (`stet agent drill`): date, agent, mode, result, the drill's own measure of the time from the stop to the first denied probe, and which key signed it. Only a drill receipt with a valid signature and form that holds together counts; the others are listed as "not counted" with the reason. A warning (a note, not a problem) when no drill set and cleared the stop, when the last such stop test failed (whatever passed later), when a later drill of another kind failed, or when the last passed stop test is older than `--drill-max-age <days>` (default 90). Probe rows carry `[drill]` in the lists. Beside the gateway count: "of which N drill records" (written by `stet agent drill` with the gateway key, not checked by a running gateway). A report made by Stet before 0.24 shows a drill as one blocked call of the action `stet.drill`. | Kill-switch drill | A drill record is the statement of whoever holds the signing key (with no gateway key: the agent itself). Stet checks signature and form, not that the stop was set; `time_to_deny_ms` is measured inside the drill process. To rely on it, have a person you trust run the drill, or watch one. It says nothing about tool calls that do not go through Stet ([GATEWAY.md](GATEWAY.md#kill-switch-drill-since-024)). Set the interval your control asks for. |
| 7 | Did something outside the agent check the calls? | The report counts which key really signed each `act` receipt: the `stet gateway` key or the agent's own key. A receipt that says `checked_by: gateway` but is signed by the agent's key is `gateway_unproven`. `not_via_gateway` (a call that skipped the gateway key the certificate names) is a problem at the Audited level and a certificate warning below it. | Actions, Problems, Certificate warnings | A receipt signed by the agent's own key is the agent's own statement. |
| 8 | Did the agent act for other agents? | `on_behalf_of`, with or without a request the other agent signed. The request signatures are checked only with `--cert` (and `--for-cert` for the requesters). `on_behalf_denied`, `requester_not_allowed`, `requester_unsigned`. Since 0.28 `requester_cert_missing`: the certificate of the other agent was not given, so nobody checked this call. It says nothing bad about the call: get the certificate and pass it with `--for-cert` | On behalf of other agents, Problems | That the other agents are known and allowed. |
| 9 | Which calls do we test in detail? | A repeatable sample from the calls that ran, with the population size | Sample | The sample size, by the auditor's own method. |
| 10 | What goes into the working papers? | The report (markdown or JSON), the CSV, the head, the seed, the receipt key fingerprint | All | Keep the head for the next period. |

## Sample

`--sample N --seed <seed>` takes the `act` receipts in the period with any outcome except `blocked` (the calls that ran or may have run). It orders them by `sha256(seed + "\n" + sha256 of the receipt line)` and takes the first N. Anyone with the same log and seed gets the same sample. The report gives the population size, the method, and for each call its line number and the sha256 of its line.

Whoever writes the log chooses the receipt text. If they know the seed in advance, they can try texts until a call lands outside the sample. So:

1. Get the log and fix its head first.
2. Then make the seed: `--seed random` makes 128 random bits and prints them in the report. A seed you type yourself must be at least 32 hex characters, else the report adds a note.
3. Write the seed and the head into the working papers. Only `--seed random` is sure to be random; the report notes a typed seed that does not look random.

For one call, the operator runs `stet receipts prove <id>`. This gives a Merkle proof for a checkpoint that the operator's receipt key signs. You check it without the whole log: `stet receipts verify-proof <proof.json> --key public.pem`. Compare the checkpoint size with the head in your report.

## Payments against receipts

Since 0.26. A log can only show what is in it. A payment that the agent made outside Stet is missing, and nothing in the log says so. The books of the company show it:

```bash
stet report --audit --from 2026-10-01 --to 2026-12-31 --receipts receipts.jsonl --key public.pem --cert certificate.json \
  --ledger bank.csv --map "date=Buchungstag,amount=Betrag,currency=Währung,ref=Verwendungszweck,decimal=comma,only=negative" \
  --questions --lang de --paper working-paper.md
```

- `--ledger`: a CSV file in UTF-8 of the bank or the ERP. Get it yourself, not through the people who run the agent: a file that somebody shortened hides the same payments.
- It must hold only the payments of the agent, for example of its account or its ERP user. A payment of a person has no receipt and is listed too.
- `--map`: which column is what. (0.28) `account=<column>` is the account that got the money: with `--ledger-args`, a payment to another account than the call named is found. `currency` is a column or a code such as `EUR`. `decimal` is needed when a number can be read in two ways: Stet does not guess. `only=negative` leaves out money that came in.
- A payment fits a receipt when amount and currency are equal, and it is at most one day before and 3 days after the receipt (`--ledger-days`). Receipts from the days around the period take part.
- `--ledger-args`: one JSON object `{"id","args"}` per line with the arguments of the calls. They count only when their checksum is the one in the receipt. Then a reference in the payment, such as an invoice number, decides between equal amounts, and since 0.28 the account does the same. Since 0.28 the report also counts the matched payments whose reference names nothing of the call and whose account does not confirm them (`reference_not_found`). That is a note, not a finding: banks cut and change such texts. The account is the strong check: give `account=` when the bank file has it.

| Result | What it means |
|---|---|
| `matched` | One payment, one receipt. By amount and day, or by the reference |
| `no_receipt` | A payment without a receipt. The agent paid outside the log, or somebody else paid. The command exits 1 |
| `no_payment` | A receipt without a payment |
| `other_actions` | A receipt with an amount for an action that moves no money by the mandate (`limits`, `amount_actions`). It covers no payment. When it has the amount of a payment, that payment is `not_clear`: the mandate should say if this action moves money |
| `left_out`, `outside_period` | How many lines of the file were not compared: the other direction, the amount 0, days outside the period |
| `other_account` | (0.28) The payment and the receipt belong together, but the bank file names another account than the call: the money went somewhere else. Exit code 1. This also holds for several equal payments on the same days. Stet compares only when the call holds an IBAN with right check digits, and the file has a whole IBAN or the national number at its end; else the payment counts in `account_not_checked` (no account in the call, an empty cell, hidden digits). Every IBAN in the arguments counts as the receiver: when a call also holds the company's own account or an old one, look at the row yourself |
| `not_clear` | Several with the same amount in these days, a failed call with a payment, or the end of the period. A person looks |

A file is refused when a line has a cell that belongs to no column of the first line. A line break inside a cell is correct CSV, but a wrong quote can swallow a payment there. So Stet names these lines (`left_out.line_breaks`), and question 10 stays "not checked" until a person has looked at them.

Question 10 is "yes" only with `--cert`, when the whole log belongs to that certificate and its mandate says which actions move money.

`matched` by amount and day is a hint, not a proof: two payments of the same amount to two suppliers look the same without the reference.

## Questions, working paper and signed answers

`--questions` adds the 16 questions of [ANSWERS.md](ANSWERS.md), answered from this log. `--rule accounting` says which of them are missing for a rule. `--paper <file.md>` writes a working paper in English or German (`--lang de`): a description of the agent with blank fields for the company, the answers with their source, the payments, the sample with a field for your result, and the last line of the log for the next period. The paper lists evidence. It is not an audit opinion, and it says so.

A buyer never sees the log. When you have checked it, you can sign what it shows:

```bash
stet report --audit … --answers-draft from-the-log.json
stet answers sign from-the-log.json --by org:audit-firm.example --cert certificate.json --key firm.pem
```

The draft names its certificate, so it cannot be signed for another one, and it needs the log of this certificate: its agent and its keys in every line, and its mandate in the period. After a renewal with a new mandate, make one report for the days of each certificate.

Your public key stands in `https://audit-firm.example/.well-known/stet-evidence-keys.json`. The buyer names your domain in the rule. Check with your own professional rules whether you may sign such a statement.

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
| EU AI Act, Art. 12 and Art. 26 | Only for high-risk AI systems (Art. 6 with Annex I or Annex III; most refund or payment agents are not): the provider builds in automatic logs (Art. 12), and the deployer keeps the logs under its control for at least six months (Art. 26) | The receipt log records each action and its check. It does not record how the model reached a decision. |

## Framework map

`--framework csa-agentic` or `--framework nydfs-rfi-2026` adds one section to the audit report (text, `--format markdown`, `--json`). It lists some requirements of an outside document and the Stet evidence for each:

```bash
stet report --audit --from 2026-01-01 --to 2026-12-31 --cert agent:acme.com/refund-bot --framework csa-agentic --format markdown
```

| Name | Source | What it is | Mapped |
|---|---|---|---|
| `csa-agentic` | [AICM Agentic Control Supplement: Domain-by-Domain Gap Analysis](https://labs.cloudsecurityalliance.org/agentic/agentic-aicm-supplement-gap-analysis-v1/) (CSA Labs, 2026-03-27) | A draft white paper with proposed controls, not a released CSA standard | 7 of its 15 controls: IAM-AG-01 to IAM-AG-04, LOG-AG-01, SEF-AG-01, GRC-AG-01. The titles are the page's own. |
| `nydfs-rfi-2026` | [NYDFS request for information on consumer-facing agentic AI](https://www.dfs.ny.gov/industry-guidance/industry-letters/il20261203-Request-for-Information-Regarding-Consumer-Facing-Agentic-AI) (2026-12-03) | Questions to the industry, not rules | 5 of its 26 questions: 11, 12, 15, 17, 20. The letter gives its questions no titles: the titles in the report are Stet's own summary. |

Each requirement gets two answers. Neither one says the requirement is met.

1. **How far Stet evidence can answer it at all**: in full, in part, or not at all, with the reason in one sentence. Today no requirement is "in full". Two are "not at all": CSA IAM-AG-03, because Stet has no delegation chain between agents (on behalf of is a different thing), and CSA LOG-AG-01, because Stet keeps no behavioural baseline, runs no drift detection and sends no alerts (the signed receipts are only raw material for one). The revocation list is good until its `next_update` (24 hours by default), so IAM-AG-04 (five minutes) is "in part". The map reads no record of a kill-switch test (SEF-AG-01). A receipt of a drill is not a call: the map leaves it out of every count and says how many there are. A receipt is one only if `drill` is an object, `tool` is `stet agent drill` and `outcome` is `blocked`. Any other receipt with a `drill` member counts as a call, and the map says how many there are.
2. **Whether this folder holds such evidence** for the period: `evidence found` or `NO evidence`, with what was counted. A feature that Stet has, but that left nothing in this log or certificate, shows as `NO evidence`.

`evidence found` comes only from positive facts: a value that is true, or a count above zero, only after a verification step succeeded. No row is found because a warning or a problem is absent. The facts are one typed object (`EvidenceFacts` in `src/frameworkmap.ts`); each field names the step that sets it.

- **The log**: the signatures and the chain of the whole log hold, and the receipt's own signature verifies. One changed line, unsigned lines or the wrong key give `NO evidence` for every row that reads the log. A receipt signed by the agent's own key is the agent's own statement, and the report says so.
- **The certificate** (IAM-AG-01, Q20): every one of these steps succeeded. Its signature verifies. The issuer key is trusted under the roots. The issuer's log was read, verifies and holds the entry for this certificate. The revocation list was read, verifies and is fresh on the check date: its `next_update` is after the check time (the last day of the period, or today when the period is not over) and its `updated` is not in the future. The check day is inside the certificate's dates. It is tied to this log: at least one receipt, and every receipt of the whole log (inside and outside the period) names the certificate's agent, verifies with a key the certificate names and carries no other mandate hash. And the check's verdict is valid, or its only reasons are receipt problems about behaviour (a call over a limit, a missing approval and the like) or a renewal dated after the last call of the period. Without the log (`--offline` and no `--log`), without a list, or with a verified list that is not fresh (past its `next_update`, or without one), nothing in the file is used: the row says "the revocation list is not fresh on the check date: nothing shows that the certificate is still in force". An old list and an old part of the log cannot show a later revocation. For a past period, offline files that were fresh on its last day are used, so the auditor must fetch the list and the log himself (run without `--offline`) to see a later revocation; the row prints the check date. A self-declared certificate needs its own signature and the tie; the row never counts it for IAM-AG-01.
- **The mandate** (IAM-AG-02, GRC-AG-01, Q15): from such a certificate, and only when no field is hidden. When the operator hides fields and hands over no disclosures, the report says "N fields are hidden: the mandate view is not complete" and shows no limits or rules. A certificate that a renewal replaced shows "replaced on <day>". A self-declared certificate shows its mandate with the note that the operator wrote it. GRC-AG-01 and Q15 can also be found without the mandate view, from one valid signed approval alone (see Approvals).
- **The revocation status** (IAM-AG-04, SEF-AG-01, Q17): for a Stet-issued certificate whose signature, issuer, log entry and tie hold. "Not revoked" needs a verified list whose `next_update` is after the check time and whose `updated` is not in the future. A list without `next_update` is not evidence: its age is not known. "Revoked" needs the serial on a verified list, or a revoke entry in the verified log; the row says which of the two.
- **The gateway** (Q17, and the revocation list a decision used in IAM-AG-04): only receipts that verify with the gateway key the Stet certificate names. The key itself decides, not the flag or file that carried it: `--key` and `--gateway-key` in swapped order change nothing. Every line of the whole log that says `checked_by` gateway must be signed by that key. A key that the certificate does not name, and a status that the agent's own key signed, are context.
- **Approvals**: only an approval that was checked against the approvers of a Stet certificate that holds, and is valid. Other approval objects show as "in the receipts, not checked".
- **A stop** (`stet act stop`, `STET_STOP`) is never evidence: nobody signs it. The report shows a stop file as context.

The certificate row also repeats what the certificate check itself adds (for example test trust roots from `STET_TRUST_ROOTS`, or "domain not checked"), and says when the period holds no calls or no receipts.

Everything else is context, in plain words ("present, not used", "not checked", "not counted").

The map is Stet's own reading, and the short text per requirement is our paraphrase: read the source for the exact words. CSA and NYDFS do not review or endorse Stet. In JSON the section is `framework` (`framework`, `name`, `source`, `status`, `mapped`, `titles` `source|stet`, `disclaimer`, `rows` with `id`, `title`, `asks`, `coverage` `full|partial|none`, `reason`, `source`, `in_folder`, `evidence`). An unknown name exits 2. The table is in `src/frameworkmap.ts`.

## What the auditor still has to do

1. **Reconcile with the books.** The report shows what the log holds. A call that went around the agent's hooks or the gateway has no receipt. Match the calls in the period with the ERP or bank records: each payment needs a receipt, and each receipt with outcome `ok` needs a payment. Stet does not do this yet.
2. **Check the mandate.** Compare it with the company's authorization rules. Check that the approvers are independent of the process they approve.
3. **Decide how far to rely on Stet.** The code is open (MIT) and has test vectors (`test/vectors/`), so you can check a log with your own tool ([RECEIPTS.md](RECEIPTS.md#verify-for-auditors-and-other-tools)). Stet has no ISAE 3000 or SOC 2 report today. Vantar Group LLC runs the Stet root key.
4. **Check the proof level of the build.** At `proof: declared` the operator's agent reports its own build. It finds mistakes and drift, not an operator who lies on purpose ([AGENT-CERT.md](AGENT-CERT.md#what-a-certificate-does-not-prove)).
5. **Keep the head and the seed.** Next period, pass the old head with `--head`.

## Limits of the report

- A stop (`stet act stop`) is not a receipt, and the stop itself does not show. Through `stet gateway`, a tool call blocked while the agent was stopped shows as blocked. With hooks, `stet act check` writes no receipt: a call it stopped shows only when the hook records it (`stet act record --decision deny --outcome blocked`). A resume (`stet act resume`) is not recorded either.
- A kill-switch drill (`stet agent drill`, since 0.24) is one `act` receipt with outcome `blocked`. A drill record is the statement of whoever holds the signing key (with no gateway key: the agent itself). Stet checks signature and form, not that the stop was set. `time_to_deny_ms` is measured inside the drill process. A drill record signed with the gateway key was written by `stet agent drill` in its own process: no running gateway checked it. A drill says nothing about tool calls that do not go through Stet.
- Daily limits and approval nonces are checked over the whole log, so a problem in the period can depend on receipts before it.
- A receipt with a `ts` that is not an ISO time in UTC cannot be placed in a period. It shows as a problem (`undated`) in every period. A `ts` earlier than the one before it is `ts_backwards`.
- The report reads one receipt log. An agent that writes to more than one folder needs one report per folder. With `--cert`, a log without the last receipt that the certificate names gets the problem `head_missing` (since 0.24): ask for the log from its first receipt on. For the gateway's own log this is the warning `head_not_checked`.
- One certificate per report. After a renewal the old certificate is `superseded` (a note): run one report for each certificate's dates.
- A receipt without an id, or with an id that is not text or not unique, is a problem (`bad_id`, `duplicate_id`): the certificate's findings cannot be tied to it, so its approval never counts as valid.
- The report does not check a witness log. Use `stet receipts verify --witness`.
- The report is for a period. For the security team's SIEM there is a file export of the same receipts as OCSF events: [RECEIPTS.md](RECEIPTS.md#receipts-in-your-siem-ocsf). It is not a live feed and not an alert rule set.
