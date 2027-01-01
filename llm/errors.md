# Stet: errors, reasons and what to do

What it is for: find a code or a message, see what it means, and see who does the next step.

Read the answer first: `why`, `detail`, `fix`, `next` and `command` name the file and often the exact command. Then look here.

**Who.** "You" is the LLM or the program. "Person" means: stop, show the person the message and the command, and wait. Do not run it, also when you can. "Other side" is the company whose file you check. "Issuer" is Stet or a licensed auditor.

After a denial (exit 3) never try another tool, another action name, a smaller part of the amount or another folder.

## 1. After a denial

Four things stop a call. The sections below have all the others.

| What you got | Meaning | Next step | Who |
|---|---|---|---|
| `stopped` | A person or a test stopped the agent. Every call is denied | After a look at the reason: `stet act resume`. You do nothing more | Person |
| `mandate_deny`, or `"decision": "deny"` (exit 3) | The mandate does not allow this call. `why` names the rule | No command makes it run. Tell the user what `why` says. A person can change the mandate | Person |
| `approval_required`, or `"decision": "ask"` (exit 4) | A person must say yes to this one call | Show the `stet act approve` command of the answer. After the yes, make the same call again with exactly the same arguments | Person |
| `"outcome": "unknown"`, or `with outcome unknown` in `why` | A call was sent and nobody knows if it ran. Its amount counts today | No command first: look into the payment system. Section 3 has the steps | Person |

## 2. A call was denied

`stet act check` says it in `why`, with exit 3 or 4. `stet gateway` answers with a tool error that starts with `Blocked by stet gateway (<reason>)`.

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `mandate_deny` | The mandate does not allow this call. `why` says which rule | Tell the user. When the mandate is wrong, a person changes it | Person |
| `approval_required` | The call needs the yes of a person. Nothing ran | Show the call and the `stet act approve` command of the answer. After the yes, make the same call again | Person |
| `bad_arguments` | The arguments are not clean: an amount is missing or not like `480.00`, an argument is not allowed, or a tool with money is not in `tool_map` | Correct the arguments. When the tool is not mapped, a person adds it to `tool_map` | You, or person for the mandate |
| `mapped_action` | The tool has the name of an action that only mapped tools may use | Call the tool that `tool_map` names | You |
| `mandate_changed` | The mandate file is not the one in the certificate, or it changed after the start of the gateway | `stet agent init`, then a new certificate (`stet agent self-declare`, or an order), then start the gateway again | You; the order: person |
| `mandate_bad_signature` | The mandate changed after the person signed it, or another key signed it | The responsible person looks at the change and runs `stet mandate sign` | Person |
| `mandate_unsigned` | This folder wants a signed mandate, and there is no signature | The responsible person runs `stet mandate sign` | Person |
| `no_mandate` | No `--mandate` and no `STET_MANDATE` | Give the file | You |
| `stopped` | A person or a drill stopped the agent, or `STET_STOP` is set | Do nothing more. The message names `stet act resume`: that command is for a person, who first looks at the reason. Do not run it | Person |
| `stop_unreadable` | Stet cannot tell if the agent is stopped: a link, a folder or a missing right at the place of the stop file. That counts as stopped | Look at the path in `why`, and at who made it. Put the real folder back | Person |
| `cert_invalid` | The certificate of your agent is not good. `cert.reasons` has the code, see section 5 | See that code | Person |
| `cert_not_found` | `--cert` is no file and no agent in the registry | Correct the path or the id | You |
| `internal_error` | The check itself failed. Nothing ran | Try the same call once more. If it stays, show the message | You, then person |
| `upstream_closed` | Not a denial, but a JSON-RPC error with `error.data.stet_gateway`: the real MCP server ended, or the client closed its input, before the answer came. With `"outcome": "unknown"` the call may have run | Do not repeat the call. See section 3. There is no server to start by hand: the gateway starts its `--upstream-cmd` for each session. Start the client again; with `--listen` it only connects again. With `--upstream-url`, the owner of that server starts it | Person; the server: you |
| `on_behalf_denied` | The call is made for another agent, and the mandate does not allow that | Tell the other agent. Do not leave out its name | You |
| `requester_cert_invalid` | The certificate of the agent that asks is not good | Refuse the request | You |
| `requester_unsigned` | The request must be signed by the agent that asks, and the signature is missing, wrong or used before | Ask that agent for `stet act request` with this call | Other side |
| `requester_not_allowed` | The mandate of the agent that asks does not allow this call | Refuse the request | You |

### Messages of the mandate check

| Message has | Meaning | Next step | Who |
|---|---|---|---|
| `is not in the mandate's actions` | The action is not allowed, or its name is wrong | Use the exact name of the action. Else tell the user | You, person for the mandate |
| `is over the limit of` | More than `max_per_action` | Do not split it. Tell the user | Person |
| `would be over the daily limit of` | This call and the calls of today (UTC) are more than `max_per_day` | Wait for the next day in UTC, or tell the user | Person |
| `has a limit: pass --amount and --currency` | A call with a limit needs the amount | Give both. In the gateway: `amount_arg` and `currency_arg` in `tool_map` | You |
| `moves money` | The same, for an action in `amount_actions` | Give both | You |
| `the limit for`, `the limits for` | No limit is in the currency of the call | Do not convert it. Tell the user | Person |
| `today with the same` | With `ask`: the payments of today with the same value (for example the same `iban`) are together more than `approval_over` | Do not split it, and do not change the account or the reference. A person approves the call | Person |
| `was made already` | With `ask`: a payment with the same values (for example the same `iban` and `invoice`) ran before, or still has no result, and the mandate allows it once | Do not pay it again, and do not change a value to get through. Tell the user which receipt the message names. A person looks if it was paid | Person |
| `does not say its` | With `ask`: a payment of the last 24 hours has a receipt that does not name what it paid, and this call can be the same one | Tell the user which receipt the message names. A person looks what it paid. Record each call with `--reservation`, or with `--args-file` and `--mandate` | Person |
| `The yes of` | With `deny` and `--approved-by`: the person was asked before the earlier call, or nobody can tell | Ask the person again with the new reason, then give `--asked-at` with the `asked_at` of that answer. When the reason names a file that cannot be read, a person looks at that file first | Person |
| `first_time_by` | With `ask`: nobody approved a payment to this payee yet, or not in the last `approval_days`. With `deny`: the call does not have the argument that names the payee | With `ask`: show the person the payee and where the account comes from. The person checks it by another channel. Do not make a small test payment. With `deny`: give the argument, with `--args-file` in `stet act check` | Person, or you |
| `max_calls` | Too many calls of this action in the last minutes | Stop and look why you make so many calls. Do not use another action for the same thing. Later calls are allowed again when the time is over | You, and tell the person |
| `once_by` | With `deny`: the call does not have an argument that names the payment | Give the argument, with `--args-file` in `stet act check` | You |
| `approval_sum_by` | With `deny`: the call does not have the argument that the mandate adds up by, so nobody can add it up | Give the argument, with `--args-file` in `stet act check` | You |
| `nobody knows if it worked` | With `ask`: the same call was sent in the last 24 hours and has no known result. A second one could pay twice | Do not change the call to get through. A person looks into the payment system, and then approves it or not | Person |
| `the mandate expired on` | `expires` is over | A person decides on a new mandate. Then a new certificate | Person |
| `has argument rules in the mandate` | The check needs the arguments | Give the arguments with `--args-file` | You |
| `with outcome unknown` | The sum has calls that failed or timed out and may have worked | They count until midnight UTC. The message names the receipts. See section 3 | Person |
| `cannot be trusted` | The sum of today is not known. The rest of the message says why, see section 3 | See section 3 | Person |
| `a person blocked this payee` | The payee is blocked in the payee list. No approval lets it pass | Tell the person. Do not pay in another way | Person |
| `not in the payee list` | Nobody allowed this payee yet | The person checks the account by another channel, then runs `stet payee add` | Person |
| `allows nobody` | The payee list is missing, not signed, over, or changed after the signature. The rest of the message says which | `stet payee show`, then the person looks at each entry and signs it again | Person |
| `is not a stet-mandate v1` | The file is not a mandate | `"v": 1` and `"type": "stet-mandate"` | You |
| `unknown field` | The mandate has a field that Stet does not know. Often a typing mistake that would remove a limit | Correct the name of the field. The file is then another one: a certificate that names the old one needs `stet agent init` and a new certificate | You, and show the person |

**The receipt of the gateway** has the code above as `reason_code`, and often the rule in `reason_rule`: `over_action_limit`, `over_daily_limit`, `action_not_allowed`, `mandate_expired`, `argument_rule`, `payee_blocked`, `payee_not_listed`, `payee_list_invalid`, `other_currency`, `no_amount`, `over_approval_amount`, `over_approval_sum`, `first_payment`, `too_many_calls`, `paid_before`, `last_result_unknown`. `why` in the answer says the same in words.

An approval that was there and did not count: `approvals_rejected` in the receipt has these codes. The answer of the gateway has them in words.

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `bad_form` | The file is no approval, or a field in it is wrong | The person runs `stet act approve` again. Never write or change that file | Person |
| `not_an_approver` | The signer is not in the `approvers` of the mandate | Ask somebody who is in the list. If nobody in the list was asked, tell the user: somebody tried | Person |
| `other_key` | The name is in the list, with another key | The person signs with the key of the list. If they did not sign, tell the user: somebody used their name | Person |
| `other_agent` | The approval is for another agent | A new approval, with the command of the answer | Person |
| `other_action` | The approval is for another action | The same | Person |
| `other_amount` | Another amount or currency. `40` is not `40.00` | The same | Person |
| `other_arguments` | The approval is for other arguments | Make the call with the arguments that the person saw, or ask for a new approval | You, or person |
| `no_arguments` | The approval must name the arguments (`arg_rules`), and it does not | A new approval, with `--args-sha256` as in the answer | Person |
| `other_requester` | The approval is for a call for another agent, or for none | A new approval, with `--for` as in the answer | Person |
| `other_tool` | The approval is for another tool | A new approval, with the command of the answer | Person |
| `no_tool` | The mandate wants the tool in the approval (`approval_binds`) | A new approval, with `--tool` | Person |
| `other_executor` | The approval is for another gateway or folder | A new approval, with `--executor-key` of this one | Person |
| `no_executor` | The mandate wants the gateway in the approval (`approval_binds`) | A new approval, with `--executor-key` | Person |
| `before_last_call` | The person signed before the last call for the same thing, so they did not know of it | Show the person that call, then ask again | Person |
| `before_certificate` | The person signed before the other agent got the certificate it has now | Show the person the certificate, then ask again | Person |
| `not_yet` | The approval is from the future: a clock is wrong | Correct the clock | Person |
| `no_time` | The call has no time that can be read | A bug: show the message | You, then person |
| `no_approvers_list` | The list of approvers could not be read | Look at the mandate, or at `.stet/people.yml` | Person |

`expired` and `used` can stand there too: the time of the approval is over, or another call had it. Ask the person again. `bad_signature` too: the file was changed after the signature, or it is forged. Tell the user, and the person runs `stet act approve` again.

One more code for `reason_rule`:

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `log_not_writable` | The gateway cannot write a receipt, so nothing runs | Repair the folder: a full disk, or a missing right. The log of the gateway names it | Person |

## 3. Repair after a denial: the sum of the day

With `max_per_day` each call needs a complete log. Three things break the sum:

| What `why` says | What happened | Who repairs |
|---|---|---|
| the receipt in line N … has no amount | A call ran, and its receipt has no amount or no action | A person: look what the call did, then run the command in `why` with the real amount (0 when no money moved) |
| the log does not hold line N as Stet wrote it | Lines were cut, changed or restored | A person: look at the log and a backup, then `stet receipts accept-head --reason "…"` |
| the name of a file in `.stet/spend/` | A call was reserved and never recorded | You, when it is your call and you know its result: `stet act record … --reservation <id>`. Else a person |

A call without its amount, and the denial that follows:

```sh
mkdir bot && cd bot
stet init
# exit 0
echo '{ "v": 1, "type": "stet-mandate", "agent": "agent:example.com/bot", "actions": ["refund"], "limits": [{ "action": "refund", "max_per_action": "50.00", "max_per_day": "100.00", "currency": "USD" }] }' > mandate.json
export STET_MANDATE=mandate.json
stet act record --action refund --agent agent:example.com/bot --decision allow --outcome unknown
# exit 0
stet act check --action refund --amount 5.00 --currency USD --agent agent:example.com/bot > denied.json
# exit 3
cat denied.json
# shows and it has no amount
# shows This is for a person, not for an agent
```

The command is in `why`. Show it to the person, with what you know about the call. Do not guess the amount.

```sh
# PERSON ONLY: the person looked at the payment system (no money moved) and runs the command from the answer with amount 0
ID=$(node -p 'JSON.parse(require("fs").readFileSync("denied.json")).why.match(/repair:([\w-]+)/)[1]')
stet act record --action refund --agent agent:example.com/bot --decision allow --tool "repair:$ID" --outcome ok --amount 0 --currency USD
# exit 0
```

```sh
stet act check --action refund --amount 5.00 --currency USD --agent agent:example.com/bot
# exit 0
# shows "decision": "allow"
```

### A call with an unknown outcome

A timeout, a crash, or a server that ended: the call was sent, and no answer came. The receipt says `unknown`.

1. **What counts.** The full amount counts for the daily limit, as if the call had worked.
2. **Until when.** Until midnight UTC of the day in the receipt. Then it falls out of the sum by itself. The receipt stays.
3. **Who looks.** A person looks into the system that did the work, for example the payment system. You give the person the tool, the amount, the time and the id of the receipt. Do not repeat the call before the person answers.
4. **It did run.** Record nothing: the receipt is there and its amount counts. A second receipt would count it twice.
5. **It did not run.** The person may let you make the call again. It counts again, so the limit of today can stop it. No command takes the first amount off the sum: wait until midnight UTC, or a person changes the limit in the mandate.
6. **No answer before midnight UTC.** The limit is free again, and the question is still open. Do not repeat the call because the limit allows it.

```sh
stet act record --action refund --amount 45.00 --currency USD --agent agent:example.com/bot --decision allow --outcome unknown
# exit 0
stet act record --action refund --amount 35.00 --currency USD --agent agent:example.com/bot --decision allow --outcome unknown
# exit 0
stet act check --action refund --amount 30.00 --currency USD --agent agent:example.com/bot
# exit 3
# shows would be over the daily limit of 100.00
# shows The sum has 80.00 USD of 2 calls with outcome unknown
# shows they count until midnight UTC
stet act check --action refund --amount 20.00 --currency USD --agent agent:example.com/bot
# exit 0
grep '"outcome":"unknown"' .stet/receipts/*.jsonl | tail -1
# shows "amount":"35.00"
```

The last command shows what the person needs: `id`, `ts`, `tool` and `amount`.

## 4. Facts

`stet check` gives the codes in capitals. `stet get`, `stet search` and `stet renew` give the small ones.

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `NO_CERT` `no_cert` | Nobody checked this file, or somebody wrote the whole file again and the `stet:` block is gone | Open the source, compare, `stet attest` with `--source`. Next time edit only the text below the front matter | You |
| `CHANGED` `changed` | The text changed after the check | Compare the new text with the source, `stet attest` | You |
| `EXPIRED` `expired` | The check is too old | Compare again, `stet attest` | You |
| `EXPIRING` `expiring` | It ends in the next days | The same, soon | You |
| `NO_EXPIRY` `no_expiry` | The certificate has no last day | `stet attest` | You |
| `NO_SOURCE` `no_source` | Nobody wrote down a source | Find it, then `stet attest --source` | You |
| `UNCONFIRMED` `unconfirmed` | The last check said that the fact is wrong or not sure | Correct the text, then `stet attest --result changed` | You |
| `source_changed` | The source changed after the check | Compare again, `stet attest` | You |
| `CONFLICT` `conflict` | Two facts with one subject have different values | Find out which one is true. Put `superseded_by` into the other one | You, person when it is high risk |
| `NEEDS_SIGN` `needs_sign` | A high-risk fact waits for a person | The person runs `stet sign` | Person |
| `BAD_SIGNER` `bad_signer` | The signature is missing or not of a person in `.stet/people.yml` | That person signs again | Person |
| `NO_HASH` `no_hash` | A high-risk fact without a hash of its text | The person checks and signs again | Person |
| `RISK_POLICY` `risk_policy` | The folder of the file is high risk, the certificate says low | The person checks and signs | Person |
| `UNKEYED_SIGN` | Somebody typed a name, nobody signed with a key | `stet person add`, then sign with the key | Person |
| `POLICY_CHANGED` `policy_changed` | The list of signers or the risk rules changed after `stet pin`. No fact is served | Look at the change, then `stet pin`, or put the old file back | Person |
| `UNPINNED` | Nobody ran `stet pin` in this folder on this machine | `stet pin` after a look at `.stet/people.yml` | Person |
| `superseded` | Another fact takes its place | Read that one | You |
| `SUPERSEDED_TARGET_MISSING` | `superseded_by` names a file that is not there | Correct the name | You |
| `STALE_MARKER` | The text says "outdated", the certificate says valid | Correct the text or attest with `refuted` | You |
| `BAD_CERT` | The `stet:` block has a wrong form | Put the old block back from git, then attest | You |
| `BAD_FRONTMATTER` | The front matter is not YAML | Correct the YAML | You |
| `BAD_NAME` | The file name has invisible characters | Rename the file | You |
| `UNREADABLE` | The file cannot be read, or is too large | Look at the rights, or make it smaller | You |
| `NO_FACTS` | No Markdown file in this folder | `--root <the right folder>` | You |
| `NONE_VALID` | No fact is valid, so an agent gets nothing | `stet renew` | You |
| `RISK_DOWNGRADE` | Only a person can make a high-risk fact low risk | Leave it high, or ask | Person |

What `stet sources` says about each source:

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `unchanged` | The source is as it was | Nothing | You |
| `quote_missing` | The quoted text is no longer in the source | Compare the fact with the source, then attest | You |
| `unreachable` `unresolved` `status` `redirect` `too_large` | The source did not answer, or not with a page that Stet reads | Open it yourself. Take another address when it moved | You |
| `refused` `not_read` | An address inside your network, or a file outside the folder: Stet does not read it | A person may allow it with `--local-sources` | Person |
| `not_checkable` `no_fingerprint` | Stet has nothing to compare with | Attest again with `--source`, and with `--quote` when it is a web page | You |

`stet publish` and `stet fetch`:

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `path_too_long` | This public fact did not go out: its path is too long | A shorter path | You |
| `changed_since_check` | Another one: the text changed after the check | Attest, then publish again | You |
| `bad_hash` `origin_mismatch` `bad_published` `future_published` `document_not_verified` | The document of the other company is damaged, for another domain, or dated wrongly | Use none of its facts. Tell the company | Other side |
| `past_valid_until` | The document is old. Its facts are withheld when they are over | Treat them as unknown | Other side |
| `key_mismatch` | The key that you gave is not the key of the document | Look where the key came from | Person |
| `key_changed` | The domain has another key than last time (`stet fetch`), or the folder has another key than its log (`stet receipts verify`) | Ask the company, then `--accept-new-key`. For your own log: `stet receipts accept-head` after a look | Person |
| `older_copy` | The web server gave an older document than before | Try later | Other side |

## 5. A certificate

From `stet agent verify`, and from `cert.reasons` of a denied call.

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `revoked` | The issuer took it back. `details` says why | Do not work with this agent. For your own: ask the issuer | Person |
| `compromised_key` | In `stet registry verify`: the certificate has a key that is also in a certificate revoked because the key was stolen | Revoke this one too. The operator makes a new key and a new request, then a new certificate | Issuer |
| `not_yet_valid` | Its first day is in the future | Look at the clock of this machine | You |
| `superseded` | There is a newer certificate | Use the newest one: verify by agent id | You |
| `self_declared` | The operator signed it. Nobody checked it | Decide if that is enough. For your own agent: `--accept domain-confirmed` when its website names it, else `--allow-self-declared` | Person |
| `bad_signature` | The file was changed, or it is not from this key | Do not use it | Other side |
| `untrusted_issuer` | The key of the issuer does not lead to the Stet root, or it was revoked | Do not use it | Other side |
| `bad_format` | Not a certificate, or with fields that this version does not know | Update Stet. Then ask for the file again | You, then other side |
| `not_in_log` | The public log has no line for it | Do not use it | Other side |
| `cert_mismatch` | It is another certificate than the one asked for, or it names another key than your folder | For your own: is this the right folder? Never copy `.stet/keys` | You, then person |
| `domain_mismatch` | The domain of the operator lists another certificate or another key, or names this agent no more | Do not use it until the operator corrects its list. For your own agent: `stet agent check` says what is wrong | Other side |
| `strict_unchecked` | `--strict`: a step could not run. `details` names it | Read the detail. Try again when the network was away | You |
| `status_unchecked` | The list of revoked certificates could not be read | Look at the network and at `--registry`. The answer is not "good" until it is read | You |
| `status_stale` | That list is past its `next_update`, the time when a newer one was due: more than 24 hours for `stet agent verify`, more than 5 minutes with `--strict`, for `stet act check` and for the gateway. Or this clock is wrong | Look at the clock. Else the registry must publish a new list | You, then issuer |
| `status_rollback` | The registry shows less than this machine saw before. That can be an attack | A person asks the issuer. Only after a real reset of the registry: `stet agent forget-registry` | Person |
| `bad_revocation_list` | The list is damaged or not signed as it must be | Do not use the certificate. Tell the issuer | Issuer |
| `wba_key_missing` | The web key in the certificate is not in the key list of the domain | The operator corrects the list | Other side |
| `bad_disclosure` | A field that was shown does not fit the certificate | Ask for the file of `stet agent present` again | Other side |
| `build_changed` | The agent now runs another model, tool or mandate than the certificate names. It stops each call | `stet agent diff` shows the change. Get a new certificate for the new build. With the old build the calls run again, but `stet agent verify --receipts` still finds the change | You; the order: person |
| `build_unreported` | The receipts do not say which build ran | Name the build: `certificate.md`, section 5 | You |
| `retest_due` | A prompt changed. The certificate stays valid | A new test of the behaviour, then renew | Person |
| `active` | The registry shows the certificate as good | Nothing. `stet agent verify` still decides | You |

Tester statements in a certificate (`stet evidence verify`):

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `pass` | The statement is good | Nothing | You |
| `bad` `evidence_bad` | The signature or the form is wrong | Do not count it | Other side |
| `evidence_expired` | It is too old | A new test | Other side |
| `build_mismatch` `evidence_build_mismatch` | It is about another build | A test of this build | Other side |
| `missing` `evidence_missing` | The certificate names it, and it is not there | Ask for the file, or `--evidence <dir>` | Other side |
| `unchecked` `evidence_unchecked` `not_checked` `signature_only` | It could not be checked in full. That is not a pass | Read the detail. `--cert`, `--issuer` or the network is missing | You |

## 6. Receipts

`stet receipts verify` checks the log. `stet agent verify --receipts` also checks it against the mandate in the certificate.

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `broken_chain` `bad_seq` `seq_missing` | A line is missing, was added, or stands in another place | Take the whole log, from the first line. If it stays, the log was changed | Person |
| `bad_json` | A line is damaged, for example by a crash during a write. Or it has a key twice, so that two readers can see two values: somebody changed it after Stet wrote it | Commands that read a damaged log stop until a person repairs it. For a key twice, take the log from its source again | Person |
| `bad_version` | A line is not a receipt of version 1 | Use the newest Stet. If it stays, Stet did not write this line | Person |
| `unknown_fields` | A warning: a receipt has a field that this Stet does not know | Use the newest Stet: `npm i -g @stetdev/stet@latest` | You |
| `bad_amount` | A receipt has an amount that is no plain number | A person looks who wrote it | Person |
| `truncated` | The log lost lines that Stet wrote | Put back the backup, or `stet receipts accept-head` after a look | Person |
| `head_missing` | The certificate names a receipt that the log does not have | The operator gives the whole log. When it is lost: a new certificate | Other side |
| `head_not_checked` `head_unknown` `head_from_copy` | A warning: nobody could check that the end of the log is there | Ask for the whole log. On a new machine this is normal once | You |
| `receipts_failed` | Some receipts could not be written. They are in `.stet/receipts-failed/` | A person looks what those calls did | Person |
| `receipt_lock_held` | Another process holds the log for a long time | Look which process hangs | Person |
| `bad_receipts` | At least one receipt has a problem. `receipts.problems` names it | Read the codes below | You |
| `receipts_unchecked` | No receipt breaks a rule, but the certificate of an agent that asked for a call is missing. The result is not valid until you give it | `--for-cert <file>` with the certificate of that agent | You |
| `mandate_mismatch` | The receipt names another mandate than the certificate | A new certificate after each change of the mandate | Other side |
| `mandate_hidden` `mandate_not_checkable` | The certificate does not show the mandate, so nobody can say if the calls were inside it | Ask for the hidden fields | Other side |
| `agent_mismatch` `agent_name_differs` | The receipt names another agent than the certificate | The operator uses one agent id | Other side |
| `not_via_gateway` | With `--strict` or in a warning: this call did not go through the gateway | Ask why | Other side |
| `gateway_unproven` | The log says that a gateway checked, and the certificate names no gateway key | The operator adds `--gateway-key` to `stet agent init` | Other side |
| `acted_after_revocation` | The agent went on after it could know that its certificate was revoked | Do not work with this agent | Person |
| `bad_act` `bad_ts` `ts_backwards` | A receipt has a wrong form or a wrong time | The time can come from a wrong clock. Ask the operator | Other side |
| `action_outside_mandate` | A call that the mandate does not allow ran | Ask the operator | Other side |
| `over_limit` | A call or the sum of a day was over the limit, or had no amount | Ask the operator | Other side |
| `unapproved` | A call ran that a person did not approve | Ask the operator | Other side |
| `approval_bad` `approval_reused` | The approval does not fit the call, is over, or was used twice | Ask the operator | Other side |
| `approval_unsigned` | A warning: the approval is only a name | Put `approvers` into the mandate | Person |
| `history_unchecked` | A warning: you gave only a part of the log. It does not show if a person approved the first payment to a payee (`first_time_by`) | Give the whole log, from its first receipt | You |
| `args_unchecked` `args_rules_mismatch` | The argument rules of the mandate were not checked for this call | Record with `--args-file` and `--mandate` | You |
| `on_behalf_claimed` | A warning: the other agent is only named, it did not sign | Ask for a signed request | You |
| `requester_cert_missing` | The call was made for another agent, and you did not give its certificate. Nobody checked this call. It does not say that the call was wrong | Get the certificate of that agent and give `--for-cert <file>` | You |
| `requester_status_unknown` | The status of the other agent could not be read | Give `--for-cert` and the registry | You |

A proof, two copies, or a witness:

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `same` `distinct` | Two receipts are one, or have nothing against each other | Nothing | You |
| `rewrite` `equivocation` `fork` | One key signed two different histories | Keep both files. A person talks to the operator | Person |
| `mixed_signers` | The two receipts are from different logs, so they cannot be compared | Take two receipts of one log | You |
| `seq_index_mismatch` | The receipt does not stand where its proof says | Ask for a new proof | Other side |
| `witness_mismatch` `witness_truncated` | The log or the witness file is not as it was when the witness signed | A person talks to the operator and the witness | Person |
| `witness_bad` `witness_broken_chain` | The witness file is damaged | Ask the witness for its file | Person |
| `witness_none` | The witness never signed for this key | Is it the right key? Else `stet receipts anchor` | You |
| `witness_stale_head` | The last word of the witness is too old | Try later, or tell the witness | Person |
| `witness_unpinned` | A warning: nobody can see if the witness file lost its end | `--witness-head` or `--witness-min-entries` | You |
| `witness_key_changed` | A warning: the same agent name with another key | Ask the operator | Person |

## 7. Errors of a command (exit 2)

The answer is `{ "error": { "code", "message" } }`. Nothing was checked, so exit 2 is never a yes.

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `BAD_ARGS` | A flag is wrong, missing, empty or given twice. The message says which | Correct the command. `commands.md` has the form | You |
| `ERROR` | The message says what failed | Read it | You |
| `NOT_FOUND` | A file or folder is not there | Correct the path. `stet init` when the folder has no key | You |
| `NETWORK` | The network or the server did not answer | Try again | You |
| `LIST_UNSIGNED` | The payee list in the folder is not the newest one that a person signed (changed, not signed, or older), and this computer has no copy of the newest one. Or two people signed different lists with the same number | The person looks at each entry with `stet payee show`, then runs the command again with `--accept-unsigned` | Person |
| `PERSON_ONLY` | The command is a decision of a person, and `STET_AGENT` says that you are an agent | Ask the person. Do not remove `STET_AGENT` | Person |
| `NEEDS_PEOPLE` | There is no `.stet/people.yml`, so nobody can sign with a key | `stet person add` | Person |
| `NEEDS_KEY` `BAD_KEY` | A person must sign with their own key, or the key does not fit | The person gives `--key` | Person |
| `BAD_KEYS` | The key files of the folder do not fit together | Put the right pair back from a backup. Do not make a new key | Person |
| `LOG_BROKEN` | `stet act replay`: lines of the log were changed, added or are missing, or one has no good signature, so nothing was compared | `stet receipts verify` says which line. A person looks why | Person |
| `NOT_STOPPED` | It looked like a stop, but the agent is **not** stopped | `stet act stop` | You, at once |
| `BAD_BUILD` `MODEL_NOT_PINNED` | `agent.build` in `.stet/config.yml` has a mistake, or a model without an exact version | Correct it. Name the model with its date | You |
| `WITNESS` | The witness refused the log | Read the message. The log may be older than the last one | Person |
| `LINES_NOT_COVERED` | For an issuer: log lines that nobody compared yet | The issuer compares them | Issuer |

### Pages (`stet page`)

The server refused, and nothing changed there. `PAGE_REFUSED` has the code of the server in `reason`.

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `PAGE_REFUSED` | The page server said no, or did not answer | Look at `reason` in this table | You |
| `PAGE_NOT_SENT` | Stet sent nothing: the certificate is not good, or it has the key of another folder | Read the message. Run it in the folder of the agent | You |
| `not_authorized` | The file on the domain does not name this agent with this key (and, for a certificate of Stet, with this serial) | `stet page domain` prints the entry. A person puts it on the website. Wait one minute, then try again | Person |
| `bad_certificate` | The certificate is expired, revoked, changed or dated in the future | Renew it, then publish again. For a date in the future: correct the clock first | Person |
| `older_certificate` | A newer certificate of the same key was on the page before | Send the newest one | You |
| `older_request` | The server has seen this request, or a newer one | Run the command again | You |
| `wrong_time` | The clock of this computer is wrong by minutes | Correct the clock | Person |
| `wrong_site` | The request was made for another server | `--to` must be the address that the server says | You |
| `cannot_check` | The server could not read the registry, a website, or a file of the tester. `message` says which | Look if your website serves the files of the certificate. Else try again later | You |
| `too_many` | A limit of the server. `message` says which one: requests, readings of your website, links, or the size of all together | Wait a minute, or end links that nobody needs | You |
| `closed` | The server takes no new page of this domain now, for example because it works by invitation | Tell the person. `message` says whom to ask | Person |
| `not_found` | There is no page or no open link. For a private link: it ended, or the company took it back | Ask the company for a new link | You |
| `hidden` | The server hides this page now, for example after a report | Tell the person. The address of the server is on `<server>/report` | Person |
| `bad_request` | The server does not take the request. `message` names the field, for example a name of the agent that is too long or says "Verified" | Change the field and make a new certificate, or install the newest Stet | You |
| `not_reached` `not_a_page_server` | `--to` leads to no page server | Correct `--to` | You |

## 8. Test of the kill switch (`stet agent drill`)

A drill stops the agent for a moment. Run it only when a person asks for it.

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `probe_not_stopped` | The stop did not stop. This is serious | Do not use the agent until it is clear why | Person |
| `state_not_restored` `baseline_changed` `stop_replaced` | After the test the state is another one than before. Often a real stop came at the same time | Look with `stet act check` if the agent is stopped | Person |
| `stop_already_active` `stop_active` | The agent was stopped before the test | First clear why | Person |
| `stop_left_by_drill` | An earlier test ended in the middle and left its stop | `stet act resume` after a look | Person |
| `drill_in_progress` | Another test runs now | Wait, then test again | You |
| `not_revoked` | `--expect-revoked`: the certificate is not revoked | Use the certificate that was revoked for the test | Person |
| `drill_error` `DRILL_ERROR` | The test could not finish | Read the message, and look if the agent is stopped | Person |

## 9. Deals between agents (`stet deal verify`)

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `valid` | Nothing in the files is wrong. Read `not_checked` too | Use `--strict` when a program decides | You |
| `cancelled` | The deal ended with the agreement of both, or inside the time for it | Do not act on it | You |
| `disputed` | One side wants to cancel, or a key was stolen | Two people talk | Person |
| `invalid` | At least one of the reasons below | Do not act on it | You |
| `missing_party` `wrong_party` | One signature is missing, or another agent signed than the offer names | Ask for the full deal | Other side |
| `bad_sig` `bad_cancel` | A signature does not fit the deal or the cancel | Do not use it | Other side |
| `cert_not_valid_at_deal` | A certificate was not good on the day of the offer or on the day when the deal was complete | Do not use it. Ask for a new offer with certificates that are good today | Other side |
| `issuer_not_given` | Nobody could check who signed the certificate | `--online`, or `--issuer <file>` | You |
| `action_not_in_mandate` `over_mandate` `currency_mismatch` | The deal is outside of a mandate | Do not split it. New terms, or a person changes the mandate | Person |
| `approval_missing` | A person had to approve and did not | The person of that side approves | Person |
| `limit_hidden` | A certificate hides a limit, so nobody can compare. From `offer` or `accept` it is about your own | Theirs: ask for the field. Yours: show it with `stet agent present --reveal <field>` | Other side; yours: person |
| `own_certificate_status` | In the answer of `offer` or `accept`: nobody could tell if your own certificate was revoked | Look at the network and `--registry`, and ask again before the payment | You |
| `daily_sum` | The same: your mandate adds up the calls of a day by an argument (`approval_sum_by`) or allows one with the same values (`once_by`), and one deal file does not show the others | A person compares with the payments of today | Person |
| `mandate_end` | The same: the last day of your mandate was not checked | `--mandate <file>`, or `STET_MANDATE` | You |
| `offer` | You accepted an old kind of offer without the certificate of the other side, so nothing about it was checked | `--certs <their certificate>` | You |
| `deal_time` `certificate_dates` | In `not_checked` of an old deal (`"v": 1`): a time or a certificate day does not fit | Ask the other side for a new deal with `--to` | Other side |
| `unsigned_field` | An old deal has a field that nobody signed | Do not rely on that field | You |
| `counterparty` `certificate_status` `approval` `no_limit` `counterparties_text` `arg_rules` `cancel_time` | In `not_checked`: a point that the files do not show | Decide if it matters. `--strict` fails for each | You, then person |

## 10. Behaviour reports, audit reports and exports

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `wrong_key` `key_not_checked` | The behaviour report is of another key, or you gave no key | `--key` with the public key of that agent | You |
| `reply_changed` `summary_mismatch` | The report was changed after it was signed | Do not use it | Other side |
| `bad_id` `duplicate_id` `reserved_id` `bad_kind` | Audit report: a receipt with a wrong id or kind | A person looks at the line | Person |
| `ts_future` `late_receipt` | Audit report: a receipt with a later time than now, or written after the period was closed | Look at the clock of the agent | Person |
| `outside_certificate` | Audit report: a call before or after the time of the certificate | Give the certificate of that time | You |
| `certificate_other_key` `certificate_other_agent` `certificate_unchecked` | Audit report: this is not the certificate of this log, or it could not be checked | Give the right one with `--cert` | You |
| `bad_record` `bad_extension` `duplicate_event_id` `bad_manifest` `receipt_missing` `receipt_mismatch` `receipt_not_exported` `receipt_log` | Audit record: the file does not fit the receipts | Export it again from the log | You |
| `extension_proposed` `manifest_missing` | Audit record, a warning: a part of the format is a draft, or there is no manifest | Give `--manifest` | You |
| `scitt_bad_cose` `scitt_bad_header` `scitt_bad_receipt` `scitt_bad_signature` `scitt_wrong_key` `scitt_claims_mismatch` `scitt_payload_mismatch` `scitt_duplicate` `scitt_missing` | SCITT export: a statement does not fit the receipt or the key | Export it again. Look at `--key` | You |

## 11. For issuers, and for hardware proofs

These codes come from `stet issuer …`, `stet agent attest` and `stet agent attest-inference`. Show the message to the issuer or to the person who runs the machine.

| Code | Meaning | Next step | Who |
|---|---|---|---|
| `bad_time` | A line of the issuer log, or a deal, has a wrong time | Look at the clock | Issuer |
| `nonce_missing` `nonce_invalid` `nonce_expired` `nonce_reused` `nonce_wrong_subject` | The one-time number of the issuer is missing, old, used, or for another agent | Ask the issuer for a new one, then make the proof again | Person |
| `evidence_reused` | The same proof was used before | Make a new one | Person |
| `bad_evidence` `binding_mismatch` `report_data_mismatch` `inference_binding_mismatch` | The proof is damaged, or it is not for this key and build | Make it again after `stet agent init` | Person |
| `unsupported_platform` `unsupported_product` `unknown_adapter` `too_many_inference` | Stet does not check this kind of proof | Leave it out | Person |
| `bad_chain` `untrusted_root` `cert_expired` `chip_mismatch` | The certificates of the chip do not lead to the maker | Get them again from the maker | Person |
| `tcb_mismatch` `tcb_too_old` `vmpl_mismatch` `debug_allowed` `migration_agent_allowed` `host_data_mismatch` | The machine has old firmware, or settings that the policy refuses | Change the machine | Person |
| `measurement_not_allowed` `deployment_not_allowed` `provider_not_in_policy` `no_policy` | The issuer has no rule that accepts this machine or provider | Ask the issuer | Issuer |
| `model_not_in_build` `model_not_in_deployment` | The proof is about another model than the build | Correct `agent.build` | You |
