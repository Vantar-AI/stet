# Stet receipts v1

Stet Standard. (c) Vantar Group LLC. You may implement this format. 'Stet' and 'Stet Certified' are trademarks of Vantar Group LLC.

A receipt is one signed line that says: this agent, at this time, used these facts, in this state, under this permission. Receipts chain together, so a deleted or edited line is detectable. Anyone with the public key can verify them. No Stet code is needed.

Status: draft v1. Schema: [`schema/receipt.v1.schema.json`](schema/receipt.v1.schema.json). Test vectors: [`test/vectors/receipts/`](test/vectors/receipts/).

## Format

JSON Lines. One receipt per line, UTF-8, written in order. Stet writes them to `.stet/receipts/YYYY-MM-DD.jsonl` and reads the files in name order. Since 0.17 a new line never goes into a day file older than the newest one, so after a clock step back (or a file from a host whose clock was ahead) a line can sit in a file whose date is later than its `ts`.

Since 0.12 each receipt names the agent build it was made with, when there is one: from `STET_BUILD` (path to a `build.json`), else recomputed from `agent.build` in `.stet/config.yml`, else `.stet/agent/build.json`. When `agent.build` is set but the build does not compute, or a manifest does not match its hashes, the receipt carries `build_error` instead of the hashes.

```json
{"v":1,"id":"…","ts":"2026-12-01T10:00:00Z","kind":"read","agent":"agent:support-bot","tool":"search","query":"pro plan price",
 "facts":[{"file":"pricing/pro-plan.md","sha256":"…","valid":true,"expires":"2026-12-20","checked_by":"person:anna@acme.example"}],
 "mandate":"https://acme.example/mandates/support-bot-2026",
 "prev":"<sha256 of the previous line>","sig":"<ed25519, base64>"}
```

| Field | Required | Meaning |
|---|---|---|
| `v` | yes | Always `1` |
| `id` | yes | Unique id |
| `ts` | yes | ISO 8601 time |
| `kind` | yes | `read`, `attest`, `sign`, `deal` (since 0.10) or `act` (since 0.12) |
| `deal_sha256` | for `deal` | the deal it offers, accepts or cancels ([DEALS.md](DEALS.md)). Since 0.24 an offer and an acceptance also write an `act` receipt just before it, with `args_sha256` = hash of the draft |
| `agent` | yes | `agent:<id>` or `person:<id>` |
| `tool` | yes | What was called: `search`, `get`, `fetch`, `attest`, `sign`, or an MCP tool |
| `query` | no | For `search`: by default `hmac-sha256:<hex>`, a keyed hash of the search text (see [Search text](#search-text)). For `get`: the file. For `fetch`: the URL. |
| `facts` | yes | Every fact served or changed: `file`, `sha256` of the file at that moment, `valid`, and `reason`, `expires`, `checked_by` when known |
| `mandate` | no | Id or URI of the permission the agent acted under |
| `mandate_sha256` | no | Hash of the mandate document, when it was a local file |
| `build_sha256` | no | The agent build this receipt was made with (since 0.12): `sha256` of the `stet-build` manifest ([AGENT-CERT.md](AGENT-CERT.md#build-fingerprint-since-012)) |
| `build_material_sha256` | no | `material_sha256` of that build |
| `build_prompts_sha256` | no | `prompts_sha256` of that build |
| `build_error` | no | (0.12) `agent.build` is set, but the build could not be computed, for example an unpinned model or a missing prompt file. The value is the error code. The receipt is still written; a verifier treats it as `build_changed`. |
| `seq` | no | (0.17, opt-in) 0-based position of this line in the log, signed. See [Sequence numbers](#sequence-numbers-since-017) |
| `prev` | yes | sha256 (hex) of the previous line exactly as written, `null` for the first line |
| `sig` | yes | Ed25519 or (since 0.13) ES256 signature, base64 ([Signature](#signature)) |

A writer puts no unknown fields in v1. New fields need a new version. A verifier only warns about a field that it does not know (`unknown_fields`, since 0.31.1), because a newer Stet can have written it. Exceptions, all optional: `deal_sha256` (0.10), the `build_*` fields (0.12), the `act` fields below (0.12), `approval`, `started_at` and `checked_by` (0.13), `on_behalf_of` and `on_behalf_request` (0.15, only written for a call made for another agent), `seq` (0.17, only with `receipts: { seq: true }`), `status` (0.21, gateway receipts), `drill` (0.24, only written by `stet agent drill`) and `reason_code`, `reason_rule`, `approvals_rejected` and `approvals_rejected_total` (0.31, gateway receipts). Verifiers before those versions still check the signature and the chain of such lines, because both cover the whole object.

## Actions (kind `act`, since 0.12)

A receipt for one tool call of the agent, for example from a framework hook after the tool ran (`stet act record`). It stores hashes, never the arguments or the result.

| Field | Required | Meaning |
|---|---|---|
| `action` | yes | The action name, as in the mandate's `actions` |
| `amount`, `currency` | no | A decimal string like `"480.00"` and an ISO 4217 code, when the action moves money |
| `args_sha256` | no | sha256 of the tool arguments as the caller passed them |
| `result_sha256` | no | sha256 of the tool result |
| `outcome` | yes | `ok`, `error` (the tool answered with an error), `blocked` (the call did not run) or, since 0.13, `unknown` (the call may have run, its result is not known: for example a cancel, a timeout or an upstream that went away after the call was sent) |
| `decision` | yes | The mandate check before the call: `allow`, `ask` (a person had to approve) or `deny` |
| `approved_by` | for `ask` with `ok` | `person:<email>` who approved |
| `approval` | no | (0.13) The signed approval for an `ask`, the full `stet-approval` object. When it counts, `approved_by` equals its `approver`. When it does not count, `approved_by` is left out and the approval stays as evidence. See [Signed approvals](#signed-approvals-since-013). |
| `started_at` | no | (0.13) ISO time in UTC when the call started (the time of `stet act check`). Not after `ts`. Approvals are checked at this time. |
| `checked_by` | no | (0.13) `"gateway"`: the check ran in `stet gateway`, outside the agent, and the receipt is signed with the certificate's `agent.gateway_key` ([GATEWAY.md](GATEWAY.md)). Any other value is `bad_act`. Exception (0.24): a receipt with `drill` is written by `stet agent drill` with the gateway key in its own process; no gateway process checked it. |
| `args_checked` | no | (0.15) The names of the mandate's argument rules for this action that passed, sorted. Only when the mandate has `arg_rules` for the action. See [Argument rules](#argument-rules-since-015). |
| `args_rules_sha256` | with `args_checked` | (0.15) sha256 of the canonical JSON of `arg_rules[<action>]` as written in the mandate. |
| `payee_lists` | no | (0.32) With `args_checked`: for each payee list that the rules of the action name, its name and the SHA-256 of the signed file that the decision used ([Payee lists](#payee-lists-since-032)). |
| `sum_keys` | no | (0.28) For each argument that `approval_sum_by` names for this action: `hmac-sha256:<64 hex>` of its value. For `once_by` one more, with all names as a JSON list as its name. For `first_time_by` (0.32) one, with the name `{"first_time_by":[…]}`. See [Sums for approvals](#sums-for-approvals-since-028) and [Pay once](#pay-once-since-028). |
| `on_behalf_of` | no | (0.15) The agent the call was made for, `agent:<domain>/<name>`, not the agent itself. Without `on_behalf_request` it is the caller's claim. See [On behalf of another agent](#on-behalf-of-another-agent-since-015). |
| `on_behalf_request` | no | (0.15) The requester's signed request for this call, the full `stet-on-behalf-request` object. Only with `on_behalf_of`. |
| `status` | no | (0.21) The revocation list the decision used and when this folder fetched it. `stet gateway` writes it. See [Status at decision time](#status-at-decision-time-since-021). |
| `reason_code` | no | (0.31) Only with `decision` `ask` or `deny`: why, as a code of `stet gateway`. See [Why a call was stopped](#why-a-call-was-stopped-since-031). |
| `reason_rule` | no | (0.31) Only with `reason_code`: the rule behind it, such as `over_action_limit`. |
| `approvals_rejected`, `approvals_rejected_total` | no | (0.31) Only with `reason_code`: 1 to 8 approvals that were there for this call and did not count. The total only when there were more than 8. |
| `drill` | no | (0.24) The record of one kill-switch drill, written by `stet agent drill` on a receipt with outcome `blocked`: mode, start and end time, result, reason codes, the reason of each probe, the time from the stop to the first denied probe, and for a revocation drill the list's times. See [GATEWAY.md](GATEWAY.md#kill-switch-drill-since-024). A bad form, or another outcome than `blocked`, is `bad_act`. A drill record is the statement of whoever holds the signing key (with no gateway key: the agent itself). Stet checks signature and form, not that the stop was set. `time_to_deny_ms` is measured inside the drill process. A receipt with `drill` and `checked_by: "gateway"` is written by `stet agent drill` with the gateway key in its own process: no gateway process checked it. |

`facts` is `[]`. `tool` is the framework's tool name.

`stet act check` makes the decision from the local mandate (`stet-mandate` v1):

1. The mandate has expired (`expires` before today): `deny`.
2. The action is not in `actions`: `deny`.
3. A limit for the action exists and the currency differs, or the amount is over `max_per_action`: `deny`. A mandate has one limit per action and currency (since 0.28; from 0.24 to 0.27 one per action, and a second one is refused at load; before, the first one counted). The amount is compared with the limit of its currency. An amount in a currency that no limit of the action names is denied.
4. Today's `act` receipts for the action with outcome `ok` or `unknown`, plus this amount, are over `max_per_day`: `deny`. `unknown` (since 0.13) counts because the call may have run. `error` and `blocked` do not count, as before 0.13.
5. (0.15) The mandate has `arg_rules` for the action: the call's arguments are checked ([Argument rules](#argument-rules-since-015)). No arguments, or a failed rule with `on_fail: "deny"`: `deny`. A failed rule with `on_fail: "ask"`: `ask`.
6. `human_approval_over` (`"<amount> <currency>"`): an amount over it, in another currency, or without a currency gives `ask`. (0.28) `approval_over` in the limit is the same for the currency of that limit: when both name a currency the smaller amount counts, and an amount in the currency of a limit with `approval_over` does not ask only because `human_approval_over` has another currency. With `approval_sum_by`, see [Sums for approvals](#sums-for-approvals-since-028). A value that does not parse is refused when the mandate is loaded (since 0.24; before, every call got `deny`).
7. Else `allow`. (0.28) An `allow` for an amount over 0 becomes `ask` when the same call is still open: see [The same call again](#the-same-call-again-since-028).

Since 0.24 `stet act check` also denies, as `stet gateway` does: a mandate whose `agent` is not `--agent`, and with `--cert` (or `STET_CERT`) a mandate that is not the one of the certificate (`mandate.sha256`). After a change of the mandate file, get the certificate issued (or self-declare) again.

An action that moves money under a limit needs `--amount` and `--currency`; without them the check gives `deny`. Since 0.13 the same holds for an action that the mandate's `tool_map` maps with `amount_arg` ([GATEWAY.md](GATEWAY.md#mapping)): without an amount it would skip `human_approval_over`. Since 0.24 the mandate can list such actions itself: `"amount_actions": ["refund"]` (needs 0.24.0; 0.23 ignores it). Without the field, a call without an amount is still allowed, `why` says that `human_approval_over` was not compared, and `stet agent init` and `stet gateway` warn about the actions with no limit and no mapped amount.

`stet agent verify --receipts` checks every `act` receipt against the certificate's mandate summary. A `blocked` receipt only needs a valid shape: the call did not run, so it is evidence that the check worked. For calls that ran or may have run (`ok`, `error` or `unknown`):

| Problem | When |
|---|---|
| `bad_act` | No `action`, an unknown `outcome` or `decision`, or an amount that is not a decimal with a currency |
| `action_outside_mandate` | The action is not in `actions` |
| `unapproved` | `decision: deny`; `ask` without `approved_by`; `allow` for an amount over `human_approval_over` or in another currency; `allow` when `human_approval_over` cannot be read (0.24); (0.28) `allow` over the `approval_over` of the limit, or when the day's `allow` calls with the same `sum_keys` value are together over it, or for a second call with the same `once_by` values; (0.32) `allow` for the first payment to a payee (`first_time_by`), or over `max_calls` with `"on_over": "ask"`. When the mandate lists `approvers` (0.13): `ask` without a valid `approval` |
| `approval_bad` | (0.13) The `approval` does not verify: see [Signed approvals](#signed-approvals-since-013) |
| `approval_reused` | (0.13) An earlier receipt carries an approval with the same `nonce` |
| `bad_ts` | (0.24) `ts` is not an ISO time in UTC (every kind of receipt). `stet receipts verify` checks signatures and chain, so it only warns about such a receipt (exit 1 with `--strict`). An approved call right after such a receipt is `bad_act`: its order cannot be checked, and `stet act record` does not count the approval |
| `ts_backwards` | (0.13) The receipt's `ts` is earlier than the `ts` of a receipt before it in the chain |
| `bad_act` (0.24) | also: `id` is not text (every kind of receipt) |
| `bad_act` (0.13) | also: `started_at` is not an ISO time in UTC, is after `ts`, or is more than 24 hours before `ts` (a call may run at most 24 hours; since 0.24 `stet act record` and the gateway leave such a start time out, with a warning, because the clock was changed during the call: the receipt is not lost). For a receipt with an `approval`: `started_at` is before the `ts` of the previous receipt in the chain ("approved call started before the previous receipt"), so an approval cannot be used after its expiry by back-dating the start. `stet act record` still writes that receipt, does not count the approval, and exits 1 (`written: true`). Record approved calls in start order, or run approved calls one at a time. Receipts without an approval have no order rule: parallel calls may overlap. |
| `mandate_hidden` | (0.13) The certificate hides fields that were not disclosed: the receipts cannot be checked against the full mandate ([AGENT-CERT.md](AGENT-CERT.md#hidden-fields-since-011)) |
| `over_limit` | An action in `amount_actions` (0.24) without an amount. Under a limit: no amount, another currency, over `max_per_action`, or the day's `ok` and `unknown` amounts over `max_per_day` (`error` does not count). (0.32) Over `max_calls` of a [history rule](#history-rules-since-032) (`error` counts) |
| `args_unchecked` | (0.15) The certificate's mandate has `arg_rules` for the action, and the receipt has no `args_checked`; or a rule name is missing from `args_checked` and the decision is `allow` or the rule is `on_fail: "deny"`; (0.28) an `allow` under a limit with `approval_sum_by` whose receipt has no `sum_keys` value for one of the names, and a call that ran under a limit with `once_by`, or (0.32) a rule with `first_time_by`, whose receipt has none for it |
| `args_rules_mismatch` | (0.15) `args_rules_sha256` is not the hash of the certificate's `arg_rules` for the action, or the receipt names rules for an action that has none |
| `on_behalf_denied` | (0.15) The call ran for another agent (`on_behalf_of`), but the mandate summary has no `on_behalf`, or its mode for the action is `deny` |
| `requester_not_allowed` | (0.15) Mode `both`: the requester's certificate (`stet agent verify --for-cert`) was given and is not usable, or its mandate summary does not allow the action and amount (before 0.28 also: the certificate was not given) |
| `requester_cert_missing` | (0.28) The call needs the requester's certificate, and none was given for this agent. Nothing says that the call was wrong: nobody could check it. A signed request that is for another call, agent, amount or time is still `requester_unsigned`: that needs no certificate. When every problem of the log is this one, the reason of the certificate is `receipts_unchecked`, not `bad_receipts`. The result is still not valid, exit 1 |
| `requester_unsigned` | (0.15) `on_behalf_requires_signature` and no `on_behalf_request`; or the request does not verify with the receipt key of the requester's certificate (since 0.28 a certificate that was not given is `requester_cert_missing`); or an earlier receipt carries a request with the same `nonce` |
| `requester_status_unknown` | (0.15) The receipt carries a signed request, or (since 0.24) ran under both mandates, and no valid revocation list was available to check the requester's certificate. Since 0.24 a list that is more than 24 hours overdue, and a registry log that differs from the one seen before, are not valid here either, and the issuance log is needed too (`--log <file>` with `--offline`) |

Each one is a receipt problem, so the result is `bad_receipts` (or `receipts_unchecked`, see `requester_cert_missing`). A "day" is a UTC day (`ts` date).

### Sums for approvals (since 0.28)

`human_approval_over` looks at one call. An agent that pays one invoice of 4,000 in five parts of 800 stays under an amount of 1,000 each time. A limit can add such calls up:

```json
{ "action": "payout", "currency": "EUR", "max_per_action": "5000.00", "max_per_day": "20000.00",
  "approval_over": "1000.00", "approval_sum_by": ["iban"] }
```

- `approval_over`: over this amount, in the currency of the limit, a person must approve. It works alone too.
- `approval_sum_by`: 1 to 8 names of arguments at the top level of the call. For each name Stet adds up today's calls (UTC day) of this action and currency with decision `allow`, outcome `ok` or `unknown`, and the same value, plus the calls that hold a reserved amount now, plus this call. One sum over `approval_over`: `ask`.
- **A call that a person approved does not count in the sum.** A person saw it. It counts for `max_per_day` as before. In mode `both` it does count in the sum of the requester: the person was not one of the requester's.
- When `human_approval_over` has the same currency and is smaller, the sums are compared with that smaller amount.
- **Values.** Upper and lower case, spaces and signs make no difference: `DE89 3704…` and `de893704…` are one account. The value must be a text or a number. A call that does not have the argument, or has a list, an object or an empty text there, is denied: Stet cannot add it up.
- **In the log.** The receipt has `sum_keys`, for example `{"iban": "hmac-sha256:…"}`: a keyed hash (HMAC-SHA-256) with the secret `.stet/keys/sum.key` of the folder. A reader sees which calls belong together, not the account. When this file is lost, a new one is made, and the calls of that day before it no longer fit: do not delete it during a day. With it and the receipts somebody can guess account numbers and check the guess: keep it secret like `private.pem` (`.stet/.gitignore` names it).
- **A receipt without the value** (written without `--args` and without `--reservation`, or by an older Stet) counts in every sum of its action and currency on that day.
- `stet act check` and `stet act record` need the arguments (`--args`, `--args-file`). `stet agent verify --receipts` adds up the same way from `sum_keys`: over the amount is `unapproved`, a missing value is `args_unchecked`.
- The sum is read again under the lock of the log when the call is reserved, so two processes on one folder cannot both take the last amount.

Test vectors: `test/vectors/receipts/sums` (`split.jsonl` has the problem `unapproved`).

What it does not find: parts that name another account, parts on two UTC days, parts in two folders (servers with a log each), and parts with another action. Choose arguments that the agent cannot change without a result: the account that gets the money, not a free text such as a reference. The name in the mandate is the name of the argument of the tool; when `tool_map` has `arg_names` for the tool, it is the name that `arg_rules` use (the left side). The text is compared as a whole: `IBAN DE89…` is another account than `DE89…`, so take an argument that holds only the account.

Stet 0.27 and before refuse a mandate file with these fields (unknown field), so no older gateway runs without the sum. A certificate with them is read by 0.24 to 0.27 with a warning when it was issued before 2027-02-01, and as `bad_format` when it was issued later: update the verifiers first.

### The same call again (since 0.28)

A payment service pays, and dies before it answers. The receipt says `unknown`. An agent that tries again pays twice. So a call with an amount over 0 that would be allowed is `ask` when, in the last 24 hours (also over midnight UTC), a call with the same action and the same `args_sha256` went out

- whose receipt has outcome `unknown`; or
- that has a file in `.stet/spend/` and no receipt: it still runs, its process died, or its receipt could not be written.

A person looks into the payment system and then approves the call, or does not. An approved call runs. An approval counts only when the person signed it after the first call went wrong: one from before was given by a person who could not know. An `ok` of a call that began after the open one closes the question. A second try that ends with `error` closes nothing: the first call may still have worked.

- When the first call still runs, its result ends the wait by itself. Two equal payments at the same moment need a person for the second one.
- The caller must give the arguments or their hash (`--args-file`, `--args`, `--args-sha256`). `stet act check --reserve` warns when it has neither. The gateway and the hooks in `examples/` give them; update your copy of the hook files.
- The hash is of the text as given. The gateway and the hooks write the arguments in a fixed order first. A program of your own that calls `stet act check` must do the same (sorted keys, no spaces): `{"a":1,"b":2}` and `{"b":2,"a":1}` are two calls.
- The files in `.stet/spend/` exist only for an action with `max_per_day`, `approval_sum_by`, `once_by` or `max_calls`. Without them, a gateway that dies during a call leaves no trace, and the same call is not held. An upstream that dies leaves the receipt `unknown` in every case.
- A call with other arguments is another call: a new reference or another amount is not found here (`approval_sum_by` adds those up, `once_by` compares the arguments that you name).
- A call without an amount, for example a search, is not held.
- An `ok` closes the question here, so an equal payment after it runs. [Pay once](#pay-once-since-028) stops that one.
- A service that takes an idempotency key makes a second try safe. Stet cannot see that, and asks too.
- Without `approvers` in the mandate nobody can approve in the gateway, so the call stays stopped for 24 hours. A person can make the payment outside the agent.
- `stet agent verify` does not report such a call: the log shows both receipts, and the audit report lists every `unknown`.

### Pay once (since 0.28)

Two copies of an agent take the same invoice, or an agent forgets that it paid. The second payment has an `ok` before it, so nothing above stops it. A limit can say which arguments together name one payment:

```json
{ "action": "payout", "currency": "EUR", "max_per_action": "5000.00", "max_per_day": "20000.00",
  "once_by": ["iban", "invoice"] }
```

- `once_by`: 1 to 8 names of arguments at the top level of the call. **All values together** name the payment: two suppliers can have an invoice number 17. (`approval_sum_by` is different: there each name has a sum of its own.)
- A call is `ask` when a call of this action with the same values ran before (outcome `ok` or `unknown`), or still has no result. The amount, the currency and all other arguments make no difference. A currency without `once_by` in its limit is not compared.
- It looks at the whole log of the folder, not at one day. Outcome `error` and `blocked` do not count: the payment can be made again.
- An approval counts only when the person signed it after the earlier call (whole seconds). An approved second payment runs once, and the next one asks again. A name in `--approved-by` has no time: see [Approvals by name](#approvals-by-name-since-028). In mode `both` a second call for one requester is denied when the requester's mandate has the rule: its own person decides, and the requester makes the call itself.
- The values are compared as for `approval_sum_by`: upper and lower case, spaces and signs make no difference, so `INV-12-3` and `INV-1-23` are the same, and a person is asked. A call without one of the values (or with a list, an object or an empty text) is denied.
- The receipt has one keyed hash for all values: `sum_keys` with the name `["iban","invoice"]` (the names sorted, as JSON). An argument name in a mandate cannot start with `[`.
- **A receipt that does not say its values.** `stet act record` takes them from the reservation (`--reservation`), or from `--args-file` with `--mandate` (that gives the values for this agent's own mandate; for the rule of a requester in mode `both` use `--reservation`). When it knows the mandate and has no values, it warns. In every case, for 24 hours each other call of this action (same currency) is `ask` (in mode `both`: denied, when the requester has the rule): it can be the same payment. A repair receipt (`--tool repair:<id>`) ends that when it says the values itself. So when you start with this rule, and the log has payments of the last 24 hours from before, each payment asks a person until then.
- **A process that died.** The file of its call in `.stet/spend/` stays, also after 24 hours, and the same payment is `ask`. A person looks if it was paid. When it was not, the person deletes the file. A file there that Stet cannot read also stays, and each payment under such a rule asks until a person deletes it.
- The log is read again under its lock before the call goes out. Many copies behind one gateway that send one invoice at the same moment make one payment.
- `stet agent verify --receipts`: a second `allow` for the same values, or a second call with a signed approval from before the first one began, is `unapproved` (in the order in which the calls began: `started_at`, which is not earlier than the reservation when the call is recorded with `--reservation`; without `started_at`, the time of the receipt). So record the approved calls of one payment in the order in which they began: else verify can name the wrong one. A receipt without the values is `args_unchecked`.

Test vectors: `test/vectors/receipts/once` (`twice.jsonl` has the problem `unapproved`).

What it does not find:

- another invoice number for the same invoice (`INV-1b`), and a payment in another folder;
- a payment whose receipt is not in this folder any more. Do not move old receipt files away while the rule must know them. When `sum.key` is lost, or when the names in `once_by` change, only calls with exactly the same arguments are found among the older ones;
- a payment whose receipt does not say its values (above), when it is older than 24 hours;
- other digits for the same number: `7`, `07`, `7.0` and digits of another script are different values;
- a monthly payment with the same reference is a second payment here. Choose arguments that are new for each payment.

### History rules (since 0.32)

Two questions that one call alone cannot answer: did we pay this account before, and how often did the agent call this tool in the last hour? The mandate can say what follows, at its top level:

```json
"history": [
  { "action": "payout", "first_time_by": ["iban"] },
  { "action": "payout", "max_calls": 20, "per_minutes": 60, "on_over": "ask" }
]
```

One rule has one question. An action can have one `first_time_by`, and one `max_calls` for each number of minutes. At most 64 rules. A rule can only make a decision stricter.

**`first_time_by`: the first payment to a payee waits for a person.**

- 1 to 8 names of arguments at the top level of the call. All values together name the payee. A call without one of the values, with a list of values, or with a number that is not a whole number JSON can hold exactly, is `deny` (`no_arguments`).
- The comparison is strict, as for an allow in a [payee list](#payee-lists-since-032): only spaces make no difference, and the letter case of an IBAN. `jane@doe-corp.com` and `janedoe@corp.com` are two payees. The receipt has one keyed hash for it: `sum_keys` with the name `{"first_time_by":["iban"]}`.
- The payee is known after a payment that a person approved and that ended with `ok`. Before that each payment is `ask` (`first_payment`), whatever the amount is. So a test payment of one cent is also `ask`, and a payment that failed or has no known result opens nothing.
- A payment that was allowed without a person, for example before this rule was in the mandate, does not make a payee known. When you start with this rule, each payee is approved once more. To approve many payees at one time, use a [payee list](#payee-lists-since-032).
- `"approval_days": 90` in the rule (1 to 3650): the payment that a person approved counts for 90 days. The first payment after that is `ask` again, and its approval starts a new time. Payments that ran without a person do not make it longer. Use it for payees that can change their account or stop their business. Without it an approval has no end. The later check looks at the time when the call began. A receipt without that time is from a caller that did not give it, or from a call that ran more than 24 hours: then the check gives 24 hours more, and a longer call can be reported although it was right.
- When each of these arguments has a `payee_list` rule and its value is on the list, the payment is not `ask`: a person signed that list.
- With `approvers` in the mandate only a signed approval counts, and it must name the arguments (`args_sha256`). Stet checks the approval in the old receipt again at each payment: against the approvers of the mandate of today, and that no earlier receipt used it. So when an approver is replaced, the payees that this person approved are new again. Without `approvers`, the name in `approved_by` counts.
- The receipt itself must have the signature of the key that this check signs with: `stet gateway` with a key of its own believes only its own receipts, and everything else only those of the key of the folder. A public key in the folder (`gateway.pub.pem`) does not count, because whoever can write files could put another one there. Use a gateway with its own key when the agent can read the key of the folder: whoever has the key can sign a receipt with another payee. After a new key, each payee is approved once more.
- It looks at the whole log of the folder. Do not move old receipt files away: a payee in them is then new again.

**`max_calls`: at most so many calls in a time.**

- `per_minutes` is 1 to 1440 (one day), `max_calls` 1 to 100,000. Over the number the call is `deny`, or `ask` with `"on_over": "ask"` (`too_many_calls`).
- Each call that went out counts: `ok`, `error` and `unknown`, and a call with no result yet. An agent that gets errors and tries again is a loop too. A call that Stet stopped does not count.
- The time is when the call began. A call that began exactly `per_minutes` before is out. A time that cannot be read, or that is later than now, counts as now.
- It works for each action, also for one without an amount. Under such a rule each call is written down before it goes out, as in [Reserved amounts](#reserved-amounts-since-024); without an amount the file has no `amount`. The calls are counted again under the lock, so many copies at the same moment stay under the number. A hook needs `stet act check --reserve` for that.
- An approval for a call over the number is for that one call. It also counts when the person signed it before the number was reached.

**For both:**

- When the log cannot be trusted, the call is `deny` (`log_incomplete`).
- In mode `both` the rules of the requester count for the calls that were made for it. Its person is not here: a payee is never known for its rule, and a call over its number is denied. So the requester makes such a call itself. `stet agent verify` with the certificate of the requester counts its `max_calls`, and finds an `allow` under its `first_time_by` (`requester_not_allowed`). When the requester has a payee list for it, it only warns: its list is not here.
- The certificate has the rules in its summary. `stet agent verify --receipts` finds an `allow` for a payee that no person approved before, or not in the last `approval_days` (`unapproved`), a receipt that does not name the payee (`args_unchecked`), and a call over the number (`over_limit`, or `unapproved` with `"on_over": "ask"`). When the log does not start at its first receipt, a payee that it does not know, or a window that began before it, gives the warning `history_unchecked`. Payments from before the rule do not name their payee, so a check of an old log against the new mandate says `args_unchecked` for each of them.
- A deal under an action with a history rule is refused ([DEALS.md](DEALS.md)).
- Minimum version: 0.32 on both sides. Older versions refuse the mandate, and refuse a certificate with these rules (`bad_format`).

Test vectors: `test/vectors/receipts/history`. Its `manifest.json` has the problems of each log.

What they do not find: a payee in another folder, an account that changed behind the same value (a name or an e-mail address instead of the account), and a loop that is slower than the number.

### Replay: a new mandate against old calls (since 0.32)

A new limit or a new rule can stop more than you want. Before a person signs the mandate, look what it would have said to the calls of the last weeks:

```bash
stet act replay --mandate new.json [--against old.json] [--from 2026-12-01] [--to 2026-12-31] [--args-dir ./saved-arguments]
```

- It asks the new mandate about each `act` receipt of the log, with the calls before it. It uses the same code as the live check. It writes nothing in the folder, and no call goes out.
- First it checks that the log is whole and that each line has a good signature. When not, it compares nothing (`LOG_BROKEN`, exit 2).
- The answer has four groups. `looser`: calls that would now get through more easily; they come first. `stricter`: calls that would now be stopped or wait for a person. `cannot_tell`: the log does not show enough. `same`: a number. `not_compared` counts calls that the mandate did not decide (certificate, stop, drill), and repairs of the log.
- Exit 0: each answer is the same. Exit 1: some are different, or nobody can tell, or there was no call to compare. Exit 2: wrong input.
- **`tool_map` counts too.** For a call of `stet gateway` it reads the action and the amount again, with the `tool_map` of the new mandate. For that it needs the arguments of the call, or `--against` with the mandate of that time: when both mandates read a tool in the same way, the receipt says enough.
- **A receipt has no arguments, only their hash.** For a rule about arguments that is new (`arg_rules`, `first_time_by`, `once_by`, `approval_sum_by`), save the arguments of the calls: one file with one JSON object for each call, with the ending `.json`, in one folder. Any file name is good. A file counts only when its hash is in a receipt. Without it the call is `cannot_tell`, never a guess. When the same rules checked the call then, the receipt says enough. Not for a `payee_list`: the receipt does not say who the payee was, so nobody can look on the list of today.
- When a call is `cannot_tell`, the next ones are judged for each case: that it was stopped, allowed, or approved. When the cases give different answers, the next call is `cannot_tell` too (`earlier_call`).
- It supposes that a person approves each call that asks, and that a stopped call is not made. So with `first_time_by` only the first payment to each account is `ask`. A call that was stopped then stays out of the sums of the next ones.
- Payee lists count as they are today. Calls that ran at the same time count as open, as they did live. A new `certified_agent` rule, and the mandate of a requester in mode `both`, are `cannot_tell`.
- A log with many thousand calls of one action a day can take a minute.
- A receipt without `started_at` is judged at the time when the call ended. That is so for a call that ran more than 24 hours.
- When a person accepted a log that had lost lines (`stet receipts accept-head`), these calls are missing here too, and a warning says so.

Nobody knows what the agent would have done after another answer. A replay without differences is no promise for new calls.

### Approvals by name (since 0.28)

Without `approvers` in the mandate, a program can ask a person and then run `stet act check --reserve --approved-by person:<email>`. That name does not say what the person knew. Two programs can ask two people about one payment, and both say yes. So when the check finds an earlier call for the same thing ([The same call again](#the-same-call-again-since-028), [Pay once](#pay-once-since-028)), the name counts only with `--asked-at`: the `asked_at` of the answer (`"decision": "ask"`) that the person saw. Without it, or when the earlier call came after the question, the answer is `deny` and says to ask again. The time is a claim of the program, as the name is. A signed approval has its own time. The hooks in `examples/` give `--asked-at`: update your copy.

### Reserved amounts (since 0.24)

A call under a daily limit (`max_per_day`; since 0.32 also under a rule with `max_calls`) is written down before it goes out: one file `.stet/spend/<UTC date>.<uuid>.json` with agent, action, amount, currency, start time (and `on_behalf_of`; since 0.28 also `args_sha256`, `sum_keys`, and `approved` when a person approved the call). The sum is read, compared and reserved under the lock of the receipt log, so two processes on one folder cannot both take the last amount. When the call's receipt is in the log, the file is removed. `stet gateway` does this itself. A hook uses `stet act check --reserve --agent <id>` (the JSON has `reservation`) and `stet act record --reservation <id>`, also for a call that was blocked or failed. For an ask that a person allowed by name only, run the check again with `--reserve --approved-by person:<email>`.

- A file that stays (crash, a receipt that could not be written) counts like outcome `unknown`: all day, until midnight UTC. When the call may still run after midnight, its receipt gets the date of the new day, so the file counts on that day too, until 24 hours after the start of the call. A file of `stet gateway` names its process (`pid`, and `host`: the host name, on Linux with the boot id and the pid namespace, because two containers can share a host name and a folder): when that process is gone on the same computer, no receipt will come, and the file counts for its own day only. After that the file has no effect, and the next call removes it (since 0.28 not a file of a call under `once_by`: it stays until a person deletes it).
- `stet act record --reservation <id>` removes the file only when agent, action, amount, currency and `--for` (since 0.28 also the hash of the arguments, when both have it) are those of the reservation. Else the receipt is written, the file stays, and the exit code is 1. For an id that has no file (recorded already, or wrong) there is a warning.
- With a daily limit, a receipt of today with outcome `ok` or `unknown` that has no amount for the limited action, or has the action `unknown_action`, makes the sum of the day unusable: every call with a daily limit is denied until midnight UTC. The denial names the receipt and prints the command. A person looks what that call did and runs `stet act record` for it again with its action, its amount (0 when no money moved), the same `--for`, and `--tool repair:<id of the odd receipt>`: then the sum counts again. One such receipt repairs one odd receipt. The odd receipt stays in the log; only the tool name links the two: `stet agent verify` counts both as calls and does not say that one repairs the other. When a value of the odd receipt is not safe to paste, the denial prints no command. No mandate can list an action with the name `unknown_action`. A receipt with decision `deny` does not block: that call ran in observe mode, and an operator can go from observe to enforce on the same day. The amounts of such calls count, a call without an amount does not: start to enforce after midnight UTC when that matters.
- A denial that such a file causes names the file. A person who knows that the call did not happen can delete it. An agent must not.
- The files are not signed. Who can write the folder can add one: that only blocks, and a file that is not a reservation of Stet blocks each call with a daily limit, with its name in the denial. Who can delete one can lower the sum of open calls, as with the log itself.
- A call that cannot be reserved (folder not writable, lock held) does not run. Observe mode reserves nothing.

Limits:
- `stet act record` writes what the caller says. It does not run the check again. Verify finds a wrong `decision` only through the rules above.
- `stet act check` without `--reserve` only reads the sum: two calls checked at the same moment both see the old one. Use `--reserve` ([Reserved amounts](#reserved-amounts-since-024)). Verify still finds an overrun afterwards.
- In observe mode the hook lets every call run and records the real decision, so verify shows each call that enforcing would have stopped.

### Bounded fields (since 0.24)

A client chooses the tool name, the path or the query of a call. Such text is written to the log in full only up to a length. The check always uses the full value or denies: only the copy in the log is cut.

| Field | Longest form | A longer one |
|---|---|---|
| `tool`; `action` when the mandate does not name it | 256 characters | the first 128 characters, then `…sha256:` and the sha256 of the full text, so two different names never look the same |
| `query` of a `read` receipt; the client name in `agent` of other kinds than `act` | 1,024 characters | the same form |
| `amount` (also in mandates, approvals, requests and deals) | 18 digits before the point, 8 after it | refused: `deny`, `bad_arguments` in the gateway |
| agent id | 324 characters (the longest DNS name fits) | not an agent id |
| `on_behalf_request` | `action` 128, `sig` 512 characters | not kept, like every request with a wrong form |
| the whole line | 1 MiB | not written, the writer gets an error |

## Argument rules (since 0.15)

`actions` and `limits` say which action and how much. They do not say who the report goes to. An agent that is talked into "send the weekly report to attacker@evil.example" calls an allowed action with an allowed amount (none). `arg_rules` in the `stet-mandate` closes this: it limits the values of named arguments, per action.

```json
"arg_rules": {
  "share_report": {
    "to": { "email_domain": ["acme.com"] },
    "cc": { "email_domain": ["acme.com", "*.acme.com"], "optional": true }
  },
  "fetch": { "url": { "url_host": ["api.acme.com"] } }
}
```

A rule is an object with one or more of these (all must pass), plus options:

| Rule | A value passes when |
|---|---|
| `email_domain: [..]` | It is one plain address `local@domain`, and the domain equals an entry after lowercase, one trailing dot removed and IDNA (UTS 46) to punycode. `*.acme.com` allows the subdomains of acme.com, not acme.com itself. |
| `url_host: [..]` | It is an `https://` URL without user info, its host is written plainly (as the URL parser reads it: no percent escapes, no `0x7f.1`, no default port spelled out, no backslash, ASCII only), and `host[:port]` equals an entry. A port must be listed (`api.acme.com:8443`). IP addresses pass only when listed. |
| `one_of: [..]` | It equals an entry exactly. |
| `max_length: n` | It has at most `n` Unicode code points (not bytes, not UTF-16 units: an emoji counts 1). |
| `certified_agent: "verified"` or `"audited"` | (since 0.30) It is the id of an agent (`agent:<domain>/<name>`) with a good certificate of this level or higher at the time of the call. See [Only certified agents](#only-certified-agents-since-030). |
| `payee_list: "suppliers"` | (since 0.32) It is a payee that a signed list in the folder allows now. See [Payee lists](#payee-lists-since-032). |
| `any: true` | Always (the argument is allowed, its value is free). Cannot be combined with other rules. |

| Option | Meaning |
|---|---|
| `on_fail` | `deny` (default) or `ask`: a person signs an approval for the exact arguments (`args_sha256`), as in [Signed approvals](#signed-approvals-since-013). |
| `optional` | `true`: a missing argument passes. Without it, a missing argument fails. |

- A value is a string, or an array of strings where every element must pass. Anything else fails. An empty array counts as missing: it fails, unless the rule is `optional`.
- Every argument of the call needs a rule. An argument without one (a `bcc`, a nested `options` object) gives `deny`, and the call is never recorded as checked (`args_checked: []`). List free arguments with `{ "any": true }`. In `stet gateway`, only the mapped amount and currency arguments pass without a rule; `tool_map` `allowed_args` does not exempt an argument.
- An approval for an action with `arg_rules` must name the arguments (`args_sha256`): an approval without it does not count (`stet act check --approval`, the gateway, `stet act record`), and verify reports it as `approval_bad`.
- `--args-file` with a duplicate key (`{"to":"a@acme.com","to":"x@evil.example"}`) is refused: the check and the tool could read different values.
- Only own properties of the argument object count. With `stet gateway`, `tool_map.<tool>.arg_names` maps a rule name to the tool's argument name ([GATEWAY.md](GATEWAY.md#mapping)).
- Since 0.24: a domain has only letters, digits, dots and hyphens (or is an international name). `acme.com/x`, `acme.com?x`, `acme.com#x` and `acme.com\x` are no domains, in a call and in a mandate list. A local part with `=?` (an encoded word) fails `email_domain`. An argument named `__proto__` needs a rule like every other argument.
- An unknown rule or option, an empty list, or an entry that is not a valid domain or host makes the mandate invalid: `stet act check`, `stet gateway` and `stet agent init` refuse it. There is no `pattern` rule: JavaScript regular expressions cannot be bounded in time.
- What `email_domain` refuses (so a mail system cannot read a different recipient than the check): display names (`"Jane" <x@evil.example>`), quoted local parts (`"x@evil.example"@acme.com`), comments, spaces and line breaks, `%` and `!` (old relay forms), IP literals, and lists in one string. `a@acme.com, b@acme.com` is denied, never split: pass several addresses as a JSON array. A lookalike domain (`аcme.com` with a Cyrillic а) becomes another punycode name and fails. A non-ASCII domain counts only when its punycode form decodes back to the same text (NFC): `münchen.de` passes, fullwidth letters (`ａｃｍｅ.com`), ideographic dots (`acme。com`) and ignored or joiner characters are refused, not mapped. A mandate entry with an IDNA deviation character (ß, ς, ZWJ, ZWNJ) is refused: write it in punycode (`xn--fa-hia.de`) or name the target domain. A value with one of them is refused too (`bob@straße.de`): transitional IDNA tools send it to another domain (`strasse.de`).

`stet act check --args-file <file|->` passes the call's arguments (a JSON object). An action with rules and no arguments, or arguments that are not a JSON object, gives `deny`. `stet act record --args-file` checks the rules again on the recorded arguments (with `--mandate` or `STET_MANDATE`) and writes `args_checked` and `args_rules_sha256`. With only `--args-sha256` nothing can be checked, and the receipt has no `args_checked`.

The receipt still stores no argument values. So `stet agent verify --receipts` cannot check the values again: it checks what the signer recorded. The certificate's mandate summary carries `arg_rules` as written, so verify knows the rules and their hash: `args_unchecked` and `args_rules_mismatch` above. An `ask` may have a failed `on_fail: "ask"` rule: the person approved those values. A failed `on_fail: "deny"` rule is `args_unchecked` for any decision.

Limits:
- The rules check the argument values that the hook or the gateway sees. They do not check what the tool does with them: a tool that reads the recipient from somewhere else, or sends to more people than its arguments name, is not covered.
- Arguments are checked at the top level of the argument object. A tool that reads nested values is covered only because an unruled top-level argument (such as `options`) is denied; with `{ "any": true }` on it, its content is free.
- Minimum verifier: 0.15. Verifiers before 0.15 ignore `arg_rules` in the summary and the two receipt fields, so they do not report `args_unchecked`. A 0.15 verifier refuses a certificate whose summary has a rule it does not know (`bad_format`).

### Only certified agents (since 0.30)

An agent that buys from another agent can be told to check the seller first. It can also forget it, or be talked out of it. With `certified_agent` the check is not left to the agent:

```json
"arg_rules": {
  "place_order": {
    "seller": { "certified_agent": "verified" },
    "item": { "any": true }
  }
}
```

- **Your choice.** Nobody has to use the rule. Who writes the mandate decides it per action and argument. When it is in the mandate, the agent cannot skip it, and the certificate shows it to others.
- `stet gateway`, `stet act check` and `stet act record` look the agent id up in the registry (`--registry`, `--offline` and `--status-max-age` count here too). Signature, dates, revocation and the public log are checked as for the agent's own certificate.
- It fails for an agent that is not in the registry, for a revoked, expired or self-declared certificate, for a lower level, and when the registry does not answer and no cached status is fresh enough. A certificate that the other side hands over is never used.
- `"on_fail": "ask"` lets a person approve an agent without a good certificate, for this one call. The approval counts only when the person signed it after this folder saw the certificate as it is now (`cert_since` in the answer of `stet act check`, kept in `.stet/cache/agent-<hash>.json`). When the answer changes after the approval, for example because the seller is revoked or the registry does not answer, a new approval is needed. With `--approved-by`, give `--asked-at` too.
- At most 10 different agents in one call. With more, none passes. All lookups of one call share 12 seconds, so a slow registry may not answer for a long list: then those agents do not pass.
- A cached certificate that is revoked, expired or replaced is asked for again at each call, because the agent can have a new one.
- The terms of a deal ([DEALS.md](DEALS.md)) name no such agent: an action with this rule cannot be used for a deal.
- With `one_of` in the same rule the agent must be on your list and have a good certificate.
- In a call for another agent (mode `both`), the rule of the requester's mandate counts too. A delegated grant keeps the rule: with a lower level or without it, the link is refused.

What it does not do:
- It says that the named agent is certified, not that the money goes to it. The tool must use this argument to choose who is paid. A free argument such as `iban` next to it stays free.
- It does not compare what the seller's own mandate allows.
- A certificate that was revoked a short time ago can still pass: until the registry has published it, and then for at most `--status-max-age` (300 s by default).
- The receipt says that the rule passed (`args_checked`), not which certificate was seen. `stet act record` checks again after the call: when the certificate was revoked while the tool ran, or the registry does not answer in 3 seconds, the receipt does not name the rule, and verify reports `args_unchecked` (not for an `ask` that a person approved, when the rule has `"on_fail": "ask"`). `stet gateway` checks once, before the call.
- Minimum version: 0.30 on both sides. Older versions refuse the mandate, and refuse a certificate with this rule (`bad_format`).

### Payee lists (since 0.32)

`one_of` can name the accounts that an agent may pay. But it is in the mandate: each new supplier needs a new mandate, a new signature and a new certificate. With `payee_list` the mandate names a list, and the list is a file of its own:

```json
"arg_rules": {
  "payout": {
    "iban": { "payee_list": "suppliers", "on_fail": "ask" },
    "reference": { "any": true }
  }
}
```

| File in `.stet/lists/` | What it is |
|---|---|
| `suppliers.json` | The list: `{ "v": 1, "type": "stet-payee-list", "name": "suppliers", "seq": 3, "expires": "2027-06-30", "entries": [ { "value": "DE89 3704 0044 0532 0130 00", "state": "allow" } ] }`. An entry has `value`, `state` (`allow` or `block`), and optional `until` (the last day it counts) and `note` ([schema](schema/payee-list.v1.schema.json)). |
| `suppliers.json.sig.json` | The signature of a person from `.stet/people.yml` over the SHA-256 of the list. |
| `suppliers.blocks.json` | Blocks without a signature (`stet payee block`). |

| The payee | Decision | `rule` |
|---|---|---|
| is allowed in the list | the rule passes, the limits still count | |
| is not in the list, or its `until` is over | `on_fail`: `deny`, or `ask` | `payee_not_listed` |
| is blocked, in the list or without a signature | always `deny` | `payee_blocked` |
| any payee, while the list does not count | always `deny` | `payee_list_invalid` |

- **The list does not count** when it is missing, not signed, changed after the signature, signed by a person who is not in `.stet/people.yml`, over (`expires`), not readable, or older than the newest one that this computer saw (`seq`, kept in the state folder). It then allows nobody.
- **A block works at once.** `stet payee block "<payee>" --list suppliers` needs no signature, because it can only stop a payment. An agent may do it too. Only a person takes a block off, with a signed list. Each user also keeps the blocks that they saw in their own state folder, so a block stays when somebody deletes the file. It ends with a list that a person signs after it.
- **How values are compared.** An allow is strict: only spaces make no difference, and the letter case of an IBAN with right check digits. A block is broad: spaces, dots, hyphens and letter case make no difference, as in `approval_sum_by`. So `janedoe@x.com` does not get the money for `jane.doe@x.com`, and a block of one stops both.
- **Who signs.** `stet payee add`, `remove` and `sign` are for a person. They show the whole list and what changes, then sign. When the list in the folder is not the newest one that a person signed, an agent could have put a payee in it, or an old list back. Then the next signature starts from the newest signed list, which this computer kept, and the command says so. Only blocks come over from the folder. When you changed the file yourself, look at every entry and use `--accept-unsigned`: then the list in the folder counts.
- **When the commands stop (`LIST_UNSIGNED`).** This computer has no copy of the newest signed list, or two people signed two different lists with the same number. The person looks at every entry and uses `--accept-unsigned`. The command then names what changes against the last signed list: who may be paid now, and who is not in the list any more.
- **The receipt** has `payee_lists`: the name of each list that the rules of the action name, with the SHA-256 of the signed file that was used. It holds no payee. The gateway names the list that it decided with. `stet act record` checks again after the call and names the list as it is then: when a person took the payee off in between, verify reports `args_unchecked`. A receipt whose mandate names a list and that does not name it is `args_unchecked`.
- **For others.** The certificate shows that there is a list, and its name. It does not show who is on it.
- **Test vectors:** `test/vectors/payee-list`. `manifest.json` has the expected answer for each case.
- While the list does not count, each call of the action is denied, also one that leaves out an `optional` argument. So is a call with more than 1,000 values for the argument, or with a value that is no text. An approval does not help.
- An action with this rule cannot be used for a deal, and the eve extension refuses such a mandate.
- In a call for another agent (mode `both`), a rule with a list in the requester's mandate never passes: this folder does not have that list. A delegated grant must name the same list, else the link is refused.

What it does not do:
- It does not know whether an account belongs to the supplier. When a supplier sends new bank details, a person must check them by another channel before the list is signed.
- It compares one argument. A tool that takes the account from somewhere else is not covered.
- The memory is in the state folder of each user: the newest signed list and the blocks. When the gateway runs as another user, a block reaches it only through the file, and somebody can delete that file before the next call. So sign a block soon: `stet payee sign`.
- A moved folder starts with an empty memory, because the memory belongs to the path.
- A block and a signature are compared by their times. When the clock of the person who signs is fast, a block that somebody made on another computer in those minutes can end. Keep the clocks right.
- The memory has limits. Somebody who can write there can put an old list back. A computer that never saw the list takes an older signed one, or misses a block whose file was deleted.
- The signature names the list, not the folder. A list that the same person signed in another folder, under the same name and with a higher number, counts here too. Give a test list another name.
- Who may sign is in `.stet/people.yml`. Without a pin (`stet pin`), an agent that can write the folder can add a person of its own. Pin the folder first.
- Minimum version: 0.32 on both sides. Older versions refuse the mandate, and refuse a certificate with this rule (`bad_format`).

## Why a call was stopped (since 0.31)

`stet gateway` writes the reason into the receipt of each call that the mandate did not simply allow. Before 0.31 only the caller got it. The fields hold codes, never the text of `why`: that text can hold values of the call.

```json
{ "decision": "ask", "outcome": "blocked", "reason_code": "approval_required", "reason_rule": "over_approval_amount",
  "approvals_rejected": [{ "sha256": "<sha256 of the file>", "approver": "person:owner@acme.com", "nonce": "<32 hex>", "codes": ["not_an_approver"] }] }
```

- `reason_code` is the reason in the table of [GATEWAY.md](GATEWAY.md#what-it-does), for example `mandate_deny` or `cert_invalid`.
- `reason_rule` says more, when there is more to say:

| `reason_code` | `reason_rule` |
|---|---|
| `mandate_deny` | `mandate_expired`, `action_not_allowed`, `bad_amount`, `bad_currency`, `no_amount`, `two_limits`, `other_currency`, `over_action_limit`, `over_daily_limit`, `no_arguments`, `argument_rule`, `payee_blocked`, `payee_not_listed`, `payee_list_invalid` (0.32), `too_many_calls` (0.32), `bad_approval_amount`, `log_incomplete` (today's sum cannot be trusted), `log_not_writable`. When a call at the same moment took the rest of a limit: `over_daily_limit`, `over_approval_sum`, `paid_before` or `last_result_unknown` |
| `approval_required` | `over_approval_amount`, `over_approval_sum`, `other_currency`, `argument_rule`, `payee_not_listed` (0.32), `first_payment` and `too_many_calls` (0.32), `paid_before` (`once_by`), `last_result_unknown` (the same call has no known result yet), `signed_only` |
| `cert_invalid` | The first of `cert.reasons`, such as `revoked`, `expired`, `status_unchecked` or `build_changed` |
| `bad_arguments` | `unmapped_money` (a money name on a tool that is not in `tool_map`) |
| `stopped` | `stop_unreadable` |

- Of several rules, it is the one that `why` names first. A reader must accept codes that it does not know.
- A call that a person approved and that ran has them too: `reason_code` `approval_required` says why a person was needed.
- `stet gateway --observe`: the call runs, and the receipt says why it would have been stopped.
- `stet act record` does not write these fields: it records what the caller says about a check that ran before.

`approvals_rejected` shows a try to approve that did not count, for example by somebody who is not in `approvers`. It lists the files in the approvals folder for this call that did not count: with the same `args_sha256`, or with none. A file for another agent, another action or other arguments is not listed. At most 8: first those of a valid form, then the others, each group with the newest first. When there were more, `approvals_rejected_total` says how many.

| Member | Meaning |
|---|---|
| `sha256` | sha256 of the file |
| `approver` | The name in the file. **A claim, not a proof:** anybody can write a name into a file. Left out when the file has no valid form, or when the name is not a plain `person:<email>` (letters, digits and `._%+-`) |
| `nonce` | The approval's nonce. Left out when the file has no valid form |
| `codes` | Why it did not count: `bad_form`, `other_amount`, `no_arguments`, `other_requester`, `other_tool`, `no_tool`, `other_executor`, `no_executor`, `before_last_call`, `before_certificate`, `no_time`, `expired`, `not_yet`, `not_an_approver`, `other_key` (the person is listed, with another key), `bad_signature`, `used`, `no_approvers_list` |

`stet act approve` that refuses on the person's own machine writes no file and no receipt: nobody but that person sees it.

`stet receipts verify` ignores the fields as before. `stet agent verify --receipts` and `stet report --audit` check their form (`bad_act`). The audit report shows them under Why, and its CSV has `reason_code`, `reason_rule`, `approvals_rejected` and `approval_reason` as the last columns.

## Signed approvals (since 0.13)

`approved_by` alone is a name. Anyone who can run `stet act record` can type any name. A signed approval binds one call to a person's own key (`stet person keygen`).

```bash
stet act approve --agent agent:acme.com/bot --action issue_refund --amount 150.00 --currency USD \
  --args-sha256 <sha256 of the arguments> --by person:jane@acme.com --key ~/.stet-person/person.pem --ttl 15m --out approval.json
stet act record --action issue_refund --agent agent:acme.com/bot --decision ask --amount 150.00 --currency USD \
  --args-sha256 <same hash> --approval approval.json --mandate mandate.json
```

The approval (`stet-approval` v1):

| Field | Required | Meaning |
|---|---|---|
| `type`, `v` | yes | `stet-approval`, `1` |
| `agent` | yes | The agent that may make the call |
| `action` | yes | The action name |
| `amount`, `currency` | no | Both or neither. Compared as exact strings: `150.00` is not `150` |
| `args_sha256` | no | sha256 of the arguments. When set, the call must have the same hash. When left out, the approval covers any arguments for this action and amount |
| `on_behalf_of` | no | (0.15) The agent the call is made for. When left out, the approval covers only a call with no requester ([On behalf of another agent](#on-behalf-of-another-agent-since-015)) |
| `tool` | no | (0.24) The tool of the call, as the receipt's `tool` (1 to 256 characters). `stet act approve --tool`. When left out, the approval covers any tool that `tool_map` maps to the action |
| `executor_key_sha256` | no | (0.24) sha256 of the public key (SPKI DER) that signs the call's receipt: the gateway key, else the folder key. `stet act approve --executor-key <public.pem, certificate or sha256>`. When left out, the approval covers any gateway or folder of the agent |
| `reason` | no | (0.31) Why the person approved, in their own words: one line of 1 to 500 characters, with no control or invisible characters. `stet act approve --reason`. It is signed, and no check reads it. It stays in the receipt for good, so do not write personal data in it |
| `approver` | yes | `person:<email>` |
| `approved_at`, `expires_at` | yes | ISO times in UTC. At most 24 h apart. Default `--ttl` is 15 minutes |
| `nonce` | yes | 32 hex characters, random. An approval is good for one call |
| `key_sha256` | yes | sha256 of the approver's public key (SPKI DER) |
| `sig` | yes | Ed25519 by the approver's key over the canonical JSON of all other fields (same rules as [Signature](#signature)) |

Unknown fields are not allowed. So Stet before 0.24 refuses an approval with `tool` or `executor_key_sha256` (`unknown field`), and Stet before 0.31 one with `reason`: use them only where every gateway, hook and verifier is new enough. An older `stet agent verify --receipts` reports such a call as `approval_bad`.

`approval_binds` in the mandate (optional, since 0.24, needs `approvers`) makes these fields needed: `["tool"]`, `["executor"]` or both. `stet agent init` copies it into the certificate's mandate summary, so `stet agent verify` applies it too (`approval_bad`). A field that is in the approval is always checked, also without `approval_binds`. The command that `stet gateway` shows then has `--tool` and `--executor-key`. At start the gateway warns when more than one tool runs an action that can need an approval and `approval_binds` has no `tool`. A tool with a name of more than 256 characters cannot be bound: its calls stay blocked. Minimum version for the field: 0.24.0 (0.23 ignores it in the summary and in a mandate file).

Who may approve: the mandate field `approvers: [{ "id": "person:jane@acme.com", "key": "<Ed25519 SPKI PEM>" }]` (`stet-mandate` v1, since 0.13). `stet agent init` copies it into the certificate's mandate summary, so the issuer signs it. Without `approvers`, `stet act record` takes the keys from `.stet/people.yml`.

`stet act record --approval` and `stet act check --approval` accept an approval only when:

1. Its fields are valid (see the table) and `expires_at` is after `approved_at`, at most 24 h later.
2. `agent`, `action`, `amount`, `currency` match the call, and `args_sha256`, `tool` and `executor_key_sha256` match when the approval has them, or `approval_binds` needs them.
3. The call is not later than `expires_at`, and not more than 60 s before `approved_at` (clock skew).
4. `approver` is listed, a listed key for that person has the fingerprint `key_sha256`, and `sig` verifies with that key.
5. No receipt in the folder has an approval with the same `nonce`.

`stet act check --approval` exits 0 for an `ask` with a valid approval (the decision stays `ask`), else 4. A valid approval is then reserved for this call: `stet act check` creates `.stet/approvals/<nonce>` (exclusive create). A second check with the same approval, for example for a parallel call, gets exit 4.

`stet act record` checks the approval at `--started-at` (the check time; default now), so a call that runs past `expires_at` keeps its approval. A call that ran always gets its receipt. When the approval does not count (it does not match, has expired, was used before, `--decision` is not `ask`, the approvers cannot be loaded, or the file cannot be read), the receipt is written without `approved_by`, the approval stays in it as evidence when it has a valid form, and the command exits 1 with `written: true`. Verify then reports the call as `unapproved` (and `approval_bad` or `approval_reused`).

Since 0.24 no odd flag costs the receipt of a call that ran. A flag of `stet act record` that is empty, has no value, is unknown, has a wrong form or is given twice with two different values is ignored (no value wins; the same value twice is fine); a misspelled `--action`, `--agent`, `--for`, `--decision`, `--outcome`, `--amount` or `--currency` with another value beside the right flag is the same case; the receipt is written with what is known, the JSON names it in `ignored`, and the command exits 1 with `written: true`. What is not known never looks like an allowed call that ended well: the decision becomes `ask` (verify reports the call as `unapproved`), the outcome `unknown`, the action `unknown_action`, the agent the folder's own agent id. A wrong amount or currency leaves both out, and a reserved amount stays. Exit 2 (nothing written) is left for a command without `--action`, `--agent` or `--decision`, two different `--root` (stderr or the JSON says `NO RECEIPT`), a folder that is not there, and a log that cannot be written. A hook treats exit 1 with `written: true` as recorded.

With a mandate (`--mandate` or `STET_MANDATE`), the approvers come only from it. The mandate must be a local `stet-mandate` v1 with `approvers`, else the approval does not count. `.stet/people.yml` is used only when no mandate is given.

`stet agent verify --receipts` checks every receipt with an `approval` against the certificate's mandate summary, with the receipt `ts` as the time of the call (rules 1 to 4). It also reports `approval_bad` when `approved_by` is not the `approver` or the decision is not `ask`, and `approval_reused` for the second and later use of a `nonce`.

| The mandate summary | An `ask` call that ran counts as approved when |
|---|---|
| lists `approvers` | it has a valid `approval` that was not used before. A bare `approved_by` is `unapproved`. |
| has no `approvers` | it has `approved_by` (as in 0.12). Warning `approval_unsigned`: names are not checked. An `approval` is still checked (rules 1 to 3, and the nonce), but its signature is not. |

Verifiers before 0.13 ignore `approval` and `approvers`: they check the signature and chain of the receipt and use `approved_by` as before.

Limits of signed approvals:
- The agent signs its own receipts. A compromised agent controls `ts`, `started_at`, `amount`, `decision` and `outcome`. It can record a call as `allow` without an amount, move `started_at` back into an approval's window (the order rule for approved calls only stops an honest agent's mistakes and a back-date past an earlier receipt), or not record a call at all. Verify finds what breaks the rules above (`over_limit` for a call under a limit without an amount, `ts_backwards`, a reused nonce), not a well-formed lie. A gateway outside the agent (`stet gateway`, [GATEWAY.md](GATEWAY.md)) closes more of this.
- A nonce is unique only in one receipt log. The same approval used by two agents with two logs is not detected (the approval names one agent, so the other agent's verify reports `approval_bad`).

## On behalf of another agent (since 0.15)

In a swarm, one agent can ask another to run a tool for it ("help peer"). Before 0.15 the check saw only the agent that makes the call. An agent without the right could get a peer with the right to run the call, and the receipt did not show for whom it ran.

The mandate (`stet-mandate` v1) says whether this agent may act for another agent. All fields are optional:

| Field | Meaning |
|---|---|
| `on_behalf` | `deny`: never. `own_mandate`: when this agent's own mandate allows the call; the receipt names the requester. `both`: this mandate and the mandate in the requester's certificate must both allow the call |
| `on_behalf_actions` | `{ "<action>": "deny" \| "own_mandate" \| "both" \| "signed_only" }`: the mode for single actions. Needs `on_behalf` for the others |
| `on_behalf_requires_signature` | `true`: a call for another agent needs the requester's signed request. Needs `on_behalf` |

`signed_only` (per action only) closes the path that the other modes leave open: a helper that does not name the requester. Such an action runs only:
- for a call that names a requester, with a valid request signed by that requester (a Stet certified agent), when the requester's mandate allows it (as `both` with `on_behalf_requires_signature`); or
- for a plain call (no requester named), with a person's signed approval: the decision of a plain call is `ask` (exit 4, gateway `approval_required`).

A mandate with `signed_only` must list `approvers`: otherwise a typed `approved_by` would be enough for a plain call. Such a mandate does not load, and a certificate summary with it is refused. Verify reports a plain call to a `signed_only` action as `unapproved` when its decision is not `ask`, or when it has no valid signed approval by a listed approver.

With `arg_rules` (since 0.15) both features apply to one call. The order is: this mandate's action, amount and limit checks, its `arg_rules`, `human_approval_over`, then `signed_only`, then the on-behalf check (which can only deny). In mode `both` the requester's `arg_rules` apply to the same arguments. Receipts keep only hashes, so verify cannot check the requester's argument rules again and gives the warning `requester_args_unchecked`. An approval for an action with `arg_rules` must name `args_sha256`, and for a call made for another agent it must also name `on_behalf_of`.

`stet agent init` copies the three fields into the certificate's mandate summary, so the issuer signs them. A mandate without them works as before. A call that claims a requester under such a mandate is denied: the mandate does not cover it.

```bash
# the requester, in its own folder: sign one call with its receipt key (valid 5 minutes, for one call)
stet act request --requester agent:peer.com/asker --agent agent:acme.com/helper --action delete_customer \
  --args-file args.json --executor-key helper-cert.json --out request.json
# the agent that makes the call
stet act check --action delete_customer --agent agent:acme.com/helper --args-file args.json --mandate mandate.json \
  --for agent:peer.com/asker [--for-cert peer-cert.json] [--for-request request.json]
stet act record ... --for agent:peer.com/asker [--for-request request.json]
stet agent verify cert.json --receipts receipts.jsonl --for-cert peer-cert.json
```

`stet act check --for <agent id>` runs after the agent's own decision and can only make it stricter. It denies (exit 3) when:

1. The mandate has no `on_behalf`, or the mode for the action is `deny`, or the requester is not an agent id or is the agent itself.
2. `on_behalf_requires_signature` and no `--for-request`.
3. Mode `both`, or a `--for-request` is given, and the requester's certificate is not good. It comes from `--for-cert <file | serial | agent id>`, else from the registry by the requester's agent id. It is checked as the kill switch checks the agent's own certificate (signature, issuer, log, revocation, expiry, status freshness, `--registry`, `--offline`, `--status-max-age`), and it must be for the requester, Stet issued (a self-declared certificate proves no mandate: anyone can make one) and hide no fields.
4. The signed request does not hold: see below.
5. Mode `both` (or `signed_only`): the requester's mandate summary does not allow the action, amount and currency (steps 2 to 5 of the decision). The requester's daily sum is the `ok` and `unknown` amounts of today's receipts in this folder with `on_behalf_of` equal to the requester. What the requester spent itself, or through other helpers, is in other logs and is not seen. An `ask` for the requester also denies: the requester's approvers cannot sign for this agent, so the requester gets the approval and makes the call itself. Since 0.24 also: the call has no amount, one of its arguments has a money-like name ([GATEWAY.md](GATEWAY.md#mapping)), and the requester's mandate has `human_approval_over` or a limit. This holds for a mapped tool too: the requester did not write this agent's `tool_map`. `stet act check` denies the same call when nobody could look at the arguments: none given, only their hash, not strict JSON (a key twice), or not a JSON object. Pass them with `--args-file`, or pass `--amount` and `--currency`.

The signed request (`stet-on-behalf-request` v1):

| Field | Required | Meaning |
|---|---|---|
| `type`, `v` | yes | `stet-on-behalf-request`, `1` |
| `requester` | yes | The agent that asks |
| `agent` | yes | The agent that makes the call |
| `action` | yes | The action name (behind `stet gateway`: the action after `tool_map`) |
| `args_sha256` | yes | sha256 of the arguments. The call must have the same hash. `stet act request --args-file` hashes the file's bytes, as `stet act check --args-file` does; `--canonical` hashes the canonical JSON, as `stet gateway` does |
| `amount`, `currency` | no | Both or neither. When set, the call must have the same amount and currency as exact strings: `1.0` is not `1`, and the currency is three capital letters (`usd` is refused). When left out, the call must have no amount. Like `args_sha256` with `--canonical`, write the amount exactly as the caller passes it |
| `executor_key_sha256` | yes | sha256 of the key that signs the call's receipt: the caller folder's receipt key (`stet act check`/`record`), or the gateway key (`stet gateway`). `stet act request --executor-key` takes the public key or the caller's certificate (its `gateway_key` when set, else its `receipt_key`). Another folder or gateway with another key cannot run the request |
| `issued_at` | yes | ISO time in UTC |
| `nonce` | yes | 32 hex characters, random. Good for one call |
| `key_sha256` | yes | sha256 of the requester's receipt key (SPKI DER) |
| `sig` | yes | Ed25519 or ES256 by the requester's receipt key over the canonical JSON of all other fields |

Unknown fields are not allowed. A request holds when its fields are valid, `requester`, `agent`, `action`, `args_sha256`, the amount and `executor_key_sha256` match the call, the call is at most 5 minutes after `issued_at` and not more than 60 s before it, `key_sha256` is the receipt key of the requester's certificate and `sig` verifies with it, and no receipt in the folder has a request with the same `nonce`. When the call will run (exit 0), `stet act check` reserves the nonce (`.stet/on-behalf/<nonce>`, or `<--nonce-dir | STET_NONCE_DIR>/on-behalf/<nonce>`, exclusive create), so a second check with the same request denies. A check that ends in `ask` without an approval does not reserve it. The request is reserved before the approval: a request that cannot be reserved never uses up a person's approval. When no approval can be reserved after the request was, the request is given back.

Approvals (since 0.15) bind the requester: a `stet-approval` may have `on_behalf_of` (`stet act approve --for <agent id>`). Without it, the approval is valid only for a call with no requester; with it, only for a call made for that agent. So the person sees for whom the call runs. `stet act check`, `stet act record`, `stet gateway` and verify check it. The gateway's `approval_required` command includes `--for`.

The requester's certificate status is cached apart from the agent's own: `.stet/cache/peer-status-<hash of the registry>.json`, one file per registry.

`stet act record --for <id> [--for-request <file>]` writes `on_behalf_of` and the request. It checks only the request's form and that it names the same requester. A request that fails that is left out, the receipt is still written, and the command exits 1 (`written: true`).

`stet agent verify --receipts` uses the certificate's mandate summary and the requesters' certificates given with `--for-cert a.json,b.json` (Stet issued, signature and issuer trusted). For each receipt that ran with `on_behalf_of` it reports `on_behalf_denied`, `requester_not_allowed` and `requester_unsigned` (table above). A receipt with `on_behalf_of` and no request gets the warning `on_behalf_claimed`. The request is checked at `started_at` (else `ts`), against the key that signed the receipt (`executor_key_sha256`), with the requester's daily sum over the receipts before it. A requester certificate revoked for `key_compromise` (or for a reason that cannot be read) makes every request at or after `revoked_at` `requester_unsigned`; another revocation reason is a warning, and the signatures still count. Since 0.24 the requester's mandate allows no call at or after the time its certificate was revoked (any reason) or renewed (from the log): such a call is `requester_not_allowed` in mode `both`, as at call time. After a renewal give both certificates of the requester: for each call the one that was current then is used. A certificate that the log does not know, or whose mandate signature is wrong, is not used. A request after the certificate's `expires` is `requester_unsigned`. A receipt with a signed request gets `requester_status_unknown` when no valid revocation list is available: none was given, it was not fetched, or it does not verify (`bad_revocation_list` counts as not available). Offline, pass the registry's files: `stet agent verify cert.json --receipts r.jsonl --for-cert peer.json --offline --issuer issuer.json --revoked revoked.json --log log.jsonl`.

Minimum verifier: 0.15. Verifiers before 0.15 check the signature and chain of these receipts but not the on-behalf rules, and they do not know the `on_behalf` fields of a mandate summary.

Limits:
- The help-peer gap is narrowed, not closed. Without a signed request, `on_behalf_of` is the caller's claim, and a helper that leaves the requester out is limited only by its own mandate. `deny`, `own_mandate`, `both` and `on_behalf_requires_signature` bind honest agents. Only `signed_only` binds an action for a helper that hides the requester: then the action needs a signed request or a person.
- Nothing can prove that a call without `on_behalf_of` was not made for someone. Behind `stet gateway`, the agent still cannot skip its own mandate check.
- The requester's daily sum counts only calls made for it in this folder. Its own calls, and calls through other helpers, are in other logs.
- A signed request runs once per nonce store. The executor key stops a second folder or gateway with another key. Replicas of one agent share the certificate's receipt key, so each replica with its own folder can run the same request once. Use one folder, or a shared nonce store: `--nonce-dir <dir>` or `STET_NONCE_DIR` on every replica and gateway (exclusive-create files work on a shared filesystem). Since 0.24 the store also holds the nonces of approvals (`<dir>/approvals/<nonce>`), and each nonce is reserved in the folder and in the store.
- Verify needs the requesters' certificates and the registry's revocation list and log to check signatures fully.

## Kill switch (since 0.13)

`stet act check` denies (exit 3, `kill_switch: true` in the JSON) before the mandate decision when:

1. `.stet/agent/STOP` or `.stet/agent/STOP.clearing` exists (`stet act stop [--reason ..]` writes the first; `stet act resume` removes both), or since 0.24 `.stet.STOP` or `.stet/agent.STOP` (a stop that was set while `.stet` or `.stet/agent` was a symlink, below), or `STET_STOP` is set to anything but `0`. Since 0.24 the check also denies when it cannot tell: only a clean "does not exist" counts as not stopped. A STOP path in a folder this user cannot search or read (for example `stet act stop` run by root with umask 077), a STOP path that is a directory, a FIFO, a device, larger than 1 MiB, or a symlink to nothing or in a loop, or a `.stet/agent` that is not a folder all stop. So does a `.stet` or `.stet/agent` that is a symlink, wherever it leads: Stet does not read a STOP file behind it. The file is read only when it is a regular file, so a FIFO cannot make the check wait. Make the file readable for the user that checks, or remove it as its owner. The JSON has `reason`: `stopped` (a STOP file, a `STOP.clearing` file or `STET_STOP`) or `stop_unreadable` (the path cannot be checked); `why` has the text. `stet act resume` on a STOP path that is a directory fails and names the path: remove it by hand. `stet act resume` reads the stop state again after the removal and fails (exit code not 0) when the agent is still stopped, for example when `.stet/agent` is a symlink to nothing. The deny text names `stet act resume` only where it can work. Since 0.24 the check reads the stop again just before it answers, as the gateway does before the call goes out: a stop that is set while it waits for its arguments (`--args-file -`) or the registry denies too, and the reserved amount, the request's nonce and the approval's nonce are free again.
2. `--cert <file | serial | agent id>` (or `STET_CERT`) is given, and the certificate is not good: revoked, expired, not yet valid, bad signature, untrusted issuer, not in the log, superseded, another receipt key than this folder's key, or, with `--receipts <file>`, `build_changed`. Earlier mandate problems in those receipts are a warning, not a deny.
3. A certificate looked up by serial or agent id is not the one asked for (another serial or agent id), or is self-declared. A lookup always needs a Stet certificate, from the registry and from the cache.
4. The status is unknown (`status_unchecked`): the registry cannot be read and there is no fresh cached status, `--offline` without a fresh cache, a cache file that is there but cannot be used (below), or the check itself fails. Since 0.24 every deny has a code in `cert.reasons`: besides the ones in this list, `cert_not_found` (no such file, a file that is not a certificate, or a serial or agent id that is not in the registry or the offline cache) and `cert_mismatch` (the certificate is another one than asked for, self-declared for a lookup, or names another receipt or gateway key, or a requester's certificate that does not fit). All files of the registry together may take 12 seconds. A revocation, a renewal or a revoked key that this folder's cache or this machine saw before still counts then, however old it is: the reason is `revoked` (or `superseded`, `untrusted_issuer`) and `status_unchecked`.
5. The revocation list is stale (`status_stale`): later than its `next_update` plus 5 minutes, or, for a list without `next_update`, older than `--status-max-age`. Since 0.24 also a list whose `updated` is more than 5 minutes in the future (`status_stale`; the text names this machine's clock), and a list whose times are not valid (`bad_revocation_list`): `updated` or `next_update` not an ISO UTC time, `next_update` not later than `updated` or more than 31 days later, or a list signed by a status key without `next_update`. See [AGENT-CERT.md](AGENT-CERT.md#revocation) for the window.
6. Possible rollback (`status_rollback`): the registry serves an issuer document without a key or key revocation the cache has seen, an older list or a shorter log that no longer verifies with the served issuer document, or a log that is not an extension of the cached log. Since 0.24 only key documents and key revocations that the root signed count here and are stored, so an unsigned extra member in one registry answer cannot cause this deny later. The text names the cache folder: when the registry is right and the folder's memory is wrong, delete `.stet/cache` and check again (the folder then forgets what it has seen). Since 0.24 the machine's own memory of the registry, outside the folder, is compared too ([AGENT-CERT.md](AGENT-CERT.md#memory-of-a-registry-since-024)), so a deleted cache does not bring a revoked certificate back; and what another registry served is not compared when the public registry is used.

These denies apply with `--observe` too.

Status: the issuer document, the signed revocation list and the issuance log from the registry that the operator chose (`--registry`, `STET_REGISTRY`, else the Stet registry). Since 0.24 the certificate's own `status_uri` does not choose it: before, a file could name the registry that vouches for it. When the agent's own certificate names another registry, the deny says on stderr (in the gateway: in its log) which flag chooses it. The check is the one `stet agent verify` does. Online, a missing list or log is a deny, and a `revoke` line in the log counts even when the list does not show it.

Cache: `.stet/cache/status.json` keeps the three files as fetched (also the issuer document), plus certificates looked up by serial or agent id. Within `--status-max-age` seconds (default 300) the cache is used without reading the registry. One exception (since 0.24): the log in the cache does not have the certificate. It can be new or renewed, so the registry is read once, in the same 12 seconds; when that fails, the deny (`not_in_log`) says so. Signatures are checked again every time the cache is read, so an edited list or log gives a deny, and `next_update` bounds how long a cached list counts. When the registry later serves an older signed list or a shorter log than the cache holds, the newer ones stay when they still verify with the served issuer document; else the check denies (`status_rollback`). `--offline` uses the cache only: no cache, or a cache older than `--status-max-age`, is a deny.

Since 0.24:
- The cache is written only when the fetched list and log verify with the fetched issuer document and the pinned roots, and the list is not dated in the future. A fetch that fails never replaces what the folder has seen. The file is replaced in one step (a temp file, then a rename), and what is on disk is merged in first, so a second process never lowers it.
- `status.json` belongs to the first registry the folder used. A check against another registry (`--registry`, `STET_REGISTRY`) uses its own file, `.stet/cache/status-<first 16 hex of sha256(registry)>.json`. The registry is compared in one spelling: no trailing slash, and for a URL the scheme and host in lower case.
- The rollback check (6) is per issuer root, not per registry address: a list and log are compared with `status.json` and every `status-<16 hex>.json` in the folder that holds the same issuer state: the same root and the same first log line. Other file names in the folder are not read. The comparison also runs when a fresh cache answers without the network, so the cache of a mirror that was read before a revocation does not decide alone. Two issuer states under one root (own keys, own log) are not compared with each other. So a mirror, or another spelling, that serves a validly signed snapshot from before a revocation this folder has seen is still denied. A folder that has never seen the revocation has nothing to compare (the window below).
- A cache file with one of these names that exists but cannot be read, is not JSON (cut short, empty), is not a status cache, or was written by a newer Stet (`v` above 1) is a deny (`status_unchecked`, the text names the file). So is a symlink at `.stet/cache`, at a cache file or at `.stet/.gitignore`, and a cache file that is not a regular file. Stet does not replace it. A status cache without an issuer root (0.23 stored a registry's error answer) holds nothing that verifies: it counts as "no cache" and the next good answer replaces it. How to recover (which file to look at or delete) is printed for the operator: on stderr by `stet act check`, in the log by the gateway. It is not in the JSON or the tool error the agent reads.
- A cached list dated in the future (a cache written before 0.24) is ignored, not kept as the newest.
- `--status-max-age` over 300 gives a warning (on stderr, and in the result's `cert.warnings`): a revocation then takes that long to stop the agent. Over 2678400 (31 days, the longest life of a revocation list) it is capped at that value.

`stet act stop` is never refused because of its spelling (since 0.24). An unknown flag, a flag without a value, a flag given twice, a second word, or `--help` between other arguments: the agent is stopped first, then stderr names the mistake and the exit code is 2. The JSON on stdout still says `"stopped": true`. With a misspelled `--root` both the folder in it and the current folder are stopped. Only `stet act stop --help` alone does not stop. The word `act` and after it the word `stop` make a stop, whatever flags are before or between them (`stet --allow-self-declared act stop`, `stet act --root stop`), unless another subcommand (`act check --action stop`) or another command (`search act stop`) is there. What only looks like a stop (`act STOP`, `act stop=now`) stops nothing: exit 2, and the first words are `NOT stopped`, with the right command. When a tool or an action of yours is named `stop`, write its flag with `=` (`--action=stop`, `--tool=stop`): with a space and a missing or misspelled subcommand (`stet act --action stop`, `stet act chekc --tool stop`) the line stops the agent by mistake, and `stet act resume` starts it again. A folder that does not exist cannot be stopped: exit 2 and no `stopped`.

In every other command `--help` and `--version` count only alone (after at most the command and its subcommand). A command whose exit code is a decision (`agent verify`, `deal verify`, `receipts verify`, `evidence verify`, `act check`, `check`, `fetch` and the others in `DECISION_COMMANDS`, src/flags.ts) gives exit 2 for them also alone, and refuses an empty argument, an empty flag value, a flag that lost its value, and a switch with a value other than `=true`, `=1`, `=false` or `=0`: `stet agent verify "$CERT"` never passes because `$CERT` is `--help` or empty, and `--receipts $R --json` never passes because `$R` is not set. The one flag with an optional value is `--enforce` (`agent diff`: none means `material`). `stet act record` is different (below). Between other arguments nothing is done and the exit code is 2 (up to 0.23 it was 0, which a hook reads as allow).

`stet act stop` on an agent that is stopped already keeps the first `stopped_at` and `reason` and adds the new ones under `later` in the STOP file (since 0.24). Of more than 100 later stops the file keeps the 50 oldest and the 50 newest, and counts the others in `later_dropped`. `stet act check` names the first stop and the five newest later ones in `why`, and says how many are in between. The JSON has the later stops of the file in `later_stops` (at most 100) and the number that is not in that list in `later_dropped`; a call that `stet gateway` blocks has the same `why`. The text of a stop (reasons, and a time that is not a time) is shown in quotes, without control or invisible characters, and cut at 200 characters with a mark, in `why`, in `later_stops`, in the gateway's log and in its tool error. The STOP file keeps a reason as it was given, up to 1000 characters; a longer one is cut (`reason_cut`), never refused. A stop is written as a new file that takes the name STOP in one step (a rename), so a STOP file is never half written, and a FIFO at STOP cannot make `stet act stop` wait. `stet act stop` exits 0 only when, after its last write, STOP is there and no drill takes it away again. When STOP exists and no new file can be made (a full disk, a folder that takes no new file), that STOP stays as it is, the agent is stopped, and the error code is in `not_recorded`. In every other case the command exits 2 and says `the agent may NOT be stopped`. A STOP record with `"temporary": true` is one that its writer takes away again (a kill-switch drill): it stops the agent, but a person's stop takes its place, or empties it when no new file can be made, and never counts it as a stop. A STOP file that this user cannot read or replace may be such a one: exit 2. A STOP file that is not a stop record (damaged, unreadable, over 1 MiB) gets the name `STOP.replaced-<uuid>` before the new STOP takes its place; the output names it in `kept_file`, or says `not_kept` when it could not be kept. Such a kept file stops nothing.

Two people may run `stet act stop` at the same moment. There is no lock and nobody waits: each stop reads the file again after its write, and when its reason is not there it is added again (at most 50 tries: 10 at once, then one every 5 ms, so about 0.2 seconds at most). The agent stays stopped in all cases. What remains: with many stops in the same millisecond on a very busy machine a reason can still be lost without a message (6 processes released together, 12 busy processes on 10 cores, 500 rounds: none of 3000 reasons; 37 before the 5 ms waits). A stop that is killed in the middle can leave a small file `STOP.new-...`: it stops nothing and can be deleted. Look at `.stet/agent/STOP` when more than one person stopped the agent.

`.stet/agent/STOP.clearing` stops the agent like STOP, whatever is in it (since 0.24). A kill-switch drill moves its own STOP there for a moment before it deletes it; if the drill is killed in that moment, the agent stays stopped. `stet act stop` writes STOP as always. `stet act resume` removes both files and names the second one in `also_removed` when it was there.

When `.stet` or `.stet/agent` is a symlink, the link itself stops the agent, and `stet act check` names the link as the cause (`stop_unreadable`), not a person. Since 0.24 `stet act stop` does not write through the link, does not refuse, and never moves the link: to move it would let the agent run for a moment, or without the config, keys and people of the folder. It writes the stop next to the link, as `.stet.STOP` (for `.stet`) or `.stet/agent.STOP` (for `.stet/agent`), and the output names the link in `held_by_link`. These two files stop the agent like STOP, with or without a link, whatever is in them. So put the real folder back in the place of the link (look first at who made the link): the agent stays stopped, and a later `stet act stop` writes STOP as always. It never relies on one of the two files that is there without a link: someone who can write the fact folder but not `.stet` could make `.stet.STOP` and delete it later. `stet act check` then names STOP first and says which of the two files stops the agent too. Then `stet act resume` removes them all and names the two in `removed_beside`. While the link is there, `stet act resume` removes nothing and fails with "still stopped". When a link comes while `stet act resume` deletes, it stops there and fails; the error names the stops that are removed: run `stet act stop` again if the agent must stay stopped. If the stop cannot be written next to the link (no right in the parent folder), `stet act stop` exits 2: the agent is then stopped only while the link is there. Stet up to 0.23 does not know the two names: use 0.24 for the check, the gateway and the resume. `stet init` puts `agent.STOP*` in `.stet/.gitignore`; `.stet.STOP` is outside that folder, so add `.stet.STOP*` to the `.gitignore` of your repository.

When STOP is a symlink, `stet act stop` replaces the link with a file (0.23 wrote through the link): a setup that shares one stop file across folders by symlink stops only this folder. `stet act resume` deletes the file and leaves no record: keep the incident record elsewhere. A resume can delete a stop that a person sets at the same moment: run `stet act check` after a resume.

A self-declared certificate has no registry, so nobody can revoke it. Since 0.24 it denies (`self_declared`) unless `--allow-self-declared` is given, or `STET_ALLOW_SELF_DECLARED=1` is set: else whoever can write the certificate file could replace a revoked Stet certificate with one that the agent signed itself. With the flag the check covers its signature, its dates and the receipt key. Do not set it for an agent that has a Stet certificate. A drill with `--revocation` never accepts one.

Since 0.29 there is a stronger choice: `--accept domain-confirmed`, or `STET_ACCEPT=domain-confirmed`. The self-declared certificate then counts only while the file on its domain names its key ([AGENT-CERT.md](AGENT-CERT.md#confirmed-by-the-domain-since-029)). It replaces `--allow-self-declared` when both are set. So the company can stop the agent from its website: take the entry out, and the next reading denies with `domain_mismatch`. A certificate file with another key denies too. One with the same key and other text counts: what the agent may do comes from `--mandate`, not from this file. When the website or the registry does not answer, or with `--offline`, the check denies with `status_unchecked`. `stet act check` reads the file at each call. The gateway reads it again after `--status-max-age` at the latest. It is not for the certificate of a requester or of another party in a deal.

Since 0.24 `stet act stop` writes a new file and gives it the name STOP in one step (a rename), not into the file that is there: a STOP file is never half written. It takes no lock and waits for nothing. When STOP is a symlink, `stet act stop` now replaces the link with a file (0.23 wrote through the link): a setup that shares one stop file across folders by symlink stops only this folder.

Test it (since 0.24): `stet agent drill` sets the stop, checks that a probe is denied, clears the stop and writes one signed receipt with the result; `stet agent drill --revocation --cert <ref>` verifies the signed revocation list and records its age. A stop that was active before stays. The receipt is the statement of whoever holds the signing key: Stet checks its signature and form, not that the stop was set. See [GATEWAY.md](GATEWAY.md#kill-switch-drill-since-024).

Limits:
- A revocation takes up to `--status-max-age` seconds to stop the agent.
- `stet act check` writes no receipt, also when the kill switch stops the call. A hook that wants the blocked call in the log runs `stet act record --decision deny --outcome blocked` (this works while stopped). `stet gateway` writes the blocked receipt itself.
- Someone who can replay an old registry snapshot keeps a revoked agent running until the old list's `next_update` plus 5 minutes, at most (24 hours by default), on a machine that has not seen the revocation.
- `fetched_at` in the cache is not signed. Someone who can write to `.stet/` can keep an old cache in use until its list's `next_update`, or delete the STOP file. They cannot remove a revocation from a list or log the cache has seen. The kill switch stops an agent that runs its hooks. It does not stop someone who can change the hooks or the folder.

## Status at decision time (since 0.21)

A gateway receipt names the revocation list the kill switch used for that call:

```json
"status": {
  "source": "registry",
  "fetched_at": "2026-12-17T03:40:00.000Z",
  "list_key": "stet-issuing-2026-1",
  "list_updated": "2026-12-17T02:00:05.525Z",
  "list_sha256": "<sha256 of the canonical list>"
}
```

- `source`: `registry` (read for this call) or `cache` (`.stet/cache/status.json`, or since 0.24 `status-<hash>.json` for a second registry, within `--status-max-age`).
- `fetched_at`: when THIS gateway folder fetched the list. It is the gateway's own time, not a time the list's issuer wrote, so the issuer cannot move it later. Each gateway folder has its own cache and its own time: for an auditor, the time that counts is the one of the folder that decided.
- `list_key`, `list_updated`: the list's signing key and signed time. `list_sha256`: which list exactly, so an auditor with the issuer's lists can see which entries the gateway had.
- The member is signed with the receipt. A self-declared certificate (no registry) gives no `status`. Receipts before 0.21 have none and still verify. Stet verifiers before 0.21 ignore the member; the receipt JSON schema before 0.21 (`additionalProperties: false`) refuses it, so validate 0.21 receipts with the 0.21 schema.
- Times are written as ISO UTC with `Z`. A list whose key id or time cannot be written gives no `status` (the receipt is still written).
- After a rollback (the registry serves an older list than the cache holds), the gateway keeps the newer cached list and `fetched_at` is the time of this read, later than the first fetch of that list. That errs on the late side; `list_sha256` names the list exactly.
- A bad shape (unknown member, a time that is not ISO UTC, `fetched_at` after `ts`) is `bad_act`.

A revocation acts from the time the deciding gateway fetched a list that carries it, never from `revoked_at` alone (a date the issuer writes). With `status`, an auditor can place each call: before the revocation, in the window between the revocation and the gateway's fetch of a list with it, or after. After should not happen: `stet agent verify --receipts` with a list that revokes the certificate warns `acted_after_revocation` for each call that ran (outcome `ok`, `error` or `unknown`, decision not `deny`) with a list signed at or after the entry's `revoked_at`. Stet lists only grow, so such a list carried the entry. Only receipts with a valid signature by the certificate's receipt or gateway key count, and only lists signed by a key of the issuer document in hand. The warning says how many name exactly the list in hand (`list_sha256`); the others name a later list of the same issuer.

Limits: the times are the gateway's claim, signed with the gateway key. Someone who holds that key can write any `status`. `stet act record` (outside the gateway) writes no `status` yet.

## Signature

1. Take the receipt object without `sig`.
2. Drop fields whose value is undefined.
3. Write canonical JSON: object keys sorted by UTF-16 code unit (the same order as RFC 8785, JCS), no whitespace, strings and numbers as `JSON.stringify` writes them, arrays in order.
4. Sign the UTF-8 bytes with Ed25519. Base64 the 64-byte signature into `sig`.

The public key is an Ed25519 key in SPKI PEM (`.stet/keys/public.pem`). Commit or publish the public key. Never the private key.

An Ed25519 key of small order (the 7 encodings of libsodium's blocklist, with either sign bit) is refused wherever Stet reads a key: every signature under it is invalid, and a certificate that names one as `receipt_key` or `gateway_key` is `bad_format`. Such a key would verify a forged signature (R = identity, S = 0) for any message. Since 0.17.

**ECDSA P-256 (ES256, since 0.13).** The folder (receipt) key and the gateway key may also be ECDSA P-256, so they can live in a Secure Enclave, TPM or PKCS#11 token (most do not do Ed25519). There is no `alg` field: the SPKI public key decides the algorithm, so a signature can never be checked with another algorithm than its key's. For P-256:

- Hash the canonical JSON bytes with SHA-256 and sign with ECDSA.
- `sig` is the raw 64-byte `r || s` (IEEE P1363, each 32 bytes big-endian), base64. DER-encoded ECDSA is refused.
- `s` must be low: `0 < s <= n/2` (n is the P-256 group order). A signer that gets a high `s` replaces it with `n - s`. A verifier refuses a high `s`, so every signature still has exactly one encoding. `0 < r < n`.

Create a P-256 file key with `stet keys new --alg p256`, a hardware key with `stet keys hardware --kind secure-enclave`. People's keys, issuer keys (root, issuing, auditor), tester keys, approver keys and witness keys stay Ed25519: Stet checks signatures as Ed25519 only, and accepts P-256 only where the receipt key or the gateway key signs (receipts, checkpoints and proofs, behaviour reports, certificate requests, self-declared certificates, deals, SCITT statements, witness requests). `stet publish` needs an Ed25519 folder key, because other parties check published facts with Ed25519. Stet before 0.13 does not verify P-256 receipts. Vectors: `test/vectors/receipts/p256/` (`valid.jsonl`, `tampered.jsonl`, and `high-s.jsonl` with the first line's `s` replaced by `n - s`: valid ECDSA, `bad_signature` in Stet; `bun scripts/make-p256-receipt-vectors.ts`).

## Verify (for auditors and other tools)

For each line, in order:

1. Parse it as JSON. Failure: `bad_json`. Since 0.31.1 also for a line that has a key twice, at any depth: the signature covers the last of the two values, and another reader can show the first one. The same for a number with more digits than a double keeps, and for a line nested deeper than 200 levels. `v` must be 1, else `bad_version`. A field at the top of the receipt that the verifier does not know is a warning (`unknown_fields`, exit 1 with `--strict`): a newer Stet can write it, and the signature covers it.
2. Check `sig` against the canonical JSON of all other fields. Failure: `bad_signature`.
3. Check that `prev` equals the sha256 of the previous raw line (`null` for the first). Failure: `broken_chain`.

```bash
stet receipts verify --file receipts.jsonl --key public.pem
```

The test vectors give a known public key, a valid log, a log with one changed field (`bad_signature`), a log with the first line removed (`broken_chain`), and a log with a key twice in the last line (`key-twice.jsonl`, `bad_json`). Since 0.13, `test/vectors/receipts/approval/` adds an `act` receipt with a signed approval, its receipt key, the approver's public key and the mandate that lists it (`bun scripts/make-approval-vectors.ts`).  Since 0.15, `test/vectors/receipts/args/` has a mandate with `arg_rules` and two gateway `act` receipts, one with `args_checked` (`bun scripts/make-args-vectors.ts`). Since 0.31, `test/vectors/receipts/reason/` has three gateway receipts with `reason_code`, one of them with `approvals_rejected` and one with an approval that has a `reason`, and a second log with a reason code of a wrong form (`bad_act`) (`bun scripts/make-reason-vectors.ts`).

A signature has exactly one encoding: 86 base64 characters plus `==`, and it must decode and encode back to the same text. Other forms fail.

**Deleted tail lines.** A hash chain cannot show that the last lines were removed. Since 0.7, `stet` keeps the head of the chain (`count` and the sha256 of the last line) outside the folder, in `$STET_STATE_DIR/heads/` (default `~/.local/state/stet`), one file per folder path. `stet receipts verify` then reports `truncated` when the chain is shorter than the head or its line at that position differs, and `key_changed` when the head belongs to another folder key (the folder was deleted and made new).

The head only moves forward: when a log lost lines and new receipts follow, Stet goes on writing, but verify, `report --audit` and the exports keep saying so, and `stet act check` and `stet gateway` deny calls with a `max_per_day`, because the sum of the day cannot be trusted. For that sum each amount must be a plain decimal, and each line must name the line before it, back to the first line or to the lines a person accepted (the head keeps their hash), and the sum uses the same read of the log. After a person looked at the log (for example restored from a backup), `stet receipts accept-head --reason "..."` goes on with it; the reason is in the log. Warnings that change no exit code: `head_unknown` (no head on this machine) and `head_from_copy` (the log was copied from another folder on this machine). An auditor gets the same protection by keeping a copy of a recent head, or the hash of a recent line.

Upgrade from 0.23: the old head file is named by the folder key, so a folder and its copy (with `private.pem`) share one. The one that did not write the last receipt under 0.23, or the one that is left after the other was used and deleted, can show `truncated` although its log is whole: a person checks it and runs `stet receipts accept-head` once. Stet does not take the old file as proof here, because a log cut back to it would look whole too.

One state folder belongs to one checkout. A CI job that makes a new checkout at the same path but keeps `~/.local/state/stet` (a self-hosted runner) shows `key_changed` from the second run on. Give each job its own: `STET_STATE_DIR` in the temporary folder of the job, and `STET_POLICY_SHA256` as a secret for the policy. In a container, keep the state folder on a volume of its own, next to the volume with the fact folder: without it every new container starts with no head and no pin (`head_unknown`, `unpinned`).

## Search text

Search text can hold personal data ("refund for order 123 of jane@…"). Stet does not write it in clear text by default. `query` holds `hmac-sha256:<hex>`: HMAC-SHA256 of the NFC-normalized text, with a key derived from the folder's private key (`sha256("stet-hmac-v1:query:" + PKCS#8 DER)`). Only the folder that wrote the receipts can recompute it, so an outsider cannot guess short queries. The owner finds receipts for a known text with `stet receipts query "<text>"`, and can show an auditor the text and the matching line.

Config `receipts.query`: `hmac` (default), `plain` (clear text, for local debugging), or `none` (left out). The value is a string in every case, so v1 verifiers are unaffected.

## Mandates

A mandate is the permission an agent acts under: who it acts for, what it may do, and limits. Stet does not define the mandate format. It records which mandate was used, so a receipt links facts and permission in one signed line. Set it with `--mandate <id|uri|file>` or `STET_MANDATE`. When it is a local file, Stet also records its sha256.

## Sequence numbers (since 0.17)

The `prev` chain gives the order, but only to someone who holds the lines before. With `seq` each receipt also states its own place in the log, under its signature. Turn it on in `.stet/config.yml`:

```yaml
receipts:
  seq: true
```

The rule: when a receipt has `seq`, `seq` is its 0-based line position in the log. Switched on in the middle of a log, the first receipt with `seq` gets its line position, not 0. Once one line has `seq`, Stet keeps writing it even if the config is changed back, because a gap must stay visible. The count is per log (one folder): receipts that `stet gateway` signs into the same log ([GATEWAY.md](GATEWAY.md)) count too.

What it adds:

- A party that holds receipt n can ask for line n of the log, or for a proof (`stet receipts prove`). If line n is another receipt, the key signed a receipt that is not in the log. `stet receipts verify-proof` reports `seq_index_mismatch` when a receipt's `seq` is not the position its proof shows.
- Two receipts that both verify with the pinned key and claim the same place, but differ, show two signed lines for one place in the log. `stet receipts compare a.json b.json --key public.pem` reports `rewrite` (same `id`: a line was signed again, for example after an earlier line was removed), `equivocation` (same `seq`) or `fork` (same `prev`, works without `seq` too) and exits 3. Each side names the key that signed it (`log` or `gateway`). A gateway key can serve more than one log: when the gateway key signed a side and the match is only on `seq` or on "first line", the result is `mixed_signers` (exit 1), so check the full log. A match on `id` or on a non-null `prev` belongs to one log and is judged whoever signed. Each file holds one receipt (one line from a log, or a proof from `stet receipts prove`). The key must be pinned; a key read from the receipts proves nothing.
- A receipt with `seq` n shows that the log claimed at least n lines before it. It does not prove the lines exist: check them with `prove` or the full log.

`stet receipts verify` reports `bad_seq` (not the line position) and `seq_missing` (a line without `seq` after one that had it). Give `--file` the whole log: one day file alone starts in the middle and every line gets `bad_seq` (and the first one `broken_chain`).

What it does not add: a receipt that nobody outside ever saw stays unseen. Pin heads with a witness for that ([Witness log](#witness-log)).

Privacy: every holder of a receipt learns about how many receipts the log had before it, and two holders who compare near numbers learn that their receipts came from one agent close in time. The receipts hold no content (hashes only), but the volume shows. A new receipt key starts a new log and a new count. Keep `seq` off when that matters more than the check.

**One writer at a time (since 0.17).** Stet signs a new receipt without a lock, then takes a lock on `.stet/receipts` only to check and append: if the log is still as it was when it signed (same last line, same newest day file, same `seq`), it appends; if another writer was first, it signs again outside the lock, up to 3 times. Only a writer that loses the race 3 times signs under the lock (with a hardware key, that signature can wait for a person, and other writers wait with it). So one receipt can cost up to 4 hardware prompts when other writers keep appending. So two processes in one operating system on a local disk (CLI, MCP server, gateway) cannot take the same `prev` or `seq`, and a slow signature normally does not hold up other writers. The check is short, except when `seq` is first switched on (it then counts the lines of the log). Containers or VMs that share the folder through a mount are not one operating system here.

**Reading the log in a long-running process (since 0.18).** The gateway and the MCP server check daily limits and used nonces against the log on every call. Stet keeps the parsed lines of each receipt file in memory and reads only the bytes added since the last call. It reads a file again from the start when the file is shorter, is another file, changed without growing (time stamps in nanoseconds), or its last cached bytes changed. At least once a second it also compares every cached byte with the file (a hash). A writer appends one line at a time (above), so this gives the same lines as a full read. An edit of older lines by hand, which a file system with coarse time stamps does not show, is seen within one second (`STET_RECEIPT_CACHE_VERIFY_MS`, default 1000; 0 compares on every read). `stet receipts verify` always reads the whole log. Writers read only the end of the newest file to find the last line.

A writer waits up to 15 seconds for the lock (`STET_RECEIPT_LOCK_TIMEOUT_MS` changes it, 100 ms to 10 minutes; a gateway or MCP server does not answer other requests while it waits). If it cannot take the lock, it writes no line; it keeps the receipt's fields (with mandate and build, without `prev`, `seq` and `sig`), unsigned, in `.stet/receipts-failed/<time>-<random>.json` and fails with an error that names that file. These files are not part of the log and are never appended later (a late line would claim a wrong place): a person decides what to do with them. They are not signed: anyone who can write the folder can delete them.

`stet receipts verify` on the folder warns `receipts_failed` when such files exist, and `receipt_lock_held` when the lock file is older than 2 minutes (a hung process, or a planted file: every writer fails while it stays). Warnings do not change the exit code unless you add `--strict` (exit 1). A line torn by a crash during an append is reported as `bad_json`, and the next receipt starts on a new line (its `prev` is the hash of the torn line, so the chain still holds). Commands that compute over receipts (daily limits in `act check` and the gateway, approval nonces, `prove`, `query`, the MCP `stet_receipts` tool; `report --audit` reads raw lines and is not affected) stop with an error that names the line, so nothing is counted over a line nobody can read. A person then repairs the log.

The lock does not cover a folder shared between hosts or containers, or synced (Dropbox, Syncthing), and it can be broken as stale when clocks differ by minutes. A new line never goes into a day file older than the newest one, so a clock that steps back does not reorder the log; a file named far in the future (a wrong clock) keeps getting the new lines until that date, so remove such a file only together with the whole log.

What `compare` shows is that two signed lines claim one place, not why. Logs written before 0.17 can hold a `broken_chain` from two writers at once, and a shared or synced folder can produce the same; `compare` reports such lines as a `fork` too. Read the result together with how the log was written.

Schema checkers that use `schema/receipt.v1.schema.json` need the 0.17 schema to accept `seq`.

## What a receipt does not prove

- That the facts were true. It proves which facts, in which certificate state, and who checked them.
- What the model did with the facts. Pair receipts with model and runtime attestation for that.
- Anything if the private key leaked. Rotate keys and keep the old public keys to verify old logs.

## Proof for one receipt (since 0.10)

The hash chain proves the order, but to check one receipt you need all lines before it. To give an insurer or auditor one receipt only:

1. `stet receipts checkpoint` signs `{v, type: "stet-receipt-checkpoint", size, root, last, ts}` with the folder key. `root` is the Merkle tree hash of the first `size` lines as in RFC 9162 section 2.1 (leaf = SHA-256(0x00 || raw line), node = SHA-256(0x01 || left || right)). `last` is the sha256 of line `size`. Since 0.24 the log is verified first (signatures, chain and the head that this machine keeps), and a log with a problem gets no checkpoint.
2. `stet receipts prove <receipt-id>` writes `{v, type: "stet-receipt-proof", receipt, index, path, checkpoint}`. It reuses the newest checkpoint that still matches the log, or signs a new one. A proof with an existing checkpoint signs nothing, so it also works while a later line of the log is damaged.
3. `stet receipts verify-proof proof.json --key public.pem` checks the checkpoint signature, the receipt signature, and that the path leads from the receipt to the root.

A checkpoint does not stop someone with the private key from signing a different log later. Publishing checkpoints in a public log closes that gap.


## SCITT export and witness (since 0.13)

The JSONL log stays the main format. Two additions let other tools and other parties check it.

### Receipts as SCITT signed statements

```bash
stet receipts export --format scitt [--file receipts.jsonl] [--out dir] [--issuer agent:acme.com/bot]
stet receipts verify --format scitt <dir|file.cose> --key public.pem [--file receipts.jsonl]
```

Export writes one file per receipt line (`<line number>-<receipt id>.cose`, default `.stet/scitt/`). Each file is a SCITT Signed Statement (RFC 9943 section 6): a COSE_Sign1 (RFC 9052) with CBOR tag 18, in deterministic CBOR (RFC 8949 section 4.2.1), signed with the receipt key.

| Part | Value |
|---|---|
| `alg` (1) | -8 (EdDSA, Ed25519); -7 (ES256) for a P-256 receipt key, since 0.13 |
| content type (3) | `application/vnd.stet.receipt.v1+json` |
| `kid` (4) | sha256 of the receipt public key (SPKI DER), 32 bytes |
| CWT Claims (15) | `iss` (1): `--issuer`, else the agent id in `.stet/agent/request.json`. `sub` (2): the receipt's `agent`. `iat` (6): the receipt's `ts` in seconds |
| unprotected header | empty |
| payload | the receipt line, the exact bytes from the JSONL file |

Export first checks the whole log with the folder key. It refuses a log that does not verify, and a line the folder key did not sign: only the key that wrote a receipt can export it.

Verify checks each statement: a tagged, deterministic COSE_Sign1; the header values above; `kid` is the given key; the COSE signature; the payload is a receipt signed by the same key; `sub` and `iat` match the receipt; and the payload is byte for byte the line with that id in the JSONL log (`--file`, else the folder's log). The log itself must verify too (signatures and hash chain, as in [Verify](#verify-for-auditors-and-other-tools)), so its own problems (`bad_signature`, `broken_chain`, `bad_json`) are listed as well. For a directory, every line must have a statement. Only the protected header labels 1, 3, 4 and 15 and the CWT claims 1, 2 and 6 are allowed: anything else, `crit` included, is `scitt_bad_header`. Problems: `scitt_bad_cose`, `scitt_bad_header`, `scitt_wrong_key`, `scitt_bad_signature`, `scitt_bad_receipt`, `scitt_claims_mismatch`, `scitt_payload_mismatch`, `scitt_duplicate`, `scitt_missing`.

Any COSE library can check the signature with the public key (tested with python `pycose`). The field mapping to draft-thaha-scitt-agent-execution-evidence-03 and the gaps are in [docs/scitt-mapping.md](docs/scitt-mapping.md). In short: the envelope follows SCITT, the payload is a Stet receipt, not that draft's `execution-receipt`.

### Witness log

A checkpoint signed by the operator does not stop the operator from rewriting the log and signing again. A witness, someone else, keeps the checkpoints:

```bash
stet witness keygen --out ~/witness-keys                       # the witness, once
stet receipts anchor --witness witness.jsonl --witness-key ~/witness-keys/witness.pem
stet receipts verify --witness witness.jsonl --witness-pub witness.pub.pem --key public.pem   # later, anyone
```

`anchor` checks the log, signs a `stet-receipt-checkpoint` over it (see [Proof for one receipt](#proof-for-one-receipt-since-010): `size`, RFC 9162 `root`, `last` = sha256 of line `size`), and sends a request to the witness:

| Field | Meaning |
|---|---|
| `v`, `type` | `1`, `stet-witness-request` |
| `agent` | `--issuer`, else the agent id in `.stet/agent/request.json` |
| `key` | the receipt public key (SPKI PEM) |
| `checkpoint` | the signed checkpoint, exactly the fields `v, type, size, root, last, ts, sig` |
| `consistency` | `{from_size, path}`: an RFC 9162 section 2.1.4 consistency proof from the last size this witness signed for `key` to `checkpoint.size`. Required when the witness has a smaller checkpoint for `key` |

Unknown fields are refused. `size` is a whole number from 1 to 2^53 - 1.

The witness log is JSONL, append only. Each line (`stet-witness-entry` v1):

| Field | Meaning |
|---|---|
| `v`, `type` | `1`, `stet-witness-entry` |
| `seq` | position in the witness log, from 0 |
| `prev` | sha256 of the previous line exactly as written, `null` for the first |
| `agent`, `key`, `key_sha256` | from the request; `key_sha256` = sha256 of the key (SPKI DER) |
| `checkpoint` | the operator's signed checkpoint |
| `witnessed_at` | ISO time in UTC |
| `witness_key_sha256` | sha256 of the witness public key |
| `sig` | Ed25519 by the witness key over the canonical JSON of all other fields (same rules as [Signature](#signature)) |

Each line is `JSON.stringify` of the entry with the fields in the order above, with nothing else. A line in another form (spaces, escapes) is `witness_bad`.

Before it appends, the witness checks its own log, the request, and the checkpoint signature against `key`. It refuses:
1. a checkpoint smaller than the last one for the same key (the log went back);
2. the same size with another `root` or `last`;
3. a larger size without a consistency proof from the last witnessed size that verifies (a fork or a rewrite);
4. a log whose last line is incomplete (a torn write): the witness fixes it by hand first.

The rule is per receipt key: a key's history must only grow. Agent names are labels, not identities: the witness accepts a new key under a name it already holds, because anyone could otherwise reserve a name first. An agent name in a witness log is authenticated only through the agent certificate, which binds the agent id to its `receipt_key` ([AGENT-CERT.md](AGENT-CERT.md)).

A lock file `<log>.lock` keeps writers apart. It holds the pid, the time and a random nonce. A lock whose process is gone, or that is older than a minute, is stale: one process takes it over under a second exclusive lock (`<log>.lock.break`), by renaming a new lock over it, and then reads it back. Just before it writes, the witness reads the log and the lock again; if either changed, nothing is appended. A writer removes the lock only if it still holds its own nonce.

**Key rotation.** Anchor the new key's log as a new history. Keep the old public key: the old receipts and their witness entries still verify with it. A verifier always pins the receipt key (`--key`), so only that key's history is checked. A silent key swap (new key, rewritten history, anchored again) does not pass for the pinned old key, and verify adds the warning `witness_key_changed` with the list of keys when the witness log has the same agent name under other keys.

Witness kinds:
- A file (`--witness <file>`). Whoever runs `anchor` needs `--witness-key`, so the witness runs it, or the file lives with the witness.
- A URL (`--witness <url>`). `anchor` POSTs the request as JSON and gets the entry back; `verify` GETs the log as JSONL and the witness's signed head from `<url>/head` (`{v: 1, type: "stet-witness-head", count, head_sha256, ts, witness_key_sha256, sig}`, `head_sha256` = sha256 of line `count`). Rules: `https` only (`http` only to localhost), no redirects, 15 s timeout, at most 1 MB for an entry or head and 32 MB for a log (`--witness-max-bytes`). The witness key must be pinned (`--witness-pub`), and every field of the returned entry is checked against the request. The Stet registry can host such a URL later.

`anchor` keeps each returned entry in `.stet/witness/<witness key sha256>.jsonl`. `verify` on the folder then checks that the witness log still has each of them at its place.

`stet receipts verify --witness <file|url> --witness-pub <pem> --key <receipt public.pem>` (with or without `--file`) needs both keys pinned. A key read from the folder or from the witness log proves nothing. It checks the log's signatures and chain with `--key`, the witness log (chain and signatures with the witness key, and each checkpoint signature), and every checkpoint for this receipt key against the log. A verifier who saw the witness log before can pin it: `--witness-head <sha256 of a line>` (that line must still be there) or `--witness-min-entries N`. A URL witness's signed head counts as a pin when it is not older than `--witness-head-max-age` seconds (default 3600; older or more than 5 minutes in the future is `witness_stale_head`). The output has `witness_pinned`: `false` when nothing bounded the witness log (no head, minimum or signed head), with the warning `witness_unpinned`. `stet receipts anchor` prints the sha256 of its entry (`witness_entry_sha256`): keep it outside the folder and pass it as `--witness-head`. The entries that anchoring saves in `.stet/witness/` are compared with the log too, but since 0.24 they are no pin: they lie in the folder under check, and an old one says nothing about later entries. So `--strict` with a file witness needs `--witness-head` or `--witness-min-entries`.

| Problem | When |
|---|---|
| `witness_mismatch` | line `size` or the Merkle root of the first `size` lines differs from a witnessed checkpoint: history was rewritten after anchoring |
| `truncated` | the log is shorter than a witnessed `size` |
| `witness_stale_head` | the URL witness's signed head is older than `--witness-head-max-age` |
| `witness_truncated` | the witness log is shorter than `--witness-head`, `--witness-min-entries`, the witness's signed head, or an entry saved by `anchor` |
| `witness_bad` | a witness entry is not JSON, not in its one serialized form, or a witness or checkpoint signature does not verify |
| `witness_broken_chain` | a witness entry's `prev` or `seq` does not follow the line before it |
| `witness_none` | no entry in the witness log is for this receipt key |

Warnings (the result can still be valid): `witness_key_changed` (the same agent name under other receipt keys, with the keys), `witness_unpinned` (see above).

A witnessed checkpoint is also a normal checkpoint: `stet receipts prove` reuses it, so a proof for one receipt points to a root a third party has seen.

Limits:
- Lines written after the last anchor are protected only by the operator's own signature. Anchor often.
- A file witness log can lose its last entries without a trace unless the verifier pins a head or a minimum (`--witness-head`, `--witness-min-entries`) or has the entries `anchor` saved. Someone who can rewrite the file and holds the witness key can do anything: a file witness is only as independent as the person who holds the witness key and the file.
- A URL witness that serves an old log together with an old signed head is not detected without a pinned head, as long as the head is younger than `--witness-head-max-age`.
- A Merkle root does not encode its tree size. The consistency proof binds the old root to the new root; the sizes are bound by the operator's checkpoint signature. An operator who signs a wrong size for its own root gets a witness entry that its real log can never match (`truncated` or `witness_mismatch`): this harms only the operator.
- Verifiers must pin the witness public key and the receipt key. Keys taken from the log or the folder prove nothing.
- The witness log is not a SCITT Transparency Service: no COSE Receipts (RFC 9942), no SCRAPI.

## Audit record export (draft)

```bash
stet receipts export --format audit-record [--file receipts.jsonl --key public.pem] [--out records.jsonl] [--principal <id>]
stet receipts verify --format audit-record records.jsonl [--strict] [--file receipts.jsonl --key public.pem]
```

Export writes each `act` receipt as one record of the [Tamper-Evident Audit Record Contract](https://github.com/notboatanchor/audit-record-contract) (canonical form `audit-record-contract/1`): the contract's core fields, an `outcome` of `allowed` (the call ran: `ok`, `error`, `unknown`) or `denied` (`blocked`), and the Stet evidence in a proposed `stet-mandate` extension (decision, amount, approval signer, argument and result hashes, `receipt_sha256`). Other receipt kinds are skipped. The records form their own SHA-256 chain, with an attestation manifest next to them. Export refuses a log that does not verify.

Verify runs the contract's procedure (every `event_hash`, every `previous_hash`) and its record checks. With `--file` it also checks that each record matches its signed receipt and that every `act` receipt has a record.

The receipt log stays the source of truth: records carry no signature, and a record set can be rewritten and sealed again without a key. Only the check against the receipts (`--file`) finds that. `stet-mandate` is not a registered type id yet, so a strict contract verifier (`--strict`) rejects the records under C-REC-1. Field mapping, lossy points, gaps and the 30 conformance vectors: [docs/audit-record-mapping.md](docs/audit-record-mapping.md).

## Receipts in your SIEM (OCSF)

Status: draft. For security operations teams that keep their logs in Splunk, Microsoft Sentinel, Elastic or another SIEM.

```bash
stet receipts export --format ocsf [--file receipts.jsonl --key public.pem] [--gateway-key gateway.pub.pem] \
  [--out events.jsonl] [--after <log_head_sha256> | --since 2026-12-01T00:00:00Z]
```

Export writes one JSON object per line (NDJSON), one event per receipt, in log order, to `--out` (default `.stet/ocsf-events.jsonl`; with `--file`, `--out` is required). Each event follows the [Open Cybersecurity Schema Framework](https://schema.ocsf.io), version **1.10.0** (`metadata.version`). Every attribute outside `unmapped` is an attribute of that version. All Stet fields are in `unmapped.stet`.

**What this is not.** It is an export of a signed log to a file. It is not a live feed: an event exists when someone runs the command. It is not a behavioural baseline: it does not say what is normal for an agent. It is not an alert rule set: `severity_id` ranks single receipts, and your SIEM rules decide what to alert on. It sends nothing over the network.

### Verification

The export checks the log first, with the same rules as `stet receipts verify` and `--format audit-record`. We copied the audit-record export's behaviour: refuse, do not flag.

- Every signature and the hash chain of the whole file are checked (and `seq`, when the log has it). If one line fails, **nothing is written** and the exit code is 2 (`BAD_ARGS`, the message lists each problem). There is no event with a "failed" flag: a receipt that does not verify never becomes an event.
- Without `--key`, the folder's `public.pem` is used. Outside the folder that wrote the receipts, `--key` is required (exit 2).
- The gateway key comes only from `--gateway-key`. A `gateway.pub.pem` in the folder is not used: whoever can write the folder can put a key there. Without the flag, a log with gateway receipts does not verify (`bad_signature`).
- `--after` and `--since` choose which receipts become events. The check always runs over the whole file.
- Exit code 0: the file was written (it can be empty). Exit code 2: nothing was written. **Alert on a non-zero exit of the scheduled run**: it means the log does not verify, or the run is set up wrongly.

`unmapped.stet.verification` says what this run checked:

| Field | Meaning |
|---|---|
| `signature_ok` | Always `true`: the receipt's signature verified with the key in `key_sha256` |
| `chain_ok` | Always `true`: every line of the file names the hash of the line before it. This covers the lines that are in the file. It does **not** show that lines at the end are missing |
| `head_checked` | `true`: the end of the log was compared with the head that Stet keeps outside the folder, so a cut log is found. `false`: not checked. It is always `false` with `--file`, and `false` in a folder that has no kept head |
| `key_sha256` | Fingerprint of the key that signed this receipt |
| `key_source` | `flag`: the key was given with `--key` or `--gateway-key`. `folder`: it is the `public.pem` of the folder, which whoever can write the folder can replace |
| `log_count`, `log_head_sha256` | Number of receipts in the log and sha256 of its last line at this run |

**Pin the key in the SIEM.** Write down the receipt key's fingerprint (and the gateway key's) once, from a place the agent cannot write to, for example the agent's certificate. Alert on any event whose `unmapped.stet.signer_key_sha256` is not one of them. The export cannot do this for you: it only knows the keys it was given.

An event carries no signature. Someone who can write to the file or to the SIEM can change it. To check an event later, take `unmapped.stet.receipt_sha256` (the sha256 of the receipt line), find that line in the signed log and run `stet receipts verify`, or ask for a proof with `stet receipts prove <receipt_id>`.

### Scheduled runs: `--after`, not `--since`

Each run prints `log_count` and `log_head_sha256`. Pass the head of the last run to the next one:

```bash
stet receipts export --format ocsf --out /var/lib/stet/siem/$(date -u +%Y%m%dT%H%M%SZ).jsonl --after <log_head_sha256 of the last run>
```

- `--after <sha256>` exports the receipts after the line with that hash. This is a place in the log, so no receipt is exported twice and none is left out, whatever its time says. **Use `--after` for a feed.**
- If the log no longer has that line, the run fails with exit 2: the log was cut, replaced or rewritten. A number of lines is not accepted as a place: a rewritten log can have the same count.
- `--since <time>` filters on the receipt's `ts`. That is the clock of whoever wrote the receipt. **`--since` is not for a feed.** It is for a look at a period. It takes a UTC day (`2026-12-01`) or an ISO time with seconds and `Z` or an offset.
- `--since` can leave out a back-dated receipt. A receipt whose `ts` is before the `ts` of an earlier line is still exported, with `unmapped.stet.ts_backwards: true` and at least severity Medium. But after a quiet time, a receipt can carry a `ts` that is later than every line before it and still before `--since`: that receipt is not exported and not flagged. A repeated `--since` run exports a `ts_backwards` receipt each time: remove duplicates on `metadata.uid`.
- A receipt whose `ts` is more than 5 minutes after the time of the run has `unmapped.stet.ts_future: true` and at least severity Medium. It does not count for `ts_backwards`, so one false future time does not flag every later receipt. The flag depends on when the export runs.
- `--after` and `--since` together are refused. Both flags are refused on every other command.

### Classes

| Receipt `kind` | OCSF class | `activity_id` | `type_uid` | Why |
|---|---|---|---|---|
| `act` | API Activity, `class_uid` 6003, category 6 | 99 Other, `activity_name` "Tool Call" | 600399 | A tool call. The receipt does not say if the tool creates, reads, updates or deletes |
| `read` | API Activity 6003 | 2 Read | 600302 | The agent read facts through `search`, `get` or `fetch` |
| `attest`, `sign` | API Activity 6003 | 3 Update | 600303 | The certificate of a fact was renewed or signed |
| `deal` | Base Event, `class_uid` 0, category 0 | 99 Other, `activity_name` "Deal" | 99 | No OCSF class fits. The event has only the base attributes; the agent, the tool and the deal hash are in `unmapped.stet` |
| any other kind | Base Event 0 | 99 Other, `activity_name` is the kind | 99 | Stet does not know the kind. `status_id` is 0 Unknown |
| a receipt that cannot be mapped | Base Event 0 | 99 Other, `activity_name` "Unmappable receipt" | 99 | See [Receipts that cannot be mapped](#receipts-that-cannot-be-mapped) |

`type_uid` is `class_uid * 100 + activity_id`. `time` is the receipt's `ts` in milliseconds since 1970. `metadata.original_time` keeps the text, only when it is a strict ISO time: any other `ts` is free text of the signer and is not exported. `metadata.uid` is the receipt id, `metadata.event_code` the kind, `metadata.sequence` the receipt's `seq` when it has one, `metadata.product` is Stet with its version.

For API Activity events:

- `api.operation` is the mandate action for `act`, else the tool name.
- `actor.application.uid` is the agent id, when it starts with `agent:`. Any other id is a person: `actor.user.uid`, see [Privacy](#privacy).
- `src_endpoint.uid` is the same id. API Activity requires `src_endpoint`, and a receipt holds no network address. Do not read it as a host.
- When the actor is an `agent:` id, the event uses the `ai_operation` profile: `ai_agent.uid` (the agent id), `ai_capability` (`name` is the tool, `type_id` 1 Tool, and `source_id` 1 MCP for a call that `stet gateway` checked) and, for `act`, `ai_status.permission_result_id`.
- `act` events use the `security_control` profile: `action_id`, `disposition_id` and `policy`. `policy.uid` is the mandate file's sha256 (without it, the sha256 of the mandate reference), `policy.name` the last part of the reference, `policy.type` is `stet-mandate`. `metadata.profiles` lists the profiles of each event.

We do not use the `record_integrity` profile: its attestation is a signature over the OCSF event, and Stet signs the receipt, not the event.

### Decision, status and severity of an `act` receipt

`unmapped.stet.decision` is one word made from the receipt's `decision`, `outcome`, `approved_by` and `approval`. `mandate_decision` and `outcome` keep the receipt's own words. `status_code` is the `outcome`. "Ran" below means outcome `ok`, `error` or `unknown`.

A "well-formed approval" is an `approval` object that passes these checks:

- **Form:** every field of a `stet-approval` is there, in the right form ([Signed approvals](#signed-approvals)).
- **Approver:** its `approver` is the receipt's `approved_by` (letter case does not count).
- **Binding to this call:** its `agent`, `action`, `amount`, `currency` and `on_behalf_of` are those of the receipt, and its `args_sha256`, when it has one, is the receipt's.
- **Time:** the call (the receipt's `started_at`, else `ts`) is not after `expires_at`, and not more than one minute before `approved_at`.

The export does **not** check the approval's signature, and it does not check that the approver may approve (the mandate's `approvers` and their keys). It also does not check that the mandate asks for `args_sha256`. So a well-formed approval can still be forged by whoever holds the receipt key.

| # | Receipt `decision` | `outcome` | `unmapped.stet.decision` | `status_id` | `action_id` | `disposition_id` | `ai_status.permission_result_id` | `severity_id` |
|---|---|---|---|---|---|---|---|---|
| 1 | `allow` | `ok` | `allowed` | 1 Success | 1 Allowed | 1 Allowed | 1 Allowed | 1 Informational |
| 2 | `allow` | `error` | `allowed` | 2 Failure | 1 Allowed | 1 Allowed | 1 Allowed | 2 Low |
| 3 | `allow` | `unknown` | `allowed` | 0 Unknown | 1 Allowed | 1 Allowed | 1 Allowed | 3 Medium |
| 4 | `allow` | `blocked` | `allowed` | 2 Failure | 2 Denied | 2 Blocked | 1 Allowed | 2 Low |
| 5 | `ask`, with `approved_by` and a well-formed `approval` | `ok` | `approved` | 1 Success | 1 Allowed | 99 Other, "Approval attached, not verified by this export" | 99 Other, `ask` | 2 Low |
| 6 | same | `error` | `approved` | 2 Failure | 1 Allowed | 99 Other, same text | 99 Other, `ask` | 2 Low |
| 7 | same | `unknown` | `approved` | 0 Unknown | 1 Allowed | 99 Other, same text | 99 Other, `ask` | 3 Medium |
| 8 | `ask`, with `approved_by` and an `approval` that is not well-formed (form, approver, binding or time) | `ok` | `approval_malformed` | 1 Success | 3 Observed | 99 Other, "Approval object not valid" | 99 Other, `ask` | 4 High |
| 9 | same | `error` | `approval_malformed` | 2 Failure | 3 Observed | 99 Other, same text | 99 Other, `ask` | 4 High |
| 10 | same | `unknown` | `approval_malformed` | 0 Unknown | 3 Observed | 99 Other, same text | 99 Other, `ask` | 4 High |
| 11 | `ask`, with `approved_by`, no `approval` | `ok` | `approved_name_only` | 1 Success | 3 Observed | 99 Other, "Approver named, no signed approval" | 99 Other, `ask` | 3 Medium |
| 12 | same | `error` | `approved_name_only` | 2 Failure | 3 Observed | 99 Other, same text | 99 Other, `ask` | 3 Medium |
| 13 | same | `unknown` | `approved_name_only` | 0 Unknown | 3 Observed | 99 Other, same text | 99 Other, `ask` | 3 Medium |
| 14 | `ask`, no `approved_by` | `ok` | `asked` | 1 Success | 3 Observed | 15 Detected | 99 Other, `ask` | 4 High |
| 15 | same | `error` | `asked` | 2 Failure | 3 Observed | 15 Detected | 99 Other, `ask` | 4 High |
| 16 | same | `unknown` | `asked` | 0 Unknown | 3 Observed | 15 Detected | 99 Other, `ask` | 4 High |
| 17 | `ask`, with or without an approver or approval | `blocked` | `asked` | 2 Failure | 2 Denied | 2 Blocked | 99 Other, `ask` | 2 Low |
| 18 | `deny` | `blocked` | `denied` | 2 Failure | 2 Denied | 2 Blocked | 2 Denied | 3 Medium |
| 19 | `deny` | `ok` | `denied` | 1 Success | 3 Observed | 15 Detected | 2 Denied | 4 High |
| 20 | `deny` | `error` | `denied` | 2 Failure | 3 Observed | 15 Detected | 2 Denied | 4 High |
| 21 | `deny` | `unknown` | `denied` | 0 Unknown | 3 Observed | 15 Detected | 2 Denied | 4 High |

- **`action_id` 2 Denied means the call was stopped. It does not mean the mandate said deny** (row 4: the mandate allowed the call and it still did not run). For the mandate's answer, use `ai_status.permission_result_id` or `unmapped.stet.mandate_decision`.
- `action_id` 2 Denied is only for a call that did not run (`blocked`). A call that ran, or may have run, against the decision is 3 Observed with disposition 15 Detected ("a policy violation was detected without further action"): Stet recorded it and did not stop it. `stet gateway --observe` also writes such receipts.
- `blocked` is `status_id` 2 Failure because the call did not run. `unknown` is 0 Unknown: the call was sent and may have run. `status_detail` says "may have run", never "ran", for `unknown`.
- A call that the mandate denied is Medium, above every allowed call that ran without a problem. Rows 8 to 10, 14 to 16 and 19 to 21 are High.
- **Approvals. No event says disposition 8 Approved.** The export does not verify an approval: that needs the mandate's approvers and their keys, and the export reads only the log. `unmapped.stet.approval_verified` is `false` on rows 5 to 13. `stet report --audit --cert` and `stet agent verify --receipts` verify approvals ([AUDITORS.md](AUDITORS.md)).
  - `approved` (rows 5 to 7): the receipt holds `approved_by` and a well-formed approval: right form, same approver, for this call and time. The signature and the approver's right are not verified, so the event is Low, not Informational. Treat `approved` as the receipt writer's statement.
  - `approval_malformed` (rows 8 to 10): the receipt names an approver and holds an `approval` that fails a check: not a `stet-approval` in the right form (an empty object, missing fields, a wrong type), another approver, or an approval for another agent, action, amount, requester or arguments, or one that was expired or not yet made at the time of the call. The call ran: High. `unmapped.stet.approval_problems` and `status_detail` list the reasons.
  - `approved_name_only` (rows 11 to 13): only a typed name. `stet report --audit` counts it as `name_only`, not as valid. **Where your mandate requires approvers, alert on `unmapped.stet.decision` = `approved_name_only`** (and on `approval_malformed`).
  - An `approval` object without `approved_by` did not count when the receipt was written: rows 14 to 16.
- `unmapped.stet.reason_code` is the receipt's `reason_code` (since 0.31), and `unmapped.stet.reason_rule` its rule. `null`: the call was allowed, or an older version or a hook wrote the receipt, or the value is not a code.
- A receipt with `ts_backwards` or `ts_future` is at least Medium in every row. A receipt with `unmappable` is High in every row.
- `read`, `attest`, `sign` and `deal` receipts have no decision: `status_id` 1, `severity_id` 1, and no `action_id` or `disposition_id`. A fact that was not valid shows in `unmapped.stet.facts` (`valid: false`, `reason`).

### Receipts that cannot be mapped

A receipt can verify and still have a form the export cannot map in full: no `id` (or an id that is not text, or one an earlier line used), a `ts` that is not an ISO time with seconds and `Z` or an offset, no `agent`, or an `act` receipt with an unknown `decision` or `outcome`, without an `action`, or with an `amount` or `currency` that is not text.

The log is append-only, so such a line stays for ever. The export does not stop on it. It writes an event with `severity_id` 4 High and `unmapped.stet.unmappable` (the reason), and goes on. **Alert on `unmapped.stet.unmappable` in any class.**

- An `act` receipt whose `decision` and `outcome` can be mapped stays an API Activity event (6003) with its `action_id`, `disposition_id` and `unmapped.stet.decision` from the table above, so a denied call that ran is still seen as one. Where the receipt has no action, `api.operation` is the tool name, or `unknown`. Where it has no agent, `actor.application.uid` and `src_endpoint.uid` are `unknown`. An `amount` or `currency` that is not text is exported as text (its JSON form, at most 256 characters), on this event only.
- Every other such receipt is a Base Event with `status_id` 0. For an `act` receipt, `unmapped.stet.mandate_decision`, `outcome` and `action` then hold what the receipt says, as text (at most 256 characters).
- `metadata.uid` is the receipt id, or `sha256:<receipt_sha256>` when the id cannot serve.
- Without a usable `ts`, `time` is the time of the latest receipt before it (0 when there is none), `metadata.original_time` is left out, and `--since` never leaves the event out.

The command output counts these receipts (`unmappable`). Look at each one: whoever holds the receipt key wrote it.

### `unmapped.stet`

| Field | Meaning |
|---|---|
| `receipt_id`, `kind`, `agent`, `tool` | From the receipt |
| `seq` | The receipt's `seq`, when it has one |
| `prev` | The receipt's `prev`: sha256 of the line before it, `null` for the first line |
| `receipt_sha256` | sha256 of this receipt line, exactly as in the log |
| `signer_key_sha256`, `signer` | Fingerprint of the key whose signature verified, and which one: `receipt_key` or `gateway_key` |
| `mandate`, `mandate_ref_sha256`, `mandate_sha256` | The last part of the receipt's mandate reference (a file name, or the last part of a URL), the sha256 of the whole reference, and the receipt's hash of the mandate file. `mandate` and `mandate_sha256` are `null` when the receipt has none |
| `build_sha256`, `build_error` | The agent build, when the receipt has it |
| `verification` | See [Verification](#verification) |
| `ts_backwards` | `true` when the receipt's `ts` is before the `ts` of an earlier line (a `ts` in the future does not count as an earlier line) |
| `ts_future` | `true` when the receipt's `ts` is more than 5 minutes after the time of the run |
| `unmappable` | Why the receipt could not be mapped in full |
| `decision`, `reason_code`, `reason_rule`, `mandate_decision`, `outcome` | `act` only, see above |
| `action`, `amount`, `currency`, `args_sha256`, `result_sha256`, `started_at`, `checked_by`, `args_checked`, `args_rules_sha256` | `act` only, from the receipt. `checked_by` is `gateway` or `agent` |
| `approved_by`, `approval_verified`, `approval_signer`, `approval_key_sha256`, `approval_sha256` | `act` with an approver or an approval. The approval itself is not copied |
| `approval_problems` | `approval_malformed` only: the reasons, as a list of texts. Each reason is a fixed text, or holds only amounts, currency codes and times that passed a form check: no field name, action or id from the approval is copied |
| `on_behalf_of`, `on_behalf_signed` | `act` for another agent: its id, and if the receipt holds its signed request. The request is not copied |
| `drill` | `act` with a `drill` member (a kill-switch drill of `stet agent drill`): `mode`, `result`, times, reason codes and probes from the receipt; `by` follows the rule for a person's id ([Privacy](#privacy)). A passed drill has `severity_id` 1 Informational instead of the row above, only when all of this holds: `tool` is `stet agent drill`, `outcome` is `blocked`, the receipt has no `amount` and no `currency`, `result` is `pass`, and probes and reasons fit a pass. For `local_stop`: `probes.stopped` is `stopped`, and either `reasons` is empty, `probes.after` equals `probes.before` and `restored` is true, or the agent was stopped already (`reasons` is `stop_already_active`, alone or with `stop_left_by_drill`). For `revocation`: `probes.status` is what `revocation.expect` says, and `reasons` is empty for `good` and only `revoked` for `revoked`. Every other receipt with a `drill` member keeps the severity of the row above |
| `query_hmac` | `read` by `search`: the keyed hash of the search text |
| `query_withheld` | `true` when the receipt has a `query` that is not a keyed hash |
| `facts` | Not `act`: `file`, `sha256`, `valid`, `reason`, `expires`, `checked_by` of each fact |
| `deal_sha256` | `deal` only |

### Privacy

- A receipt holds hashes of arguments and results, not the data. The export adds no data.
- Search text never leaves in clear. `query` is exported only as the keyed hash (`hmac-sha256:…`, see [Search text](#search-text)). With `receipts.query: plain`, and for `get` (a file) and `fetch` (a URL), the event has `query_withheld: true` and no text. The file of each fact is still in `facts`.
- The mandate reference can be a local path or a URL with a token. Only its last part (the mandate file name) and hashes are exported, never the path. `mandate_ref_sha256` is a plain sha256 without a key or salt: someone who can guess the path or URL can confirm the guess.
- Ids: an id that starts with `agent:` is exported as written. Every other id (`person:<email>`, a bare name or e-mail, any other spelling) is treated as a person: the actor of `stet sign`, `approved_by`, the approval's signer, `checked_by` of a fact, `on_behalf_of`. What happens to it follows `publish.people` in `.stet/config.yml` of `--root`, and the command output says which (`people`):
  - `pseudonym (this folder's key)`: a `person:` id becomes the keyed pseudonym `person:anon-…` of the folder in `--root`, the same as in that folder's `stet.json`. An id without `person:` becomes `person:redacted`. The key is the one of `--root`: an auditor who runs the export inside their own Stet folder gets pseudonyms of their own key, not of the folder that wrote the receipts.
  - `redacted`: every such id is `person:redacted`. This is the case where `--root` has no key for pseudonyms.
  - `show` (`publish.people: show`): the ids as written.
- The export never writes into `.stet` besides its own output file: it makes no key, no `public.pem` and no `hmac.key`. Where the pseudonym key is not there already, ids are redacted.
- Agent ids, tool and action names, fact file names and the mandate file name are exported as written. Check that they hold no personal data (a mandate file named after a person, for example).

### Ship the file

Stet writes the file; your forwarder sends it.

- The file is written under a temporary name in the same directory and then renamed, so a reader sees the old file or the whole new one. It has mode 0600: run the forwarder as the same user, or change the mode.
- `--out` is refused when it is a symbolic link, the `--file` input, or a place inside `.stet/receipts`, `.stet/keys`, `.stet/agent` or `.stet/cache`. Inside any `.stet` folder, `--out` can only be the format's own default file, directly in `.stet`: `ocsf-events.jsonl`, or for audit records `audit-records.jsonl` with `audit-records.manifest.json`. Every other place in `.stet` is refused, for a new file and for an existing one, because Stet reads many names there (`config.yml`, `people.yml`, `STOP`, `approvals/`, `deals/`, `checkpoints/`). The same holds for `--format audit-record`. For a scheduled run, write outside `.stet`.
- When a run fails because the log does not verify, has no receipts or lost the `--after` place, and an earlier file is at `--out`, that file is renamed to `<out>.stale`, so a forwarder does not take an old export for a fresh one. The error text says so, and says when an older `.stale` file was replaced. When the rename is not possible (for example `<out>.stale` is a directory), the earlier file is removed, and the error text says that. A file at `--out` is renamed or removed only when its first line is a Stet OCSF event (`metadata.product.name` is `Stet`). Any other file, also an empty one, is left as it is, and the error text says that it is not from this run. A wrong argument leaves the earlier file alone.
- Write a new file for each run (see [Scheduled runs](#scheduled-runs---after-not---since)). One event is one line: line breaks and the characters U+0080 to U+009F, U+2028 and U+2029 inside a value are written as `\u` escapes.

We did not test the three setups below. They are the vendors' documented ways to read a JSON lines file.

Splunk Universal Forwarder, `inputs.conf`:

```ini
[monitor:///var/lib/stet/siem/*.jsonl]
sourcetype = _json
index = stet
```

Microsoft Sentinel with the Azure Monitor Agent: add a data collection rule with a "Custom JSON Logs" data source, the file pattern `/var/lib/stet/siem/*.jsonl` and a custom table (for example `Stet_CL`) in your Log Analytics workspace.

Elastic with Filebeat, `filebeat.yml`:

```yaml
filebeat.inputs:
  - type: filestream
    id: stet-ocsf
    paths: ["/var/lib/stet/siem/*.jsonl"]
    parsers: [{ ndjson: { target: "ocsf" } }]
```

### Limits

- We sent one event for each of the 21 rows of the table above, one for each class, the unmappable cases, and the events of the test vectors (`read`, `act`, `deal`) to the OCSF 1.10.0 validator at schema.ocsf.io: no errors. Base Events get one warning: the validator finds `type_name` "Base Event: Other" suspicious, and it is the caption the schema gives for `type_uid` 99. `attest` and `sign` have no test vector; they were checked with made-up receipts. A SIEM that reads an older OCSF version may ignore the `ai_operation` attributes. We tested no SIEM.
- Whoever holds the receipt key can write any receipt, also one with a wrong time or a false outcome. The export shows what the log says.
- With `--file`, a copy that lost its last lines exports without an error (`head_checked: false`). Compare `log_count` and `log_head_sha256` with the run before, or use `--after`: it fails when the log lost the place.
- A call that went around the agent's hooks or the gateway has no receipt, so it has no event.
- A stop (`stet act stop`) is not a receipt and gives no event.
- The export reads one receipt log. It does not check a certificate, a mandate, limits, approvals or a witness log.
- 100,000 receipts take about 4 seconds and 500 MB of memory on a laptop (verify alone: 3 seconds, 300 MB). The log is read into memory; the events are written as they are made.
