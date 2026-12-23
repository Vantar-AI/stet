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
| `deal_sha256` | for `deal` | the deal it offers, accepts or cancels ([DEALS.md](DEALS.md)) |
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

Unknown fields are not allowed in v1. New fields need a new version. Exceptions, all optional: `deal_sha256` (0.10), the `build_*` fields (0.12), the `act` fields below (0.12), `approval`, `started_at` and `checked_by` (0.13), `on_behalf_of` and `on_behalf_request` (0.15, only written for a call made for another agent), and `seq` (0.17, only with `receipts: { seq: true }`). Verifiers before those versions still check the signature and the chain of such lines, because both cover the whole object.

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
| `checked_by` | no | (0.13) `"gateway"`: the check ran in `stet gateway`, outside the agent, and the receipt is signed with the certificate's `agent.gateway_key` ([GATEWAY.md](GATEWAY.md)). Any other value is `bad_act`. |
| `args_checked` | no | (0.15) The names of the mandate's argument rules for this action that passed, sorted. Only when the mandate has `arg_rules` for the action. See [Argument rules](#argument-rules-since-015). |
| `args_rules_sha256` | with `args_checked` | (0.15) sha256 of the canonical JSON of `arg_rules[<action>]` as written in the mandate. |
| `on_behalf_of` | no | (0.15) The agent the call was made for, `agent:<domain>/<name>`, not the agent itself. Without `on_behalf_request` it is the caller's claim. See [On behalf of another agent](#on-behalf-of-another-agent-since-015). |
| `on_behalf_request` | no | (0.15) The requester's signed request for this call, the full `stet-on-behalf-request` object. Only with `on_behalf_of`. |
| `status` | no | (0.21) The revocation list the decision used and when this folder fetched it. `stet gateway` writes it. See [Status at decision time](#status-at-decision-time-since-021). |

`facts` is `[]`. `tool` is the framework's tool name.

`stet act check` makes the decision from the local mandate (`stet-mandate` v1):

1. The mandate has expired (`expires` before today): `deny`.
2. The action is not in `actions`: `deny`.
3. A limit for the action exists and the currency differs, or the amount is over `max_per_action`: `deny`. A mandate has one limit per action (since 0.24 a second one is refused at load; before, the first one counted).
4. Today's `act` receipts for the action with outcome `ok` or `unknown`, plus this amount, are over `max_per_day`: `deny`. `unknown` (since 0.13) counts because the call may have run. `error` and `blocked` do not count, as before 0.13.
5. (0.15) The mandate has `arg_rules` for the action: the call's arguments are checked ([Argument rules](#argument-rules-since-015)). No arguments, or a failed rule with `on_fail: "deny"`: `deny`. A failed rule with `on_fail: "ask"`: `ask`.
6. `human_approval_over` (`"<amount> <currency>"`): an amount over it, in another currency, or without a currency gives `ask`. A value that does not parse is refused when the mandate is loaded (since 0.24; before, every call got `deny`).
7. Else `allow`.

An action that moves money under a limit needs `--amount` and `--currency`; without them the check gives `deny`. Since 0.13 the same holds for an action that the mandate's `tool_map` maps with `amount_arg` ([GATEWAY.md](GATEWAY.md#mapping)): without an amount it would skip `human_approval_over`.

`stet agent verify --receipts` checks every `act` receipt against the certificate's mandate summary. A `blocked` receipt only needs a valid shape: the call did not run, so it is evidence that the check worked. For calls that ran or may have run (`ok`, `error` or `unknown`):

| Problem | When |
|---|---|
| `bad_act` | No `action`, an unknown `outcome` or `decision`, or an amount that is not a decimal with a currency |
| `action_outside_mandate` | The action is not in `actions` |
| `unapproved` | `decision: deny`; `ask` without `approved_by`; `allow` for an amount over `human_approval_over` or in another currency. When the mandate lists `approvers` (0.13): `ask` without a valid `approval` |
| `approval_bad` | (0.13) The `approval` does not verify: see [Signed approvals](#signed-approvals-since-013) |
| `approval_reused` | (0.13) An earlier receipt carries an approval with the same `nonce` |
| `ts_backwards` | (0.13) The receipt's `ts` is earlier than the `ts` of a receipt before it in the chain |
| `bad_act` (0.13) | also: `started_at` is not an ISO time in UTC, is after `ts`, or is more than 24 hours before `ts` (a call may run at most 24 hours; `stet act record` refuses such a `--started-at`). For a receipt with an `approval`: `started_at` is before the `ts` of the previous receipt in the chain ("approved call started before the previous receipt"), so an approval cannot be used after its expiry by back-dating the start. `stet act record` still writes that receipt, does not count the approval, and exits 1 (`written: true`). Record approved calls in start order, or run approved calls one at a time. Receipts without an approval have no order rule: parallel calls may overlap. |
| `mandate_hidden` | (0.13) The certificate hides fields that were not disclosed: the receipts cannot be checked against the full mandate ([AGENT-CERT.md](AGENT-CERT.md#hidden-fields-since-011)) |
| `over_limit` | Under a limit: no amount, another currency, over `max_per_action`, or the day's `ok` and `unknown` amounts over `max_per_day` (`error` does not count) |
| `args_unchecked` | (0.15) The certificate's mandate has `arg_rules` for the action, and the receipt has no `args_checked`; or a rule name is missing from `args_checked` and the decision is `allow` or the rule is `on_fail: "deny"` |
| `args_rules_mismatch` | (0.15) `args_rules_sha256` is not the hash of the certificate's `arg_rules` for the action, or the receipt names rules for an action that has none |
| `on_behalf_denied` | (0.15) The call ran for another agent (`on_behalf_of`), but the mandate summary has no `on_behalf`, or its mode for the action is `deny` |
| `requester_not_allowed` | (0.15) Mode `both`: the requester's certificate (`stet agent verify --for-cert`) was not given or not usable, or its mandate summary does not allow the action and amount |
| `requester_unsigned` | (0.15) `on_behalf_requires_signature` and no `on_behalf_request`; or the request does not verify with the receipt key of the requester's certificate (or that certificate was not given); or an earlier receipt carries a request with the same `nonce` |
| `requester_status_unknown` | (0.15) The receipt carries a signed request, and no valid revocation list was available to check the requester's certificate |

Each one is a receipt problem, so the result is `bad_receipts`. A "day" is a UTC day (`ts` date).

Limits:
- `stet act record` writes what the caller says. It does not run the check again. Verify finds a wrong `decision` only through the rules above.
- The daily limit in `stet act check` is not atomic: two calls checked at the same moment both see the old sum. Verify still finds the overrun afterwards.
- In observe mode the hook lets every call run and records the real decision, so verify shows each call that enforcing would have stopped.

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
- An unknown rule or option, an empty list, or an entry that is not a valid domain or host makes the mandate invalid: `stet act check`, `stet gateway` and `stet agent init` refuse it. There is no `pattern` rule: JavaScript regular expressions cannot be bounded in time.
- What `email_domain` refuses (so a mail system cannot read a different recipient than the check): display names (`"Jane" <x@evil.example>`), quoted local parts (`"x@evil.example"@acme.com`), comments, spaces and line breaks, `%` and `!` (old relay forms), IP literals, and lists in one string. `a@acme.com, b@acme.com` is denied, never split: pass several addresses as a JSON array. A lookalike domain (`аcme.com` with a Cyrillic а) becomes another punycode name and fails. A non-ASCII domain counts only when its punycode form decodes back to the same text (NFC): `münchen.de` passes, fullwidth letters (`ａｃｍｅ.com`), ideographic dots (`acme。com`) and ignored or joiner characters are refused, not mapped. A mandate entry with an IDNA deviation character (ß, ς, ZWJ, ZWNJ) is refused: write it in punycode (`xn--fa-hia.de`) or name the target domain. A value with one of them is refused too (`bob@straße.de`): transitional IDNA tools send it to another domain (`strasse.de`).

`stet act check --args-file <file|->` passes the call's arguments (a JSON object). An action with rules and no arguments, or arguments that are not a JSON object, gives `deny`. `stet act record --args-file` checks the rules again on the recorded arguments (with `--mandate` or `STET_MANDATE`) and writes `args_checked` and `args_rules_sha256`. With only `--args-sha256` nothing can be checked, and the receipt has no `args_checked`.

The receipt still stores no argument values. So `stet agent verify --receipts` cannot check the values again: it checks what the signer recorded. The certificate's mandate summary carries `arg_rules` as written, so verify knows the rules and their hash: `args_unchecked` and `args_rules_mismatch` above. An `ask` may have a failed `on_fail: "ask"` rule: the person approved those values. A failed `on_fail: "deny"` rule is `args_unchecked` for any decision.

Limits:
- The rules check the argument values that the hook or the gateway sees. They do not check what the tool does with them: a tool that reads the recipient from somewhere else, or sends to more people than its arguments name, is not covered.
- Arguments are checked at the top level of the argument object. A tool that reads nested values is covered only because an unruled top-level argument (such as `options`) is denied; with `{ "any": true }` on it, its content is free.
- Minimum verifier: 0.15. Verifiers before 0.15 ignore `arg_rules` in the summary and the two receipt fields, so they do not report `args_unchecked`. A 0.15 verifier refuses a certificate whose summary has a rule it does not know (`bad_format`).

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
| `approver` | yes | `person:<email>` |
| `approved_at`, `expires_at` | yes | ISO times in UTC. At most 24 h apart. Default `--ttl` is 15 minutes |
| `nonce` | yes | 32 hex characters, random. An approval is good for one call |
| `key_sha256` | yes | sha256 of the approver's public key (SPKI DER) |
| `sig` | yes | Ed25519 by the approver's key over the canonical JSON of all other fields (same rules as [Signature](#signature)) |

Unknown fields are not allowed.

Who may approve: the mandate field `approvers: [{ "id": "person:jane@acme.com", "key": "<Ed25519 SPKI PEM>" }]` (`stet-mandate` v1, since 0.13). `stet agent init` copies it into the certificate's mandate summary, so the issuer signs it. Without `approvers`, `stet act record` takes the keys from `.stet/people.yml`.

`stet act record --approval` and `stet act check --approval` accept an approval only when:

1. Its fields are valid (see the table) and `expires_at` is after `approved_at`, at most 24 h later.
2. `agent`, `action`, `amount`, `currency` match the call, and `args_sha256` matches when the approval has it.
3. The call is not later than `expires_at`, and not more than 60 s before `approved_at` (clock skew).
4. `approver` is listed, a listed key for that person has the fingerprint `key_sha256`, and `sig` verifies with that key.
5. No receipt in the folder has an approval with the same `nonce`.

`stet act check --approval` exits 0 for an `ask` with a valid approval (the decision stays `ask`), else 4. A valid approval is then reserved for this call: `stet act check` creates `.stet/approvals/<nonce>` (exclusive create). A second check with the same approval, for example for a parallel call, gets exit 4.

`stet act record` checks the approval at `--started-at` (the check time; default now), so a call that runs past `expires_at` keeps its approval. A call that ran always gets its receipt. When the approval does not count (it does not match, has expired, was used before, `--decision` is not `ask`, the approvers cannot be loaded, or the file cannot be read), the receipt is written without `approved_by`, the approval stays in it as evidence when it has a valid form, and the command exits 1 with `written: true`. Verify then reports the call as `unapproved` (and `approval_bad` or `approval_reused`).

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
5. Mode `both` (or `signed_only`): the requester's mandate summary does not allow the action, amount and currency (steps 2 to 5 of the decision). The requester's daily sum is the `ok` and `unknown` amounts of today's receipts in this folder with `on_behalf_of` equal to the requester. What the requester spent itself, or through other helpers, is in other logs and is not seen. An `ask` for the requester also denies: the requester's approvers cannot sign for this agent, so the requester gets the approval and makes the call itself.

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

`stet agent verify --receipts` uses the certificate's mandate summary and the requesters' certificates given with `--for-cert a.json,b.json` (Stet issued, signature and issuer trusted). For each receipt that ran with `on_behalf_of` it reports `on_behalf_denied`, `requester_not_allowed` and `requester_unsigned` (table above). A receipt with `on_behalf_of` and no request gets the warning `on_behalf_claimed`. The request is checked at `started_at` (else `ts`), against the key that signed the receipt (`executor_key_sha256`), with the requester's daily sum over the receipts before it. A requester certificate revoked for `key_compromise` (or for a reason that cannot be read) makes every request at or after `revoked_at` `requester_unsigned`; another revocation reason is a warning. A request after the certificate's `expires` is `requester_unsigned`. A receipt with a signed request gets `requester_status_unknown` when no valid revocation list is available: none was given, it was not fetched, or it does not verify (`bad_revocation_list` counts as not available). Offline, pass the registry's files: `stet agent verify cert.json --receipts r.jsonl --for-cert peer.json --offline --issuer issuer.json --revoked revoked.json --log log.jsonl`.

Minimum verifier: 0.15. Verifiers before 0.15 check the signature and chain of these receipts but not the on-behalf rules, and they do not know the `on_behalf` fields of a mandate summary.

Limits:
- The help-peer gap is narrowed, not closed. Without a signed request, `on_behalf_of` is the caller's claim, and a helper that leaves the requester out is limited only by its own mandate. `deny`, `own_mandate`, `both` and `on_behalf_requires_signature` bind honest agents. Only `signed_only` binds an action for a helper that hides the requester: then the action needs a signed request or a person.
- Nothing can prove that a call without `on_behalf_of` was not made for someone. Behind `stet gateway`, the agent still cannot skip its own mandate check.
- The requester's daily sum counts only calls made for it in this folder. Its own calls, and calls through other helpers, are in other logs.
- A signed request runs once per nonce store. The executor key stops a second folder or gateway with another key. Replicas of one agent share the certificate's receipt key, so each replica with its own folder can run the same request once. Use one folder, or a shared nonce store: `--nonce-dir <dir>` or `STET_NONCE_DIR` on every replica and gateway (exclusive-create files work on a shared filesystem).
- Verify needs the requesters' certificates and the registry's revocation list and log to check signatures fully.

## Kill switch (since 0.13)

`stet act check` denies (exit 3, `kill_switch: true` in the JSON) before the mandate decision when:

1. `.stet/agent/STOP` exists (`stet act stop [--reason ..]`; `stet act resume` removes it), or `STET_STOP` is set to anything but `0`.
2. `--cert <file | serial | agent id>` (or `STET_CERT`) is given, and the certificate is not good: revoked, expired, not yet valid, bad signature, untrusted issuer, not in the log, superseded, another receipt key than this folder's key, or, with `--receipts <file>`, `build_changed`. Earlier mandate problems in those receipts are a warning, not a deny.
3. A certificate looked up by serial or agent id is not the one asked for (another serial or agent id), or is self-declared. A lookup always needs a Stet certificate, from the registry and from the cache.
4. The status is unknown: the registry cannot be read and there is no fresh cached status, or the check itself fails (`status_unchecked`).
5. The revocation list is stale (`status_stale`): later than its `next_update` plus 5 minutes, or, for a list without `next_update`, older than `--status-max-age`. See [AGENT-CERT.md](AGENT-CERT.md#revocation) for the window.
6. Possible rollback (`status_rollback`): the registry serves an issuer document without a key or key revocation the cache has seen, an older list or a shorter log that no longer verifies with the served issuer document, or a log that is not an extension of the cached log.

These denies apply with `--observe` too.

Status: the issuer document, the signed revocation list and the issuance log from the registry (`--registry`, `STET_REGISTRY`, the certificate's `status_uri`, else the Stet registry). The check is the one `stet agent verify` does. Online, a missing list or log is a deny, and a `revoke` line in the log counts even when the list does not show it.

Cache: `.stet/cache/status.json` keeps the three files as fetched (also the issuer document), plus certificates looked up by serial or agent id. Within `--status-max-age` seconds (default 300) the cache is used without reading the registry. Signatures are checked again every time the cache is read, so an edited list or log gives a deny, and `next_update` bounds how long a cached list counts. When the registry later serves an older signed list or a shorter log than the cache holds, the newer ones stay when they still verify with the served issuer document; else the check denies (`status_rollback`). `--offline` uses the cache only: no cache, or a cache older than `--status-max-age`, is a deny.

A self-declared certificate has no registry: the check covers its signature, its dates and the receipt key.

Limits:
- A revocation takes up to `--status-max-age` seconds to stop the agent.
- Someone who can replay an old registry snapshot keeps a revoked agent running until the old list's `next_update` plus 5 minutes, at most (24 hours by default), also with no cache.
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

- `source`: `registry` (read for this call) or `cache` (`.stet/cache/status.json`, within `--status-max-age`).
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

1. Parse it as JSON. Failure: `bad_json`.
2. Check `sig` against the canonical JSON of all other fields. Failure: `bad_signature`.
3. Check that `prev` equals the sha256 of the previous raw line (`null` for the first). Failure: `broken_chain`.

```bash
stet receipts verify --file receipts.jsonl --key public.pem
```

The test vectors give a known public key, a valid log, a log with one changed field (`bad_signature`), and a log with the first line removed (`broken_chain`). Since 0.13, `test/vectors/receipts/approval/` adds an `act` receipt with a signed approval, its receipt key, the approver's public key and the mandate that lists it (`bun scripts/make-approval-vectors.ts`).  Since 0.15, `test/vectors/receipts/args/` has a mandate with `arg_rules` and two gateway `act` receipts, one with `args_checked` (`bun scripts/make-args-vectors.ts`).

A signature has exactly one encoding: 86 base64 characters plus `==`, and it must decode and encode back to the same text. Other forms fail.

**Deleted tail lines.** A hash chain cannot show that the last lines were removed. Since 0.7, `stet` keeps the head of the chain (`count` and the sha256 of the last line) outside the folder, in `$STET_STATE_DIR/heads/<folder id>.json` (default `~/.local/state/stet`). `stet receipts verify` then reports `truncated` when the chain is shorter than the head or its line at that position differs. An auditor gets the same protection by keeping a copy of a recent head, or the hash of a recent line.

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

1. `stet receipts checkpoint` signs `{v, type: "stet-receipt-checkpoint", size, root, last, ts}` with the folder key. `root` is the Merkle tree hash of the first `size` lines as in RFC 9162 section 2.1 (leaf = SHA-256(0x00 || raw line), node = SHA-256(0x01 || left || right)). `last` is the sha256 of line `size`.
2. `stet receipts prove <receipt-id>` writes `{v, type: "stet-receipt-proof", receipt, index, path, checkpoint}`. It reuses the newest checkpoint that still matches the log, or signs a new one.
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

`stet receipts verify --witness <file|url> --witness-pub <pem> --key <receipt public.pem>` (with or without `--file`) needs both keys pinned. A key read from the folder or from the witness log proves nothing. It checks the log's signatures and chain with `--key`, the witness log (chain and signatures with the witness key, and each checkpoint signature), and every checkpoint for this receipt key against the log. A verifier who saw the witness log before can pin it: `--witness-head <sha256 of a line>` (that line must still be there) or `--witness-min-entries N`. A URL witness's signed head counts as a pin when it is not older than `--witness-head-max-age` seconds (default 3600; older or more than 5 minutes in the future is `witness_stale_head`). The output has `witness_pinned`: `false` when nothing bounded the witness log (no head, minimum, signed head or saved entry), with the warning `witness_unpinned`.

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
- `unmapped.stet.reason_code` is always `null` today. An `act` receipt holds the decision, not why: the reason code of `stet gateway` (for example `mandate_deny`) goes to the caller in the tool error and is not in the signed receipt. A reason code in the SIEM needs a new receipt field first.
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
| `decision`, `reason_code`, `mandate_decision`, `outcome` | `act` only, see above |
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
