# Delegation chains

**Status: draft.** This document describes a format and a library that no Stet command uses yet. Nothing here changes what `stet act check`, `stet gateway` or `stet agent verify` do. Do not rely on it.

A delegation lets an agent hand a part of its mandate to a sub-agent for a short time. The sub-agent has its own key and no certificate. Each hand-over is one signed object, a **link**. A **chain** is the root agent's certificate plus 1 to 3 links. A link can only narrow what the layer above it may do, never widen it.

This is the opposite direction of "on behalf of another agent" ([RECEIPTS.md](RECEIPTS.md)): there, a certified agent runs one call for a peer and no authority moves. Both stay.

## What is built, and what is not

Built (PR 1 of 4, `src/delegation.ts`, no caller):

- the link format `stet-delegation` v1: shape check, canonical form, signature, hash
- the chain file format `stet-delegation-chain` v1: shape check only
- `verifiedRoot`: the one way to a root for a chain. It runs the certificate check itself on the documents it is given (trust roots, issuer document, revocation list, log) and takes no result from its caller
- `rootMandate`: the root mandate for `decideChain`, parsed from the mandate bytes and bound to their sha256
- the chain rules: root binding, order, signatures, keys, operator, delegate id, audience, window, clock, depth
- the subset rule `grantSubset`: is a grant a subset of the grant above it
- the run-time intersection `decideChain`: the root mandate and every link must allow a call

**Not built yet.** Until these exist, a chain protects nothing:

| PR | What is missing |
|---|---|
| 2 | The opt-in field `delegation` in the mandate and in the certificate's mandate summary. `stet delegation create`. `stet agent verify <chain>`, which also verifies the root certificate and its revocation status. The JSON schema. |
| 3 | Enforcement: the signed call request of the sub-agent (proof that it holds its key), the nonce store, `stet act check` and `stet gateway` support, daily sums per link, the receipt fields, the receipt kind for create and revoke, revocation of a single link, `--signed-calls-only`. |
| 4 | The audit side: receipt checks after the fact, `--act`, the audit report, the audit record export. |

So today there is no proof of possession, no revocation of a link and no receipt. The root certificate is checked by `verifiedRoot` itself, on documents its caller reads (this module reads no file and no network), and `verifyChain` accepts only a root that `verifiedRoot` made.

## The link

```json
{
  "type": "stet-delegation",
  "v": 1,
  "id": "9f0c2a6e5b1d4c3f8a7e6d5c4b3a2f1e",
  "root": { "serial": "sac_2026_000123", "cert_sha256": "<sha256 of the canonical root certificate>", "mandate_sha256": "<the certificate's mandate.sha256>" },
  "depth": 1,
  "delegator": { "agent": "agent:acme.com/buyer", "key_sha256": "<fingerprint of the key that signs this link>" },
  "delegate": { "agent": "agent:acme.com/buyer.s1", "key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n" },
  "audience": { "executor_key_sha256": "<fingerprint of the root agent's enforcement key>" },
  "issued_at": "2026-12-23T10:00:00Z",
  "not_before": "2026-12-23T10:00:00Z",
  "not_after": "2026-12-23T11:00:00Z",
  "max_depth": 0,
  "grant": {
    "actions": ["refund"],
    "limits": [{ "action": "refund", "currency": "USD", "max_per_action": "20.00", "max_per_day": "40.00" }],
    "human_approval_over": "10.00 USD",
    "arg_rules": { "refund": { "order": { "max_length": 40 } } }
  },
  "sig": "<base64, 64 bytes>"
}
```

| Field | Rule |
|---|---|
| `type`, `v` | `"stet-delegation"`, `1`. |
| `id` | 32 lowercase hex characters, random. |
| `root` | The root certificate: its `serial`, the sha256 of its canonical JSON with `sig` (`cert_sha256`), and its `mandate.sha256`. A renewed certificate has another hash, so every link ends at renewal. |
| `depth` | The position in the chain: 1, 2 or 3. |
| `parent_sha256` | Only when `depth` is over 1: the link hash of the link above. Absent on link 1. |
| `delegator` | Who hands on: the agent id, and the fingerprint (sha256 of the SPKI DER bytes) of the key that signs. |
| `delegate` | Who receives: an agent id and a public key. The id is the delegator's id, a dot and one label: `agent:acme.com/buyer` hands to `agent:acme.com/buyer.s1`, and that to `agent:acme.com/buyer.s1.x`. The label is 1 to 32 characters of `a-z`, `0-9`, `_` and `-`, starts with a letter or a digit, and holds no dot. The whole name after the slash is at most 64 characters, as for every agent id. See "The delegate id". The key is an Ed25519 or P-256 SPKI PEM in the normal form (64 characters per line, one final newline), not of small order. One encoding only: 44 bytes of DER for Ed25519, 91 bytes with the uncompressed point for P-256. |
| `audience` | The fingerprint of the one enforcement key where the link counts. |
| `issued_at`, `not_before`, `not_after` | UTC with `Z`, whole seconds or milliseconds (`2026-12-23T10:00:00Z`, `2026-12-23T10:00:00.000Z`). No other form. |
| `max_depth` | How many more links the delegate may hang below this one. 0 to 2, and `depth + max_depth` at most 3. |
| `grant` | What is handed on. Only `actions`, `limits`, `human_approval_over`, `arg_rules`, in the form of a mandate ([RECEIPTS.md](RECEIPTS.md)). |
| `sig` | The signature, base64, 64 bytes. |

Numbers (`v`, `depth`, `max_depth`, `max_length`) are whole numbers; write them as plain digits. Hashes and signatures are over the canonical form, so `1.0` in a file hashes like `1`, but another implementation may read it differently: do not write it. `-0` is refused. Two links of one chain may not have the same `id`.

Unknown fields are refused at every level. The member name `__proto__` is refused anywhere. A file with a key twice in one object is refused (`parseLink`, `parseChain`).

### What a grant may not hold

A link cannot set `approvers`, `approval_binds`, `amount_actions`, `tool_map`, `on_behalf`, `on_behalf_actions`, `on_behalf_requires_signature`, `counterparties`, `expires`, `agent` or `signed_by`. These stay with the root mandate. A grant with one of them is malformed. So a sub-mandate can neither drop nor loosen `approval_binds` and `amount_actions` (since 0.24): the root's mandate is asked for every call of the chain, and it denies a call of an `amount_actions` action without an amount.

A grant is read strictly, like a mandate file since 0.24:

- `actions`: 1 to 1000 distinct names, 1 to 128 characters, no whitespace. Names are compared as exact strings: `Refund`, `refund` and a name with another Unicode form are three actions.
- `limits`: one entry per action, the action must be in `actions`, the currency is three capital letters, an amount has at most 8 decimals, and an entry sets `max_per_action` or `max_per_day`.
- `human_approval_over`: `"<amount> <currency>"` with exactly one space.
- `arg_rules`: the rules of a mandate; the action must be in `actions`.

### Signature and hash

- The signed bytes are the canonical JSON ([RECEIPTS.md](RECEIPTS.md), "Canonical JSON") of the link without `sig`.
- The **delegator's agent key** signs: for link 1 the `agent.receipt_key` of the root certificate, for link n the `delegate.key` of link n-1. Ed25519, or ECDSA P-256 with SHA-256 as raw `r||s` with low S, as for receipts. The algorithm comes from the key.
- The **link hash** is the sha256 of the canonical JSON of the whole link, `sig` included. `parent_sha256` uses it.

The gateway key does not sign links. A link signed by it is refused.

## The chain file

```json
{ "v": 1, "type": "stet-delegation-chain", "root_certificate": { }, "disclosures": [ ], "links": [ { } ] }
```

The root certificate is in `root_certificate`, never in `certificate`. Reason: Stet before this feature reads any object with a `certificate` member as a certificate wrapper. It would verify the parent, say `valid`, and ignore the links. A chain file with a `certificate` member is refused.

Limits: 3 links, 64 KiB of canonical JSON per link, 256 KiB per file. `verifyChain` counts the links and measures them (256 KiB as JSON) before it copies or reads them.

## The delegate id

**Owner must confirm this rule.** A sub-agent has no certificate, so the delegator picks its name. Without a rule the delegator could pick the id of another certified agent of the same operator (`buyer` hands to `buyer.s1`, and `buyer.s1` names its delegate `agent:acme.com/treasury`). So at every link:

`delegate.agent` = `delegator.agent` + `.` + label

A delegator can name delegates only below its own name. `signLink` refuses any other id, and `verifyChain` gives `delegation_delegate_id`.

The rule costs name length. The name after the slash is at most 64 characters, and every link adds a dot and at least one character. So a root agent whose name has 63 or 64 characters cannot delegate, and a chain of 3 links needs a root name of at most 58 characters.

This rule does not make a delegate id unique. A certified agent id may hold dots itself, so an operator can also hold a certificate for `agent:acme.com/buyer.s1`. And two links from one delegator can use one label.

**Requirement for PR 3.** An approval, and a signed "on behalf of" request, for a delegated call must be bound to the hash of the leaf link (or to the root serial plus that link hash). It must never be bound to the agent id alone. Else an approval made for the certified agent `agent:acme.com/buyer.s1` counts for a delegate with the same name. The same holds for every later place that looks up a right by agent id: a delegate is known by its link hash and its key, and its id is a label for people.

## Limits

| Limit | Value |
|---|---|
| Links in a chain | at most 3 |
| Window of a link (`not_after` minus `not_before`) | at most 24 hours, and at most the root policy's `max_ttl` |
| Depth a root allows | `max_depth` 1 to 3 in the root policy; **default 1** (a delegate cannot delegate again) |
| Clock difference | a link may be used 60 seconds before `not_before`; there is no grace after `not_after` |

### The root policy (the opt-in)

A root agent may delegate only when its mandate says so:

```json
"delegation": { "max_depth": 1, "max_ttl": "1h", "actions": ["search", "refund"] }
```

- `max_depth`: 1 to 3. Left out: 1.
- `max_ttl`: `30s` to `24h`.
- `actions`: optional. Only these root actions may be delegated. Left out: all root actions, except those marked `signed_only`.

Without a policy every chain is refused (`delegation_not_allowed`). **The mandate field is not built yet (PR 2).** In this PR the policy is an input of the check (`ChainRoot.policy`, `parseDelegationPolicy`).

## What a verifier must check

First the root certificate. The verifier reads the documents and calls `verifiedRoot(cert, { roots, issuer, revoked, log, now }, policy)`. All five members are required. `verifiedRoot` runs the certificate check (`verifyCert`) itself on these documents. It takes no check result from its caller: a result object, real or hand-written, is refused. It is the only way to a root for `verifyChain`.

It decides from facts it has established, never from the absence of a warning. It refuses (`delegation_root_invalid`) unless all of these hold:

- **status checked:** the revocation list is signed by a trusted key and matches the head of the log
- **status fresh:** the list was signed before `now`, and `now` is not after its `next_update`. A list without `next_update` must be signed at most 300 seconds before `now`
- **log checked:** the log verifies line by line, and it holds the issue or renew entry of exactly this certificate (its hash). Supersession (a renewed certificate), revocation in the log and "not in the log" come only from the log, so a check without the log gives no root
- the certificate check on these documents says `valid: true` and `status: "certified"`, with no reason
- the certificate's level is `verified` or `audited`. A `self_declared` certificate never carries a chain: no issuer checked it
- the certificate has no hidden fields, because the summary shown may miss a limit (`delegation_parent_hidden`)

**Revocation and supersession are known as of `now`, the time of that check.** The root holds it as `checked_at`. `verifyChain` refuses a root whose check is older than 300 seconds (the status max age of `stet act check`), or later than its own `now` by more than 60 seconds. A caller may lower the 300 seconds with `maxRootAgeS`, never raise them. A verifier that holds old documents gets a root as of their time only; fetch the registry again for each check. The root is a frozen copy; a plain object, or a copy of a root, is refused by `verifyChain`.

There is no test door in the code: `src/delegation.ts` reads no environment variable. The tests build roots by hand through `src/delegation-internal.ts` (the marks), which only `src/delegation.ts` and the test helper import; a test checks that. The npm package ships the bundle of `src/cli.ts` only.

Then `verifyChain(root, links, { now, executorKeySha256, maxRootAgeS })` checks, in this order. Every step fails closed.

| # | Check | Code |
|---|---|---|
| 0 | 1 to 3 links (counted before anything is copied); all links together at most 256 KiB; each link at most 64 KiB; shape of every link | `delegation_bad_format`, `delegation_too_long` |
| 1 | The root was made by `verifiedRoot`. Its view can be used: ids, days, a mandate summary, and the receipt key and the gateway key each in the one normal SPKI form (as for `delegate.key`; Bun and Node read a compressed P-256 point differently) | `delegation_root_invalid` |
| 1b | The root's certificate check (`checked_at`) is at most 300 seconds old (or `maxRootAgeS`, when lower) and not later than `now` plus 60 seconds | `delegation_root_invalid` |
| 1a | The root's mandate summary has only fields this check knows (`actions`, `limits`, `counterparties`, `human_approval_over`, `approvers`, `arg_rules`, `on_behalf`, `on_behalf_actions`, `on_behalf_requires_signature`, `approval_binds`, `amount_actions`). Another field may be a restriction that no link could be compared with | `delegation_undecidable` (path `parent`) |
| 2 | The root has a delegation policy, and it can be read | `delegation_not_allowed` |
| 3 | Per link: `root.serial`, `root.cert_sha256` and `root.mandate_sha256` are the root certificate's | `delegation_root_mismatch` |
| 4 | Per link: `depth` is the position; `parent_sha256` is the hash of the link above (absent on link 1); `delegator` is the root agent with its receipt key (link 1) or the delegate of the link above | `delegation_broken_chain` |
| 5 | Per link: the signature holds for the key that the root certificate (link 1) or the link above names | `delegation_bad_signature` |
| 6 | Per link: the delegate key is not the root's receipt key, not its gateway key and not a key higher in the chain (compared as keys, by their public numbers, not as PEM or DER bytes: one P-256 key has more than one encoding in some libraries); the delegate id is not the root agent's id and not an id higher in the chain | `delegation_key_reuse` |
| 7 | Per link: the delegate id is in the root operator's domain (the same domain, not a subdomain) | `delegation_cross_operator` |
| 7a | Per link: the delegate id is the delegator's id, a dot and one label ("The delegate id") | `delegation_delegate_id` |
| 8 | Per link: `audience` is the fingerprint of the root's `agent.gateway_key` when the certificate names one, else of `agent.receipt_key`. At an enforcement point it is also that point's own key | `delegation_audience` |
| 9 | Per link: `not_before` is before `not_after`; the window is at most 24 hours and at most `max_ttl`; `not_before` is not before `issued_at`; the window is inside the window of the link above; it is inside the root certificate's `not_before` to `expires` days | `delegation_window` |
| 10 | Per link: now is at least `not_before` minus 60 seconds, and at most `not_after` | `delegation_not_yet_valid`, `delegation_expired` |
| 11 | Per link: `max_depth` is at most the value of the layer above minus 1 (the layer above link 1 is the policy's `max_depth`) | `delegation_depth` |
| 12 | Link 1: no action that the root marks `signed_only`, and no root action outside the policy's `actions` | `delegation_not_allowed` |
| 13 | Per link: the grant is a subset of the grant above (for link 1: of the root mandate summary) | `delegation_widened`, `delegation_undecidable` |

The check stops at the first link that fails step 3, 4 or 5: nothing below an unbound or unsigned link is looked at. For steps 6 to 13 it reports every problem. A result is `valid` only with no problem. It then carries the hash of each link, `narrowed` per link, the grant of every link in chain order as `grants`, the leaf grant as `effective`, `checked_at` (the time of this chain check), `valid_from` (the highest `not_before` of the links), `valid_until` (the lowest `not_after` of the links), `root_fresh_until` (`checked_at` plus the maximum root age) and `mandate_sha256` (the mandate of the root certificate). The grants are from the copy that was checked, and the result is frozen: a later change of the caller's link objects does not reach it.

Not checked by any code yet: revocation of a single link, and that the sub-agent holds its key (PR 3).

## The subset rule

`grantSubset(child, parent)` answers `ok`, `widened` or `undecidable`. `ok` means: for every call and every equal sum spent today, the decision on the child is at least as strict as the decision on the parent (`allow` < `ask` < `deny`). `widened` and `undecidable` are both refused. Anything the table does not name is `undecidable`.

The rule is **subset, not strict subset**: a link may hand on exactly what its parent has. Depth is always strictly less. The result says `narrowed: false` when the two grants allow the same, so a reader who wants strict narrowing can filter.

| Part | The child is a subset when | Refused |
|---|---|---|
| `actions` | every child action is in the parent's list (exact string) | an action the parent lacks |
| `limits`, entry | the parent has a limit for an action the child takes: the child has one too | no child limit (no limit means no ceiling) |
| `limits[].currency` | the parent has a limit for the action in this currency (since 0.28 there can be several; a currency that only the parent has is one that the child denies) | a currency the parent does not have |
| `limits[].max_per_action`, `max_per_day` | the parent has it: the child has it, and it is not higher (exact decimal compare) | missing or higher |
| `limits[].approval_over` (0.28) | the parent has it: the child has it, and it is not higher. The parent has none, but a `human_approval_over` in another currency (then every amount in this currency asks): the child has none | missing, higher, or new in a currency where the parent always asks |
| `limits[].approval_sum_by` (0.28) | every name of the parent is in the child's list | a name that is left out |
| `limits[].once_by` (0.28) | the parent has it: the child has it with the same names | missing, or other names |
| `history[].first_time_by` (0.32) | the parent has it: the child has it for the action, with every name of the parent. A payee list for all its names only where the parent has the same lists | missing, a name that is left out, or a payee list that the parent does not have (a payee on it asks nobody) |
| `history[].approval_days` (0.32) | the parent has it: the child has it for the action, with the same number of days or fewer | missing, or more days |
| `history[].max_calls` (0.32) | the parent has it: the child has a rule for the same `per_minutes`, not higher, and `on_over: "ask"` only when the parent has it | missing for these minutes, higher, or `ask` where the parent denies |
| `human_approval_over` | the parent has it: the child has it, same currency, not higher | missing, higher, another currency |
| `arg_rules`, action | the parent has rules for the action: the child has rules | no child rules |
| `arg_rules`, argument names | the child's rules name exactly the parent's arguments: no new one, and none left out, also not an `optional` one | a new argument; an argument left out. Reason for the optional case: an enforcement point may let an argument without a rule pass (`tool_map` `allowed_args`, amount arguments), and then a child without the rule does not check a value the parent checks |
| `optional` | child `optional` only when the parent is | child optional, parent required |
| `on_fail` | child `ask` only when the parent is `ask` | child `ask` under parent `deny` |
| `any` | parent `any`: the child may be anything. Child `any`: only under parent `any` | child `any` under a real rule |
| `one_of` in the child | every literal that the child's own rule lets pass also passes the parent's whole rule, tested with the parent's own check | a literal that fails |
| `one_of` in the parent only | never | the child has no `one_of` |
| `max_length` | the parent has it: the child has it, not higher | missing or higher |
| `email_domain` | the parent has it: the child has it and every entry is covered. `d` is covered by `d`, or by `*.x` when `d` ends with `.x`. `*.d` is covered only by `*.x` with `d` equal to `x` or ending with `.x` | `d` under `*.d` (a wildcard is subdomains only); `*.d` under `d`; an entry that is not covered |
| `url_host` | the parent has it: the child has it and every entry is covered: the port is equal, and the host is covered like a domain. An IP address must be an equal entry | another port; another IP; a host that is not covered |
| `certified_agent` (0.30) | the parent has it: the child has it with the same or a higher level (`audited` is higher than `verified`) | missing, or a lower level |
| `payee_list` (0.32) | the parent has it: the child names the same list. Lists are compared by name; a child may add a list where the parent has none | missing, or another list |
| two kinds that do not match | not decided | `undecidable` (for example a `url_host` child under an `email_domain` parent) |
| a rule kind the code does not know | not decided | `undecidable` |

`decideChain` reads no registry. For a `certified_agent` rule in the root or in a link, the caller looks the agents up (`checkPeers`, src/peercheck.ts) and passes the result as `peers`. Without it no agent passes: the call is denied, or a person is asked when the rule has `"on_fail": "ask"`. In the same way the caller reads the lists of a `payee_list` rule (`payeesFor`, src/payeelist.ts) and passes them as `payees`. Without them the call is denied. For `history` rules the caller passes `known` and `calls` of `todaySpend` (src/act.ts) in `spent.history`, for the root and for each link: each layer has its own rules. Without them the call is denied.

Both sides are read by the same parsers and normalisers that enforce a mandate (`parseArgRules`, `limitsProblems`, `compareDecimal`). The parent of link 1 is the root's mandate summary; a summary that this check cannot read (two limits for one action and currency, a bad amount, an unknown field) is `undecidable`.

The time window and `expires` are not part of the grant: the window rules above cover them.

## Run-time intersection

The subset rule is a static check. It is the second line. The first line is the decision at the time of the call:

`decideChain(mandate, chain, call, now, spent)` takes the valid result of `verifyChain` (`chain`) and reads its `grants`. Loose grants, a copy of a result, or an invalid result are a deny. `mandate` comes from `rootMandate(bytes)`: the mandate file's bytes, parsed by the strict parser of `stet act check`. `decideChain` takes it only when the sha256 of those bytes is the result's `mandate_sha256`; another mandate, or a mandate object made another way, is a deny. The decision uses a private second parse of those bytes, not the object the caller holds: a change of that object after `rootMandate` changes nothing. `now` is the time of the call and is required. After `valid_until` or `root_fresh_until` the result is refused with `delegation_expired`: check the chain again. A `now` more than 60 seconds before the chain check (`checked_at` of the result) or before the highest `not_before` of the links (`valid_from`) is refused with `delegation_not_yet_valid`, so an early time cannot pass the mandate's `expires` or move the day of the daily sums. The day for the daily sums is the UTC day of `now`. It asks `decide()` (the mandate check of [RECEIPTS.md](RECEIPTS.md)) for the root mandate and for every link's grant, each with its own daily sum. The strictest answer wins. So a call runs only when the root mandate and every link allow it, also when a link is wider than it should be. An action that the root marks `signed_only` is denied for every delegate. Any failure inside the check is a deny.

The sums are the caller's job (PR 3): the root's sum counts every call of the folder, each link's sum counts the calls made under that link and under every link below it (its whole subtree). A sum that is not a plain decimal is a deny. Three delegates with 100 per day under a root with 100 per day can spend 100 together, not 300.

What the intersection does not do:

- **No "on behalf of" rights for a delegate.** A grant cannot hold `on_behalf`, so a delegated call cannot use the root's `on_behalf` rights. PR 3 must refuse a delegated call that names a principal.
- **A link's daily sum is per link hash.** A delegator that signs the same grant again makes a new link with a new hash, and its sum starts at 0. So a link's `max_per_day` does not bind a delegator that re-issues. Only the limit of the layer above binds it, and in the end only the root's own `max_per_day` (the root's sum counts every call of the folder).
- **`decideChain` does not compare the sums of two layers.** It does not check that a link's sum is at most the sum of the layer above. PR 3 must keep sums over the whole subtree of every link, so that the calls under a re-issued or a lower link also count for every link above it.

## Reason codes

`delegation_bad_format`, `delegation_too_long`, `delegation_root_invalid`, `delegation_parent_hidden`, `delegation_not_allowed`, `delegation_root_mismatch`, `delegation_broken_chain`, `delegation_bad_signature`, `delegation_key_reuse`, `delegation_cross_operator`, `delegation_delegate_id`, `delegation_audience`, `delegation_window`, `delegation_not_yet_valid`, `delegation_expired`, `delegation_depth`, `delegation_widened`, `delegation_undecidable`. `decideChain` also gives `delegation_expired` for a result that is too old and `delegation_not_yet_valid` for a time of the call before the result is good.

Reserved for later PRs: `delegation_revoked`, `delegation_status_unknown`, `delegation_unsigned`, `delegation_replayed`, `delegation_denied` (already used by `decideChain`), `delegation_unknown`, `delegation_invalid`.

## Test vectors

[`test/vectors/delegation/`](test/vectors/delegation/), made by `bun scripts/make-delegation-vectors.ts` with a test root (never the real one). `manifest.json` lists every chain file with the time of the check, whether it is valid, the one reason code a negative file must give, and the stage where it fails (`parse`: reading the file; `root`: `verifiedRoot` on the certificate in the file with the documents of the folder; `verify`: the chain check). Check each file with `now` as the time of the certificate check too. `cert.json` is the root certificate (it verifies against `root.pub.pem`, `issuer.json`, `log.jsonl`, `revoked-list.json`), `policy.json` the root policy, `gateway.pub.pem` the enforcement key. The revocation list of the folder is signed on 2026-12-23, the day of the checks: with an older list the root is refused as stale. `test/delegation-node.test.ts` runs the key-form checks and every vector under Node as well as under Bun (it is skipped with a message when `node` is not installed). The vectors will be made again when PR 2 moves the policy into the mandate.

## Limits of this design

- Without enforcement at one point, narrowing binds only honest sub-agents. Version 1 will accept a chain only at the root agent's own enforcement point (the audience), and `--signed-calls-only` (PR 3) will make every call prove its key. Sub-agents on another gateway or log are refused in version 1.
- A third party that is not the enforcement point will not see the revocation of a single link. For it, only `not_after` and the root certificate's status count. Keep windows short.
- The root certificate's summary does not carry the mandate's `expires` or its `tool_map`. A verifier that has only the certificate checks a chain against the summary; the enforcement point checks every call against the full root mandate.
- A stolen receipt key of the root agent can sign links inside the root mandate until the certificate is revoked.
- `issued_at` is the delegator's word. The only rule is that `not_before` is not before it; a link can be back-dated. The evidence of when a link existed will be its create receipt (PR 3).
- A link may be used 60 seconds before `not_before`, also when that is 60 seconds before the root certificate's first day. The caller's certificate check has no such allowance and decides.
- A delegate id is a name below its delegator's id. The chain does not prove that no certificate uses the same id (a certified id may hold dots). So nothing may be bound to a delegate's id alone: see "The delegate id", requirement for PR 3.
- A link's `max_per_day` binds only that link hash. A delegator can sign the grant again; then only the layer above, and in the end the root's `max_per_day`, bounds the spend ("Run-time intersection").
