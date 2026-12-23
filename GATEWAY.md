# stet gateway (since 0.13)

Stet Standard. (c) Vantar Group LLC. You may implement this format. 'Stet' and 'Stet Certified' are trademarks of Vantar Group LLC.

A hook (`stet act check` in a `before_tool` callback) runs inside the agent. A compromised or badly built agent can skip it. `stet gateway` runs the same check outside the agent: it is an MCP server that sits in front of the real MCP server. The agent only gets the gateway, so every tool call goes through the check.

```
agent (Claude Desktop, Claude Code, any MCP client)
   │  MCP (stdio, or Streamable HTTP on 127.0.0.1)
stet gateway ── kill switch ── tool -> action ── mandate check ── signed approval ── receipt (gateway key)
   │  MCP (child process, or Streamable HTTP)
the real MCP server
```

## Run it

```bash
stet gateway keygen --out ~/.stet-gateway            # gateway.pem stays where the agent cannot read it
stet agent init ... --gateway-key ~/.stet-gateway/gateway.pub.pem   # then get the certificate issued (or self-declare)
stet gateway --root /srv/stet-gateway \
  --upstream-cmd "npx -y @acme/shop-mcp" \           # or --upstream-url https://mcp.acme.example/mcp
  --mandate mandate.json --cert certificate.json --key ~/.stet-gateway/gateway.pem
```

| Option | Meaning |
|---|---|
| `--upstream-cmd "<cmd args>"` | Start the real server as a child process (stdio). Split like a shell (quotes, backslash), no variables or globs. The child gets the gateway's environment |
| `--upstream-url <url>` | The real server over Streamable HTTP |
| `--mandate <file>` | A local `stet-mandate` v1. Its sha256 must equal the certificate's `mandate.sha256`, and the file must not change while the gateway runs |
| `--cert <file \| serial \| agent id>` | The agent's certificate, checked before every call as in `stet act check --cert` |
| `--key <gateway.pem>` | The gateway key. The certificate must name it as `agent.gateway_key`. Without `--key` the folder key signs, and the certificate must name it as `receipt_key` (then verify cannot tell gateway receipts from the agent's own) |
| `--approvals-dir <dir>` | Where signed approvals arrive. Default `<root>/.stet/approvals/inbox` |
| `--listen stdio \| http://127.0.0.1:PORT` | How the agent connects. HTTP binds to loopback only and refuses other `Host` and `Origin` headers |
| `--observe` | Record what enforcing would do, but let calls run. The kill switch still stops calls |
| `--hide-unmapped` | Remove tools whose action is not in the mandate from `tools/list` |
| `--agent <id>`, `--registry`, `--offline`, `--status-max-age` | As for `stet act check`. `--status-max-age` over 300 logs a warning at start, and is capped at 2678400 (31 days) (since 0.24) |
| `--cancel-grace <s>` | After the client cancels a call, wait this long for the upstream's answer (default 30). The call keeps its lock meanwhile |
| `--max-sessions <n>`, `--session-idle <s>` | HTTP: at most this many sessions (default 8), each with its own upstream; a session without messages for this long ends with its upstream (default 1800) |
| `--root <dir>` | The gateway's folder: receipts, approval reservations, the STOP file, the status cache |
| `--peer-certs <a.json,b.json>` | (0.15) Certificates of agents that the gateway's agent may act for ([On behalf of another agent](#on-behalf-of-another-agent-since-015)). Other requesters are looked up in the registry by agent id |

Run the gateway in its own folder, as a user the agent cannot act as. Then the agent cannot remove the STOP file, edit the receipts or read the gateway key.

## What it does

Every message goes through unchanged, both ways, except:

- `tools/call` from the client (below);
- a request or notification whose method reads as `tools/call` after NFKC, removing spaces and invisible characters, slash lookalikes and lowercase, but is not exactly `tools/call`, or a `tools/call` notification, or one with an id that is not a string or an integer: refused or dropped, never forwarded;
- any request with the id of a `tools/call` that still runs: refused. A checked call goes upstream under its own id (`stet-gw-<uuid>`); the answer goes back under the client's id, and an answer for a call that already ended is dropped;
- `notifications/cancelled` for a checked call: forwarded with the upstream id. The call stays open (and holds its lock) until the upstream answers or `--cancel-grace` ends; its receipt then says `unknown`, which counts toward the daily limit;
- with `--hide-unmapped`, the `tools/list` result;
- while the gateway is stopped (STOP file or `STET_STOP`), or while its last certificate check was not good (since 0.24): every request and notification from the client except `initialize`, `notifications/initialized`, `ping`, `tools/list` and `notifications/cancelled`. A request gets the JSON-RPC error `-32000` with a message that starts with `Blocked by stet gateway (stopped): `, `Blocked by stet gateway (cert_invalid): ` or `Blocked by stet gateway (mandate_changed): `; a notification is dropped. This covers `resources/*`, `prompts/*`, `completion/complete`, `logging/setLevel`, any method the gateway does not know. A batch array from the client is never forwarded, stopped or not (MCP has no batches since 2025-06-18). A response from the client passes only when it answers a request the server sent and that is still open (the gateway keeps the ids of the last 1000), once; any other response is dropped. Each one is a line in the gateway's log (stderr), not a receipt: receipts are for tool calls. Everything from the server to the client still passes.
  - The certificate check is read at start, on every `tools/call`, and in the background at most every 5 seconds while other messages arrive. It is not read per message: messages that arrive before the status is read can still pass. A certificate for another agent, a `--mandate` that is not the certificate's, and a mandate file that changed since the start block the same way.
  - A registry that does not answer: the cached status decides while it is inside `--status-max-age`. After that, one failed read (`status_unchecked`) does not block the other methods at once: the gateway reads once more, and blocks when that read fails too. The `tools/call` that saw the failed read is denied either way. A revocation, a rollback or an expired certificate blocks without a second read. Measured on one machine with a local registry and one message per second: the first blocked message came about 4 seconds after the registry went down, and the first passing message about 5 seconds after it was back. Plan with: up to `--status-max-age` plus 5 seconds to block, up to 5 seconds to recover (a `tools/call` recovers at once).
  - The deny text the agent sees does not say how to clear a cache. That hint is a line in the gateway's log (`for the operator: ...`).
- The certificate status for this rule is the one of the last `tools/call`, of the start, or of a background check: each blocked or forwarded message that is not on the list above starts one, at most every 5 seconds (it uses the status cache, `--status-max-age`). So a revocation is seen without a tool call, one message late, and a registry that is back lifts the block the same way.

For each `tools/call`:

1. Kill switch: `.stet/agent/STOP` or `.stet/agent/STOP.clearing` in the gateway's folder (`stet act stop --root <dir>` writes the first), `STET_STOP`, then the certificate status, as in [RECEIPTS.md](RECEIPTS.md#kill-switch-since-013). The stop is read again just before the call is forwarded (since 0.24), so a stop that arrives while the status is fetched stops that call (receipt `blocked`; an approval or a signed request reserved for it stays used). The certificate must be for the gateway's agent, name the gateway key, and have the mandate the gateway loaded.
2. Tool name -> action (below).
3. Decision with the same code as `stet act check` (RECEIPTS.md, steps 1 to 7), including the mandate's `arg_rules` (since 0.15) on the call's `arguments`. The daily sum counts the `ok` and `unknown` receipts in the gateway's folder. Then the money-name rule (see [Mapping](#mapping)): under a mandate with `human_approval_over` or limits, a call to a tool that is not in `tool_map` with a money-looking argument name, at any depth, is `bad_arguments`.
3b. On behalf of another agent (0.15): when the call names a requester in `params._meta`, the on-behalf check of `stet act check --for` runs ([below](#on-behalf-of-another-agent-since-015)). It can only turn the decision into `deny`.
4. `ask`: the gateway looks in the approvals folder for a `stet-approval` (any `*.json` of at most 64 KiB, newest first, at most 10000 files; more are logged and ignored, so remove used ones) for this agent, action, amount, currency and argument hash, checks it as `stet act check --approval` does, and reserves its nonce (`.stet/approvals/<nonce>`, exclusive create). Without one, the client gets a tool error with the exact approval request and the `stet act approve` command for a person.
5. `deny`: a tool error. Nothing is sent upstream.
6. `allow`, or `ask` with an approval: forward. The upstream answer goes to the client unchanged.

Every call gets an `act` receipt in the gateway's folder: `outcome` `ok`, `error` (the upstream's own JSON-RPC error or `isError: true`), `unknown` (the call was sent, but no upstream answer came: the cancel grace ended, the 23 h timeout, the upstream closed or crashed, or the transport failed) or `blocked`, `decision`, `args_sha256`, `result_sha256`, `started_at`, the approval when there is one, `mandate` and `mandate_sha256`, `args_checked` and `args_rules_sha256` when the action has argument rules (since 0.15), and `checked_by: "gateway"`. It is signed with the gateway key.

The tool error is a normal tool result with `isError: true`. Its text starts with `Blocked by stet gateway (<reason>): <why>`, and the next line is JSON: `{"stet_gateway": {decision, reason, why, ...}}`.

| Reason | Decision | When |
|---|---|---|
| `stopped` | deny | STOP file, `STOP.clearing` file or `STET_STOP`, or (since 0.24) a STOP path that cannot be checked ([RECEIPTS.md](RECEIPTS.md#kill-switch-since-013)). Since 0.24 the detail has `code`: `stopped` or `stop_unreadable` |
| `cert_invalid` | deny | The certificate status is not good, or it is for another agent (`cert.reasons` lists why) |
| `mandate_changed` | deny | `--mandate` is not the certificate's mandate, or the file changed after the start |
| `bad_arguments` | deny | `arguments` is not an object; a mapped amount or currency argument is missing or not valid; an argument outside `allowed_args` with `strict_args`; a money-looking argument name on a tool that is not in `tool_map` (or arguments too deep or too large to check) |
| `mapped_action` | deny | A tool that is not in `tool_map` has the name of an action that `tool_map` maps to |
| `mandate_deny` | deny | The mandate check said deny, also for a failed argument rule (`why` names the argument and the reason, since 0.15) |
| `internal_error` | deny | (0.24) The check itself failed with an exception before the call was sent. Nothing ran, and the `blocked` receipt is written (with the requester and the revocation list when they were known). Also in observe mode. This covers the work before the checks too: arguments nested so deep that they cannot be hashed give this block, and the receipt's `args_sha256` is then the fixed marker `sha256("stet-gateway:arguments-not-hashable")`, not a hash of the arguments. Before 0.24 the client got a JSON-RPC error `-32603` and no receipt was written |
| `approval_required` | ask | No valid approval (also for a failed argument rule with `on_fail: "ask"`, since 0.15). `approval_request` and `command` say what a person must sign; `approvals_rejected` lists the files that did not count and why |
| `on_behalf_denied` | deny | (0.15) The call names a requester, but the mandate has no `on_behalf`, its mode for the action is `deny`, or the requester id is not valid or is the gateway's own agent |
| `requester_cert_invalid` | deny | (0.15) The requester's certificate is not good (revoked, expired, unknown, self-declared, hides fields, status unknown) |
| `requester_unsigned` | deny | (0.15) A signed request is needed and missing, does not verify, or was used before |
| `requester_not_allowed` | deny | (0.15) Mode `both`: the requester's mandate does not allow the call |

## On behalf of another agent (since 0.15)

In a swarm, the client may run a call for another agent. It names that agent in the `tools/call` params:

```json
{ "method": "tools/call", "params": { "name": "delete_customer", "arguments": { "id": "c-1" },
  "_meta": { "stet/on_behalf_of": "agent:peer.com/asker", "stet/on_behalf_request": { "type": "stet-on-behalf-request", "...": "..." } } } }
```

- `stet/on_behalf_of` is the requester's agent id. `stet/on_behalf_request` is optional: the requester's signed request (`stet act request`), with the action after `tool_map` and `args_sha256` of `arguments`.
- The gateway runs the check of `stet act check --for` against the mandate's `on_behalf` fields ([RECEIPTS.md](RECEIPTS.md#on-behalf-of-another-agent-since-015)). The requester's certificate comes from `--peer-certs`, else from the registry by agent id, with the gateway's `--registry`, `--offline` and `--status-max-age`. A signed request's nonce is reserved (`.stet/on-behalf/<nonce>`) only when the call is forwarded.
- A malformed `stet/on_behalf_of`, the gateway's own agent id, or a request without `stet/on_behalf_of` is `on_behalf_denied`. A mandate without `on_behalf` denies every call that names a requester.
- The receipt gets `on_behalf_of` and, when given, `on_behalf_request`, also for a blocked call. An `approval_required` error names `on_behalf_of` in its `approval_request`, and its `stet act approve` command has `--for`: the approval is valid only for a call made for that agent. `_meta` goes upstream unchanged.
- A signed request must name the gateway key as `executor_key_sha256` (`stet act request --executor-key <gateway.pub.pem or the certificate>`), and its `args_sha256` is the canonical JSON hash (`stet act request --canonical`). With an amount, it must name the mapped amount and currency.
- A plain call (no `_meta`) to an action marked `signed_only` in `on_behalf_actions` is `approval_required`: it runs only with a person's approval (the mandate must list `approvers`).
- Replicas: `--nonce-dir <dir>` (or `STET_NONCE_DIR`) gives several gateways of one agent one store for request nonces, so a signed request runs once in all of them. If no approval can be reserved, the reserved request is given back.
- With `arg_rules`, the gateway checks them on `arguments` before the on-behalf check. In mode `both` the requester's `arg_rules` apply to the same arguments.
- Without `stet/on_behalf_request`, the requester is the client's claim. A client that leaves `_meta` out makes a normal call, checked only against the gateway agent's mandate, unless the action is `signed_only`. Set `on_behalf_requires_signature` so that a named requester must have signed the call.

## Mapping

The mandate may have `tool_map` (optional, `stet-mandate` v1 since 0.13):

```json
"tool_map": { "issue_refund": { "action": "refund", "amount_arg": "amount", "currency_arg": "currency" } }
```

- A tool in `tool_map` has the action named there. Without `tool_map`, or for a tool not in it, the action is the tool name.
- The amount and currency come only from the arguments named by `amount_arg` and `currency_arg` (both or neither), never from other arguments or other tools. The amount is a string like `"150.00"` or a JSON number that prints as one (`150.5`, not `1e21`). The currency is an ISO 4217 code. Anything else is `bad_arguments`. Amounts compare as exact strings in approvals: `150` is not `150.00`.
- A tool without `amount_arg` has no amount. An action with a limit then gives `deny`, so map every tool that moves money. One action may not be mapped both with and without `amount_arg` (the mandate is refused), and an action mapped with `amount_arg` needs an amount, also in `stet act check`.
- `"strict_args": true, "allowed_args": ["order"]` (both or neither): any argument besides those and `amount_arg`/`currency_arg` is `bad_arguments`. Use it when a tool has more than one field that changes what it does with money.
- `strict_args` is the real control for a tool that moves money. The money-name rule is only a safety net for tools that the mandate does not list: under a mandate with `human_approval_over` or limits, a tool that is not in `tool_map` is `bad_arguments` when an argument name, at any depth (objects and arrays, at most 8 levels and 10000 values; more is also `bad_arguments`), looks like money. The name is normalized (NFKC, marks and invisible characters removed, Cyrillic and Greek lookalike letters folded to Latin), split into parts on `_`, `-`, digits and camelCase, and lowercased. A part `amount`, `amt`, `currency`, `price`, `cost`, `fee` or `cents` (or its plural) matches anywhere; `total` only as the last part (`order_total`, not `total_pages`). `value` and `sum` do not match. A tool in `tool_map` is the mandate author's decision and is not checked by name: give it `amount_arg`, or `strict_args`.
- A tool not in `tool_map` whose name is an action that `tool_map` maps to is denied (`mapped_action`), so an unmapped twin cannot skip the amount.
- `"arg_names": { "recipients": "to_list" }` (since 0.15): the mandate's `arg_rules` for this action name the argument `recipients`; for this tool, the rule reads the tool's `to_list` argument instead A call that passes both `recipients` and `to_list` is `bad_arguments`: the tool could read either. Without `arg_names` a rule reads the argument of the same name. `allowed_args` may not list a rule name that `arg_names` maps elsewhere (list the target), and a target may not be another mapped rule name: the mandate is refused. See [RECEIPTS.md](RECEIPTS.md#argument-rules-since-015).
- For an action with `arg_rules`, every top-level argument needs a rule (after `arg_names`), or must be the mapped amount or currency argument. `allowed_args` never exempts an argument from the rules: a free argument is `{ "any": true }` in `arg_rules`. Anything else (a `bcc`, a nested `options`) is `mandate_deny`, with or without `strict_args`. The gateway refuses to start when `allowed_args` of such an action lists an argument without a rule.
- `args_sha256` is the sha256 of the canonical JSON ([RECEIPTS.md](RECEIPTS.md#signature)) of `arguments` (`{}` when there are none). An approval binds this hash.

## Certificate and verify

`agent.gateway_key` (optional, since 0.13) is the gateway's Ed25519 or (since 0.13) P-256 public key (SPKI PEM, `stet gateway keygen --alg p256`), set with `stet agent init --gateway-key`. The issuer copies it from the request, as `receipt_key`. It must not be the receipt key. Changing it at renewal is a material change.

`stet agent verify --receipts` accepts a receipt signed by the receipt key, or an `act` receipt with `checked_by: "gateway"` signed by the gateway key. The gateway key on any other receipt is `bad_signature`. The result counts `receipts.checked_by: {gateway, agent}` (act receipts by signer). When the certificate names a gateway key, each `act` receipt that ran or may have run (`ok`, `error` or `unknown`) and is not signed by it is `not_via_gateway`: a warning at `self_declared` and `verified`, a receipt problem (so `bad_receipts`) at `audited`. `checked_by: "gateway"` on a receipt signed by the receipt key is only a claim: warning `gateway_unproven`. Gateway receipts with no build fields are left out of the build check: the gateway does not know the agent's build.

## Limits

- The mandate, the approval and the certificate status are checked for `tools/call` only. Resources, prompts, completions and requests from the server to the client (sampling, elicitation) pass through without that check. Since 0.24 the local stop (STOP file, `STET_STOP`) and a certificate status that is not good (revoked, expired, stale or unknown status) block them too ([What it does](#what-it-does)). The certificate status is not read for each of these messages: the gateway uses the last one it has, so the first such message after a revocation can still pass. A server that changes state in `resources/read` or `prompts/get` is outside the mandate either way.
- While stopped, the client's answer to a request the server sent before (a sampling result, an elicitation answer) still goes upstream, once, and server notifications and server requests still reach the client. A tool call that was already forwarded when the stop came is not ended: its answer comes back and gets its receipt.
- It protects only the tools the agent reaches through it. An agent with other ways out (a shell, the network, the real server's credentials) can go around it. Give the agent the gateway, not the real server.
- Run one gateway process per folder: the lock that orders calls is in memory. Several sessions of one `--listen http` gateway share it.
- Calls with an amount run one at a time (so the daily sum and the order of approved calls hold); calls without one run in parallel. A slow tool with an amount holds up the others.
- Argument rules (since 0.15) check the values in `arguments`. They do not check what the tool does with them, or data the tool reads from elsewhere (a saved distribution list, a template with a fixed address).
- The gateway trusts the upstream answer for `outcome` and `result_sha256`. It does not check what the tool did. An upstream that answers with an error after it moved money gives `error`, which does not count toward the daily limit: only an upstream you trust to report its own failures belongs behind a daily limit. When no answer comes, the receipt says `unknown` and counts.
- Over HTTP, notifications and server requests that belong to one call reach the client only on the session's GET stream. A new session starts only with an `initialize` POST.
- A cancelled call whose upstream ignores the cancel and finishes after `--cancel-grace` still counts (its receipt says `unknown`), but the late answer is dropped.
- `stet receipts verify --file f --key k` takes `--gateway-key <gateway.pub.pem>` for gateway receipts. `stet receipts prove`, `verify-proof` and `export --format scitt` check receipt signatures with the folder key only, so `export` refuses a log with gateway receipts (it would sign them with the folder key).
- The gateway's own folder must be safe: someone who can write to it can delete the STOP file or replace an approval reservation, as with `stet act check`.
