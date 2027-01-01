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
| `--upstream-cmd "<cmd args>"` | Start the real server as a child process (stdio). Split like a shell (quotes, backslash), no variables or globs. The child gets the gateway's environment. Its stderr goes to the gateway's stderr, since 0.24 line by line with `upstream\|` in front; a line longer than 6000 letters is cut, and lines that nobody reads in time are left out and counted |
| `--upstream-url <url>` | The real server over Streamable HTTP |
| `--mandate <file>` | A local `stet-mandate` v1. Its sha256 must equal the certificate's `mandate.sha256`, and the file must not change while the gateway runs |
| `--cert <file \| serial \| agent id>` | The agent's certificate, checked before every call as in `stet act check --cert` |
| `--key <gateway.pem>` | The gateway key. The certificate must name it as `agent.gateway_key`. Without `--key` the folder key signs, and the certificate must name it as `receipt_key` (then verify cannot tell gateway receipts from the agent's own) |
| `--approvals-dir <dir>` | Where signed approvals arrive. Default `<root>/.stet/approvals/inbox` |
| `--listen stdio \| http://127.0.0.1:PORT` | How the agent connects. HTTP binds to loopback only and refuses other `Host` and `Origin` headers |
| `--listen-token <file>` | (0.24, HTTP only) Every request must send `Authorization: Bearer <token>`, else 401. The file holds one random token of 32 or more characters (`openssl rand -hex 32`), readable only for the gateway's user and the agent's. It is read at start. Loopback does not say who calls: without a token any program on the machine can open a session and act as this agent, and the gateway warns at start. A gateway in front of this one (`--upstream-url`) cannot send the token yet |
| `--observe` | Record what enforcing would do, but let calls run. The kill switch still stops calls |
| `--hide-unmapped` | Remove tools whose action is not in the mandate from `tools/list` |
| `--agent <id>`, `--registry`, `--offline`, `--status-max-age` | As for `stet act check`. `--status-max-age` over 300 logs a warning at start, and is capped at 2678400 (31 days) (since 0.24) |
| `--accept domain-confirmed` | Since 0.29: accept a self-declared `--cert` only while the file on its domain names its key (or `STET_ACCEPT=domain-confirmed`). Stronger than the next flag, and it replaces it. The website and the registry must answer: else every call is denied ([RECEIPTS.md](RECEIPTS.md#kill-switch)) |
| `--allow-self-declared` | Since 0.24: accept a self-declared `--cert` (or `STET_ALLOW_SELF_DECLARED=1`). Without it every call is denied with such a certificate, because nobody can revoke it ([RECEIPTS.md](RECEIPTS.md#kill-switch-since-013)) |
| `--cancel-grace <s>` | After the client cancels a call, or its HTTP connection closes before the answer (since 0.24), wait this long for the upstream's answer (default 30). The call keeps its lock meanwhile |
| `--max-sessions <n>`, `--session-idle <s>` | HTTP: at most this many sessions (default 8), each with its own upstream; a session without messages for this long ends with its upstream (default 1800). Since 0.24 a place is free again when the upstream process has ended, which takes up to 4 s for a server that does not end by itself; until then a new session gets 503 |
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

1. Kill switch: `.stet/agent/STOP` or `.stet/agent/STOP.clearing` in the gateway's folder (`stet act stop --root <dir>` writes the first), or since 0.24 `.stet.STOP` or `.stet/agent.STOP` (a stop next to a symlink), `STET_STOP`, then the certificate status, as in [RECEIPTS.md](RECEIPTS.md#kill-switch-since-013). The stop is read again just before the call is forwarded (since 0.24), so a stop that arrives while the status is fetched stops that call (receipt `blocked`; an approval or a signed request reserved for it stays used). The certificate must be for the gateway's agent, name the gateway key, and have the mandate the gateway loaded.
2. Tool name -> action (below).
3. Decision with the same code as `stet act check` (RECEIPTS.md, steps 1 to 7), including the mandate's `arg_rules` (since 0.15) on the call's `arguments`. The daily sum counts the `ok` and `unknown` receipts in the gateway's folder. The gateway also counts in memory, before a call runs, and uses the larger sum; a call that the upstream answered with an error is taken off again. Before each call the gateway tests that a receipt can be written (the lock, the log file, the folder of the kept head), and denies the call when not (since 0.24, [Limits](#limits)). Then the money-name rule (see [Mapping](#mapping)): under a mandate with `human_approval_over` or limits, a call to a tool that is not in `tool_map` with a money-looking argument name, at any depth, is `bad_arguments`.
3b. On behalf of another agent (0.15): when the call names a requester in `params._meta`, the on-behalf check of `stet act check --for` runs ([below](#on-behalf-of-another-agent-since-015)). It can only turn the decision into `deny`.
4. `ask`: the gateway looks in the approvals folder for a `stet-approval` (any `*.json` of at most 64 KiB, newest first, at most 10000 files; more are logged and ignored, so remove used ones) for this agent, action, amount, currency and argument hash, checks it as `stet act check --approval` does, and reserves its nonce (`.stet/approvals/<nonce>`, exclusive create). Without one, the client gets a tool error with the exact approval request and the `stet act approve` command for a person.
5. `deny`: a tool error. Nothing is sent upstream.
6. `allow`, or `ask` with an approval: forward. The upstream answer goes to the client unchanged.

Every call gets an `act` receipt in the gateway's folder: `outcome` `ok`, `error` (the upstream's own JSON-RPC error or `isError: true`), `unknown` (the call was sent, but no upstream answer came: the cancel grace ended, the 23 h timeout, the upstream closed or crashed, or the transport failed) or `blocked`, `decision`, `args_sha256`, `result_sha256`, `started_at`, the approval when there is one, `mandate` and `mandate_sha256`, `args_checked` and `args_rules_sha256` when the action has argument rules (since 0.15), and `checked_by: "gateway"`. It is signed with the gateway key. Since 0.31 the receipt of a call with decision `ask` or `deny` also has the reason below as `reason_code`, the rule behind it as `reason_rule`, and the approvals that did not count ([RECEIPTS.md](RECEIPTS.md#why-a-call-was-stopped-since-031)).

The tool error is a normal tool result with `isError: true`. Its text starts with `Blocked by stet gateway (<reason>): <why>`, and the next line is JSON: `{"stet_gateway": {decision, reason, why, ...}}`.

| Reason | Decision | When |
|---|---|---|
| `stopped` | deny | STOP file, `STOP.clearing` file, `.stet.STOP` or `.stet/agent.STOP` file, or `STET_STOP`, or (since 0.24) a STOP path that cannot be checked ([RECEIPTS.md](RECEIPTS.md#kill-switch-since-013)). Since 0.24 the detail has `code`: `stopped` or `stop_unreadable` |
| `cert_invalid` | deny | The certificate status is not good, or it is for another agent (`cert.reasons` lists why). Since 0.31 also `build_changed`: the gateway's folder names another material build than the certificate ([The build](#the-build-since-031)) |
| `mandate_changed` | deny | `--mandate` is not the certificate's mandate, or the file changed after the start |
| `bad_arguments` | deny | `arguments` is not an object; a mapped amount or currency argument is missing or not valid; an argument outside `allowed_args` with `strict_args`; a money-looking argument name on a tool that is not in `tool_map` (or arguments too deep or too large to check) |
| `mapped_action` | deny | A tool that is not in `tool_map` has the name of an action that `tool_map` maps to |
| `mandate_deny` | deny | The mandate check said deny, also for a failed argument rule (`why` names the argument and the reason, since 0.15) |
| `internal_error` | deny | (0.24) The check itself failed with an exception before the call was sent. Nothing ran, and the `blocked` receipt is written (with the requester and the revocation list when they were known). Also in observe mode. This covers the work before the checks too: arguments nested so deep that they cannot be hashed give this block, and the receipt's `args_sha256` is then the fixed marker `sha256("stet-gateway:arguments-not-hashable")`, not a hash of the arguments. Before 0.24 the client got a JSON-RPC error `-32603` and no receipt was written |
| `approval_required` | ask | No valid approval (also for a failed argument rule with `on_fail: "ask"`, since 0.15). `approval_request` and `command` say what a person must sign; `approvals_rejected` lists the files that did not count and why |
| `upstream_closed` | | Not a denial, so no `Blocked` text: a JSON-RPC error (`-32603`) with `error.data.stet_gateway`. The upstream ended, or the client closed its side, before the answer came. `outcome: "unknown"`: the call was sent and may have run; its receipt says `unknown` and its amount counts today. Without `outcome` it was another request than `tools/call`. Since 0.24 every open request gets this answer, also when a helper process of the upstream still runs |
| `on_behalf_denied` | deny | (0.15) The call names a requester, but the mandate has no `on_behalf`, its mode for the action is `deny`, or the requester id is not valid or is the gateway's own agent |
| `requester_cert_invalid` | deny | (0.15) The requester's certificate is not good (revoked, expired, unknown, self-declared, hides fields, status unknown) |
| `requester_unsigned` | deny | (0.15) A signed request is needed and missing, does not verify, or was used before |
| `requester_not_allowed` | deny | (0.15) Mode `both`: the requester's mandate does not allow the call |

## The build (since 0.31)

A certificate can name the agent's build: model, tools, MCP servers, prompts ([AGENT-CERT.md](AGENT-CERT.md)). Before each call the gateway computes the build of its own folder (`agent.build` in `.stet/config.yml`, else `build.json`, or `STET_BUILD`) and compares it with the certificate.

- Another model, tool or MCP server, or a build that does not compute: every call is denied (`cert_invalid` with `build_changed`), also in observe mode. A changed prompt stops it only at level `audited` or with `prompts_material`.
- To go on: a new certificate for the new build, or back to the old build. `stet agent diff` shows what changed. Get the certificate **before** you deploy the change. After the way back the calls run again, but the log keeps the receipts with the other build: `stet agent verify --receipts` says `build_changed` until there is a new certificate.
- The certificate names no build, or the folder names none: nothing is compared, as before.
- While a new certificate is on order: start the gateway with `STET_BUILD=<folder>/.stet/agent/builds/<agent.build.sha256 of the certificate>.json` before you change the config, and take it away together with the old certificate ([AGENT-CERT.md](AGENT-CERT.md#verify)).
- The mandate in use is checked by itself (`mandate_changed`).

**The gateway sees what its folder says, not what the agent runs.** An agent in another process or on another machine can change its model and leave this folder as it was. So the step that deploys the agent must also write `agent.build` here, and `stet agent diff --enforce` belongs in the CI job.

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
- Replicas: `--nonce-dir <dir>` (or `STET_NONCE_DIR`) gives several gateways of one agent one store for request nonces, so a signed request runs once in all of them. Since 0.24 the same store (`<dir>/approvals/`) holds the nonces of signed approvals, so one approval also runs one call in all of them. Each nonce is reserved in the folder (`.stet/approvals/`, `.stet/on-behalf/`) and in the store, and the call runs only when both took it: a process on the same folder without the flag cannot use it again. The other way round does not hold: a gateway or a `stet act check` without the flag writes only its own folder, not the store, so a replica can use the same approval again. Set the flag (or the variable) on every process of the agent. A kill between the two leaves the folder's file: the folder does not use that nonce any more, a replica still can, once. If no approval can be reserved, the reserved request is given back.
- A `certified_agent` rule (since 0.30): before the call, the gateway looks up the certificate of the agent that the argument names, for example the seller of an order, in the registry of `--registry`. No good certificate, or no answer: the call is blocked (RECEIPTS.md, Only certified agents).
- A `payee_list` rule (since 0.32): the gateway reads the signed list in `.stet/lists/` at each call, so a block or a new list counts at once, without a restart (RECEIPTS.md, Payee lists).
- `history` rules (since 0.32): the first payment to a payee waits for a signed approval, and a tool runs at most so many times in a number of minutes. The gateway counts again under the lock before the call goes out (RECEIPTS.md, History rules).
- With `arg_rules`, the gateway checks them on `arguments` before the on-behalf check. In mode `both` the requester's `arg_rules` apply to the same arguments.
- Without `stet/on_behalf_request`, the requester is the client's claim. A client that leaves `_meta` out makes a normal call, checked only against the gateway agent's mandate, unless the action is `signed_only`. Set `on_behalf_requires_signature` so that a named requester must have signed the call.

## Mapping

The mandate may have `tool_map` (optional, `stet-mandate` v1 since 0.13):

```json
"tool_map": { "issue_refund": { "action": "refund", "amount_arg": "amount", "currency_arg": "currency" } }
```

- A tool in `tool_map` has the action named there. Without `tool_map`, or for a tool not in it, the action is the tool name.
- The amount and currency come only from the arguments named by `amount_arg` and `currency_arg` (both or neither), never from other arguments or other tools. The amount is a string like `"150.00"` or a JSON number that prints as one (`150.5`, not `1e21`). The currency is an ISO 4217 code. Anything else is `bad_arguments`. Amounts compare as exact strings in approvals: `150` is not `150.00`.
- A tool without `amount_arg` has no amount. An action with a limit then gives `deny`, so map every tool that moves money. Since 0.24 `amount_actions` in the mandate does the same for an action with no limit, and a tool mapped to such an action without `amount_arg` is refused at start. One action may not be mapped both with and without `amount_arg` (the mandate is refused), and an action mapped with `amount_arg` needs an amount, also in `stet act check`.
- `"strict_args": true, "allowed_args": ["order"]` (both or neither): any argument besides those and `amount_arg`/`currency_arg` is `bad_arguments`. Use it when a tool has more than one field that changes what it does with money.
- `strict_args` is the real control for a tool that moves money. The money-name rule is only a safety net for tools that the mandate does not list: under a mandate with `human_approval_over` or limits, a tool that is not in `tool_map` is `bad_arguments` when an argument name, at any depth (objects and arrays, at most 8 levels and 10000 values; more is also `bad_arguments`), looks like money. The name is normalized (NFKC, marks and invisible characters removed, Cyrillic and Greek lookalike letters folded to Latin), split into parts on `_`, `-`, digits and camelCase, and lowercased. A part `amount`, `amt`, `currency`, `price`, `cost`, `fee` or `cents` (or its plural) matches anywhere; `total` only as the last part (`order_total`, not `total_pages`). `value` and `sum` do not match. A tool in `tool_map` is the mandate author's decision and is not checked by name: give it `amount_arg`, or `strict_args`.
- A tool not in `tool_map` whose name is an action that `tool_map` maps to is denied (`mapped_action`), so an unmapped twin cannot skip the amount.
- `"arg_names": { "recipients": "to_list" }` (since 0.15): the mandate's `arg_rules` for this action name the argument `recipients`; for this tool, the rule reads the tool's `to_list` argument instead A call that passes both `recipients` and `to_list` is `bad_arguments`: the tool could read either. Without `arg_names` a rule reads the argument of the same name. `allowed_args` may not list a rule name that `arg_names` maps elsewhere (list the target), and a target may not be another mapped rule name: the mandate is refused. See [RECEIPTS.md](RECEIPTS.md#argument-rules-since-015).
- For an action with `arg_rules`, every top-level argument needs a rule (after `arg_names`), or must be the mapped amount or currency argument. `allowed_args` never exempts an argument from the rules: a free argument is `{ "any": true }` in `arg_rules`. Anything else (a `bcc`, a nested `options`) is `mandate_deny`, with or without `strict_args`. The gateway refuses to start when `allowed_args` of such an action lists an argument without a rule.
- `args_sha256` is the sha256 of the canonical JSON ([RECEIPTS.md](RECEIPTS.md#signature)) of `arguments` (`{}` when there are none). An approval binds this hash.

## Kill-switch drill (since 0.24)

Control frameworks ask for a kill switch that is tested at set intervals, with a record of each test, and for a revocation that takes effect within minutes. `stet agent drill` runs that test and leaves one signed receipt. Run it in the folder whose stop you want to test: the gateway's `--root`, or the agent's folder for `stet act check` hooks.

```bash
stet agent drill --agent agent:acme.com/bot [--mandate mandate.json] [--action <name>] [--by person:<you>] [--key gateway.pem]
stet agent drill --revocation --cert <file | serial | agent id> --agent agent:acme.com/bot [--expect-revoked] [--registry <url|dir>] [--offline] [--status-max-age <s>]
```

Exit code 0: pass. 3: fail (the probe was not stopped, the state was not restored, or the drill started and could not finish or write its record). 2: usage error, nothing was changed. `stet report --audit` shows the last drill and warns when no drill set and cleared the stop, when the last such stop test failed (whatever passed later), or when it is older than `--drill-max-age <days>` (default 90).

A drill record is the statement of whoever holds the signing key (with no gateway key: the agent itself). Stet checks signature and form, not that the stop was set. `time_to_deny_ms` is measured inside the drill process.

### The probe

The probe is one check of one action name (default `stet.drill`, or `--action`). It runs the kill switch and the mandate decision with the functions `stet act check` runs (`killSwitch` in `src/killswitch.ts`, then `checkAction`). `stet gateway` calls the same two kill switch functions (`stopped`, `certStatus`) before each `tools/call`. The probe never calls a tool, never contacts the upstream server and never goes through a running gateway. Without `--cert` it reads no network at all.

The local probe checks the stop and the mandate only: it ignores `STET_CERT`, takes no arguments and no requester, and does not run the gateway's own checks (tool mapping, `mandate_changed`). So `before` and `after` can say `allowed` where a real call would be denied for another reason. What the drill tests is the stop.

The probe gives a reason code: `stopped`, `cert_invalid`, `allowed`, `approval_required`, `mandate_deny`, or `no_mandate` (no `--mandate` and no `STET_MANDATE`: nothing is allowed).

### Mode 1: local stop (default)

1. Probe. This is the decision before the drill.
2. Set the stop: write the drill's own file `.stet/agent/STOP.drill-<id>` (the form of a STOP file, with a reason that starts with `stet agent drill` and holds a random mark), then give it the name `STOP` with a hard link. A link never replaces a name that is there: a STOP file that is there stays. STOP and the own file are one file (one inode).
3. Probe again. It must be `deny` with the reason `stopped`. The time from step 2 to this answer is `time_to_deny_ms`.
4. Clear the stop, but only the drill's own (the clear step, below).
5. Probe again. It must give the decision and reason of step 1, and neither STOP nor `STOP.clearing` may be left.

For these few milliseconds the agent is really stopped: a real call that arrives in that window is denied.

A person's stop never waits. `stet act stop` takes no lock, reads no other file and writes at once; `stet act resume` and `stet act check` take no lock either. There is no lock file: a file named `STOP.lock` (or anything else planted in `.stet/agent`) is ignored by all of them and by the drill. Since 0.24 `stet act stop` writes a new file and gives it the name STOP in one step (a rename), so its stop is never in the file a drill made (on a full disk it empties that file, see below). The drill's STOP says `"temporary": true`: `stet act stop` takes its place and never counts it as a stop. When STOP is a symlink, `stet act stop` now replaces the link with a file (0.23 wrote through the link): a setup that shares one stop file across folders by symlink stops only this folder.

The clear step (step 4) runs only when step 2 set the drill's own stop. It needs no help from the person who stops the agent:

1. Check STOP in place, without opening anything but the drill's own file. STOP is "own" only when it is a regular file, it is the very file the drill made (same device and inode as `STOP.drill-<id>`), and it still has the bytes the drill wrote. A stop from `stet act stop` since 0.24 is another file; on a full disk it empties the drill's file, and an empty STOP stops the agent and is not the drill's. A stop from 0.23 is the same file with another text. A folder, a link or a FIFO is not a regular file. All of these are "not own": the drill touches nothing of them, removes its own second name and reports `stop_replaced`.
2. Own: move STOP to `STOP.clearing`, one fixed name that stops the agent like STOP: `stet act check`, the gateway and the audit report read STOP, then `STOP.clearing`, then STOP again. The move takes whatever has the name STOP at that instant. When a `STOP.clearing` is there already, nothing is moved (it may hold a person's stop): STOP stays and the drill reports `stop_replaced`.
3. Check what was moved, in the same way. Own: delete it. Not own (a stop that took the name between 1 and 2): give it the name STOP back with a hard link, only then delete `STOP.clearing`, and report `stop_replaced`. When the link fails (a newer STOP is there, or a folder), `STOP.clearing` stays.

What follows from this:

- **No loss and no gap.** A person's stop is named STOP or `STOP.clearing` at every instant, and both stop the agent. A drill that is killed at any step, or a machine that stops, leaves the agent stopped (fail closed) until `stet act resume`, which removes both files and says so when `STOP.clearing` was there.
- **What remains** is on the safe side. A drill killed in the clear step leaves the agent stopped although no person stopped it: run `stet act resume`. When a person's stop was moved and a newer STOP has the name, both files stay, the drill reports `stop_replaced`, and `stet act check` names the newer one. With two drills at the same time that can be the other drill's STOP: the agent is stopped, and the person's reason is in `STOP.clearing`.
- **The versions must match.** Only a reader since 0.24 knows `STOP.clearing`, `.stet.STOP` and `.stet/agent.STOP`. A gateway or a `stet act check` of 0.23 on the same folder reads STOP alone: for it a person's stop that is moved is gone for the microseconds until the link in 3, and for good when the drill is killed there. Update every reader of the folder before you run a drill.
- `stet act stop` of 0.23 writes into the file that is there. When that file is the drill's, the check in 1 or in 3 reads a text that is not the drill's and treats the file as "not own".
- A stop that takes the name before 1 or after 2 is never touched. A stop written by hand follows the same rules as its way of writing (new file, or into the file).
- Leftovers: a drill killed while the stop is set leaves STOP, one killed in the clear step leaves `STOP.clearing`, each with `STOP.drill-<id>`. STOP and `STOP.clearing` stop the agent and `stet act resume` clears them. `STOP.drill-<id>` stops nothing and can be deleted. The next drill does not start while one of the first two is there (`stop_already_active`).
- A file system without hard links: step 2 of the drill fails, nothing is set, the drill fails with `drill_error`. The same for a link that appears at `.stet` or `.stet/agent` during the drill: the drill writes nothing through it, and the link itself keeps the agent stopped.

A person's stop during a drill is a new file. It can keep the drill's entry as its first one and hold the person's stop in its `later` list. It is then another inode and has `later` entries, so it is "not own" twice over and stays. A later drill that finds such a file reports `stop_already_active` only: it is a person's stop, not a drill in progress and not a leftover.

- A stop that was active before the drill (STOP file, a stop next to a symlink, or `STET_STOP`) stays. The drill then only probes once, reports `stop_already_active` and passes when that probe is denied with `stopped`. Outside the cases above, it does not clear a stop it did not set. A STOP that is a folder, a link or a file that cannot be read is left as it is.
- When the STOP file changes during the drill (a person ran `stet act stop`), the drill leaves it where it is, reports `stop_replaced` and fails with exit 3: the agent stays stopped.
- When the link in step 2 finds a STOP file (a person set one after step 1), the drill set nothing, so the clear step does not run.
- An error inside the drill removes the drill's own STOP file (try/finally) and the drill fails.
- A crash or kill of the process between step 2 and step 4 leaves the STOP file. The agent stays stopped (fail closed). A STOP file that is cut off in the middle still stops. A person clears it with `stet act resume --root <dir>`. The next drill does not clear it either: it reports `stop_left_by_drill` when the file's `stopped_at` is more than 60 seconds old, and `drill_in_progress` before that.
- Two drills at the same time: a drill that finds a STOP file with another drill's mark, less than 60 seconds old, reports `drill_in_progress` and fails with exit 3. It tested nothing and touched nothing. In `stet report --audit` it is not a failed stop test. Run one drill at a time.

### Mode 2: revocation (`--revocation`), read-only

The drill never issues and never revokes a certificate, and it takes no issuer key and no issuer folder. Revoking a throwaway certificate inside the drill was left out on purpose: the issuer functions write an `issue` and a `revoke` line into the issuance log for good, they need the issuing key, and an issuer folder has no mark that says "test". A person does that part on a test issuer (below).

The probe runs the kill switch with `--cert`, as `stet act check --cert` does: it reads the issuer document, the signed revocation list and the log (from the registry, or from the folder's status cache inside `--status-max-age`), and verifies them. The receipt gets:

- `status` (as on a gateway receipt): which list the decision used and when this folder fetched it.
- `drill.revocation`: the list's `list_updated` and `next_update`, `list_age_s` (now minus `updated`), `fetch_age_s` (age of this folder's copy) and `max_age_s` (`--status-max-age`, default 300).

Without `--expect-revoked` the drill passes when the status is good: the list verifies, is not stale and the certificate holds. A stale list fails with `status_stale`, a list that cannot be read with `status_unchecked`.

With `--expect-revoked` the drill passes when the check denies with `revoked` from a verified, fresh list. It then records `revoked_at` and `revocation_age_s` (now minus `revoked_at`): how long after the revocation this folder's check denied. To test the five-minute limit end to end, on a TEST issuer: issue a throwaway certificate (`stet issuer issue`), revoke it (`stet issuer revoke`), publish the registry, then run `stet agent drill --revocation --cert <serial> --expect-revoked --registry <test registry>` in a loop until it passes. Three things must hold for that test: the throwaway certificate is issued for the key of the folder you test (its receipt key, or in a gateway folder its gateway key, given with `--key`); the test root is trusted (`STET_TEST=1` and `STET_TRUST_ROOTS`, which the receipt does not record); and you run it in a test folder, not the production folder. A folder has one status cache: a check against another registry replaces it, and with it the folder's memory of the newest list and log it has seen from the production registry.

The list's times and `status` are written only when the list and its issuer verified. `list_age_s` and `revocation_age_s` are never below 0: a time ahead of this folder's clock shows as 0.

### The record

One `act` receipt, with one new optional member `drill`:

```json
{"v":1,"id":"…","ts":"…","kind":"act","agent":"agent:acme.com/bot","tool":"stet agent drill","facts":[],
 "action":"stet.drill","outcome":"blocked","decision":"deny","started_at":"…",
 "drill":{"mode":"local_stop","started_at":"…","ended_at":"…","result":"pass","reasons":[],
          "probes":{"before":"mandate_deny","stopped":"stopped","after":"mandate_deny"},
          "time_to_deny_ms":2,"restored":true,"by":"person:anna@acme.example"},
 "prev":"…","sig":"…"}
```

- `outcome` is always `blocked`: the probe never runs anything. `decision` is the probe's decision under test (step 3, or the `--cert` probe).
- `reasons` (fail or notes): `probe_not_stopped`, `state_not_restored`, `baseline_changed`, `stop_replaced`, `stop_already_active`, `stop_left_by_drill`, `drill_in_progress`, `drill_error`, `stop_active` (revocation mode: the folder is stopped, so the status was not checked), `not_revoked`, and the kill switch reasons (`revoked`, `expired`, `status_stale`, `status_unchecked`, `status_rollback`, …).
- `probes.status` (revocation mode) is the certificate status: `good`, `revoked`, `cert_invalid` (any other reason; the codes are in `reasons`) or `stopped`. It is not the mandate decision; that is the receipt's `decision`.
- `by` is the name given with `--by`. It is a claim. The signature says which key ran the drill: the folder key, or with `--key` the gateway key (then the receipt has `checked_by: "gateway"`, because 0.23 verifiers accept the gateway key only with it). A receipt with `drill` is written by `stet agent drill` with the gateway key in its own process: no gateway process checked it. `stet agent verify --receipts` counts it in `receipts.checked_by.drill`, and `stet report --audit` prints "of which N drill records" beside the gateway count. In a folder that holds a gateway key (`.stet/keys/gateway.pub.pem`) the drill needs `--key <gateway.pem>`: a line signed by the folder key would not verify against the certificate.
- No secrets, no arguments, no file contents. The receipt names the mandate (`mandate`, `mandate_sha256`) when one was given. Give the mandate the certificate has: another one is `mandate_mismatch` in `stet agent verify --receipts`, as for every receipt.
- `stet report --audit` counts the interval from the last stop test (a drill that set and cleared the stop itself) when it passed. Every failed local-stop drill is a failed stop test (also one that found a stop already active and whose probe was not stopped); only `drill_in_progress` is not. When the last stop test failed, the report warns until a later stop test passes: a revocation drill or a drill that found a stop already active and passed does not end the warning and does not restart the interval. A drill record counts only when it holds together: the tool is `stet agent drill`, a pass has no fail reason code and (local stop) a probe that was stopped, and `started_at <= ended_at <= ts` with at most 5 minutes from `ended_at` to `ts` and at most one hour of drill. Other records are listed as "not counted" with the reason. In the report's lists the probe rows carry `[drill]`; the counts of calls are as before.
- It verifies like every other receipt: `stet receipts verify`, `stet agent verify --receipts` (the receipt is `blocked`, so the mandate rules do not apply to it; a `drill` member of a bad form is `bad_act`).

Why not a new receipt kind: `stet report --audit` up to 0.23 reports a kind it does not know as `bad_kind`, so every audit report over a period with a drill would fail for people on older versions. An `act` receipt with outcome `blocked` is what the drill is (a checked call that did not run), and older verifiers ignore the `drill` member: they check the signature and the chain, and count the receipt as one more blocked call of the action `stet.drill`. The receipt JSON schema before 0.24 (`additionalProperties: false`) refuses the member, as for `status` in 0.21: validate with the 0.24 schema.

### What a drill does not prove

- That the stop was really set. A drill record is the statement of whoever holds the signing key (with no gateway key: the agent itself). Stet checks signature and form, not that the stop was set; a key holder can write a record by hand. `time_to_deny_ms` is measured inside the drill process.
- That every tool call of the agent goes through Stet. A drill run by a person you trust tests that the Stet check path in this folder denies. An agent with another way out is not stopped ([Limits](#limits)).
- That a running gateway process would have denied at that moment. The drill runs the same functions on the same folder and STOP file, in its own process.
- That a hook really calls `stet act check`, or obeys its exit code.
- How fast the issuer publishes a revocation. `revocation_age_s` is measured from `revoked_at`, which the issuer wrote, to this folder's clock.
- Anything about other gateway folders or replicas: each has its own STOP file and status cache. Run the drill in each.
- `STET_STOP`: the drill tests the STOP file. It does not set environment variables of other processes.

## Certificate and verify

`agent.gateway_key` (optional, since 0.13) is the gateway's Ed25519 or (since 0.13) P-256 public key (SPKI PEM, `stet gateway keygen --alg p256`), set with `stet agent init --gateway-key`. The issuer copies it from the request, as `receipt_key`. It must not be the receipt key. Changing it at renewal is a material change.

`stet agent verify --receipts` accepts a receipt signed by the receipt key, or an `act` receipt with `checked_by: "gateway"` signed by the gateway key. The gateway key on any other receipt is `bad_signature`. The result counts `receipts.checked_by: {gateway, agent}` (act receipts by signer; since 0.24 also `drill`, when not 0: how many of `gateway` are drill records, which `stet agent drill` wrote with the gateway key in its own process and no gateway process checked). When the certificate names a gateway key, each `act` receipt that ran or may have run (`ok`, `error` or `unknown`) and is not signed by it is `not_via_gateway`: a warning at `self_declared` and `verified`, a receipt problem (so `bad_receipts`) at `audited`. `checked_by: "gateway"` on a receipt signed by the receipt key is only a claim: warning `gateway_unproven`. A log that has only gateway receipts gets the warning `head_not_checked` (since 0.24), because it does not hold the agent's receipt that the certificate names. `--receipts` takes one file: check the agent's own log with `--strict`, and the gateway's log in a second run without it. Gateway receipts with no build fields are left out of the build check: the gateway does not know the agent's build.

## Many copies of one agent

A host can run one agent in many copies: four containers, one job each. Give all copies **one** gateway with one folder. Then the daily limit, the approvals, the stop and the log are the same for all of them. A gateway for each copy gives each copy a daily limit of its own.

- `--listen` answers only connections from the same computer. On a host with containers a proxy stands beside the gateway (same network namespace), sends the `Host` of the gateway, and lets only the copies in. Do not open the gateway to the internet.
- **Pay once.** Without `once_by` in the limit, two copies that take the same invoice pay it twice: Stet does not know which arguments name a payment ([Pay once](RECEIPTS.md#pay-once-since-028)).
- **Loops.** `max_calls` counts the calls of all copies together ([History rules](RECEIPTS.md#history-rules-since-032)).
- **Sessions.** Each copy has one session. A copy that ends well closes it with `DELETE`. A copy that is killed does not: its place stays taken until `--session-idle` (30 minutes), and with `--max-sessions` 8 a new copy can get `503`. Set `--max-sessions` to twice the number of copies or more, and `--session-idle` to a time a little over the longest pause of a working copy.
- **The folder** is on a disk that stays when the container is replaced. A new gateway on the same disk continues the log. A disk that two computers share over the network is not tested.
- **Payments run one at a time** for each gateway. A slow bank makes the copies wait.
- All copies use one certificate, so the log does not say which copy made a call. Let the copy write its name in an argument when you need it, and keep that argument out of `once_by`.

## Limits

- The mandate, the approval and the certificate status are checked for `tools/call` only. Resources, prompts, completions and requests from the server to the client (sampling, elicitation) pass through without that check. Since 0.24 the local stop (STOP file, `STET_STOP`) and a certificate status that is not good (revoked, expired, stale or unknown status) block them too ([What it does](#what-it-does)). The certificate status is not read for each of these messages: the gateway uses the last one it has, so the first such message after a revocation can still pass. A server that changes state in `resources/read` or `prompts/get` is outside the mandate either way.
- While stopped, the client's answer to a request the server sent before (a sampling result, an elicitation answer) still goes upstream, once, and server notifications and server requests still reach the client. A tool call that was already forwarded when the stop came is not ended: its answer comes back and gets its receipt.
- It protects only the tools the agent reaches through it. An agent with other ways out (a shell, the network, the real server's credentials) can go around it. Give the agent the gateway, not the real server.
- Run one gateway process per folder: the lock that orders calls is in memory. Several sessions of one `--listen http` gateway share it. Since 0.24 a second process on the folder cannot take the daily limit twice ([Reserved amounts](RECEIPTS.md#reserved-amounts-since-024)), but the order of approved calls is still kept per process.
- The gateway's own sum lives as long as the process. After a restart the log and the reserved amounts count (since 0.24, [Reserved amounts](RECEIPTS.md#reserved-amounts-since-024)): a call under a daily limit whose receipt could not be written (`.stet/receipts-failed/`, and `ERROR` in the gateway's log) counts until midnight UTC, except when a person deletes its file in `.stet/spend`. A cut log is shown by the kept head (`truncated`). Look at both before you restart a gateway with a daily limit. Since 0.24 the gateway tests at start and before each call that a receipt can be written (lock, log file, folder of the kept head; about half a millisecond). When not, every call is denied, with or without a limit, also many at once and after a restart. The first call after the repair can still be denied: it writes its own receipt. The test cannot see a signer that fails, or a log that breaks while a call runs: the calls that are out at that moment run, their receipts are lost (`ERROR` in the log), and every call after the first lost one is denied. With `--observe` calls go on, and the log has an `ERROR` line for each lost receipt.
- After a person repaired the log and accepted it, the gateway keeps its own higher sum until the next UTC day or a restart.
- Calls with an amount run one at a time (so the daily sum and the order of approved calls hold). Since 0.24 also calls of an action that can need an approval without an amount (`signed_only`, an argument rule with `on_fail: ask`), else a receipt written meanwhile would void the approval. Other calls run in parallel. A slow tool of the first kind holds up the others.
- Argument rules (since 0.15) check the values in `arguments`. They do not check what the tool does with them, or data the tool reads from elsewhere (a saved distribution list, a template with a fixed address).
- The gateway trusts the upstream answer for `outcome` and `result_sha256`. It does not check what the tool did. An upstream that answers with an error after it moved money gives `error`, which does not count toward the daily limit: only an upstream you trust to report its own failures belongs behind a daily limit. When no answer comes, the receipt says `unknown` and counts.
- Over HTTP, notifications and server requests that belong to one call reach the client only on the session's GET stream. A new session starts only with an `initialize` POST.
- A cancelled call whose upstream ignores the cancel and finishes after `--cancel-grace` still counts (its receipt says `unknown`), but the late answer is dropped. The same holds since 0.24 for a call whose HTTP connection closed: nobody can get its answer any more. A call that was cancelled, or lost its client, while it waited in the queue never goes upstream (outcome `error`). Under Bun (Stet run from its source) the runtime does not report a closed connection, so there such a call holds the queue until its upstream answers; the npm package runs on Node.
- `stet receipts verify --file f --key k` takes `--gateway-key <gateway.pub.pem>` for gateway receipts, as do `export --format audit-record` and `export --format ocsf` (events for a SIEM, [RECEIPTS.md](RECEIPTS.md#receipts-in-your-siem-ocsf)). `export --format ocsf` takes the gateway key only from that flag, never from `gateway.pub.pem` in the folder. `stet receipts prove`, `verify-proof` and `export --format scitt` check receipt signatures with the folder key only, so `export` refuses a log with gateway receipts (it would sign them with the folder key).
- The gateway's own folder must be safe: someone who can write to it can delete the STOP file or replace an approval reservation, as with `stet act check`.
