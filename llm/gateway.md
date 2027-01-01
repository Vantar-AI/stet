# Stet: gateway

What it is for: stop an agent from doing what it may not do, with a check that runs outside the agent.

`stet gateway` is an MCP proxy. The agent talks to the gateway, and only the gateway talks to the real MCP server. Each `tools/call` gets the kill switch, the mandate check and a signed receipt. If your agent does not use MCP, read `hooks.md`.

## 1. Folder and keys

The gateway has a folder of its own, where the agent cannot write. Its key stays outside that folder.

```sh
mkdir gateway && cd gateway
stet init
# exit 0
stet gateway keygen --out ~/.stet-gateway
# exit 0
# shows gateway.pub.pem
```

A person who may approve calls makes a key too. Skip this when no call needs an approval.

```sh
# PERSON ONLY: the owner makes a key and gives you only person.pub.pem
stet person keygen --out ~/.stet-person
# exit 0
```

## 2. The mandate: what the agent may do

A person decides the actions and the limits. Write the file, show it to the person, and change nothing without an answer.

```sh
APPROVER_KEY=$(awk '{printf "%s\\n", $0}' ~/.stet-person/person.pub.pem)
cat > mandate.json <<EOF
{
  "v": 1,
  "type": "stet-mandate",
  "agent": "agent:example.com/support-bot",
  "signed_by": "person:owner@example.com",
  "actions": ["answer_questions", "refund"],
  "limits": [{ "action": "refund", "max_per_action": "50.00", "max_per_day": "100.00", "currency": "USD" }],
  "amount_actions": ["refund"],
  "human_approval_over": "30.00 USD",
  "approvers": [{ "id": "person:owner@example.com", "key": "$APPROVER_KEY" }],
  "tool_map": { "issue_refund": { "action": "refund", "amount_arg": "amount", "currency_arg": "currency" } },
  "expires": "2030-12-31"
}
EOF
stet act check --action refund --amount 20.00 --currency USD --mandate mandate.json
# exit 0
# shows "decision": "allow"
stet act check --action refund --amount 80.00 --currency USD --mandate mandate.json
# exit 3
# shows is over the limit of 50.00 per refund
stet act check --action refund --amount 40.00 --currency USD --mandate mandate.json
# exit 4
# shows "decision": "ask"
```

| Field | Meaning |
|---|---|
| `actions` | The only actions that are allowed. Everything else is denied |
| `limits` | One entry per action and currency. `max_per_day` is the sum of a UTC day. Calls with outcome `unknown`, reserved calls (`stet act check --reserve`) and signed deals count too. Amounts are strings like `"50.00"` |
| `amount_actions` | Actions that move money. A call without an amount is denied |
| `human_approval_over` | Over this amount a person must approve each call |
| `approval_over`, `approval_sum_by` in a limit | `"approval_over": "1000.00", "approval_sum_by": ["iban"]`: payments of one day with the same `iban` count together, and over 1000.00 a person must approve. Name an argument that the agent cannot change without a result, such as the account. A call without this argument is denied |
| `once_by` in a limit | `"once_by": ["iban", "invoice"]`: a second payment with the same values of all these arguments waits for a person, on every later day too. Without it, two copies of an agent can pay one invoice twice. A call without one of these arguments is denied |
| `history` | `[{ "action": "payout", "first_time_by": ["iban"] }, { "action": "payout", "max_calls": 20, "per_minutes": 60 }]`: the first payment to each account waits for a person, and more than 20 calls in 60 minutes are denied (`"on_over": "ask"`: a person is asked). Name the account, not the name of the payee. `"approval_days": 90` in the first rule: an approval counts for 90 days, then a person is asked again |
| `approvers` | Who may approve, with the public key. Without this list no approval counts in the gateway |
| `tool_map` | The name of an MCP tool, its action, and the arguments that hold the amount and the currency. Map every tool that moves money |
| `arg_rules` | Rules for the arguments, for example `{ "send_report": { "to": { "email_domain": ["example.com"] } } }`. Then each argument of that action needs a rule. `{ "place_order": { "seller": { "certified_agent": "verified" } } }`: the order runs only when the agent named in `seller` has a good certificate from Stet. The gateway looks it up. Use it only when the person wants it. `{ "payout": { "iban": { "payee_list": "suppliers", "on_fail": "ask" } } }`: only payees on a list that a person signed, see `stet payee` in `commands.md` |
| `expires` | The last day. After it everything is denied |

Before a person signs a new limit or a new rule, run `stet act replay --mandate new.json`. It shows which calls in the log the new mandate would have stopped, and which it would have let through. It changes nothing. Add `--against` with the mandate of today, and `--args-dir` with saved arguments: without them it says `cannot_tell` for more calls.

The file is read strictly. An unknown field, a key twice, or two limits for one action and currency make it invalid, and then nothing is allowed. Leave out `approvers` and `human_approval_over` when no person approves calls.

The person in `signed_by` can sign the mandate. This is optional for the gateway and needed for a certificate from Stet. The folder must know the key of the person first, else `stet mandate sign` ends with exit 2. Do this before section 3: the request takes the signature with it.

```sh
# PERSON ONLY: the owner says who may sign in this folder, and signs the mandate
stet person add person:owner@example.com --pub ~/.stet-person/person.pub.pem
# exit 0
stet pin
# exit 0
stet mandate sign mandate.json --by person:owner@example.com --key ~/.stet-person/person.pem
# exit 0
# shows mandate.json.sig.json
```

## 3. The certificate names the mandate and the gateway key

```sh
stet agent init --id agent:example.com/support-bot --operator "Example Inc" --domain example.com --mandate mandate.json --gateway-key ~/.stet-gateway/gateway.pub.pem
# exit 0
# shows "mandate_sha256"
stet agent self-declare
# exit 0
# shows .stet/agent/self-declared.json
```

A self-declared certificate is enough to start. Nobody can revoke it, so the gateway needs `--allow-self-declared`. With a certificate from Stet (`certificate.md`), leave that flag out.

After each change of the mandate the person signs it again (when it was signed). Then run both commands again and start the gateway again. Else each call is denied with `mandate_changed`.

## 4. Try it with a small server

This is an MCP server for the test. Later you put your own server in its place.

```sh
cat > shop.mjs <<'EOF'
import { createInterface } from "node:readline";
for await (const line of createInterface({ input: process.stdin })) {
  const m = JSON.parse(line);
  if (m.id === undefined) continue;
  const args = m.params?.arguments;
  const text = { type: "object", properties: { order: { type: "string" }, amount: { type: "string" }, currency: { type: "string" } } };
  const result = {
    initialize: { protocolVersion: m.params?.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "shop", version: "1" } },
    "tools/list": { tools: [{ name: "issue_refund", description: "Refund an order", inputSchema: text }] },
    "tools/call": { content: [{ type: "text", text: `refunded ${args?.amount} for order ${args?.order}` }] },
  }[m.method] ?? {};
  console.log(JSON.stringify({ jsonrpc: "2.0", id: m.id, result }));
}
EOF
cat > calls.jsonl <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"issue_refund","arguments":{"order":"A1","amount":"20.00","currency":"USD"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"issue_refund","arguments":{"order":"A2","amount":"80.00","currency":"USD"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"issue_refund","arguments":{"order":"A3","amount":"40.00","currency":"USD"}}}
EOF
(cat calls.jsonl; sleep 5) | stet gateway --upstream-cmd "node shop.mjs" --mandate mandate.json --cert .stet/agent/self-declared.json --key ~/.stet-gateway/gateway.pem --allow-self-declared
# exit 0
# shows refunded 20.00 for order A1
# shows Blocked by stet gateway (mandate_deny): 80.00 USD is over the limit of 50.00 per refund
# shows Blocked by stet gateway (approval_required): 40.00 USD is over 30.00 USD
```

The first call reached the server. The other two did not. `sleep 5` keeps the input open until the answers are there: the gateway ends when its client closes the input.

- **Match answers by `id`, not by their order.** The gateway works on several calls at the same time, so the answer of a later call can come first.
- **The server ends during a call.** Each open call gets a JSON-RPC error in place of a result: `error.data.stet_gateway` has `"reason": "upstream_closed"` and `"outcome": "unknown"`. The call may have run, and its amount counts for the day. Do not repeat it. Go to `errors.md`, section 3. The gateway starts the server itself, so there is no server to start by hand. Without `--listen` the gateway ends too: start the client again, and it starts both. With `--listen` only this session ends: the client connects again.
- **The exit code says nothing about the calls.** The gateway ends with exit 0 also when it denied calls. Each denial is in the answer of that call, and in the receipts.

## 5. A call that needs an approval

The denied call names the command for the person, with the hash of the arguments, and the folder for the file. Show it to the person and wait. Do not write that file.

```sh
# PERSON ONLY: the owner copies the command from the answer, puts in the name and the key, and runs it
stet act approve --agent agent:example.com/support-bot --action refund --amount 40.00 --currency USD --args-sha256 37fe9c75a2f35d4e9595d8362db96edd7424b17c0901681a40dd3b0f89f70786 --by person:owner@example.com --key ~/.stet-person/person.pem --mandate mandate.json --out .stet/approvals/inbox/a3.json
# exit 0
# shows "approver": "person:owner@example.com"
```

Then call the tool again with the same arguments. The approval is good for one call and for 15 minutes (`--ttl`).

- **The person can say why:** `--reason "goodwill, ticket 4711"`. It is signed and stays in the receipt for good, so no personal data. Do not make up a reason for the person.
- **The receipt says why a call was stopped:** `reason_code`, such as `mandate_deny`, and `reason_rule`, such as `over_action_limit`. `approvals_rejected` lists the approvals for this call that did not count.

```sh
(cat calls.jsonl; sleep 5) | stet gateway --upstream-cmd "node shop.mjs" --mandate mandate.json --cert .stet/agent/self-declared.json --key ~/.stet-gateway/gateway.pem --allow-self-declared
# exit 0
# shows refunded 40.00 for order A3
stet receipts verify
# exit 0
# shows "ok": true
```

Now 80.00 USD of the 100.00 USD of the day are used: two calls of 20.00 and one of 40.00.

## 6. Connect the agent

In the MCP configuration of the client, the gateway takes the place of the real server:

```json
{ "mcpServers": { "shop": { "command": "stet", "args": ["gateway", "--root", "/srv/gateway", "--upstream-cmd", "node /srv/shop/server.mjs", "--mandate", "/srv/gateway/mandate.json", "--cert", "/srv/gateway/.stet/agent/self-declared.json", "--key", "/srv/keys/gateway.pem", "--allow-self-declared"] } } }
```

- The real server is at an HTTP address: `--upstream-url https://…` in place of `--upstream-cmd`.
- The gateway listens on HTTP: `--listen http://127.0.0.1:8080 --listen-token token.txt`. The file has a random text of at least 32 characters (`openssl rand -hex 32`). The client sends `Authorization: Bearer <that text>`.
- The agent must not reach the real server in another way. Remove its old entry and its keys.
- `--observe` lets each call run and only writes down the decision. Use it to look at the limits first.
- `--hide-unmapped` hides the tools that the mandate does not allow.

## 7. Kill switch

Everybody may stop the agent. Only a person starts it again.

```sh
stet act stop --reason "refunds look wrong"
# exit 0
# shows "stopped": true
stet act check --action answer_questions --mandate mandate.json
# exit 3
# shows "reason": "stopped"
# shows a person must run stet act resume
```

The denial names `stet act resume`. That command is for a person. An agent that reads it stops and tells the person.

```sh
# PERSON ONLY: after a look at the reason
stet act resume
# exit 0
# shows "was_stopped": true
```

`STET_STOP=1` in the environment of the gateway does the same as the file. With a certificate from Stet the gateway also denies when the certificate is revoked, expired or cannot be checked.

## Reasons of a blocked call

The answer is a normal tool result with `isError: true`. Its text starts with `Blocked by stet gateway (<reason>)`. The second line is JSON with the details. The reasons are in `errors.md`.

## Usual mistakes

- **Each call is denied, and the start shows a warning about a self-declared certificate.** Add `--allow-self-declared`, or use a certificate from Stet.
- **`mandate_changed`.** The mandate file is not the one in the certificate. Run `stet agent init` and `stet agent self-declare` again, then start the gateway again.
- **`bad_arguments`: looks like money, but is not in `tool_map`.** Map the tool with `amount_arg` and `currency_arg`.
- **`150` and `150.00`.** An approval needs exactly the same text as the call.
- **The gateway folder is the folder of the agent.** Then the agent can remove the stop and the receipts. Use another user or another machine.
- **Two gateways with two folders for one agent.** Each has its own sum of the day.
- **A smaller refund after a denial.** Do not split an amount to get under a limit. Tell the person.
