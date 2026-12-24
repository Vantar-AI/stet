# stet gateway example

The agent talks to `stet gateway`, and only the gateway talks to the real MCP server. So the agent cannot skip the mandate check. Spec: [GATEWAY.md](../../GATEWAY.md).

Files:

- `mandate.json`: two actions (`answer`, `refund`), a refund limit of 250.00 USD, a person approves over 100.00 USD, and `tool_map` maps the server's `issue_refund` tool to the `refund` action with its `amount` and `currency` arguments.
- `fake-upstream.ts`: a small MCP server (stdio) with the tools `answer`, `issue_refund`, `delete_customer` and `fail`. Set `FAKE_UPSTREAM_LOG=<file>` to see which calls reached it.

## Try it

Run from the repo root (Bun). Replace `agent:acme.example/support-bot` with your agent.

```bash
stet gateway keygen --out ~/.stet-gateway
mkdir -p /tmp/demo-agent && cd /tmp/demo-agent && stet init
stet agent init --id agent:acme.example/support-bot --operator "Acme Inc." --domain acme.example \
  --mandate ~/stet/examples/gateway/mandate.json --gateway-key ~/.stet-gateway/gateway.pub.pem
stet agent self-declare            # or send .stet/agent/request.json to Stet to get Verified
```

A self-declared certificate needs `--allow-self-declared` at the gateway (since 0.24). Leave the flag out when you have a certificate from Stet: only that one can be revoked.

For `ask` calls (refunds over 100.00 USD) add `approvers` to the mandate before `agent init`: `stet person keygen --out ~/.stet-person`, then `"approvers": [{ "id": "person:jane@acme.example", "key": "<contents of person.pub.pem>" }]`. Without approvers no approval can count, and every `ask` is blocked.

## Claude Desktop

`claude_desktop_config.json` (macOS: `~/Library/Application Support/Claude/`). Before, the entry started the real server. Now it starts the gateway, and the gateway starts the real server:

```json
{
  "mcpServers": {
    "shop": {
      "command": "stet",
      "args": [
        "gateway",
        "--root", "/Users/you/stet-gateway",
        "--upstream-cmd", "bun /Users/you/stet/examples/gateway/fake-upstream.ts",
        "--mandate", "/Users/you/stet/examples/gateway/mandate.json",
        "--cert", "/tmp/demo-agent/.stet/agent/self-declared.json",
        "--allow-self-declared",
        "--key", "/Users/you/.stet-gateway/gateway.pem"
      ]
    }
  }
}
```

Use absolute paths: Claude Desktop does not start the server in your project folder. For a real server, put its old `command` and `args` into `--upstream-cmd` (for example `"npx -y @acme/shop-mcp"`), or use `--upstream-url https://…/mcp` for a remote one. Its environment variables still reach it: the gateway passes its own environment to the child.

## Claude Code

```bash
claude mcp add shop -- stet gateway --root ~/stet-gateway \
  --upstream-cmd "bun $PWD/examples/gateway/fake-upstream.ts" \
  --mandate $PWD/examples/gateway/mandate.json \
  --cert /tmp/demo-agent/.stet/agent/self-declared.json --allow-self-declared --key ~/.stet-gateway/gateway.pem
```

Or in `.mcp.json`, the same `command` and `args` as for Claude Desktop. Remove the old entry for the real server, else the agent can still call it directly.

Over HTTP (one gateway for several clients on this machine):

```bash
stet gateway --listen http://127.0.0.1:8931 --upstream-cmd "…" --mandate … --cert … --key …
claude mcp add --transport http shop http://127.0.0.1:8931/mcp
```

Any program on this machine can use that listener as your agent. Since 0.24 a token closes it: `(umask 077; openssl rand -hex 32 > ~/.stet-listen-token)`, start the gateway with `--listen-token ~/.stet-listen-token`, and add the client with `--header "Authorization: Bearer $(cat ~/.stet-listen-token)"`.

## What you see

Ask the agent to answer a question: it runs. Ask it to delete a customer: the tool returns `Blocked by stet gateway (mandate_deny)`. Ask for a 150.00 USD refund: `approval_required`, with the exact `stet act approve … --out <approvals dir>/<hash>.json` command for the approver. After the person runs it, the same call goes through once.

```bash
stet receipts --root ~/stet-gateway                       # one act receipt per call, checked_by: gateway
stet agent verify /tmp/demo-agent/.stet/agent/self-declared.json --receipts ~/stet-gateway/.stet/receipts/$(date -u +%F).jsonl --offline
stet act stop --root ~/stet-gateway --reason "incident"   # every call is denied until stet act resume
```
