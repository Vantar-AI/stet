# Stet hooks for the Claude Agent SDK

Hooks for the [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview) in Python (`claude-agent-sdk`):

- `PreToolUse` runs `stet act check`: the call runs only if the agent's mandate allows it. Over `human_approval_over` the hook calls your `approve` function before the tool runs. Without an approver, outside the mandate or over a limit it returns `permissionDecision: "deny"`, and the attempt gets a `blocked` receipt. Tool arguments that are not a clean amount and currency are denied.
- `PostToolUse` runs `stet act record`: a signed, hash-chained receipt with hashes of the arguments and the result, never the data. `PostToolUseFailure` records the same with outcome `error`.

```python
from claude_agent_sdk import ClaudeAgentOptions, query
from stet_hooks import stet_hooks

def approve(action, args, why):   # your approval step: Slack, a ticket, a console prompt
    return "person:jane@acme.com" if input(f"{action} {args}: {why}. Approve? [y/N] ") == "y" else None

options = ClaudeAgentOptions(
    mcp_servers={"shop": shop_server},                  # your tools
    hooks=stet_hooks(agent="agent:acme.com/support-bot", mandate="mandate.json",
                     approve=approve, matcher="mcp__shop__.*", observe=True),   # watch first; observe=False enforces
)
```

The mandate action is the tool name without the `mcp__<server>__` prefix (`mcp__shop__issue_refund` is `issue_refund`). The tool's `amount` and `currency` arguments are checked against the limits (`amount_arg=`, `currency_arg=` to rename). Use `matcher` to guard only your own tools: without it, built-in tools such as `Bash` are checked too and are denied unless the mandate lists them.

The hook asks the person itself and does not return `"ask"`. This way the receipt can name who approved.

Check the receipts later:

```bash
stet agent verify .stet/agent/certificate.json --receipts .stet/receipts/2026-12-08.jsonl
```

In observe mode every call runs and the receipt keeps the real decision, so verify lists what enforcing would stop (`over_limit`, `unapproved`).

## Signed approvals

A name returned by `approve` is a claim. For a real approval, list the people in the mandate (`approvers`, with their public keys from `stet person keygen`) and let `approve` return the signed approval:

```python
from stet_hooks import StetGuard
signer = StetGuard("agent:acme.com/support-bot", "mandate.json")

async def approve(action, args, why):
    # The person runs this on their machine with their own key. signer.approval_flags(action, args)
    # gives the matching flags: stet act approve --agent .. --action .. --amount .. --args-sha256 ..
    return await signer.sign_approval(action, args, "person:jane@acme.com", "/path/to/jane/person.pem")
```

`approve` may return the approval as a dict or as the path of its file. The hook checks it with `stet act check --approval` before the tool runs: another amount, other arguments, an expired or reused approval, or an unlisted key blocks the call. The check also reserves the approval, so one approval runs one call. Every receipt records when the call started (`--started-at`), and the approval is checked at that time, so a slow tool keeps its approval. If `stet act record` still finds the approval not valid, it writes the receipt without counting the approval, and the hook warns loudly. The receipt then carries the approval. A name (`"person:…"`) still works, but with `approvers` in the mandate verify reports that call as `unapproved`.

## Kill switch

Set `STET_CERT` (or pass `cert=`) to the agent's certificate. Every check then also checks the certificate: revoked, expired or status unknown means deny. `stet act stop` (or `STET_STOP=1`) denies every call until `stet act resume`. Both deny in observe mode too.

## Test

Tested with `claude-agent-sdk` 0.2.190 (bundled Claude Code CLI 2.1.337), Python 3.12. Neither test uses a model or an API key.

```bash
pip install claude-agent-sdk
python examples/claude-agent-sdk/test_hooks.py      # the hook callbacks with SDK-shaped inputs
python examples/claude-agent-sdk/test_sdk_run.py    # a full query() run against a local stand-in for the Messages API
```

`test_hooks.py`: allow, approved and refused asks, over limit, an action outside the mandate, a failed call, argument injection (`amount="--observe"`). A third run with `approvers` in the mandate: a signed approval runs, an approval for another amount is blocked, `stet act stop` blocks in observe mode, a missing `STET_CERT` file blocks, and verify flags only the name-only approval. `stet agent verify --receipts` passes the enforced receipts. A second run in observe mode lets the 900.00 USD refund run, and verify flags that one call as `over_limit` and `unapproved`.

`test_sdk_run.py`: `query()` starts the bundled CLI, which sends three refund calls to an in-process MCP tool. The 50.00 and the approved 150.00 refund run, and the CLI blocks the 900.00 refund on the hook's `deny`.

Why Python: the Python package bundles the Claude Code CLI, so `pip install` is enough, and the hooks share their code with the [PraisonAI](../praisonai/) and [OpenAI Agents SDK](../openai-agents-sdk/) examples. The TypeScript SDK has the same hook events.
