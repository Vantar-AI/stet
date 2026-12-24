# Stet hooks for the Claude Agent SDK

Hooks for the [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview) in Python (`claude-agent-sdk`):

- `PreToolUse` runs `stet act check`: the call runs only if the agent's mandate allows it. Over `human_approval_over` the hook calls your `approve` function before the tool runs. Without an approver, outside the mandate or over a limit it returns `permissionDecision: "deny"`, and the attempt gets a `blocked` receipt. Tool arguments that are not a clean amount and currency are denied. Under a daily limit (`max_per_day`) the amount is reserved before the call and settled by its receipt (`--reserve`, needs stet 0.24 or newer).
- `PostToolUse` runs `stet act record`: a signed, hash-chained receipt with hashes of the arguments and the result, never the data. `PostToolUseFailure` records the same with outcome `unknown`: a tool that timed out may have done its work, so the amount counts toward the daily limit until midnight UTC. `failed_outcome="error"` does not count it (as up to 0.23): only for tools that never do half of a job.

```python
from claude_agent_sdk import ClaudeAgentOptions, query
from stet_hooks import stet_hooks

def approve(action, args, why):   # your approval step: Slack, a ticket, a console prompt
    return "person:jane@acme.com" if input(f"{action} {args}: {why}. Approve? [y/N] ") == "y" else None

options = ClaudeAgentOptions(
    mcp_servers={"shop": shop_server},                  # your tools
    allowed_tools=["mcp__shop__issue_refund"],          # the SDK's own permission check still applies
    hooks=stet_hooks(agent="agent:acme.com/support-bot", mandate="mandate.json",
                     approve=approve, matcher="mcp__shop__.*", observe=True),   # watch first; observe=False enforces
)
```

**Upgrade from 0.23:**

- Put every tool into `allowed_tools`. The hook no longer answers `"allow"` for the SDK. Without it the model gets "Claude requested permissions to use ..., but you haven't granted it yet", and nothing runs. `answer_allow=True` keeps the old answer.
- Name your MCP servers in `matcher` or in `servers=`: a tool of another server is checked under its full name.
- The receipt's `tool` is the full name (`mcp__shop__issue_refund`, up to 0.23 `issue_refund`). `action` is as before. Change a report that filters on `tool`.
- A failed tool gets outcome `unknown` and counts toward the daily limit until midnight UTC. A denial names these calls.

The mandate action is the tool name without the `mcp__<server>__` prefix (`mcp__shop__issue_refund` is `issue_refund`), but only for your own servers: those that `matcher` names in full (`mcp__shop__.*`), or `servers=["shop"]`. A tool of any other server is checked under its full name, so `mcp__other__issue_refund` never passes as your `issue_refund`; the denial names `servers=`. Up to 0.23 the prefix of every server was cut: `servers="*"` keeps that. The receipt's `tool` is the full tool name. When the mandate has `approval_binds: ["tool"]`, pass that name to `sign_approval(..., tool="mcp__shop__issue_refund")`. The tool's `amount` and `currency` arguments are checked against the limits (`amount_arg=`, `currency_arg=` to rename). Use `matcher` to guard only your own tools: without it, built-in tools such as `Bash` are checked too and are denied unless the mandate lists them.

The hook only takes away: when Stet has no objection it returns `{}` (no decision), and the SDK's own permission check (`allowed_tools`, `can_use_tool`, the permission mode) decides. Up to 0.23 it answered `"allow"`. `answer_allow=True` keeps that answer (not together with `observe=True`). A call that the SDK then refuses gets a `blocked` receipt, its reserved amount is free again, and Python shows a warning that names the tool (hook `PostToolBatch`).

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

Set `STET_CERT` (or pass `cert=`) to the agent's certificate. Every check then also checks the certificate: revoked, expired or status unknown means deny. A self-declared certificate denies too, unless `STET_ALLOW_SELF_DECLARED=1` is set (since 0.24). `stet act stop` (or `STET_STOP=1`) denies every call until `stet act resume`. Both deny in observe mode too, and both are checked again after a person approved.

## Test

Tested with `claude-agent-sdk` 0.2.190 (bundled Claude Code CLI 2.1.337), Python 3.12. Neither test uses a model or an API key.

```bash
pip install claude-agent-sdk
python examples/claude-agent-sdk/test_hooks.py      # the hook callbacks with SDK-shaped inputs
python examples/claude-agent-sdk/test_sdk_run.py    # a full query() run against a local stand-in for the Messages API
```

`test_hooks.py`: allow, approved and refused asks, over limit, an action outside the mandate, a failed call, argument injection (`amount="--observe"`). A third run with `approvers` in the mandate: a signed approval runs, an approval for another amount is blocked, `stet act stop` blocks in observe mode, a missing `STET_CERT` file blocks, and verify flags only the name-only approval. `stet agent verify --receipts` passes the enforced receipts. A second run in observe mode lets the 900.00 USD refund run, and verify flags that one call as `over_limit` and `unapproved`.

`test_sdk_run.py`: `query()` starts the bundled CLI, which sends four refund calls to an in-process MCP tool. The 50.00 and the approved 150.00 refund run, the CLI blocks the 900.00 refund on the hook's `deny`, and a call without `allowed_tools` is refused by the SDK, has a `blocked` receipt and reserves nothing.

Why Python: the Python package bundles the Claude Code CLI, so `pip install` is enough, and the hooks share their code with the [PraisonAI](../praisonai/) and [OpenAI Agents SDK](../openai-agents-sdk/) examples. The TypeScript SDK has the same hook events.
