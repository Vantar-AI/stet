# Stet guardrails for the OpenAI Agents SDK

Tool guardrails for the [OpenAI Agents SDK](https://openai.github.io/openai-agents-python/guardrails/) in Python (`openai-agents`):

- The tool input guardrail runs `stet act check`: the call runs only if the agent's mandate allows it. Over `human_approval_over` it calls your `approve` function before the tool runs. Without an approver, outside the mandate or over a limit it returns `ToolGuardrailFunctionOutput.reject_content(...)`: the tool does not run, the model gets the reason, and the attempt gets a `blocked` receipt. Tool arguments that are not a clean amount and currency are denied. Under a daily limit (`max_per_day`) the amount is reserved before the call and settled by its receipt (`--reserve`, needs stet 0.24 or newer).
- The tool output guardrail runs `stet act record`: a signed, hash-chained receipt with hashes of the arguments and the result, never the data. A tool that raises gets outcome `unknown`, and its amount counts toward the daily limit until midnight UTC, because it may have done its work before; `failed_outcome="error"` does not count it (as up to 0.23). The same holds for `@function_tool(timeout=...)`: the SDK stopped waiting, but the tool may have done its work.
- Do not use `timeout_behavior="raise_exception"` with this guard: the SDK then ends the run without the output guardrail, so the call gets no receipt. Under a daily limit its reserved amount still counts until midnight UTC, and the denial names the file of the reservation.

```python
from agents import Agent, function_tool
from stet_guardrails import StetGuard

def approve(tool, args, why):   # your approval step: Slack, a ticket, a console prompt
    return "person:jane@acme.com" if input(f"{tool} {args}: {why}. Approve? [y/N] ") == "y" else None

guard = StetGuard(agent="agent:acme.com/support-bot", mandate="mandate.json",
                  approve=approve, observe=True)   # watch first; observe=False enforces

@function_tool(**guard.tool_options())   # tool_input_guardrails, tool_output_guardrails, failure_error_function, timeout_error_function
def issue_refund(order: str, amount: str, currency: str) -> str:
    ...

agent = Agent(name="support", tools=[issue_refund])
```

The mandate action is the tool name. The tool's `amount` and `currency` arguments are checked against the limits (`amount_arg=`, `currency_arg=` to rename). Tool guardrails apply to function tools only, not to hosted tools or handoffs.

Check the receipts later:

```bash
stet agent verify .stet/agent/certificate.json --receipts .stet/receipts/2026-12-08.jsonl
```

In observe mode every call runs and the receipt keeps the real decision, so verify lists what enforcing would stop (`over_limit`, `unapproved`).

## Signed approvals

A name returned by `approve` is a claim. For a real approval, list the people in the mandate (`approvers`, with their public keys from `stet person keygen`) and let `approve` return the signed approval:

```python
async def approve(action, args, why):
    # The person runs this on their machine with their own key. guard.approval_flags(action, args)
    # gives the matching flags: stet act approve --agent .. --action .. --amount .. --args-sha256 ..
    return await guard.sign_approval(action, args, "person:jane@acme.com", "/path/to/jane/person.pem")
```

`approve` may return the approval as a dict or as the path of its file. The hook checks it with `stet act check --approval` before the tool runs: another amount, other arguments, an expired or reused approval, or an unlisted key blocks the call. The check also reserves the approval, so one approval runs one call. Every receipt records when the call started (`--started-at`), and the approval is checked at that time, so a slow tool keeps its approval. If `stet act record` still finds the approval not valid, it writes the receipt without counting the approval, and the hook warns loudly. The receipt then carries the approval. A name (`"person:…"`) still works, but with `approvers` in the mandate verify reports that call as `unapproved`.

## Kill switch

Set `STET_CERT` (or pass `cert=`) to the agent's certificate. Every check then also checks the certificate: revoked, expired or status unknown means deny. A self-declared certificate denies too, unless `STET_ALLOW_SELF_DECLARED=1` is set (since 0.24). `stet act stop` (or `STET_STOP=1`) denies every call until `stet act resume`. Both deny in observe mode too, and both are checked again after a person approved.

## Test

Tested with `openai-agents` 0.26.2, Python 3.12. The test uses the SDK's own `agents.testing.ScriptedModel`, so it makes no model call and needs no API key.

```bash
pip install openai-agents
python examples/openai-agents-sdk/test_guardrails.py
```

Each case is a real `Runner.run` with one scripted tool call: allow, approved and refused asks, over limit, an action outside the mandate, a failed call, argument injection (`amount="--observe"`). A third run with `approvers` in the mandate: a signed approval runs, an approval for another amount is rejected, `stet act stop` rejects in observe mode, a missing `STET_CERT` file rejects, and verify flags only the name-only approval. `stet agent verify --receipts` passes the enforced receipts. A second run in observe mode lets the 900.00 USD refund run, and verify flags that one call as `over_limit` and `unapproved`.
