# Stet guardrails for the OpenAI Agents SDK

Tool guardrails for the [OpenAI Agents SDK](https://openai.github.io/openai-agents-python/guardrails/) in Python (`openai-agents`):

- The tool input guardrail runs `stet act check`: the call runs only if the agent's mandate allows it. Over `human_approval_over` it calls your `approve` function before the tool runs. Without an approver, outside the mandate or over a limit it returns `ToolGuardrailFunctionOutput.reject_content(...)`: the tool does not run, the model gets the reason, and the attempt gets a `blocked` receipt. Tool arguments that are not a clean amount and currency are denied.
- The tool output guardrail runs `stet act record`: a signed, hash-chained receipt with hashes of the arguments and the result, never the data. A tool that raises gets outcome `error`.

```python
from agents import Agent, function_tool
from stet_guardrails import StetGuard

def approve(tool, args, why):   # your approval step: Slack, a ticket, a console prompt
    return "person:jane@acme.com" if input(f"{tool} {args}: {why}. Approve? [y/N] ") == "y" else None

guard = StetGuard(agent="agent:acme.com/support-bot", mandate="mandate.json",
                  approve=approve, observe=True)   # watch first; observe=False enforces

@function_tool(**guard.tool_options())   # tool_input_guardrails, tool_output_guardrails, failure_error_function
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

## Test

Tested with `openai-agents` 0.26.2, Python 3.12. The test uses the SDK's own `agents.testing.ScriptedModel`, so it makes no model call and needs no API key.

```bash
pip install openai-agents
python examples/openai-agents-sdk/test_guardrails.py
```

Each case is a real `Runner.run` with one scripted tool call: allow, approved and refused asks, over limit, an action outside the mandate, a failed call, argument injection (`amount="--observe"`). `stet agent verify --receipts` passes the enforced receipts. A second run in observe mode lets the 900.00 USD refund run, and verify flags that one call as `over_limit` and `unapproved`.
