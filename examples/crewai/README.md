# Stet hooks for CrewAI

Two hooks for [CrewAI](https://github.com/crewAIInc/crewAI) agents. They work for every tool of every crew in the process:

- `before_tool_call` runs `stet act check`: the call runs only if the agent's mandate allows it. Over `human_approval_over` it calls your `approve` function before the tool runs. Without an approver, outside the mandate or over a limit the call is blocked, it gets a `blocked` receipt, and the agent reads the reason. Under a daily limit (`max_per_day`) the amount is reserved before the call and settled by its receipt.
- `after_tool_call` runs `stet act record`: a signed, hash-chained receipt with hashes of the arguments and the result, never the data. A tool that fails gets outcome `unknown`, and its amount counts toward the daily limit until midnight UTC, because it may have done its work before; `failed_outcome="error"` does not count it.

```python
from stet_hooks import install

def approve(tool, args, why):   # your approval step: Slack, a ticket, a console prompt
    return "person:jane@acme.com" if input(f"{tool} {args}: {why}. Approve? [y/N] ") == "y" else None

install(agent="agent:acme.com/support-bot", mandate="mandate.json",
        approve=approve, observe=True)   # watch first; observe=False enforces

crew.kickoff()
```

The names in the mandate are the names that CrewAI gives the tools: small letters and `_`, so `Issue Refund` is `issue_refund`. The tool's `amount` and `currency` arguments are checked against the limits (`amount_arg=`, `currency_arg=` to rename).

**An error in a hook.** CrewAI runs the tool when a hook raises an error. This hook catches every error itself, blocks the call and gives a `RuntimeWarning`. With `python -W error` the text goes to stderr.

**A tool that fails.** With a model that has no native tool calls, CrewAI runs a tool that raises an error again, up to 8 times, and only the first run is checked. A payment that timed out could go out twice. So wrap each tool that pays, sends or deletes: `tools=[no_retry(issue_refund)]`. It gives the error to the agent as a text, for tools made with `@tool` (also `async`) and for your own `BaseTool` classes. It also turns the cache of CrewAI off for this tool.

**The cache of CrewAI.** CrewAI can answer the same call again from its cache, without the tool. The call is checked again and gets a receipt `ok` with its amount, and a person can be asked again. For a tool with money use `no_retry`: then no answer comes from this cache. CrewAI can still refuse a call after the check (the same input again, or the usage limit of a tool). Such a call did not run, its receipt says `unknown`, and its amount counts toward the limit of the day.

**An `async` tool.** With `kickoff_async` and a model without native tool calls, CrewAI 1.15.54 does not run a tool made with `@tool` from an `async def`: the agent gets the text `<coroutine object …>`. This is so without Stet too. The receipt then says `unknown`.

**Other ways to a tool.** Only the agents of CrewAI call the hooks. A tool that a Flow starts itself, or an agent of LangGraph or OpenAI inside a crew, is not checked. For these use [stet gateway](../../GATEWAY.md).

**Other hooks.** Install Stet last, after you made your crew objects: hooks of a `@CrewBase` class register when its object is made. Hooks inside `scoped_hooks()` always run after Stet, so do not change arguments there. A hook that runs later could change the arguments after the check. The receipt of such a call says `deny`, because nobody checked these arguments, but the call ran.

**More than one agent.** `agents=["Support"]` limits the hooks to the agents with this role. Call `install` once for each agent with its own mandate and its own folder (`cwd=`). White space does not matter, and `Support for {customer}` stands for this role with any value, also in the copies that `kickoff_for_each` makes. An `install` with exactly the role of an agent comes first: `Researcher {topic}` does not take the agent `Researcher Lead` when another `install` names it. So a role that is only `{role}` stands for every agent. An agent that no `install` names is not checked at all: a `RuntimeWarning` names it once. A call without an agent is always checked.

**Several agents in one crew without `agents=`** share one mandate.

Kill switch: set `STET_CERT` (or pass `cert=`) to the agent's certificate. Every check then also checks the certificate: revoked, expired or status unknown means block. `stet act stop` (or `STET_STOP=1`) blocks every call until `stet act resume`. Both block in observe mode too.

Check the receipts later:

```bash
stet agent verify .stet/agent/self-declared.json --receipts .stet/receipts/2026-12-26.jsonl
```

Test: `python examples/crewai/e2e_test.py` (crewai 1.15.54, its real tool path, no LLM): allow, approved and refused asks, deny, a failed call in both modes of CrewAI, an error in the approval step, argument injection (`amount="--observe"`), the kill switch, changed arguments, a tampered receipt, roles with a line break or a value, a tool that says it failed, the cache, async tools.
