# Stet hooks for PraisonAI

Two hooks for [PraisonAI](https://github.com/MervinPraison/PraisonAI) agents:

- `before_tool` runs `stet act check`: the call runs only if the agent's mandate allows it. Over `human_approval_over` it calls your `approve` function before the tool runs (PraisonAI itself runs a tool on `ask`, so the hook asks). Without an approver, outside the mandate or over a limit it denies, and the attempt gets a `blocked` receipt. Tool arguments that are not a clean amount and currency are denied.
- `after_tool` runs `stet act record`: a signed, hash-chained receipt with hashes of the arguments and the result, never the data.

```python
from stet_hooks import install

def approve(tool, args, why):   # your approval step: Slack, a ticket, a console prompt
    return "person:jane@acme.com" if input(f"{tool} {args}: {why}. Approve? [y/N] ") == "y" else None

install(agent="agent:acme.com/support-bot", mandate="mandate.json",
        approve=approve, observe=True)   # watch first; observe=False enforces
```

The tool's `amount` and `currency` arguments are checked against the limits (`amount_arg=`, `currency_arg=` to rename). Check the receipts later:

```bash
stet agent verify .stet/agent/certificate.json --receipts .stet/receipts/2026-12-08.jsonl
```

In observe mode every call runs and the receipt keeps the real decision, so verify lists what enforcing would stop.

Test: `python examples/praisonai/e2e_test.py` (praisonaiagents 1.8.9, its real `HookRunner`, no LLM): allow, approved and refused asks, deny, a failed call, argument injection (`amount="--observe"`), a tampered receipt.
