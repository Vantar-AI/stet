# Stet hooks for PraisonAI

Two hooks for [PraisonAI](https://github.com/MervinPraison/PraisonAI) agents:

- `before_tool` runs `stet act check`: the call runs only if the agent's mandate allows it. Over `human_approval_over` it asks a person. Outside the mandate or over a limit it is denied, and the attempt gets a `blocked` receipt.
- `after_tool` runs `stet act record`: a signed, hash-chained receipt with hashes of the arguments and the result, never the data.

```python
from stet_hooks import install

install(agent="agent:acme.com/support-bot", mandate="mandate.json",
        approver="person:jane@acme.com", observe=True)   # watch first; observe=False enforces
```

The tool's `amount` and `currency` arguments are checked against the limits (`amount_arg=`, `currency_arg=` to rename). Check the receipts later:

```bash
stet agent verify .stet/agent/certificate.json --receipts .stet/receipts/2026-12-08.jsonl
```

Tested with praisonaiagents 1.8.9 and its `HookRunner` (allow, ask, deny, a failed tool call, a tampered receipt).
