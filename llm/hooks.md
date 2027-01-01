# Stet: hooks

What it is for: check each tool call against a mandate from inside your own agent code, and write a signed receipt.

A hook runs inside the agent. So a broken agent can skip it. When the agent uses MCP, `stet gateway` is stronger (`gateway.md`). Both use the same mandate and the same decision.

## 1. The three steps around a call

1. Before the call: `stet act check --reserve`. Exit 0: run it. Exit 3: do not run it. Exit 4: a person must approve first.
2. Run the tool only after exit 0.
3. After the call: `stet act record`, always, also for a call that failed or did not run.

```sh
mkdir bot && cd bot
stet init
# exit 0
cat > mandate.json <<'EOF'
{
  "v": 1,
  "type": "stet-mandate",
  "agent": "agent:example.com/support-bot",
  "signed_by": "person:owner@example.com",
  "actions": ["answer_questions", "refund"],
  "limits": [{ "action": "refund", "max_per_action": "50.00", "max_per_day": "100.00", "currency": "USD" }],
  "amount_actions": ["refund"],
  "human_approval_over": "30.00 USD",
  "expires": "2030-12-31"
}
EOF
export STET_MANDATE=mandate.json
echo '{"order":"A1","amount":"20.00","currency":"USD"}' > args.json
stet act check --action refund --amount 20.00 --currency USD --args-file args.json --agent agent:example.com/support-bot --reserve > check.json
# exit 0
cat check.json
# shows "decision": "allow"
# shows "reservation"
```

`--reserve` holds the amount against the daily limit, so two calls at the same moment cannot both take the last amount. When the mandate has none of `max_per_day`, `approval_sum_by`, `once_by` and `max_calls` for the action, there is no `reservation` in the answer: leave the flag out in the next step.

Now run the tool. Then record it with the same action, amount, currency and arguments:

```sh
RESERVATION=$(node -p 'JSON.parse(require("fs").readFileSync("check.json")).reservation')
echo '{"refund":"done"}' > result.json
stet act record --action refund --amount 20.00 --currency USD --args-file args.json --result-file result.json --agent agent:example.com/support-bot --decision allow --outcome ok --reservation "$RESERVATION"
# exit 0
# shows "ok": true
```

The receipt has only hashes of the arguments and of the result.

| `--outcome` | When | Counts for the day |
|---|---|---|
| `ok` | The tool answered | yes |
| `error` | The tool says that it did nothing | no |
| `unknown` | A timeout, a crash, or an error after a part of the work | yes, until midnight UTC |
| `blocked` | The call did not run | no |

## 2. A call that is denied

```sh
stet act check --action refund --amount 80.00 --currency USD --agent agent:example.com/support-bot --reserve
# exit 3
# shows is over the limit of 50.00 per refund
stet act record --action refund --amount 80.00 --currency USD --agent agent:example.com/support-bot --decision deny --outcome blocked
# exit 0
stet act check --action delete_account --agent agent:example.com/support-bot
# exit 3
# shows is not in the mandate's actions
```

Give the text of `why` to the model as the result of the tool. Do not try again with another name or in parts.

## 3. A call that a person must approve

```sh
stet act check --action refund --amount 40.00 --currency USD --agent agent:example.com/support-bot --reserve
# exit 4
# shows "decision": "ask"
```

Show the call to the person and wait. Then there are two ways.

- **Signed approval.** The mandate lists the person in `approvers` (`gateway.md` shows the field). The person runs `stet act approve` and gives you the file. Run the check again with `--approval approval.json`: exit 0 means that the approval fits. Record with `--decision ask --approval approval.json`. The approval is good for one call.
- **A name only.** Works when the mandate lists no `approvers`. Your program asks the person, for example in a chat, and the person says yes. The name is a claim, not a proof:

```sh
# PERSON ONLY: the program runs this after the owner said yes to this call
stet act check --action refund --amount 40.00 --currency USD --agent agent:example.com/support-bot --reserve --approved-by person:owner@example.com > check.json
# exit 4
RESERVATION=$(node -p 'JSON.parse(require("fs").readFileSync("check.json")).reservation')
stet act record --action refund --amount 40.00 --currency USD --agent agent:example.com/support-bot --decision ask --approved-by person:owner@example.com --outcome ok --reservation "$RESERVATION"
# exit 0
```

If the person says no, record `--decision ask --outcome blocked`.

## 4. Look at the receipts

```sh
stet receipts verify
# exit 0
# shows "count": 3
```

## 5. Ready hooks for four SDKs

Each one is a Python file that runs the steps above. Copy it from the repository into your project. It needs the `stet` command and a folder with `stet init`.

| SDK | File | Use |
|---|---|---|
| Claude Agent SDK | `examples/claude-agent-sdk/stet_hooks.py` | `hooks=stet_hooks(agent=…, mandate=…, matcher="mcp__shop__.*")` |
| OpenAI Agents SDK | `examples/openai-agents-sdk/stet_guardrails.py` | `guard = StetGuard(agent=…, mandate=…)`, then `@function_tool(**guard.tool_options())` |
| PraisonAI | `examples/praisonai/stet_hooks.py` | `install(agent=…, mandate=…)` |
| CrewAI | `examples/crewai/stet_hooks.py` | `install(agent=…, mandate=…)`, and `tools=[no_retry(refund)]` for each tool that pays, sends or deletes |

```sh
# NOT RUN IN THE TEST: it needs the network
curl -fsSLO https://raw.githubusercontent.com/Vantar-AI/stet/main/examples/claude-agent-sdk/stet_hooks.py
```

Claude Agent SDK:

```python
from claude_agent_sdk import ClaudeAgentOptions
from stet_hooks import stet_hooks

def approve(action, args, why):  # ask the person here; None means no
    return None

options = ClaudeAgentOptions(
    mcp_servers={"shop": shop_server},
    allowed_tools=["mcp__shop__issue_refund"],
    hooks=stet_hooks(agent="agent:example.com/support-bot", mandate="mandate.json",
                     approve=approve, matcher="mcp__shop__.*", observe=True),
)
```

- Put every tool into `allowed_tools`. The hook only takes away: it never gives a permission.
- The action is the tool name without `mcp__shop__`, but only for the servers that `matcher` or `servers=["shop"]` names.
- `observe=True` blocks nothing and writes down the real decision. Set `observe=False` when the receipts look right.
- `sign_approval()` in the files for the Claude and the OpenAI SDK signs an approval with the key of a person, also when `STET_AGENT` names the agent of the program. The host program may call it only after a real person said yes to this call. Never give the model a tool that calls it.
- A tool that fails has the outcome `unknown`. `failed_outcome="error"` does not count it. Use that only for tools that never do half of a job.
- `cert=` or `STET_CERT`: each check then also looks at the certificate of the agent. A self-declared one needs `STET_ALLOW_SELF_DECLARED=1`.

## Usual mistakes

- **No receipt for a call that failed.** Record it, with `unknown` when you are not sure. The reservation else counts until midnight UTC.
- **`first_time_by` and a receipt with only the hash.** The payee is then not in the receipt, so the next payment to it waits for a person again. Give the arguments with `--args-file` to `stet act record`, and `--mandate`.
- **A receipt without the amount.** Then the sum of the day is not known, and each call with a daily limit is denied until a person repairs it (`errors.md`).
- **The check and the tool get different arguments.** Give both the same values.
- **`--reserve` without `--agent`.** `BAD_ARGS`, exit 2. Exit 2 is not a yes: do not run the tool.
- **`--approved-by` with the name of a person who was not asked.** Never do this.
- **Exit 4 with `--approved-by`.** That is right: the decision stays `ask`. With a daily limit the answer has a `reservation`: then run the tool.
