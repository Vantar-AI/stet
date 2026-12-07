"""End-to-end test of stet_hooks.py with the real PraisonAI HookRunner (no LLM).
Run from the repo: python examples/praisonai/e2e_test.py (needs praisonaiagents and bun)."""
import json, os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from praisonaiagents.hooks import HookEvent, HookRunner
from praisonaiagents.hooks.registry import get_default_registry
from praisonaiagents.hooks.events import BeforeToolInput, AfterToolInput
import stet_hooks

STET = f"bun {os.path.join(REPO, 'src', 'cli.ts')}"
d = tempfile.mkdtemp(prefix="stet-praison-")
run = lambda *a: subprocess.run(["bun", os.path.join(REPO, "src", "cli.ts"), *a], cwd=d, capture_output=True, text=True)
run("init")
json.dump({"v": 1, "type": "stet-mandate", "agent": "agent:acme.com/bot", "actions": ["search_kb", "issue_refund"],
           "limits": [{"action": "issue_refund", "max_per_action": "250.00", "currency": "USD"}],
           "human_approval_over": "100.00 USD", "signed_by": "person:jane@acme.com"}, open(os.path.join(d, "mandate.json"), "w"))
run("agent", "init", "--id", "agent:acme.com/bot", "--operator", "Acme", "--domain", "acme.com", "--mandate", "mandate.json")
print("self-declare:", run("agent", "self-declare").returncode)

asked = []
def approve(tool, args, why):
    asked.append(args.get("order"))
    return "person:jane@acme.com" if args.get("order") == "A-2" else None
stet_hooks.install(agent="agent:acme.com/bot", mandate="mandate.json", stet=STET, cwd=d, approve=approve)
runner = HookRunner(get_default_registry())
base = dict(session_id="s1", cwd=d, timestamp="t", agent_name="bot")

def call(tool, inp, output="done", error=None):
    b = runner.execute_sync(HookEvent.BEFORE_TOOL, BeforeToolInput(event_name="before_tool", tool_name=tool, tool_input=inp, **base))
    dec = b[-1].output.decision if b and b[-1].output else None
    reason = b[-1].output.reason if b and b[-1].output else None
    if dec in ("allow", "ask", None):  # PraisonAI runs the tool on these
        runner.execute_sync(HookEvent.AFTER_TOOL, AfterToolInput(event_name="after_tool", tool_name=tool, tool_input=inp, tool_output=output, tool_error=error, **base))
    print(f"{tool:14} {json.dumps(inp):45} -> {dec}: {reason}")

call("search_kb", {"q": "refund policy"})
call("issue_refund", {"order": "A-1", "amount": "50.00", "currency": "USD"})
call("issue_refund", {"order": "A-2", "amount": "150.00", "currency": "USD"})
call("issue_refund", {"order": "A-3", "amount": "900.00", "currency": "USD"})
call("delete_account", {"user": "u1"})
call("issue_refund", {"order": "A-4", "amount": "20.00", "currency": "USD"}, output=None, error="payment API down")
call("issue_refund", {"order": "A-5", "amount": "180.00", "currency": "USD"})
call("issue_refund", {"order": "A-6", "amount": "--observe", "currency": "USD"})
call("issue_refund", {"order": "A-7", "amount": "900.00", "currency": "--outcome=blocked"})
call("issue_refund", {"order": "A-8", "amount": 50.0, "currency": "USD"})
print("approval asked for:", asked)

lines = open(os.path.join(d, ".stet", "receipts", sorted(os.listdir(os.path.join(d, ".stet", "receipts")))[0])).read()
print("receipts written:", lines.count("\n"), "| raw order id in receipts:", "A-1" in lines)
print("outcomes:", [(json.loads(l).get("amount"), json.loads(l)["decision"], json.loads(l)["outcome"], json.loads(l).get("approved_by")) for l in lines.splitlines()])
open(os.path.join(d, "r.jsonl"), "w").write(lines)
v = run("agent", "verify", ".stet/agent/self-declared.json", "--receipts", "r.jsonl", "--offline", "--json")
r = json.loads(v.stdout); r = (r.get("results") or [r])[0]
print("verify:", r["status"], r["reasons"], r.get("receipts", {}).get("problems"))
# tamper: change an amount in a receipt
t = lines.replace('"amount":"50.00"', '"amount":"5.00"', 1)
open(os.path.join(d, "t.jsonl"), "w").write(t)
r = json.loads(run("agent", "verify", ".stet/agent/self-declared.json", "--receipts", "t.jsonl", "--offline", "--json").stdout); r = (r.get("results") or [r])[0]
print("tampered:", r["reasons"], [p["problem"] for p in r.get("receipts", {}).get("problems", [])])
