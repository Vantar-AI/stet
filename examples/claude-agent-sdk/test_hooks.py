"""Offline test of stet_hooks.py: the real hook callbacks from stet_hooks(), called with
PreToolUse / PostToolUse inputs as the Claude Agent SDK sends them. No model, no API key.
Run from the repo: python examples/claude-agent-sdk/test_hooks.py (needs claude-agent-sdk and bun)."""
import asyncio, json, os, subprocess, sys, tempfile, warnings
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from claude_agent_sdk import HookMatcher
from stet_hooks import stet_hooks

CLI = ["bun", os.path.join(REPO, "src", "cli.ts")]
AGENT = "agent:acme.com/bot"
MANDATE = {"v": 1, "type": "stet-mandate", "agent": AGENT, "actions": ["search_kb", "issue_refund"],
           "limits": [{"action": "issue_refund", "max_per_action": "250.00", "currency": "USD"}],
           "human_approval_over": "100.00 USD", "signed_by": "person:jane@acme.com"}
fails = []


def check(name, ok):
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fails.append(name)


def stet_folder():
    d = tempfile.mkdtemp(prefix="stet-claude-")
    run = lambda *a: subprocess.run(CLI + list(a), cwd=d, capture_output=True, text=True)
    run("init")
    json.dump(MANDATE, open(os.path.join(d, "mandate.json"), "w"))
    run("agent", "init", "--id", AGENT, "--operator", "Acme", "--domain", "acme.com", "--mandate", "mandate.json")
    assert run("agent", "self-declare").returncode == 0
    return d, run


def receipts(d):
    folder = os.path.join(d, ".stet", "receipts")
    return "".join(open(os.path.join(folder, f)).read() for f in sorted(os.listdir(folder)))


def verify(d, run):
    open(os.path.join(d, "r.jsonl"), "w").write(receipts(d))
    r = json.loads(run("agent", "verify", ".stet/agent/self-declared.json", "--receipts", "r.jsonl", "--offline", "--json").stdout)
    return (r.get("results") or [r])[0]


async def call(hooks, n, tool, inp, response="done", error=None):
    """One tool call as the SDK runs it: PreToolUse, then (if allowed) PostToolUse or PostToolUseFailure."""
    tool_name, tid = f"mcp__shop__{tool}", f"toolu_{n}"
    base = dict(session_id="s1", transcript_path="/tmp/t.jsonl", cwd="/tmp", tool_name=tool_name, tool_input=inp, tool_use_id=tid)
    pre = await hooks["PreToolUse"][0].hooks[0]({**base, "hook_event_name": "PreToolUse"}, tid, {"signal": None})
    out = pre["hookSpecificOutput"]
    if out["permissionDecision"] == "allow":
        if error is None:
            await hooks["PostToolUse"][0].hooks[0]({**base, "hook_event_name": "PostToolUse", "tool_response": response}, tid, {"signal": None})
        else:
            await hooks["PostToolUseFailure"][0].hooks[0]({**base, "hook_event_name": "PostToolUseFailure", "error": error}, tid, {"signal": None})
    print(f"  {tool:14} {json.dumps(inp):55} -> {out['permissionDecision']}: {out['permissionDecisionReason']}")
    return out["permissionDecision"]


async def main():
    # 1. Enforce: allowed calls run, the over-limit call and the refused ask do not.
    d, run = stet_folder()
    asked = []

    def approve(action, args, why):
        asked.append(args.get("order"))
        return "person:jane@acme.com" if args.get("order") == "A-2" else None

    hooks = stet_hooks(agent=AGENT, mandate="mandate.json", stet=" ".join(CLI), cwd=d, approve=approve, matcher="mcp__shop__.*")
    check("hooks are SDK HookMatcher objects", all(isinstance(m, HookMatcher) for v in hooks.values() for m in v))
    print("enforce:")
    check("allowed call runs", await call(hooks, 1, "search_kb", {"q": "refund policy"}) == "allow")
    check("refund under approval limit runs", await call(hooks, 2, "issue_refund", {"order": "A-1", "amount": "50.00", "currency": "USD"}) == "allow")
    check("ask, person approves -> runs", await call(hooks, 3, "issue_refund", {"order": "A-2", "amount": "150.00", "currency": "USD"}) == "allow")
    check("ask, nobody approves -> blocked", await call(hooks, 4, "issue_refund", {"order": "A-5", "amount": "180.00", "currency": "USD"}) == "deny")
    check("over limit -> deny", await call(hooks, 5, "issue_refund", {"order": "A-3", "amount": "900.00", "currency": "USD"}) == "deny")
    check("action outside mandate -> deny", await call(hooks, 6, "delete_account", {"user": "u1"}) == "deny")
    check("failed call runs", await call(hooks, 7, "issue_refund", {"order": "A-4", "amount": "20.00", "currency": "USD"}, error="payment API down") == "allow")
    check("argument injection -> deny", await call(hooks, 8, "issue_refund", {"order": "A-6", "amount": "--observe", "currency": "USD"}) == "deny")
    check("approval asked only for the two asks", asked == ["A-2", "A-5"])
    lines = [json.loads(l) for l in receipts(d).splitlines()]
    print("  receipts:", [(l["action"], l.get("amount"), l["decision"], l["outcome"]) for l in lines])
    check("receipts: allow ok, ask ok, ask blocked, deny blocked, error", [(l["action"], l.get("amount"), l["decision"], l["outcome"]) for l in lines] == [
        ("search_kb", None, "allow", "ok"), ("issue_refund", "50.00", "allow", "ok"), ("issue_refund", "150.00", "ask", "ok"),
        ("issue_refund", "180.00", "ask", "blocked"), ("issue_refund", "900.00", "deny", "blocked"),
        ("delete_account", None, "deny", "blocked"), ("issue_refund", "20.00", "allow", "error"), ("issue_refund", None, "deny", "blocked")])
    check("receipts keep hashes only (no order id)", "A-1" not in receipts(d) and all(len(l.get("args_sha256", "")) == 64 for l in lines))
    check("approved receipt names the person", any(l.get("approved_by") == "person:jane@acme.com" and l["outcome"] == "ok" for l in lines))
    r = verify(d, run)
    print("  verify:", r["status"], r["reasons"], r.get("receipts", {}).get("problems"))
    check("verify passes the enforced receipts", not r.get("receipts", {}).get("problems") and "bad_receipts" not in r["reasons"])

    # 2. Observe: every call runs, the receipt keeps the real decision, verify flags the over-limit one.
    d2, run2 = stet_folder()
    hooks = stet_hooks(agent=AGENT, mandate="mandate.json", stet=" ".join(CLI), cwd=d2, observe=True)
    print("observe:")
    await call(hooks, 1, "issue_refund", {"order": "B-1", "amount": "50.00", "currency": "USD"})
    check("over limit runs in observe mode", await call(hooks, 2, "issue_refund", {"order": "B-2", "amount": "900.00", "currency": "USD"}) == "allow")
    r = verify(d2, run2)
    probs = r.get("receipts", {}).get("problems", [])
    print("  verify:", r["status"], r["reasons"], probs)
    check("verify flags the over-limit call", "bad_receipts" in r["reasons"] and {"over_limit", "unapproved"} <= {p["problem"] for p in probs})
    check("verify flags only that call", len({p["id"] for p in probs}) == 1)

    print(f"\n{'OK' if not fails else 'FAILED'}: {len(fails)} failed")
    sys.exit(1 if fails else 0)


with warnings.catch_warnings():
    warnings.simplefilter("error", RuntimeWarning)  # a missing receipt fails the test
    asyncio.run(main())
