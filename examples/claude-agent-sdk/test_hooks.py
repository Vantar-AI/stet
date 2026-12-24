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
    # {}: no objection. The SDK's own permission check decides then; here every tool is an allowed one.
    out = pre["hookSpecificOutput"] if pre else {"permissionDecision": "allow", "permissionDecisionReason": "no objection ({})"}
    check("the hook never answers allow itself", pre == {} or out["permissionDecision"] == "deny")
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
    check("receipts: allow ok, ask ok, ask blocked, deny blocked, unknown", [(l["action"], l.get("amount"), l["decision"], l["outcome"]) for l in lines] == [
        ("search_kb", None, "allow", "ok"), ("issue_refund", "50.00", "allow", "ok"), ("issue_refund", "150.00", "ask", "ok"),
        ("issue_refund", "180.00", "ask", "blocked"), ("issue_refund", "900.00", "deny", "blocked"),
        ("delete_account", None, "deny", "blocked"), ("issue_refund", "20.00", "allow", "unknown"), ("issue_refund", None, "deny", "blocked")])
    check("receipts keep hashes only (no order id)", "A-1" not in receipts(d) and all(len(l.get("args_sha256", "")) == 64 for l in lines))
    check("approved receipt names the person", any(l.get("approved_by") == "person:jane@acme.com" and l["outcome"] == "ok" for l in lines))
    r = verify(d, run)
    print("  verify:", r["status"], r["reasons"], r.get("receipts", {}).get("problems"))
    check("verify passes the enforced receipts", not r.get("receipts", {}).get("problems") and "bad_receipts" not in r["reasons"])

    # 2. Observe: every call runs, the receipt keeps the real decision, verify flags the over-limit one.
    d2, run2 = stet_folder()
    hooks = stet_hooks(agent=AGENT, mandate="mandate.json", stet=" ".join(CLI), cwd=d2, observe=True, matcher="mcp__shop__.*")
    print("observe:")
    await call(hooks, 1, "issue_refund", {"order": "B-1", "amount": "50.00", "currency": "USD"})
    check("over limit runs in observe mode", await call(hooks, 2, "issue_refund", {"order": "B-2", "amount": "900.00", "currency": "USD"}) == "allow")
    r = verify(d2, run2)
    probs = r.get("receipts", {}).get("problems", [])
    print("  verify:", r["status"], r["reasons"], probs)
    check("verify flags the over-limit call", "bad_receipts" in r["reasons"] and {"over_limit", "unapproved"} <= {p["problem"] for p in probs})
    check("verify flags only that call", len({p["id"] for p in probs}) == 1)
    # Without a matcher that names the server, and without servers=, the full tool name is checked: not in the mandate.
    other = stet_hooks(agent=AGENT, mandate="mandate.json", stet=" ".join(CLI), cwd=d2)
    check("a server that nobody named -> deny", await call(other, 3, "search_kb", {"q": "x"}) == "deny")

    # 3. Signed approvals (the mandate lists approvers) and the kill switch (STET_CERT, stet act stop).
    d3, run3 = stet_folder()
    keydir = tempfile.mkdtemp(prefix="stet-jane-")
    run3("person", "keygen", "--out", keydir)
    m = dict(MANDATE, approvers=[{"id": "person:jane@acme.com", "key": open(os.path.join(keydir, "person.pub.pem")).read()}])
    json.dump(m, open(os.path.join(d3, "mandate.json"), "w"))
    run3("agent", "init", "--id", AGENT, "--operator", "Acme", "--domain", "acme.com", "--mandate", "mandate.json")
    assert run3("agent", "self-declare").returncode == 0
    os.environ["STET_CERT"] = ".stet/agent/self-declared.json"
    os.environ["STET_ALLOW_SELF_DECLARED"] = "1"  # since 0.24; not needed with a Stet certificate
    guard_ref = {}

    async def approve_signed(action, args, why):
        g = guard_ref["g"]
        if args.get("order") == "C-2":   # the person signs exactly this call
            return await g.sign_approval(action, args, "person:jane@acme.com", os.path.join(keydir, "person.pem"))
        if args.get("order") == "C-3":   # signed for another amount: must not run
            return await g.sign_approval(action, dict(args, amount="101.00"), "person:jane@acme.com", os.path.join(keydir, "person.pem"))
        if args.get("order") == "C-5":   # the same approval for two calls: only the first may run
            if "C-5" not in guard_ref:
                guard_ref["C-5"] = await g.sign_approval(action, args, "person:jane@acme.com", os.path.join(keydir, "person.pem"))
            return guard_ref["C-5"]
        return "person:jane@acme.com"    # a name only: runs, but verify says unapproved (the mandate lists approvers)

    from stet_hooks import StetGuard
    guard_ref["g"] = StetGuard(AGENT, "mandate.json", stet=" ".join(CLI), cwd=d3, servers=["shop"])
    hooks = stet_hooks(agent=AGENT, mandate="mandate.json", stet=" ".join(CLI), cwd=d3, approve=approve_signed, matcher="mcp__shop__.*")
    print("signed approvals + kill switch:")
    check("STET_CERT: allowed call runs with the certificate checked", await call(hooks, 1, "search_kb", {"q": "x"}) == "allow")
    check("signed approval -> runs", await call(hooks, 2, "issue_refund", {"order": "C-2", "amount": "150.00", "currency": "USD"}) == "allow")
    check("approval for another amount -> blocked", await call(hooks, 3, "issue_refund", {"order": "C-3", "amount": "150.00", "currency": "USD"}) == "deny")
    check("name-only approval still runs (old path)", await call(hooks, 4, "issue_refund", {"order": "C-4", "amount": "150.00", "currency": "USD"}) == "allow")
    check("one approval, first call -> runs", await call(hooks, 41, "issue_refund", {"order": "C-5", "amount": "150.00", "currency": "USD"}) == "allow")
    check("one approval, second call -> blocked (nonce reserved)", await call(hooks, 42, "issue_refund", {"order": "C-5", "amount": "150.00", "currency": "USD"}) == "deny")
    # A call without a tool_use_id never shares a pending entry: its record counts as unchecked (deny).
    g = guard_ref["g"]
    runs, _ = await g.before("mcp__shop__search_kb", {"q": "no id"}, "")
    await g.after("mcp__shop__search_kb", {"q": "no id"}, "", result="x")
    check("no tool_use_id -> the record is unchecked (deny), no shared entry", runs and "" not in g.pending)
    run3("act", "stop", "--reason", "incident")
    observe = stet_hooks(agent=AGENT, mandate="mandate.json", stet=" ".join(CLI), cwd=d3, observe=True)
    check("stopped -> denied, even in observe mode", await call(observe, 5, "search_kb", {"q": "y"}) == "deny")
    run3("act", "resume")
    check("resumed -> runs", await call(hooks, 6, "search_kb", {"q": "z"}) == "allow")
    os.environ["STET_CERT"] = os.path.join(d3, "missing.json")
    hooks = stet_hooks(agent=AGENT, mandate="mandate.json", stet=" ".join(CLI), cwd=d3, matcher="mcp__shop__.*")
    check("unreadable certificate -> denied", await call(hooks, 7, "search_kb", {"q": "w"}) == "deny")
    del os.environ["STET_CERT"]
    lines = [json.loads(l) for l in receipts(d3).splitlines()]
    signed = [l for l in lines if l.get("approval")]
    check("two receipts carry a signed approval (C-2, first C-5)", len(signed) == 2 and all(l["approved_by"] == "person:jane@acme.com" for l in signed))
    r = verify(d3, run3)
    probs = r.get("receipts", {}).get("problems", [])
    print("  verify:", r["status"], r["reasons"], probs)
    name_only = [l["id"] for l in lines if l.get("approved_by") and not l.get("approval") and l["outcome"] == "ok"]
    unchecked = [l["id"] for l in lines if l["action"] == "search_kb" and l["decision"] == "deny" and l["outcome"] == "ok"]
    check("verify: only the name-only approval and the call without id are unapproved",
          sorted((p["id"], p["problem"]) for p in probs) == sorted([(name_only[0], "unapproved"), (unchecked[0], "unapproved")]))
    check("every receipt has started_at", all(l.get("started_at") for l in lines))

    # Exit 1 with a receipt is "recorded, with a problem", never "no receipt".
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        await g.record("search_kb", {"q": "odd"}, "allow", "ok", approver="jane")
    check("an odd flag: the receipt is there and the warning says so", len(seen) == 1 and "receipt written" in str(seen[0].message) and "--approved-by" in str(seen[0].message))

    print(f"\n{'OK' if not fails else 'FAILED'}: {len(fails)} failed")
    sys.exit(1 if fails else 0)


with warnings.catch_warnings():
    warnings.simplefilter("error", RuntimeWarning)  # a missing receipt fails the test
    asyncio.run(main())
