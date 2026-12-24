"""Offline test of stet_guardrails.py: a real Agents SDK run (Runner.run) with the SDK's own
ScriptedModel, which asks for one tool call per run. No model API, no API key.
Run from the repo: python examples/openai-agents-sdk/test_guardrails.py (needs openai-agents and bun)."""
import asyncio, json, os, subprocess, sys, tempfile, warnings
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from agents import Agent, Runner, function_tool, set_tracing_disabled
from agents.testing import ScriptedModel, assistant_message, function_call
from stet_guardrails import StetGuard

set_tracing_disabled(True)
CLI = ["bun", os.path.join(REPO, "src", "cli.ts")]
AGENT = "agent:acme.com/bot"
MANDATE = {"v": 1, "type": "stet-mandate", "agent": AGENT, "actions": ["search_kb", "issue_refund"],
           "limits": [{"action": "issue_refund", "max_per_action": "250.00", "currency": "USD"}],
           "human_approval_over": "100.00 USD", "signed_by": "person:jane@acme.com"}
fails, ran = [], []


def check(name, ok):
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fails.append(name)


def stet_folder():
    d = tempfile.mkdtemp(prefix="stet-openai-")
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


def make_agent(guard):
    @function_tool(**guard.tool_options())
    def search_kb(q: str) -> str:
        """Search the help center."""
        ran.append(q)
        return "Refunds within 30 days."

    @function_tool(**guard.tool_options())
    def issue_refund(order: str, amount: str, currency: str) -> str:
        """Refund an order."""
        ran.append(order)
        if order == "A-4":
            raise RuntimeError("payment API down")
        return f"refunded {amount} {currency} for {order}"

    @function_tool(**guard.tool_options())
    def delete_account(user: str) -> str:
        """Delete a user account."""
        ran.append(user)
        return "deleted"

    return Agent(name="support", instructions="Help customers.", tools=[search_kb, issue_refund, delete_account])


async def call(agent, n, tool, args):
    model = ScriptedModel([[function_call(tool, args, call_id=f"call_{n}")], [assistant_message("done")]])
    result = await Runner.run(agent.clone(model=model), "go")
    outputs = [i.output for i in result.new_items if i.type == "tool_call_output_item"]
    print(f"  {tool:14} {json.dumps(args):55} -> {outputs[0] if outputs else None}")
    return outputs[0] if outputs else None


async def main():
    # 1. Enforce: allowed calls run, the over-limit call and the refused ask do not.
    d, run = stet_folder()
    asked = []

    def approve(tool, args, why):
        asked.append(args.get("order"))
        return "person:jane@acme.com" if args.get("order") == "A-2" else None

    agent = make_agent(StetGuard(agent=AGENT, mandate="mandate.json", stet=" ".join(CLI), cwd=d, approve=approve))
    print("enforce:")
    await call(agent, 1, "search_kb", {"q": "refund policy"})
    await call(agent, 2, "issue_refund", {"order": "A-1", "amount": "50.00", "currency": "USD"})
    await call(agent, 3, "issue_refund", {"order": "A-2", "amount": "150.00", "currency": "USD"})
    out = await call(agent, 4, "issue_refund", {"order": "A-5", "amount": "180.00", "currency": "USD"})
    check("ask, nobody approves -> model gets the reason", out.startswith("stet: a person must approve"))
    out = await call(agent, 5, "issue_refund", {"order": "A-3", "amount": "900.00", "currency": "USD"})
    check("over limit -> model gets the reason", "over the limit" in out)
    await call(agent, 6, "delete_account", {"user": "u1"})
    await call(agent, 7, "issue_refund", {"order": "A-4", "amount": "20.00", "currency": "USD"})
    await call(agent, 8, "issue_refund", {"order": "A-6", "amount": "--observe", "currency": "USD"})
    check("only allowed and approved calls ran", ran == ["refund policy", "A-1", "A-2", "A-4"])
    check("approval asked only for the two asks", asked == ["A-2", "A-5"])
    lines = [json.loads(l) for l in receipts(d).splitlines()]
    got = [(l["action"], l.get("amount"), l["decision"], l["outcome"]) for l in lines]
    print("  receipts:", got)
    check("receipts: allow ok, ask ok, ask blocked, deny blocked, unknown", got == [
        ("search_kb", None, "allow", "ok"), ("issue_refund", "50.00", "allow", "ok"), ("issue_refund", "150.00", "ask", "ok"),
        ("issue_refund", "180.00", "ask", "blocked"), ("issue_refund", "900.00", "deny", "blocked"),
        ("delete_account", None, "deny", "blocked"), ("issue_refund", "20.00", "allow", "unknown"), ("issue_refund", None, "deny", "blocked")])
    check("receipts keep hashes only (no order id)", "A-1" not in receipts(d) and all(len(l.get("args_sha256", "")) == 64 for l in lines))
    check("approved receipt names the person", lines[2].get("approved_by") == "person:jane@acme.com")
    r = verify(d, run)
    print("  verify:", r["status"], r["reasons"], r.get("receipts", {}).get("problems"))
    check("verify passes the enforced receipts", not r.get("receipts", {}).get("problems") and "bad_receipts" not in r["reasons"])

    # 2. Observe: every call runs, the receipt keeps the real decision, verify flags the over-limit one.
    d2, run2 = stet_folder()
    ran.clear()
    agent = make_agent(StetGuard(agent=AGENT, mandate="mandate.json", stet=" ".join(CLI), cwd=d2, observe=True))
    print("observe:")
    await call(agent, 1, "issue_refund", {"order": "B-1", "amount": "50.00", "currency": "USD"})
    await call(agent, 2, "issue_refund", {"order": "B-2", "amount": "900.00", "currency": "USD"})
    check("over limit runs in observe mode", ran == ["B-1", "B-2"])
    r = verify(d2, run2)
    probs = r.get("receipts", {}).get("problems", [])
    print("  verify:", r["status"], r["reasons"], probs)
    check("verify flags the over-limit call", "bad_receipts" in r["reasons"] and {"over_limit", "unapproved"} <= {p["problem"] for p in probs})
    check("verify flags only that call", len({p["id"] for p in probs}) == 1)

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
    ref = {}

    async def approve_signed(tool, args, why):
        key = os.path.join(keydir, "person.pem")
        if args.get("order") == "C-2":   # the person signs exactly this call
            return await ref["g"].sign_approval(tool, args, "person:jane@acme.com", key)
        if args.get("order") == "C-3":   # signed for another amount: must not run
            return await ref["g"].sign_approval(tool, dict(args, amount="101.00"), "person:jane@acme.com", key)
        if args.get("order") == "C-5":   # the same approval for two calls: only the first may run
            if "C-5" not in ref:
                ref["C-5"] = await ref["g"].sign_approval(tool, args, "person:jane@acme.com", key)
            return ref["C-5"]
        return "person:jane@acme.com"    # a name only: runs, but verify says unapproved (the mandate lists approvers)

    ref["g"] = StetGuard(agent=AGENT, mandate="mandate.json", stet=" ".join(CLI), cwd=d3, approve=approve_signed)
    agent = make_agent(ref["g"])
    ran.clear()
    print("signed approvals + kill switch:")
    await call(agent, 1, "search_kb", {"q": "x"})
    await call(agent, 2, "issue_refund", {"order": "C-2", "amount": "150.00", "currency": "USD"})
    out = await call(agent, 3, "issue_refund", {"order": "C-3", "amount": "150.00", "currency": "USD"})
    check("approval for another amount -> model gets the reason", out.startswith("stet: the approval is not valid"))
    await call(agent, 4, "issue_refund", {"order": "C-4", "amount": "150.00", "currency": "USD"})
    await call(agent, 41, "issue_refund", {"order": "C-5", "amount": "150.00", "currency": "USD"})
    out = await call(agent, 42, "issue_refund", {"order": "C-5", "amount": "150.00", "currency": "USD"})
    check("one approval, second call -> rejected", out.startswith("stet: the approval is not valid"))
    run3("act", "stop", "--reason", "incident")
    out = await call(make_agent(StetGuard(agent=AGENT, mandate="mandate.json", stet=" ".join(CLI), cwd=d3, observe=True)), 5, "search_kb", {"q": "y"})
    check("stopped -> rejected, even in observe mode", "stopped by the operator" in out)
    run3("act", "resume")
    await call(agent, 6, "search_kb", {"q": "z"})
    os.environ["STET_CERT"] = os.path.join(d3, "missing.json")
    out = await call(make_agent(StetGuard(agent=AGENT, mandate="mandate.json", stet=" ".join(CLI), cwd=d3)), 7, "search_kb", {"q": "w"})
    check("unreadable certificate -> rejected", out.startswith("stet: --cert"))
    del os.environ["STET_CERT"]
    check("only the allowed, signed and name-only calls ran", ran == ["x", "C-2", "C-4", "C-5", "z"])
    lines = [json.loads(l) for l in receipts(d3).splitlines()]
    signed = [l for l in lines if l.get("approval")]
    check("two receipts carry a signed approval (C-2, first C-5)", len(signed) == 2 and all(l["approved_by"] == "person:jane@acme.com" for l in signed))
    check("every receipt has started_at", all(l.get("started_at") for l in lines))
    r = verify(d3, run3)
    probs = r.get("receipts", {}).get("problems", [])
    print("  verify:", r["status"], r["reasons"], probs)
    name_only = [l["id"] for l in lines if l.get("approved_by") and not l.get("approval") and l["outcome"] == "ok"]
    check("verify: only the name-only approval is unapproved", [(p["id"], p["problem"]) for p in probs] == [(name_only[0], "unapproved")])

    # Exit 1 with a receipt is "recorded, with a problem", never "no receipt".
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        await StetGuard(agent=AGENT, mandate="mandate.json", stet=" ".join(CLI), cwd=d3).record("search_kb", {"q": "odd"}, "allow", "ok", approver="jane")
    check("an odd flag: the receipt is there and the warning says so", len(seen) == 1 and "receipt written" in str(seen[0].message) and "--approved-by" in str(seen[0].message))

    print(f"\n{'OK' if not fails else 'FAILED'}: {len(fails)} failed")
    sys.exit(1 if fails else 0)


with warnings.catch_warnings():
    warnings.simplefilter("error", RuntimeWarning)  # a missing receipt fails the test
    asyncio.run(main())
