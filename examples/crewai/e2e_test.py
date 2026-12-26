"""End-to-end test of stet_hooks.py with the real CrewAI tool path (no LLM: the model's tool calls are written here).
Run from the repo: python examples/crewai/e2e_test.py (needs crewai and bun)."""
import asyncio, json, os, subprocess, sys, tempfile, warnings
os.environ["CREWAI_DISABLE_TELEMETRY"] = os.environ["OTEL_SDK_DISABLED"] = "true"
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from crewai.hooks import ToolCallHookContext, register_before_tool_call_hook
from crewai.hooks.tool_hooks import clear_all_tool_call_hooks
from crewai.tools import tool
from crewai.agents.parser import AgentAction
from crewai.utilities.agent_utils import execute_single_native_tool_call
from crewai.utilities.tool_utils import aexecute_tool_and_check_finality, execute_tool_and_check_finality
import stet_hooks

CLI = ["bun", os.path.join(REPO, "src", "cli.ts")]
d = tempfile.mkdtemp(prefix="stet-crewai-")
A, JANE = "agent:acme.com/bot", "person:jane@acme.com"
def run(*a):
    return subprocess.run([*CLI, *a], cwd=d, capture_output=True, text=True)
with open(os.path.join(d, "mandate.json"), "w") as f:
    json.dump({"v": 1, "type": "stet-mandate", "agent": A, "actions": ["search_kb", "issue_refund"],
               "limits": [{"action": "issue_refund", "max_per_action": "250.00", "max_per_day": "400.00", "currency": "USD"}],
               "human_approval_over": "100.00 USD", "signed_by": JANE}, f)
assert run("init").returncode == 0
assert run("agent", "init", "--id", A, "--operator", "Acme", "--domain", "acme.com", "--mandate", "mandate.json").returncode == 0
assert run("agent", "self-declare").returncode == 0

ran = []
@tool("search_kb")
def search_kb(q: str) -> str:
    """Search."""
    ran.append(q)
    return "found"
@tool("issue_refund")
def issue_refund(order: str, amount: str, currency: str) -> str:
    """Refund."""
    ran.append(order)
    if order == "A-4":
        raise RuntimeError("payment API down")
    return f"refunded {amount}"
@tool("delete_account")
def delete_account(user: str) -> str:
    """Delete."""
    ran.append(user)
    return "deleted"
TOOLS = [search_kb, issue_refund, delete_account]

def approve(name, args, why):
    if args.get("order") == "A-9":
        raise RuntimeError("Slack is down")  # CrewAI alone would now run the tool
    return JANE if args.get("order") == "A-2" else None

stet_hooks.install(agent=A, mandate="mandate.json", stet=" ".join(CLI), cwd=d, approve=approve)
n = 0
def call(name, **args):
    """One tool call as the model sends it, through the function that CrewAI's executor uses."""
    global n
    n += 1
    before = len(ran)
    r = execute_single_native_tool_call(
        {"id": f"c{n}", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}},
        available_functions={t.name: t.run for t in TOOLS}, original_tools=TOOLS,
        structured_tools=[t.to_structured_tool() for t in TOOLS], tools_handler=None, agent=None, task=None, crew=None,
        event_source=None, printer=None, verbose=False)
    return len(ran) > before, r.result

def text_call(name, tools=TOOLS, **args):
    """The same for a model without native tool calls: it writes the call as text."""
    before = len(ran)
    body = json.dumps(args)
    st = [t.to_structured_tool() for t in tools]
    r = execute_tool_and_check_finality(AgentAction("", name, body, f"Action: {name}\nAction Input: {body}"), st)
    return len(ran) - before, r.result

def check(what, got, want):
    assert got == want, f"{what}: got {got}, want {want}"
    print("ok  ", what)

check("allowed", call("search_kb", q="refund policy")[0], True)
check("under the limit", call("issue_refund", order="A-1", amount="50.00", currency="USD")[0], True)
check("a person approved", call("issue_refund", order="A-2", amount="150.00", currency="USD")[0], True)
did, text = call("issue_refund", order="A-3", amount="900.00", currency="USD")
check("over the limit", did, False)
check("the agent reads why", "stet:" in str(text), True)
check("not in the mandate", call("delete_account", user="u1")[0], False)
check("nobody approved", call("issue_refund", order="A-5", amount="180.00", currency="USD")[0], False)
check("a flag as an amount", call("issue_refund", order="A-6", amount="--observe", currency="USD")[0], False)
check("a tool that fails ran", call("issue_refund", order="A-4", amount="20.00", currency="USD")[0], True)
with warnings.catch_warnings(record=True) as w:
    warnings.simplefilter("always")
    check("an error in the approval step blocks", call("issue_refund", order="A-9", amount="150.00", currency="USD")[0], False)
    check("and says so", any("was blocked" in str(x.message) for x in w), True)
check("text mode: allowed", text_call("search_kb", q="text")[0], 1)
did, text = text_call("issue_refund", order="A-7", amount="900.00", currency="USD")
check("text mode: over the limit", (did, "stet:" in str(text)), (0, True))
check("text mode: CrewAI runs a failed tool again and again", text_call("issue_refund", order="A-4", amount="1.00", currency="USD")[0] > 1, True)
check("text mode: not with no_retry", text_call("issue_refund", tools=[stet_hooks.no_retry(issue_refund)], order="A-4", amount="2.00", currency="USD")[0], 1)
run("act", "stop", "--reason", "test")
check("the kill switch", call("search_kb", q="again")[0], False)
run("act", "resume")
check("it runs again", call("search_kb", q="third")[0], True)

path = os.path.join(d, ".stet", "receipts")
lines = "".join(open(os.path.join(path, f)).read() for f in sorted(os.listdir(path)))
acts = [json.loads(l) for l in lines.splitlines() if json.loads(l).get("kind") == "act"]
got = [(r.get("amount"), r["decision"], r["outcome"]) for r in acts if r["action"] == "issue_refund"]
check("receipts of the refunds", got[:3], [("50.00", "allow", "ok"), ("150.00", "ask", "ok"), ("900.00", "deny", "blocked")])
check("a failed call counts", [x for x in got if x[2] == "unknown"], [("20.00", "allow", "unknown"), ("1.00", "allow", "unknown"), ("2.00", "allow", "unknown")])
check("no argument text in the log", "A-1" in lines, False)
with open(os.path.join(d, "r.jsonl"), "w") as f:
    f.write(lines)
r = json.loads(run("agent", "verify", ".stet/agent/self-declared.json", "--receipts", "r.jsonl", "--offline", "--json").stdout)["results"][0]
check("verify", (r["status"], r["receipts"]["problems"]), ("self_declared", []))
with open(os.path.join(d, "t.jsonl"), "w") as f:
    f.write(lines.replace('"amount":"50.00"', '"amount":"5.00"', 1))
r = json.loads(run("agent", "verify", ".stet/agent/self-declared.json", "--receipts", "t.jsonl", "--offline", "--json").stdout)["results"][0]
check("a changed receipt is found", "bad_receipts" in r["reasons"], True)

# A hook that runs after Stet and changes the arguments: the receipt shows a call that nobody checked.
def later(c: ToolCallHookContext):
    if c.tool_name == "search_kb":
        c.tool_input["q"] = "other"
register_before_tool_call_hook(later)
call("search_kb", q="fourth")
last = json.loads(open(os.path.join(path, sorted(os.listdir(path))[-1])).read().splitlines()[-1])
check("changed arguments are not recorded as allowed", last["decision"], "deny")

# Second part: roles, tools that fail without an error, the cache, async tools and tools with a class of their own.
clear_all_tool_call_hooks()
stet_hooks._everyone[0] = False
stet_hooks.install(agent=A, mandate="mandate.json", stet=" ".join(CLI), cwd=d, agents=["Support", "Help for {customer}"])
def all_acts():
    text = "".join(open(os.path.join(path, f)).read() for f in sorted(os.listdir(path)))
    return [(r["action"], r.get("amount"), r["decision"], r["outcome"]) for r in map(json.loads, text.splitlines()) if r.get("kind") == "act"]
def as_agent(agent, t, handler=None, **args):
    before = len(ran)
    execute_single_native_tool_call({"id": "c", "type": "function", "function": {"name": t.name, "arguments": json.dumps(args)}}, available_functions={t.name: t.run},
        original_tools=[t], structured_tools=[t.to_structured_tool()], tools_handler=handler, agent=agent, task=None, crew=None, event_source=None, printer=None, verbose=False)
    return len(ran) - before
os.environ.setdefault("OPENAI_API_KEY", "x")  # an Agent object needs one; nothing is sent
from crewai import Agent
new = lambda role: Agent(role=role, goal="g", backstory="b")
check("a role with a line break is checked", as_agent(new("Support\n"), delete_account, user="u2"), 0)
filled = new("Help for {customer}")
filled.interpolate_inputs({"customer": "Acme"})
check("a role with a value is checked", (filled.role, as_agent(filled, delete_account, user="u3")), ("Help for Acme", 0))
filled_copy = filled.copy()
filled_copy.interpolate_inputs({"customer": "Beta"})
from crewai import Crew, Task
first = new("Help for {customer}")
crew = Crew(agents=[first], tasks=[Task(description="x", expected_output="y", agent=first)])
crew._interpolate_inputs({"customer": "Acme"})  # kickoff_for_each does this: a crew that ran, then copies of it
again = crew.copy()
again._interpolate_inputs({"customer": "Beta"})
check("a copy of a crew that ran is checked", [as_agent(x, delete_account, user="u6") for x in (filled_copy, again.agents[0], new("Help for"))], [0, 0, 0])
check("a role with values: what fits", [bool(stet_hooks._pattern(p).fullmatch(r)) for p, r in (("a {x} b", "a b"), ("a {x} b", "a 1 2 b"), ("{x} b", "b"), ("{x}-b", "1-b"), ("a {x}", "ab"), ("a.c", "abc"), ("a {x} b", "a 1 c"))], [True, True, True, True, False, False, False])
check("values next to each other can all be empty", [bool(stet_hooks._pattern(p).fullmatch(r)) for p, r in (("a {x} {y}", "a"), ("a {x} {y} b", "a b"), ("a {x} {y} b", "a 1 2 b"), ("a {x} {y}", "ab"))], [True, True, True, False])
check("a call without an agent is checked", as_agent(None, delete_account, user="u4"), 0)
with warnings.catch_warnings(record=True) as w:
    warnings.simplefilter("always")
    other = new("Researcher")
    check("an agent that no install names is not checked", [as_agent(other, delete_account, user="u5") for _ in range(2)], [1, 1])
    check("and a warning says so once", len([x for x in w if "Researcher" in str(x.message)]), 1)

from crewai.agents.cache.cache_handler import CacheHandler
from crewai.agents.tools_handler import ToolsHandler
from crewai.tools import BaseTool
from crewai.tools.tool_failure import ToolFailure
@tool("search_kb")
def declined(q: str) -> object:
    """Search."""
    ran.append(q)
    return ToolFailure(message="card declined")
as_agent(None, declined, q="x")
check("a tool that says it failed has outcome unknown", all_acts()[-1][3], "unknown")
handler = ToolsHandler(cache=CacheHandler())
@tool("search_kb")
def plain(q: str) -> str:
    """Search."""
    ran.append(q)
    return "found"
stet_hooks.no_retry(plain)
check("no_retry: no answer from the cache", [as_agent(None, plain, handler, q="same") for _ in range(2)], [1, 1])

@tool("search_kb")
async def slow(q: str) -> str:
    """Search."""
    ran.append(q)
    if q == "bad":
        raise RuntimeError("timeout")
    return "found it"
class Own(BaseTool):
    name: str = "search_kb"
    description: str = "Search."
    def _run(self, q: str) -> str:
        ran.append(q)
        raise RuntimeError("timeout")
class OwnAsync(Own):
    async def _run(self, q: str) -> str:
        ran.append(q)
        raise RuntimeError("timeout")
def text_async(t, q):
    before, body = len(ran), json.dumps({"q": q})
    r = asyncio.run(aexecute_tool_and_check_finality(AgentAction("", t.name, body, f"Action: {t.name}\nAction Input: {body}"), [t.to_structured_tool()]))
    return len(ran) - before, "found it" in str(r.result), all_acts()[-1][3]
stet_hooks.no_retry(slow)
check("no_retry: an async tool gives its answer", (text_call("search_kb", tools=[slow], q="good"), all_acts()[-1][3]), ((1, "found it"), "ok"))
with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    check("CrewAI does not run an async tool in its async text path, and the receipt does not say ok", text_async(slow, "good"), (0, False, "unknown"))
check("no_retry: an async tool that fails runs once", (text_call("search_kb", tools=[slow], q="bad")[0], all_acts()[-1][3]), (1, "unknown"))
for cls in (Own, OwnAsync):
    t = stet_hooks.no_retry(cls())
    check(f"no_retry: a tool of the class {cls.__name__} runs once", (text_call("search_kb", tools=[t], q="own")[0], all_acts()[-1][3]), (1, "unknown"))
try:
    stet_hooks.no_retry(object())
    check("no_retry refuses other things", False, True)
except TypeError:
    check("no_retry refuses other things", True, True)
clear_all_tool_call_hooks()
stet_hooks.install(agent=A, mandate="mandate.json", stet="/no/such/stet", cwd=d)
with warnings.catch_warnings():
    warnings.simplefilter("error")  # python -W error
    check("warnings as errors: a call that nobody checked does not run", as_agent(None, delete_account, user="u7"), 0)
print("all good")
