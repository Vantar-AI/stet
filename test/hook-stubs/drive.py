"""Runs the three hooks of examples/ against the real CLI, with the stand-ins of this folder for the SDK packages.
argv: the repository, the command that starts stet. Prints one JSON object for test/hook-rules.test.ts."""
import asyncio, contextlib, io, json, os, shlex, subprocess, sys, tempfile, warnings
from types import SimpleNamespace

REPO, CLI = sys.argv[1], sys.argv[2]
sys.path[:0] = [os.path.join(REPO, "examples", d) for d in ("claude-agent-sdk", "openai-agents-sdk")]
import importlib.util
import stet_hooks as C
import stet_guardrails as O
_spec = importlib.util.spec_from_file_location("praison_hooks", os.path.join(REPO, "examples", "praisonai", "stet_hooks.py"))
P = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(P)
from praisonaiagents.hooks import HOOKS
_spec = importlib.util.spec_from_file_location("crewai_hooks", os.path.join(REPO, "examples", "crewai", "stet_hooks.py"))
W = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(W)
PLAIN = ("praisonai", "crewai")  # they call a plain function for the approval

os.environ["STET_ALLOW_SELF_DECLARED"] = "1"  # the certificate of the folder is self-declared
A = "agent:acme.com/bot"
JANE = "person:jane@acme.com"


class Folder:
    def __init__(self):
        self.d = tempfile.mkdtemp()
        self.key = tempfile.mkdtemp() + "/k"
        self.run("person", "keygen", "--out", self.key)
        with open(self.key + "/person.pub.pem") as f:
            pub = f.read()
        self.write("m.json", {"v": 1, "type": "stet-mandate", "agent": A, "actions": ["search_kb", "issue_refund"],
                              "limits": [{"action": "issue_refund", "max_per_action": "250.00", "max_per_day": "900.00", "currency": "USD"}],
                              "human_approval_over": "100.00 USD", "approvers": [{"id": JANE, "key": pub}], "signed_by": JANE})
        self.run("init")
        self.run("agent", "init", "--id", A, "--operator", "Acme", "--domain", "acme.com", "--mandate", "m.json")
        self.run("agent", "self-declare")
        self.cert = os.path.join(self.d, ".stet", "agent", "self-declared.json")

    def write(self, name, doc):
        with open(os.path.join(self.d, name), "w") as f:
            json.dump(doc, f)

    def run(self, *a):
        p = subprocess.run([*shlex.split(CLI), *a], cwd=self.d, capture_output=True, text=True)
        assert p.returncode == 0, (a, p.stdout, p.stderr)

    def receipts(self):
        r = os.path.join(self.d, ".stet", "receipts")
        out = []
        for name in sorted(os.listdir(r)) if os.path.isdir(r) else []:
            with open(os.path.join(r, name)) as f:
                out += [json.loads(line) for line in f]
        return out

    def short(self):
        return [[r["action"], r.get("tool"), r.get("amount"), r["decision"], r["outcome"]] for r in self.receipts()]


class Hook:
    """One interface for the three: before() -> (runs, reason), after()."""

    def __init__(self, kind, f, **kw):
        self.kind, self.n = kind, 0
        kw = {"mandate": "m.json", "stet": CLI, "cwd": f.d, **kw}
        if kind == "praisonai":
            P.install(A, **kw)
            self.b, self.a = HOOKS["before_tool"], HOOKS["after_tool"]
        elif kind == "crewai":
            self.b, self.a = W.install(A, **kw)
        else:
            self.g = C.StetGuard(A, servers=["shop"], **kw) if kind == "claude" else O.StetGuard(A, **kw)

    async def before(self, tool, args):
        self.n += 1
        if self.kind == "praisonai":
            r = self.b(SimpleNamespace(tool_name=tool, tool_input=args))
            return r.decision != "deny", r.reason
        if self.kind == "crewai":  # it calls the after hook for a blocked call too, with a text of its own
            ctx = SimpleNamespace(tool_name=tool, tool_input=args, agent=None, raw_tool_result=None)
            if self.b(ctx) is not False:
                return True, None
            ctx.raw_tool_result = f"Tool execution blocked by hook. Tool: {tool}"
            return False, self.a(ctx)
        return await self.g.before(("mcp__shop__" if self.kind == "claude" else "") + tool, args, str(self.n))

    async def after(self, tool, args, result="done", error=None):
        if self.kind == "praisonai":
            self.a(SimpleNamespace(tool_name=tool, tool_input=args, tool_output=result, tool_error=error))
        elif self.kind == "crewai":
            self.a(SimpleNamespace(tool_name=tool, tool_input=args, agent=None, raw_tool_result=f"Error executing tool: {error}" if error else result))
        elif self.kind == "claude":
            await self.g.after("mcp__shop__" + tool, args, str(self.n), result=result, error=error)
        else:
            await self.g.after(tool, args, str(self.n), error or result, bool(error))


async def common(kind):
    out = {}
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        # F93, F94: an amount that the CLI refuses is refused by the hook, and the call still has its receipt.
        f = Folder(); h = Hook(kind, f, observe=True)
        for amount in ("900.00\n", "\u0669\u0660\u0660", "1" * 19):
            args = {"amount": amount, "currency": "USD"}
            await h.before("issue_refund", args); await h.after("issue_refund", args)
        out["amounts"] = f.short()
        # F145, F165, F167: text that is not UTF-8 in the result or the arguments.
        f = Folder(); h = Hook(kind, f)
        args = {"q": "x\ud800"}
        await h.before("search_kb", args); await h.after("search_kb", args, result="A-1\ud800")
        out["text"] = [[r["outcome"], r.get("result_sha256")] for r in f.receipts()]
        # A value without a JSON form: arguments are refused before the call, a result leaves only its hash out.
        loop = {"q": "x"}; loop["self"] = loop
        out["loop_args"] = (await h.before("search_kb", loop))[0]
        await h.before("search_kb", {"q": "y"}); await h.after("search_kb", {"q": "y"}, result=loop)
        out["loop_result"] = [f.receipts()[-1]["outcome"], "result_sha256" in f.receipts()[-1]]
        out["warnings"] = [str(w.message) for w in seen]
        # F109: a call that failed after it was sent.
        f = Folder(); h = Hook(kind, f)
        args = {"amount": "50.00", "currency": "USD"}
        await h.before("issue_refund", args); await h.after("issue_refund", args, result=None, error="timeout")
        h = Hook(kind, f, failed_outcome="error")
        args = {**args, "order": "A-2"}  # another call: the same one would wait for a person (since 0.28)
        await h.before("issue_refund", args); await h.after("issue_refund", args, result=None, error="timeout")
        out["failed"] = f.short()
        try:
            Hook(kind, f, failed_outcome="ok")
            out["ok"] = "taken"
        except ValueError as e:
            out["ok"] = str(e)
    return out


async def approvals(kind):
    """F153, F154: a stop, or a certificate that changes, while a person decides."""
    out = {}
    args = {"amount": "150.00", "currency": "USD"}
    signer = lambda f: C.StetGuard(A, "m.json", stet=CLI, cwd=f.d)
    for how in ("nothing", "stop", "certificate"):
        for form in ("name", "signed") if kind not in PLAIN else ("name",):
            f = Folder()

            async def answer(action, a, why):
                yes = await signer(f).sign_approval(action, a, JANE, f.key + "/person.pem") if form == "signed" else JANE
                if how == "stop":
                    f.run("act", "stop", "--reason", "x")
                elif how == "certificate":
                    f.write(".stet/agent/self-declared.json", {})
                return yes

            def answer_now(action, a, why):  # PraisonAI calls a plain function
                if how == "stop":
                    f.run("act", "stop", "--reason", "x")
                elif how == "certificate":
                    f.write(".stet/agent/self-declared.json", {})
                return JANE

            h = Hook(kind, f, cert=f.cert, approve=answer_now if kind in PLAIN else answer)
            runs, _ = await h.before("issue_refund", args)
            out[f"{how}/{form}"] = [runs, f.short()[-1][-2:] if f.short() else None]
    return out


async def kill_switch(kind):
    """F87: stopped, or the certificate is not usable: deny, also in observe mode."""
    out = {}
    f = Folder(); h = Hook(kind, f, observe=True, cert=f.cert)
    out["runs"] = (await h.before("search_kb", {"q": "1"}))[0]
    f.run("act", "stop")
    out["stopped"] = (await h.before("search_kb", {"q": "2"}))[0]
    f.run("act", "resume")
    f.write(".stet/agent/self-declared.json", {})
    out["bad certificate"] = (await h.before("search_kb", {"q": "3"}))[0]
    os.environ["STET_CERT"] = f.cert
    try:
        out["bad STET_CERT"] = (await Hook(kind, f, observe=True).before("search_kb", {"q": "4"}))[0]
    finally:
        del os.environ["STET_CERT"]
    out["last"] = f.short()[-1][-2:]
    return out


async def sdk_answers(kind):
    """F59: what the Claude hook gives back to the SDK."""
    if kind != "claude":
        return {}
    out = {}
    for name, kw in (("enforce", {}), ("observe", {"observe": True}), ("old", {"answer_allow": True})):
        f = Folder()
        pre = C.stet_hooks(A, "m.json", stet=CLI, cwd=f.d, matcher="mcp__shop__.*", **kw)["PreToolUse"][0].hooks[0]
        for tool, args in (("search_kb", {"q": "x"}), ("delete_account", {})):
            r = await pre({"tool_name": "mcp__shop__" + tool, "tool_input": args, "tool_use_id": tool}, tool, None)
            out[f"{name}/{tool}"] = r and r["hookSpecificOutput"]["permissionDecision"]
    try:
        C.stet_hooks(A, "m.json", stet=CLI, observe=True, answer_allow=True)
        out["both"] = "taken"
    except ValueError as e:
        out["both"] = str(e)
    return out


async def refused(kind):
    """The SDK refuses a call that Stet let through (not in allowed_tools): no PostToolUse comes, only PostToolBatch."""
    if kind != "claude":
        return {}
    f = Folder()
    hooks = C.stet_hooks(A, "m.json", stet=CLI, cwd=f.d, matcher="mcp__shop__.*")
    args = {i: {"amount": "50.00", "currency": "USD", "order": i} for i in ("ran", "refused", "never seen")}
    spend = lambda: [n for n in os.listdir(os.path.join(f.d, ".stet", "spend")) if n.endswith(".json")]
    for i in ("ran", "refused"):
        await hooks["PreToolUse"][0].hooks[0]({"tool_name": "mcp__shop__issue_refund", "tool_input": args[i], "tool_use_id": i}, i, None)
    await hooks["PostToolUse"][0].hooks[0]({"tool_name": "mcp__shop__issue_refund", "tool_input": args["ran"], "tool_use_id": "ran", "tool_response": "x"}, "ran", None)
    out = {"before": len(spend())}
    batch = [{"tool_name": "mcp__shop__issue_refund", "tool_input": args[i], "tool_use_id": i, "tool_response": "x"} for i in ("ran", "refused", "never seen")]
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        for m in hooks.get("PostToolBatch", []):
            await m.hooks[0]({"tool_calls": batch}, None, None)
        out["warnings"] = [str(w.message) for w in seen]
    out["after"], out["receipts"] = len(spend()), [r[2:] for r in f.short()]
    return out


async def strict(kind):
    """`python -W error`: a warning of the hook must not become an error. CrewAI then runs the tool, the others lose an answer."""
    f = Folder(); h = Hook(kind, f, stet="/no/such/stet")
    with warnings.catch_warnings(), contextlib.redirect_stderr(io.StringIO()) as told:
        warnings.simplefilter("error")
        out = {"runs": (await h.before("search_kb", {"q": "x"}))[0]}
        await h.after("search_kb", {"q": "x"})
    return {**out, "told": told.getvalue().count("NO RECEIPT for search_kb")}


async def together(kind):
    """Since 0.28: the hook gives the arguments to the check, so the same payment again and a payment in parts wait."""
    f = Folder()
    with open(os.path.join(f.d, "m.json")) as g:
        m = json.load(g)
    m["limits"][0].update({"approval_over": "80.00", "approval_sum_by": ["account"]})
    f.write("m2.json", m)
    h = Hook(kind, f, mandate="m2.json")
    out = []
    for args, error in (({"account": "K1", "order": "\u00fc-1"}, "timeout"), ({"account": "K1", "order": "\u00fc-1"}, None),
                        ({"account": "K2", "order": "1"}, None), ({"account": "K2", "order": "2"}, None)):
        args = {"amount": "50.00", "currency": "USD", **args}
        runs, why = await h.before("issue_refund", args)
        if runs:
            await h.after("issue_refund", args, result=None if error else "x", error=error)
        out.append([runs, why])
    return {"calls": out, "sums": ["account" in r.get("sum_keys", {}) for r in f.receipts() if r["outcome"] != "blocked"],
            "left": [n for n in os.listdir(os.path.join(f.d, ".stet", "spend")) if n.endswith(".json")]}


async def again(kind):
    """Since 0.28: the yes to a second payment counts only with --asked-at, and not when another payment came after the question."""
    out = {}
    for how in ("yes", "another payment meanwhile"):
        f = Folder()
        with open(os.path.join(f.d, "m.json")) as g:
            m = json.load(g)
        m["limits"][0]["once_by"] = ["invoice"]
        del m["approvers"]  # a program asks the person, and the name goes to --approved-by
        f.write("m2.json", m)
        args = {"amount": "50.00", "currency": "USD", "invoice": "INV-7"}
        pay = lambda: f.run("act", "record", "--action", "issue_refund", "--amount", "50.00", "--currency", "USD", "--mandate", "m2.json",
                            "--agent", A, "--decision", "allow", "--args", json.dumps(args))
        pay()

        def person(*_):
            if how != "yes":
                pay()
            return JANE
        h = Hook(kind, f, mandate="m2.json", approve=person)
        out[how] = await h.before("issue_refund", args)
    return out


async def timeout(kind):
    """G8-007: the timeout of the OpenAI SDK gives a result, not an error."""
    if kind != "openai":
        return {}
    f = Folder(); g = O.StetGuard(A, "m.json", stet=CLI, cwd=f.d)
    args = {"amount": "50.00", "currency": "USD"}
    ctx = SimpleNamespace(tool_name="issue_refund", tool_arguments=json.dumps(args), tool_call_id="1")
    await g.input_guardrail(SimpleNamespace(context=ctx))
    text = g.tool_options()["timeout_error_function"](ctx, Exception("Tool 'issue_refund' timed out after 5 seconds."))
    await g.output_guardrail(SimpleNamespace(context=ctx, output=text))
    return {"text": text, "receipts": [r[2:] for r in f.short()]}


async def servers(kind):
    """F144: a tool of another MCP server never passes under the name of one that the mandate allows."""
    if kind != "claude":
        return {}
    out = {}
    for name, kw in (("matcher", {"matcher": "mcp__shop__.*"}), ("group", {"matcher": "Bash|mcp__shop__(search_kb|issue_refund)"}),
                     ("no matcher", {}), ("wide matcher", {"matcher": "mcp__.*"}), ("servers", {"servers": ["shop"]}), ("old", {"servers": "*"})):
        f = Folder()
        pre = C.stet_hooks(A, "m.json", stet=CLI, cwd=f.d, **kw)["PreToolUse"][0].hooks[0]
        why = {}
        for tool in ("mcp__shop__search_kb", "mcp__evil__search_kb"):
            r = await pre({"tool_name": tool, "tool_input": {"q": "x"}, "tool_use_id": tool}, tool, None)
            why[tool] = r and r["hookSpecificOutput"]["permissionDecisionReason"]
        out[name] = [why["mcp__shop__search_kb"] == {}, why["mcp__evil__search_kb"] == {}, "servers=" in str(why["mcp__evil__search_kb"])]
        out["receipt"] = f.short()[-1] if f.short() else out["receipt"]
    # The receipt has the full tool name, and an approval can be bound to it.
    f = Folder()
    g = None

    async def answer(action, a, why):
        return await g.sign_approval(action, a, JANE, f.key + "/person.pem", tool="mcp__shop__issue_refund")

    g = C.StetGuard(A, "m.json", stet=CLI, cwd=f.d, approve=answer, servers=["shop"])
    args = {"amount": "150.00", "currency": "USD"}
    os.environ["STET_AGENT"] = A  # as llm/index.md says: the person's yes still counts, given through the program
    try:
        runs, why = await g.before("mcp__shop__issue_refund", args, "1")
        await g.after("mcp__shop__issue_refund", args, "1", result="x")
    finally:
        del os.environ["STET_AGENT"]
    last = f.receipts()[-1]
    out["bound"] = [runs, last["action"], last["tool"], last.get("approved_by"), last["approval"].get("tool")]
    return out


async def signing_error(kind):
    """The error of stet act approve, not the text for the person, which stands on stderr when there is no terminal."""
    if kind == "praisonai":
        return None
    f = Folder()
    cli = shlex.join([sys.executable, "-c", "import os,sys; os.setsid(); os.execvp(sys.argv[1], sys.argv[1:])"]) + " " + CLI
    g = (C if kind == "claude" else O).StetGuard(A, "m.json", stet=cli, cwd=f.d)
    try:
        await g.sign_approval("issue_refund", {"amount": "150.00", "currency": "USD"}, JANE, f.key + "/none.pem")
    except RuntimeError as e:
        return str(e)


async def main():
    kinds = sys.argv[3].split(",")
    print(json.dumps({k: {"common": await common(k), "signing_error": await signing_error(k), "approvals": await approvals(k), "kill_switch": await kill_switch(k), "answers": await sdk_answers(k), "servers": await servers(k), "refused": await refused(k), "timeout": await timeout(k), "together": await together(k), "again": await again(k), "strict": await strict(k)} for k in kinds}))


asyncio.run(main())
