"""Stet hooks for CrewAI (MIT, like Stet).

before_tool_call: `stet act check` against the agent's mandate: allow, ask a person, or deny.
after_tool_call:  `stet act record`, a signed, hash-chained receipt for the call.
                  Only sha256 hashes of the arguments and the result go into the receipt.

    from stet_hooks import install

    def approve(tool, args, why):          # your approval step: Slack, a ticket, a console prompt
        ok = input(f"{tool} {args}: {why}. Approve? [y/N] ") == "y"
        return "person:jane@acme.com" if ok else None

    install(agent="agent:acme.com/support-bot", mandate="mandate.json", approve=approve, observe=True)

observe=True never blocks a call but records the real decision, so `stet agent verify --receipts`
shows what enforcing would have stopped. Switch to observe=False when the receipts look right.

CrewAI runs a tool when a hook raises an error. So this hook catches every error itself and blocks the call.
Install it after all other hooks: a hook that runs later could change the arguments that were checked.

Kill switch: with cert= or STET_CERT, every check also checks the agent's certificate (revoked,
expired, status unknown: deny). `stet act stop` or STET_STOP=1 denies every call. Both also in observe mode.

Needs the stet CLI (npm i -g @stetdev/stet, or stet="npx @stetdev/stet") and a Stet folder (`stet init`) in `cwd`.
"""
from __future__ import annotations

import functools
import hashlib
import inspect
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import warnings
from collections import defaultdict, deque
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple, Union

from crewai.hooks import register_after_tool_call_hook, register_before_tool_call_hook

ALLOW, ASK, DENY = 0, 4, 3
BLOCKED = "Tool execution blocked by hook."  # so CrewAI starts the text of a blocked call
# So CrewAI starts, or names, a call that failed or did not run. A tool can write the same text: the outcome is then
# "unknown", which counts toward the daily limit, so the text gains nothing.
FAILED = ("Error executing tool", "I encountered an error while trying to use the tool", "I tried reusing the same input", "has reached its usage limit", "has reached its maximum usage limit")

# approve(tool_name, tool_input, why) -> "person:<email>" who approved, or None to refuse
Approve = Callable[[str, Dict[str, Any], str], Optional[str]]

# --- Stet rules: the same text in every Stet hook, tested against test/hook-rules.json with the rules of the CLI ---
AMOUNT = re.compile(r"[0-9]{1,18}(\.[0-9]{1,8})?")
CURRENCY = re.compile(r"[A-Z]{3}")
ACTION = re.compile(r"[A-Za-z0-9_.:/-]{1,128}")


def money(amount: Any, currency: Any) -> Optional[Tuple[str, str]]:
    """Amount and currency as text when the stet CLI takes them, else None. Always fullmatch and [0-9]: in Python `$`
    also matches before a last newline, and `\\d` also matches digits of other scripts. The CLI refuses both."""
    a, c = "" if isinstance(amount, bool) else str(amount), str(currency)
    return (a, c) if AMOUNT.fullmatch(a) and CURRENCY.fullmatch(c) else None


def json_text(value: Any) -> str:
    """A text, or any other value as compact JSON. Half a surrogate pair ("\\ud800", not valid UTF-8) counts as
    U+FFFD, as JavaScript writes it, so the text of a tool result can never stop the receipt."""
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")


def sha256_json(value: Any) -> str:
    """The hash that the receipt has for the arguments or the result."""
    return hashlib.sha256(json_text(value).encode("utf-8")).hexdigest()


def hash_flag(name: str, value: Any) -> List[str]:
    """The flag with the hash, or nothing for a value without a JSON form (it holds itself): the receipt matters more."""
    try:
        return [f"--{name}={sha256_json(value)}"]
    except Exception:  # noqa: BLE001  (json calls str() of foreign objects)
        return []
# --- end of the Stet rules ---


class _Refused(Exception):
    pass


def no_retry(tool: Any) -> Any:
    """For each tool that pays, sends or deletes: an error becomes a text. With a model without native tool calls CrewAI
    runs a tool that raises again, up to 8 times after one check, and a timeout can come after the money moved."""

    def wrap(run: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(run):

            async def once(*args: Any, **kwargs: Any) -> Any:
                try:
                    return await run(*args, **kwargs)
                except Exception as e:  # noqa: BLE001
                    return f"Error executing tool: {e}"
        else:

            def once(*args: Any, **kwargs: Any) -> Any:  # type: ignore[misc]
                try:
                    return run(*args, **kwargs)
                except Exception as e:  # noqa: BLE001
                    return f"Error executing tool: {e}"

        return functools.wraps(run)(once)

    if callable(getattr(tool, "func", None)):  # made with @tool
        tool.func = wrap(tool.func)
    elif callable(getattr(tool, "_run", None)):  # a class of its own, from BaseTool
        for name in ("_run", "_arun"):
            if callable(getattr(tool, name, None)):
                object.__setattr__(tool, name, wrap(getattr(tool, name)))
    else:
        raise TypeError("no_retry needs a tool of CrewAI (@tool or BaseTool)")
    # An answer from the cache is no second payment, but it would get a second receipt with the amount.
    tool.cache_function = _no_cache
    return tool


def _no_cache(_args: Any = None, _result: Any = None) -> bool:
    return False


def _role(text: Any) -> str:
    return " ".join(str(text).split())  # a role from YAML can end with a line break


def _warn(text: str) -> None:
    """A warning that never raises: with `python -W error` it would be an error in the hook, and CrewAI then runs the tool."""
    try:
        warnings.warn(text, RuntimeWarning, stacklevel=2)
    except Exception:  # noqa: BLE001
        try:
            print(text, file=sys.stderr)
        except Exception:  # noqa: BLE001
            pass


_ONE = r"\{[A-Za-z_][A-Za-z0-9_-]*\}"  # a place that CrewAI fills with a value of the crew
VALUE = re.compile(rf"( ?){_ONE}(?: ?{_ONE})*( ?)")  # values next to each other are one place: all of them can be empty


def _pattern(role: Any) -> "re.Pattern[str]":
    """The role as install names it, with any text (also none) for each {value}. A copy of a crew that ran before
    (kickoff_for_each) has only the filled role."""
    out, at, text = "", 0, _role(role)
    for m in VALUE.finditer(text):
        before, after = m.groups()
        any_text = "(?: .*)?" + after if before else "(?:.* )?" if after else ".*"
        out, at = out + re.escape(text[at:m.start()]) + any_text, m.end()
    return re.compile(out + re.escape(text[at:]))


def _as_written(roles: List[str], his: set) -> bool:
    return any(r in his for r in roles)


def _names(roles: List[str], his: set) -> bool:
    return any(_pattern(p).fullmatch(r) for p in roles for r in his)


_named: List[List[str]] = []  # the roles of each install with agents=
_everyone = [False]  # an install without agents=
_told: set = set()


def install(
    agent: str,
    mandate: Optional[str] = None,
    stet: str = "stet",
    cwd: Optional[str] = None,
    amount_arg: str = "amount",
    currency_arg: str = "currency",
    approve: Optional[Approve] = None,
    observe: bool = False,
    agents: Optional[List[str]] = None,
    cert: Optional[str] = None,
    failed_outcome: str = "unknown",
) -> Tuple[Callable[[Any], Union[bool, None]], Callable[[Any], Optional[str]]]:
    """Register the two hooks for the whole process and return them. agents=["Role"]: only for the agents with these
    roles, when one process runs several agents with a mandate each (one install for each agent)."""
    if failed_outcome not in ("unknown", "error"):
        raise ValueError('failed_outcome must be "unknown" or "error"')
    # A tool that raised may have moved the money before (timeout, lost answer): unknown counts toward the daily limit.
    base = shlex.split(stet)
    roles = None if agents is None else [_role(a) for a in agents]
    if roles is None:
        _everyone[0] = True
    else:
        _named.append(roles)
    # The agent's own certificate: act check then denies when it is revoked or expired (kill switch).
    cert = cert if cert is not None else (os.environ.get("STET_CERT") or None)
    lock = threading.Lock()
    # (tool name, args hash) -> queue of (decision, approver, reservation): parallel calls with the same args keep their order.
    pending: Dict[Tuple[str, str], Deque[Tuple[str, Optional[str], Optional[str]]]] = defaultdict(deque)

    # id of the argument dict of a blocked call -> the dict (so that nothing else gets this id) and why. The after hook gets the same dict.
    stopped: Dict[int, Tuple[Any, str]] = {}

    def key(tool: str, tool_input: Dict[str, Any]) -> Tuple[str, str]:
        return tool, "".join(hash_flag("args-sha256", tool_input))

    def run(args: list[str], call: Optional[Dict[str, Any]] = None) -> subprocess.CompletedProcess:
        # Every value goes as --flag=value: a value can never become a flag of its own. The arguments of the call go
        # through stdin: other users of the computer can read a command line.
        text = None if call is None else json_text(call)
        return subprocess.run(base + args + ([] if text is None else ["--args-file=-"]) + ["--json"], cwd=cwd, input=text, capture_output=True, encoding="utf-8", errors="replace", timeout=30)

    def flags(tool: str, tool_input: Dict[str, Any]) -> list[str]:
        if not ACTION.fullmatch(tool):
            raise _Refused(f"tool name {tool!r} is not a plain action name")
        out = [f"--action={tool}"]
        has_amount, has_currency = amount_arg in tool_input, currency_arg in tool_input
        if has_amount or has_currency:
            amount, currency = tool_input.get(amount_arg, ""), tool_input.get(currency_arg, "")
            ok = money(amount, currency)
            if ok is None:
                raise _Refused(f"amount {str(amount)!r} / currency {str(currency)!r} are not a decimal and an ISO 4217 code")
            out += [f"--amount={ok[0]}", f"--currency={ok[1]}"]
        return out

    def record(tool: str, tool_input: Dict[str, Any], decision: str, outcome: str, approver: Optional[str] = None, output: Any = None,
               reservation: Optional[str] = None) -> None:
        try:
            f = flags(tool, tool_input)
        except _Refused:
            f = [f"--action={tool}" if ACTION.fullmatch(tool) else "--action=invalid_tool_name"]
        args = ["act", "record", *f, f"--agent={agent}", f"--tool={f[0][9:]}", f"--decision={decision}",
                f"--outcome={outcome}"]
        call = tool_input if hash_flag("args-sha256", tool_input) else None  # no JSON form: a receipt without them
        if output is not None:
            args += hash_flag("result-sha256", output)
        if approver:
            args.append(f"--approved-by={approver}")
        if reservation:
            args.append(f"--reservation={reservation}")  # the receipt settles it
        if mandate:  # for the argument rules that the receipt names
            args.append(f"--mandate={mandate}")
        written = False
        try:
            p = run(args, call)
            ok, msg = p.returncode == 0, (p.stderr or p.stdout).strip()
            try:
                written = p.returncode == 1 and json.loads(p.stdout).get("written") is True
            except (ValueError, AttributeError):
                pass
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            ok, msg = False, str(e)
        if written:
            # The receipt is there, but the reserved amount stays or a flag was ignored: the text says which.
            _warn(f"stet: receipt written for {tool}, but with a problem: {msg}")
        elif not ok:
            # The call already ran or was stopped: say so loudly, never hide a missing receipt.
            _warn(f"stet: NO RECEIPT for {tool}: {msg}")

    def check(tool: str, tool_input: Dict[str, Any]) -> Optional[str]:
        """None: the call runs. A text: why it does not."""
        approver: Optional[str] = None
        reservation: Optional[str] = None
        asked = None
        halted = False
        try:
            if not hash_flag("args-sha256", tool_input):
                raise _Refused("the arguments have no JSON form, so no receipt could name them")
            # --reserve: the amount counts toward the daily limit from here on, not only after the receipt.
            args = ["act", "check", *flags(tool, tool_input), f"--agent={agent}", "--reserve"]
            if mandate:
                args.append(f"--mandate={mandate}")
            if cert:
                args.append(f"--cert={cert}")
            p = run(args, tool_input)
            try:
                data = json.loads(p.stdout)
                why, halted = data.get("why", "") or (data.get("error") or {}).get("message", ""), data.get("kill_switch") is True
                reservation, asked = data.get("reservation"), data.get("asked_at")
            except (ValueError, AttributeError):
                why = (p.stderr or p.stdout).strip()
            decision = {ALLOW: "allow", ASK: "ask", DENY: "deny"}.get(p.returncode, "deny")  # anything else fails closed
            # With a certificate, any answer but allow/ask/deny means the status is unknown: stop, also in observe mode.
            if cert and p.returncode not in (ALLOW, ASK, DENY):
                halted, why = True, f"status check failed ({why or f'exit {p.returncode}'})"
        except _Refused as e:
            decision, why = "deny", str(e)
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            decision, why, halted = "deny", f"stet check failed: {e}", bool(cert)
        # Kill switch (stopped, or the certificate is revoked, expired or unknown): blocks even in observe mode.
        if halted:
            record(tool, tool_input, "deny", "blocked", reservation=reservation)
            return (f"stet: {why}")
        # CrewAI knows only run or block, so a person must answer here, before the call.
        if decision == "ask" and not observe:
            approver = approve(tool, tool_input, why) if approve else None
            if not (approver and approver.startswith("person:")):
                record(tool, tool_input, "ask", "blocked")
                return (f"stet: a person must approve and nobody did ({why})")
            # The person said yes: check again (stopped, revoked, limits) and reserve the amount now.
            try:
                # --asked-at: what the person knew. A payment after the question is asked about again.
                p = run([*args, f"--approved-by={approver}", *([f"--asked-at={asked}"] if asked else [])], tool_input)
                data = json.loads(p.stdout)
                problem = None if p.returncode in (ASK, ALLOW) else data.get("why") or f"exit {p.returncode}"
                reservation = data.get("reservation")
            except (OSError, subprocess.SubprocessError, ValueError) as e:
                problem = f"stet check failed: {e}"
            if problem:
                record(tool, tool_input, "ask", "blocked", reservation=reservation)
                return (f"stet: {problem}")
        runs = observe or decision == "allow" or (decision == "ask" and approver)
        if not runs:
            record(tool, tool_input, decision, "blocked")
            return (f"stet: {why}")
        with lock:
            pending[key(tool, tool_input)].append((decision, approver, reservation))
        return None  # in observe mode the receipt keeps the real decision: verify shows what enforcing would stop

    def mine(context: Any) -> bool:
        who = getattr(context, "agent", None)
        if roles is None or who is None:  # no agent named: checked, never skipped
            return True
        # The role as it is now, and as it was written: "Support for {customer}" gets its values at the start of the crew.
        his = {_role(r) for r in (getattr(who, "role", None), getattr(who, "_original_role", None)) if r}
        if _as_written(roles, his):
            return True
        if any(_as_written(x, his) for x in _named):  # another install has exactly this role: "Researcher {topic}" does not take "Researcher Lead"
            return False
        if _names(roles, his):
            return True
        name = " / ".join(sorted(his)) or "?"
        if not _everyone[0] and not any(_names(x, his) for x in _named) and name not in _told:
            _told.add(name)
            _warn(f"stet: the agent {name!r} is in no install(agents=...): its tools run WITHOUT a check")
        return False

    def before_tool(context: Any) -> Optional[bool]:
        # CrewAI swallows an error in a hook and runs the tool. Whatever happens here, the answer is then: block.
        try:
            try:
                if not mine(context):
                    return None
                why = check(context.tool_name, dict(context.tool_input or {}))
            except Exception as e:  # noqa: BLE001
                why = f"stet: the check failed: {e!r}"
                _warn(f"{why}: {getattr(context, 'tool_name', '?')} was blocked")
            if why is None:
                return None
            with lock:
                stopped[id(context.tool_input)] = (context.tool_input, why)
        except Exception:  # noqa: BLE001
            pass
        return False

    def after_tool(context: Any) -> Optional[str]:
        if not mine(context):
            return None
        try:
            with lock:
                no = stopped.pop(id(context.tool_input), None)
            if no is not None:
                return f"{BLOCKED} Tool: {context.tool_name}. {no[1]}"  # the receipt is written; the agent reads the reason
            tool, tool_input = context.tool_name, dict(context.tool_input or {})
            with lock:
                q = pending.get(key(tool, tool_input))
                decision, approver, reservation = q.popleft() if q else ("deny", None, None)  # no check seen, or other arguments than were checked
            # CrewAI gives an error as a text. Blocked by another hook after this one said yes: nobody here can prove it, so unknown.
            raw = context.raw_tool_result
            text = raw.lstrip() if isinstance(raw, str) else ""
            # A coroutine as the result: CrewAI 1.15 did not run this async tool (kickoff_async, a model without native tool calls).
            failed = type(raw).__name__ == "ToolFailure" or inspect.iscoroutine(raw) or text.startswith("<coroutine object ") or any(x in text[:400] for x in FAILED)
            outcome = "unknown" if text.startswith(BLOCKED) else failed_outcome if failed else "ok"
            record(tool, tool_input, decision, outcome, approver, context.raw_tool_result, reservation)
        except Exception as e:  # noqa: BLE001  (CrewAI would hide it)
            _warn(f"stet: NO RECEIPT for {getattr(context, 'tool_name', '?')}: {e!r}")
        return None

    register_before_tool_call_hook(before_tool)
    register_after_tool_call_hook(after_tool)
    return before_tool, after_tool
