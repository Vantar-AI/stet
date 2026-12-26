"""Stet hooks for the Claude Agent SDK (Python, claude-agent-sdk). MIT, like Stet.

PreToolUse:         `stet act check` against the agent's mandate: deny, or no answer (`{}`) when the call may run.
                    Then the SDK's own permission check decides: put your tools in allowed_tools.
PostToolUse:        `stet act record`, a signed, hash-chained receipt for the call (outcome ok).
PostToolUseFailure: the same receipt with outcome unknown: the call may have worked before it failed, so its amount
                    counts toward the daily limit. failed_outcome="error": it does not count (as up to 0.23).
PostToolBatch:      a call that the SDK refused after our check: a blocked receipt, its reserved amount is free again.
Only sha256 hashes of the arguments and the result go into the receipt.

    from claude_agent_sdk import ClaudeAgentOptions
    from stet_hooks import stet_hooks

    def approve(tool, args, why):          # your approval step: Slack, a ticket, a console prompt
        ok = input(f"{tool} {args}: {why}. Approve? [y/N] ") == "y"
        return "person:jane@acme.com" if ok else None

    options = ClaudeAgentOptions(
        mcp_servers={"shop": shop_server},
        allowed_tools=["mcp__shop__issue_refund"],   # the SDK's own permission check still applies
        hooks=stet_hooks(agent="agent:acme.com/support-bot", mandate="mandate.json",
                         approve=approve, matcher="mcp__shop__.*"),
    )

observe=True never blocks a call but records the real decision, so `stet agent verify --receipts`
shows what enforcing would have stopped. Switch to observe=False when the receipts look right.

Signed approvals: approve() may return the approval from `stet act approve` (a dict or its file path)
instead of a name. The hook checks it with `stet act check --approval` before the call runs and puts
it in the receipt. With `approvers` in the mandate, verify accepts only signed approvals.
guard.approval_flags(action, args) gives the `stet act approve` flags that match a call.

Kill switch: with cert= or STET_CERT, every check also checks the agent's certificate (revoked,
expired, status unknown: deny). `stet act stop` or STET_STOP=1 denies every call. Both also in observe mode.

Needs the stet CLI (npm i -g @stetdev/stet, or stet="npx @stetdev/stet") and a Stet folder (`stet init`) in `cwd`.
"""
from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import os
import re
import shlex
import sys
import tempfile
import uuid
from datetime import datetime, timezone
import warnings
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Optional, Tuple, Union

from claude_agent_sdk import HookMatcher

ALLOW, ASK, DENY = 0, 4, 3
MAX_SHOWN = 128
# The MCP servers that a matcher names in full: mcp__shop__.*, Bash|mcp__shop__(a|b). Not mcp__.*.
NAMED_SERVER = re.compile(r"(?:^\^?|[|(])mcp__([A-Za-z0-9-]+(?:_[A-Za-z0-9-]+)*)__")

# approve(action, tool_input, why) -> a signed approval (dict from `stet act approve`, or the path of its file),
# or "person:<email>" (a name only, the old way), or None to refuse. May be async.
Approve = Callable[[str, Dict[str, Any], str], Union[Optional[Union[str, Dict[str, Any]]], Awaitable[Optional[Union[str, Dict[str, Any]]]]]]


def action_name(tool_name: str, servers: Union[str, Iterable[str]] = ()) -> str:
    """mcp__shop__issue_refund -> issue_refund when shop is in `servers` ("*": every server, as up to 0.23). A tool of
    another server keeps its full name, so it is never taken for a tool of yours. So do built-in tools (Bash, Write)."""
    if servers == "*":
        return re.sub(r"^mcp__.+?__", "", tool_name)
    for s in [servers] if isinstance(servers, str) else servers:
        if tool_name.startswith(f"mcp__{s}__"):
            return tool_name[len(f"mcp__{s}__"):]
    return tool_name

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


def _now() -> str:
    """The current time as stet wants it: ISO 8601 in UTC with milliseconds and Z."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class _Refused(Exception):
    pass


def _warn(text: str) -> None:
    """A warning that never raises. With `python -W error` it would be an error in the hook: the reason of a
    refusal would be lost."""
    try:
        warnings.warn(text, RuntimeWarning, stacklevel=2)
    except Exception:  # noqa: BLE001
        try:
            print(text, file=sys.stderr)
        except Exception:  # noqa: BLE001
            pass


class StetGuard:
    """The stet part, without the SDK: tests call before() and after() directly."""

    def __init__(self, agent: str, mandate: Optional[str] = None, stet: str = "stet", cwd: Optional[str] = None,
                 amount_arg: str = "amount", currency_arg: str = "currency",
                 approve: Optional[Approve] = None, observe: bool = False, cert: Optional[str] = None,
                 servers: Union[str, Iterable[str]] = (), failed_outcome: str = "unknown"):
        self.agent, self.mandate, self.base, self.cwd = agent, mandate, shlex.split(stet), cwd
        # The agent's own certificate: act check then denies when it is revoked or expired (kill switch).
        self.cert = cert if cert is not None else (os.environ.get("STET_CERT") or None)
        self.amount_arg, self.currency_arg, self.approve, self.observe = amount_arg, currency_arg, approve, observe
        if failed_outcome not in ("unknown", "error"):
            raise ValueError('failed_outcome must be "unknown" or "error"')
        self.failed_outcome = failed_outcome  # a tool that raised may have moved the money before (timeout, lost answer)
        self.servers = servers if isinstance(servers, str) else tuple(servers)  # your MCP servers: action_name()
        self.held: Dict[str, List[str]] = {}  # started_at + args hash -> reservations of calls under a daily limit
        self.pending: Dict[str, Tuple[str, Optional[str], Optional[Dict[str, Any]], Optional[str]]] = {}  # tool_use_id -> (decision, approver, approval, started_at)

    async def _run(self, args: List[str], who: Optional[str] = None, call: Optional[Dict[str, Any]] = None) -> Tuple[int, str, str]:
        # Every value goes as --flag=value: a value can never become a flag of its own. The arguments of the call go
        # through stdin: other users of the computer can read a command line.
        text = None if call is None else json_text(call).encode("utf-8")
        if text is not None:
            args = [*args, "--args-file=-"]
        p = await asyncio.create_subprocess_exec(*self.base, *args, "--json", cwd=self.cwd,
                                                 env={**os.environ, "STET_AGENT": who} if who else None,
                                                 stdin=None if text is None else asyncio.subprocess.PIPE,
                                                 stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(p.communicate(text), timeout=300 if who else 30)  # a person reads, then types a password
        return p.returncode if p.returncode is not None else -1, out.decode(errors="replace"), err.decode(errors="replace")

    def _flags(self, action: str, tool_input: Dict[str, Any]) -> List[str]:
        if not ACTION.fullmatch(action):
            raise _Refused(f"tool name {action!r} is not a plain action name")
        out = [f"--action={action}"]
        if self.amount_arg in tool_input or self.currency_arg in tool_input:
            amount, currency = tool_input.get(self.amount_arg, ""), tool_input.get(self.currency_arg, "")
            ok = money(amount, currency)
            if ok is None:
                raise _Refused(f"amount {str(amount)!r} / currency {str(currency)!r} are not a decimal and an ISO 4217 code")
            out += [f"--amount={ok[0]}", f"--currency={ok[1]}"]
        return out

    @staticmethod
    def _approval_file(approval: Dict[str, Any]) -> str:
        fd, path = tempfile.mkstemp(prefix="stet-approval-", suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump(approval, f)
        return path

    def approval_flags(self, action: str, tool_input: Dict[str, Any], tool: Optional[str] = None) -> List[str]:
        """The flags for `stet act approve` that match this call. The person adds --by and --key.
        tool: the full tool name (mcp__shop__issue_refund), needed when the mandate's approval_binds has "tool"."""
        return ["act", "approve", *self._flags(action, tool_input), f"--agent={self.agent}",
                f"--args-sha256={sha256_json(tool_input)}", *([f"--tool={tool}"] if tool else [])]

    async def sign_approval(self, action: str, tool_input: Dict[str, Any], by: str, key: str,
                            ttl: str = "15m", tool: Optional[str] = None) -> Dict[str, Any]:
        """Run `stet act approve` here (when the person's key is on this machine). Returns the approval."""
        args = [*self.approval_flags(action, tool_input, tool), f"--by={by}", f"--key={key}", f"--ttl={ttl}"]
        if self.mandate:
            args.append(f"--mandate={self.mandate}")
        # The person said yes, so the person runs this command, also when STET_AGENT names the agent of this program.
        code, out, err = await self._run(args, by)
        if code != 0:
            try:
                why = json.loads(out)["error"]["message"]  # stderr has the text that the person was shown
            except (ValueError, KeyError, TypeError):
                why = (err or out).strip()
            raise RuntimeError(f"stet act approve failed: {why}")
        return json.loads(out)

    async def record(self, action: str, tool_input: Dict[str, Any], decision: str, outcome: str,
                     approver: Optional[str] = None, result: Any = None,
                     approval: Optional[Dict[str, Any]] = None, started_at: Optional[str] = None,
                     tool: Optional[str] = None) -> None:
        """Write the receipt. The call ran already, or was stopped: this never raises, a missing receipt is a warning."""
        try:
            await self._record(action, tool_input, decision, outcome, approver, result, approval, started_at, tool)
        except Exception as e:  # noqa: BLE001
            _warn(f"stet: NO RECEIPT for {action}: {e!r}")

    @staticmethod
    def _tool(tool: Optional[str], action: str) -> str:
        """The full tool name for the receipt, so it says which server it was; the action when the name is odd."""
        return tool if tool and ACTION.fullmatch(tool) else action

    async def _record(self, action: str, tool_input: Dict[str, Any], decision: str, outcome: str, approver: Optional[str],
                      result: Any, approval: Optional[Dict[str, Any]], started_at: Optional[str], tool: Optional[str]) -> None:
        try:
            f = self._flags(action, tool_input)
        except _Refused:
            f = [f"--action={action}" if ACTION.fullmatch(action) else "--action=invalid_tool_name"]
        args = ["act", "record", *f, f"--agent={self.agent}", f"--tool={self._tool(tool, f[0][9:])}", f"--decision={decision}",
                f"--outcome={outcome}"]
        call = tool_input if hash_flag("args-sha256", tool_input) else None  # no JSON form: a receipt without them
        if result is not None:
            args += hash_flag("result-sha256", result)
        args.append(f"--started-at={started_at or _now()}")
        key = self._key(started_at, tool_input)
        held = self.held.get(key)
        if held:
            args.append(f"--reservation={held.pop()}")  # the receipt settles it
            if not held:
                del self.held[key]
        approval_file = None
        if approval is not None:
            approval_file = self._approval_file(approval)
            args.append(f"--approval={approval_file}")
        elif approver:
            args.append(f"--approved-by={approver}")
        if self.mandate:  # for the approvers, and the argument rules that the receipt names
            args.append(f"--mandate={self.mandate}")
        written = False
        try:
            code, out, err = await self._run(args, call=call)
            ok, msg = code == 0, (err or out).strip()
            try:
                written = code == 1 and json.loads(out).get("written") is True
            except (ValueError, AttributeError):
                pass
        except (OSError, asyncio.TimeoutError) as e:
            ok, msg = False, str(e)
        finally:
            if approval_file:
                os.unlink(approval_file)
        if written:
            # The receipt is there. The approval did not count (reused, expired, mismatch: verify flags the call), the
            # reserved amount stays, or a flag was ignored: the text says which.
            what = "the APPROVAL DOES NOT COUNT" if "approval_problems" in out else "with a problem"
            _warn(f"stet: receipt written for {action}, but {what}: {msg}")
        elif not ok:
            # The call already ran or was stopped: say so loudly, never hide a missing receipt.
            _warn(f"stet: NO RECEIPT for {action}: {msg}")

    @staticmethod
    def _key(started: Optional[str], tool_input: Dict[str, Any]) -> str:
        return " ".join([str(started), *hash_flag("args-sha256", tool_input)])

    def _hold(self, tool_input: Dict[str, Any], started: str, data: Any) -> None:
        """Keep the reservation of `stet act check --reserve`: record() settles it with the call's receipt."""
        if isinstance(data, dict) and isinstance(data.get("reservation"), str):
            self.held.setdefault(self._key(started, tool_input), []).append(data["reservation"])

    async def _check_named(self, action: str, tool_input: Dict[str, Any], by: str, started: str,
                           asked: str) -> Optional[str]:
        """A person said yes by name: reserve the amount. None when the daily limit still has room, else the reason."""
        args = ["act", "check", *self._flags(action, tool_input), f"--agent={self.agent}", "--reserve", f"--approved-by={by}",
                f"--asked-at={asked}"]  # what the person knew: a payment after the question is asked about again
        if self.mandate:
            args.append(f"--mandate={self.mandate}")
        if self.cert:
            args.append(f"--cert={self.cert}")
        try:
            code, out, err = await self._run(args, call=tool_input)
            data = json.loads(out)
        except (OSError, asyncio.TimeoutError, ValueError) as e:
            return f"stet check failed: {e}"
        if code not in (ASK, ALLOW):  # allow: the mandate was changed while the person decided
            return data.get("why") or f"exit {code}"
        self._hold(tool_input, started, data)
        return None

    async def _check_approval(self, action: str, tool_input: Dict[str, Any], approval: Dict[str, Any], started: str,
                              tool: str) -> Optional[str]:
        """None when `stet act check --approval` accepts the approval for this call, else the reason."""
        path = self._approval_file(approval)
        try:
            args = ["act", "check", *self._flags(action, tool_input), f"--agent={self.agent}",
                    f"--approval={path}", "--reserve",
                    f"--tool={self._tool(tool, action)}"]
            if self.mandate:
                args.append(f"--mandate={self.mandate}")
            if self.cert:  # the person may have needed an hour: the certificate counts now, not at the first check
                args.append(f"--cert={self.cert}")
            code, out, err = await self._run(args, call=tool_input)
        except (OSError, ValueError, asyncio.TimeoutError) as e:
            return f"stet check failed: {e}"
        finally:
            os.unlink(path)
        try:
            data = json.loads(out)
        except ValueError:
            return (err or out).strip() or "no answer"
        if code == ALLOW and (data.get("approval") or {}).get("approved_by"):
            self._hold(tool_input, started, data)
            return None
        return "; ".join((data.get("approval") or {}).get("problems") or []) or data.get("why") or f"exit {code}"

    async def before(self, tool_name: str, tool_input: Dict[str, Any], tool_use_id: str) -> Tuple[bool, str]:
        """Returns (runs, reason). Writes a blocked receipt when the call does not run."""
        action, approver, started = action_name(tool_name, self.servers), None, _now()
        asked = started  # when the check that the person sees was made
        try:
            if not hash_flag("args-sha256", tool_input):
                raise _Refused("the arguments have no JSON form, so no receipt could name them")
            check = ["act", "check", *self._flags(action, tool_input), f"--agent={self.agent}", "--reserve"]
            if self.mandate:
                check.append(f"--mandate={self.mandate}")
            if self.cert:
                check.append(f"--cert={self.cert}")
            code, out, err = await self._run(check, call=tool_input)
            try:
                data = json.loads(out)
                why, halted = data.get("why", "") or (data.get("error") or {}).get("message", ""), data.get("kill_switch") is True
                self._hold(tool_input, started, data)
                asked = data.get("asked_at") or started
            except (ValueError, AttributeError):
                why, halted = (err or out).strip(), False
            decision = {ALLOW: "allow", ASK: "ask", DENY: "deny"}.get(code, "deny")  # anything else fails closed
            # With a certificate, any answer but allow/ask/deny means the status is unknown: stop, also in observe mode.
            if self.cert and code not in (ALLOW, ASK, DENY):
                halted, why = True, f"status check failed ({why or f'exit {code}'})"
        except _Refused as e:
            decision, why, halted = "deny", str(e), False
        except (OSError, ValueError, asyncio.TimeoutError) as e:
            decision, why, halted = "deny", f"stet check failed: {e}", bool(self.cert)
        # Kill switch (stopped, or the certificate is revoked, expired or unknown): blocks even in observe mode.
        if halted:
            await self.record(action, tool_input, "deny", "blocked", started_at=started, tool=tool_name)
            return False, f"stet: {why}"
        # The hook asks the person itself, so the receipt can name who approved.
        approval = None
        if decision == "ask" and not self.observe:
            answer = self.approve(action, tool_input, why) if self.approve else None
            if inspect.isawaitable(answer):
                answer = await answer
            if isinstance(answer, str) and not answer.startswith("person:") and os.path.isfile(answer):
                with open(answer) as f:
                    answer = json.load(f)
            if isinstance(answer, dict):
                # A signed approval: stet checks it against this call before the call runs.
                approval, approver = answer, None
                problem = await self._check_approval(action, tool_input, approval, started, tool_name)
                if problem:
                    await self.record(action, tool_input, "ask", "blocked", started_at=started, tool=tool_name)
                    return False, f"stet: the approval is not valid ({problem})"
                approver = approval.get("approver")
            else:
                approver = answer  # a name only: works, but verify warns approval_unsigned
            if not (isinstance(approver, str) and approver.startswith("person:")):
                await self.record(action, tool_input, "ask", "blocked", started_at=started, tool=tool_name)
                return False, f"stet: a person must approve and nobody did ({why})"
            if approval is None:
                problem = await self._check_named(action, tool_input, approver, started, asked)
                if problem:
                    await self.record(action, tool_input, "ask", "blocked", started_at=started, tool=tool_name)
                    return False, f"stet: {problem}"
        if decision == "deny" and action == tool_name and tool_name.startswith("mcp__"):
            why += f" (a tool of an MCP server that is not in servers= is checked under its full name, {tool_name[:MAX_SHOWN]})"
        if not (self.observe or decision == "allow" or approver):
            await self.record(action, tool_input, decision, "blocked", started_at=started, tool=tool_name)
            return False, f"stet: {why}"
        # Never share an entry: a call without an id gets its own key (its record then counts as unchecked).
        self.pending[tool_use_id or f"anon-{uuid.uuid4()}"] = (decision, approver, approval, started)
        # In observe mode the receipt keeps the real decision: verify shows what enforcing would stop.
        return True, f"stet{' (observe)' if self.observe and decision != 'allow' else ''}: {decision}: {why}"

    async def after(self, tool_name: str, tool_input: Dict[str, Any], tool_use_id: str,
                    result: Any = None, error: Optional[str] = None) -> None:
        # No check seen for this call: report it as unchecked (deny), verify flags it.
        decision, approver, approval, started = self.pending.pop(tool_use_id, ("deny", None, None, None)) if tool_use_id else ("deny", None, None, None)
        await self.record(action_name(tool_name, self.servers), tool_input, decision, self.failed_outcome if error is not None else "ok",
                          approver, result if error is None else {"error": error}, approval, started, tool=tool_name)

    async def refused(self, tool_name: str, tool_input: Dict[str, Any], tool_use_id: str) -> None:
        """The batch of tool calls is over and this one never ran: the SDK's own permission check refused it."""
        seen = self.pending.pop(tool_use_id, None)
        if seen is None:
            return
        await self.record(action_name(tool_name, self.servers), tool_input, seen[0], "blocked", started_at=seen[3], tool=tool_name)
        _warn(f"stet: {tool_name[:MAX_SHOWN]} did not run. Stet had no objection, but the SDK's own permission check refused it: "
              "put the tool into allowed_tools, or pass answer_allow=True to stet_hooks (as up to Stet 0.23). "
              "See Upgrade from 0.23 in the README of these hooks")


def stet_hooks(agent: str, mandate: Optional[str] = None, matcher: Optional[str] = None,
               answer_allow: bool = False, **kwargs: Any) -> Dict[str, List[HookMatcher]]:
    """The `hooks` value for ClaudeAgentOptions. kwargs go to StetGuard.
    answer_allow=True (as up to 0.23): the hook answers "allow", so a tool runs also when it is not in allowed_tools."""
    if answer_allow and kwargs.get("observe"):
        raise ValueError("answer_allow and observe do not go together: every tool call would run without any permission check")
    # The servers that the matcher names in full are yours. Without one, name them: servers=["shop"].
    kwargs.setdefault("servers", NAMED_SERVER.findall(matcher or ""))
    guard = StetGuard(agent, mandate, **kwargs)

    async def pre_tool_use(input_data, tool_use_id, context):
        runs, why = await guard.before(input_data["tool_name"], input_data.get("tool_input") or {},
                                       input_data.get("tool_use_id") or tool_use_id or "")
        if runs and not answer_allow:
            return {}  # no decision: "allow" would skip the SDK's own permission check (allowed_tools, can_use_tool)
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                       "permissionDecision": "allow" if runs else "deny",
                                       "permissionDecisionReason": why}}

    async def post_tool_use(input_data, tool_use_id, context):
        await guard.after(input_data["tool_name"], input_data.get("tool_input") or {},
                          input_data.get("tool_use_id") or tool_use_id or "", result=input_data.get("tool_response"))
        return {}

    async def post_tool_use_failure(input_data, tool_use_id, context):
        await guard.after(input_data["tool_name"], input_data.get("tool_input") or {},
                          input_data.get("tool_use_id") or tool_use_id or "", error=input_data.get("error", ""))
        return {}

    async def post_tool_batch(input_data, tool_use_id, context):
        # PostToolUse and PostToolUseFailure came before this one for every call that ran.
        for c in input_data.get("tool_calls") or []:
            await guard.refused(c.get("tool_name", ""), c.get("tool_input") or {}, c.get("tool_use_id") or "")
        return {}

    # on_failure="block": if the check itself crashes, the call does not run.
    return {
        "PreToolUse": [HookMatcher(matcher=matcher, hooks=[pre_tool_use], on_failure="block")],
        "PostToolUse": [HookMatcher(matcher=matcher, hooks=[post_tool_use])],
        "PostToolUseFailure": [HookMatcher(matcher=matcher, hooks=[post_tool_use_failure])],
        "PostToolBatch": [HookMatcher(hooks=[post_tool_batch])],
    }
