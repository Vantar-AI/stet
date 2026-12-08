"""Stet hooks for the Claude Agent SDK (Python, claude-agent-sdk). MIT, like Stet.

PreToolUse:         `stet act check` against the agent's mandate: allow, ask a person, or deny.
PostToolUse:        `stet act record`, a signed, hash-chained receipt for the call (outcome ok).
PostToolUseFailure: the same receipt with outcome error.
Only sha256 hashes of the arguments and the result go into the receipt.

    from claude_agent_sdk import ClaudeAgentOptions
    from stet_hooks import stet_hooks

    def approve(tool, args, why):          # your approval step: Slack, a ticket, a console prompt
        ok = input(f"{tool} {args}: {why}. Approve? [y/N] ") == "y"
        return "person:jane@acme.com" if ok else None

    options = ClaudeAgentOptions(
        mcp_servers={"shop": shop_server},
        hooks=stet_hooks(agent="agent:acme.com/support-bot", mandate="mandate.json",
                         approve=approve, matcher="mcp__shop__.*"),
    )

observe=True never blocks a call but records the real decision, so `stet agent verify --receipts`
shows what enforcing would have stopped. Switch to observe=False when the receipts look right.

Needs the stet CLI (npm i -g @stetdev/stet, or stet="npx @stetdev/stet") and a Stet folder (`stet init`) in `cwd`.
"""
from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import re
import shlex
import warnings
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple, Union

from claude_agent_sdk import HookMatcher

ALLOW, ASK, DENY = 0, 4, 3
AMOUNT = re.compile(r"^\d+(\.\d{1,8})?$")
CURRENCY = re.compile(r"^[A-Z]{3}$")
ACTION = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
MCP_PREFIX = re.compile(r"^mcp__.+?__")

# approve(action, tool_input, why) -> "person:<email>" who approved, or None to refuse. May be async.
Approve = Callable[[str, Dict[str, Any], str], Union[Optional[str], Awaitable[Optional[str]]]]


def sha256_json(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def action_name(tool_name: str) -> str:
    """mcp__shop__issue_refund -> issue_refund. Built-in tools (Bash, Write) keep their name."""
    return MCP_PREFIX.sub("", tool_name)


class _Refused(Exception):
    pass


class StetGuard:
    """The stet part, without the SDK: tests call before() and after() directly."""

    def __init__(self, agent: str, mandate: Optional[str] = None, stet: str = "stet", cwd: Optional[str] = None,
                 amount_arg: str = "amount", currency_arg: str = "currency",
                 approve: Optional[Approve] = None, observe: bool = False):
        self.agent, self.mandate, self.base, self.cwd = agent, mandate, shlex.split(stet), cwd
        self.amount_arg, self.currency_arg, self.approve, self.observe = amount_arg, currency_arg, approve, observe
        self.pending: Dict[str, Tuple[str, Optional[str]]] = {}  # tool_use_id -> (decision, approver)

    async def _run(self, args: List[str]) -> Tuple[int, str, str]:
        # Every value goes as --flag=value: a value can never become a flag of its own.
        p = await asyncio.create_subprocess_exec(*self.base, *args, "--json", cwd=self.cwd,
                                                 stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(p.communicate(), timeout=30)
        return p.returncode if p.returncode is not None else -1, out.decode(), err.decode()

    def _flags(self, action: str, tool_input: Dict[str, Any]) -> List[str]:
        if not ACTION.match(action):
            raise _Refused(f"tool name {action!r} is not a plain action name")
        out = [f"--action={action}"]
        if self.amount_arg in tool_input or self.currency_arg in tool_input:
            amount, currency = str(tool_input.get(self.amount_arg, "")), str(tool_input.get(self.currency_arg, ""))
            if not AMOUNT.match(amount) or not CURRENCY.match(currency):
                raise _Refused(f"amount {amount!r} / currency {currency!r} are not a decimal and an ISO 4217 code")
            out += [f"--amount={amount}", f"--currency={currency}"]
        return out

    async def record(self, action: str, tool_input: Dict[str, Any], decision: str, outcome: str,
                     approver: Optional[str] = None, result: Any = None) -> None:
        try:
            f = self._flags(action, tool_input)
        except _Refused:
            f = [f"--action={action}" if ACTION.match(action) else "--action=invalid_tool_name"]
        args = ["act", "record", *f, f"--agent={self.agent}", f"--tool={f[0][9:]}", f"--decision={decision}",
                f"--outcome={outcome}", f"--args-sha256={sha256_json(tool_input)}"]
        if result is not None:
            args.append(f"--result-sha256={sha256_json(result)}")
        if approver:
            args.append(f"--approved-by={approver}")
        try:
            code, out, err = await self._run(args)
            ok, msg = code == 0, (err or out).strip()
        except (OSError, asyncio.TimeoutError) as e:
            ok, msg = False, str(e)
        if not ok:
            # The call already ran or was stopped: say so loudly, never hide a missing receipt.
            warnings.warn(f"stet: NO RECEIPT for {action}: {msg}", RuntimeWarning)

    async def before(self, tool_name: str, tool_input: Dict[str, Any], tool_use_id: str) -> Tuple[bool, str]:
        """Returns (runs, reason). Writes a blocked receipt when the call does not run."""
        action, approver = action_name(tool_name), None
        try:
            args = ["act", "check", *self._flags(action, tool_input)]
            if self.mandate:
                args.append(f"--mandate={self.mandate}")
            code, out, err = await self._run(args)
            try:
                why = json.loads(out).get("why", "")
            except ValueError:
                why = (err or out).strip()
            decision = {ALLOW: "allow", ASK: "ask", DENY: "deny"}.get(code, "deny")  # anything else fails closed
        except _Refused as e:
            decision, why = "deny", str(e)
        except (OSError, asyncio.TimeoutError) as e:
            decision, why = "deny", f"stet check failed: {e}"
        # The hook asks the person itself, so the receipt can name who approved.
        if decision == "ask" and not self.observe:
            approver = self.approve(action, tool_input, why) if self.approve else None
            if inspect.isawaitable(approver):
                approver = await approver
            if not (approver and approver.startswith("person:")):
                await self.record(action, tool_input, "ask", "blocked")
                return False, f"stet: a person must approve and nobody did ({why})"
        if not (self.observe or decision == "allow" or approver):
            await self.record(action, tool_input, decision, "blocked")
            return False, f"stet: {why}"
        self.pending[tool_use_id] = (decision, approver)
        # In observe mode the receipt keeps the real decision: verify shows what enforcing would stop.
        return True, f"stet{' (observe)' if self.observe and decision != 'allow' else ''}: {decision}: {why}"

    async def after(self, tool_name: str, tool_input: Dict[str, Any], tool_use_id: str,
                    result: Any = None, error: Optional[str] = None) -> None:
        # No check seen for this call: report it as unchecked (deny), verify flags it.
        decision, approver = self.pending.pop(tool_use_id, ("deny", None))
        await self.record(action_name(tool_name), tool_input, decision, "error" if error is not None else "ok",
                          approver, result if error is None else {"error": error})


def stet_hooks(agent: str, mandate: Optional[str] = None, matcher: Optional[str] = None,
               **kwargs: Any) -> Dict[str, List[HookMatcher]]:
    """The `hooks` value for ClaudeAgentOptions. kwargs go to StetGuard."""
    guard = StetGuard(agent, mandate, **kwargs)

    async def pre_tool_use(input_data, tool_use_id, context):
        runs, why = await guard.before(input_data["tool_name"], input_data.get("tool_input") or {},
                                       input_data.get("tool_use_id") or tool_use_id or "")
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

    # on_failure="block": if the check itself crashes, the call does not run.
    return {
        "PreToolUse": [HookMatcher(matcher=matcher, hooks=[pre_tool_use], on_failure="block")],
        "PostToolUse": [HookMatcher(matcher=matcher, hooks=[post_tool_use])],
        "PostToolUseFailure": [HookMatcher(matcher=matcher, hooks=[post_tool_use_failure])],
    }
