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
import tempfile
import uuid
from datetime import datetime, timezone
import warnings
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple, Union

from claude_agent_sdk import HookMatcher

ALLOW, ASK, DENY = 0, 4, 3
AMOUNT = re.compile(r"^\d+(\.\d{1,8})?$")
CURRENCY = re.compile(r"^[A-Z]{3}$")
ACTION = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
MCP_PREFIX = re.compile(r"^mcp__.+?__")

# approve(action, tool_input, why) -> a signed approval (dict from `stet act approve`, or the path of its file),
# or "person:<email>" (a name only, the old way), or None to refuse. May be async.
Approve = Callable[[str, Dict[str, Any], str], Union[Optional[Union[str, Dict[str, Any]]], Awaitable[Optional[Union[str, Dict[str, Any]]]]]]


def sha256_json(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def action_name(tool_name: str) -> str:
    """mcp__shop__issue_refund -> issue_refund. Built-in tools (Bash, Write) keep their name."""
    return MCP_PREFIX.sub("", tool_name)


def _now() -> str:
    """The current time as stet wants it: ISO 8601 in UTC with milliseconds and Z."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class _Refused(Exception):
    pass


class StetGuard:
    """The stet part, without the SDK: tests call before() and after() directly."""

    def __init__(self, agent: str, mandate: Optional[str] = None, stet: str = "stet", cwd: Optional[str] = None,
                 amount_arg: str = "amount", currency_arg: str = "currency",
                 approve: Optional[Approve] = None, observe: bool = False, cert: Optional[str] = None):
        self.agent, self.mandate, self.base, self.cwd = agent, mandate, shlex.split(stet), cwd
        # The agent's own certificate: act check then denies when it is revoked or expired (kill switch).
        self.cert = cert if cert is not None else (os.environ.get("STET_CERT") or None)
        self.amount_arg, self.currency_arg, self.approve, self.observe = amount_arg, currency_arg, approve, observe
        self.pending: Dict[str, Tuple[str, Optional[str], Optional[Dict[str, Any]], Optional[str]]] = {}  # tool_use_id -> (decision, approver, approval, started_at)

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

    @staticmethod
    def _approval_file(approval: Dict[str, Any]) -> str:
        fd, path = tempfile.mkstemp(prefix="stet-approval-", suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump(approval, f)
        return path

    def approval_flags(self, action: str, tool_input: Dict[str, Any]) -> List[str]:
        """The flags for `stet act approve` that match this call. The person adds --by and --key."""
        return ["act", "approve", *self._flags(action, tool_input), f"--agent={self.agent}",
                f"--args-sha256={sha256_json(tool_input)}"]

    async def sign_approval(self, action: str, tool_input: Dict[str, Any], by: str, key: str,
                            ttl: str = "15m") -> Dict[str, Any]:
        """Run `stet act approve` here (when the person's key is on this machine). Returns the approval."""
        args = [*self.approval_flags(action, tool_input), f"--by={by}", f"--key={key}", f"--ttl={ttl}"]
        if self.mandate:
            args.append(f"--mandate={self.mandate}")
        code, out, err = await self._run(args)
        if code != 0:
            raise RuntimeError(f"stet act approve failed: {(err or out).strip()}")
        return json.loads(out)

    async def record(self, action: str, tool_input: Dict[str, Any], decision: str, outcome: str,
                     approver: Optional[str] = None, result: Any = None,
                     approval: Optional[Dict[str, Any]] = None, started_at: Optional[str] = None) -> None:
        try:
            f = self._flags(action, tool_input)
        except _Refused:
            f = [f"--action={action}" if ACTION.match(action) else "--action=invalid_tool_name"]
        args = ["act", "record", *f, f"--agent={self.agent}", f"--tool={f[0][9:]}", f"--decision={decision}",
                f"--outcome={outcome}", f"--args-sha256={sha256_json(tool_input)}"]
        if result is not None:
            args.append(f"--result-sha256={sha256_json(result)}")
        args.append(f"--started-at={started_at or _now()}")
        approval_file = None
        if approval is not None:
            approval_file = self._approval_file(approval)
            args.append(f"--approval={approval_file}")
            if self.mandate:
                args.append(f"--mandate={self.mandate}")
        elif approver:
            args.append(f"--approved-by={approver}")
        written = False
        try:
            code, out, err = await self._run(args)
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
            # The receipt is there, but the approval did not count (reused, expired, mismatch): verify flags the call.
            warnings.warn(f"stet: receipt written for {action}, but the APPROVAL DOES NOT COUNT: {msg}", RuntimeWarning)
        elif not ok:
            # The call already ran or was stopped: say so loudly, never hide a missing receipt.
            warnings.warn(f"stet: NO RECEIPT for {action}: {msg}", RuntimeWarning)

    async def _check_approval(self, action: str, tool_input: Dict[str, Any], approval: Dict[str, Any]) -> Optional[str]:
        """None when `stet act check --approval` accepts the approval for this call, else the reason."""
        path = self._approval_file(approval)
        try:
            args = ["act", "check", *self._flags(action, tool_input), f"--agent={self.agent}",
                    f"--args-sha256={sha256_json(tool_input)}", f"--approval={path}"]
            if self.mandate:
                args.append(f"--mandate={self.mandate}")
            code, out, err = await self._run(args)
        except (OSError, asyncio.TimeoutError) as e:
            return f"stet check failed: {e}"
        finally:
            os.unlink(path)
        try:
            data = json.loads(out)
        except ValueError:
            return (err or out).strip() or "no answer"
        if code == ALLOW and (data.get("approval") or {}).get("approved_by"):
            return None
        return "; ".join((data.get("approval") or {}).get("problems") or []) or data.get("why") or f"exit {code}"

    async def before(self, tool_name: str, tool_input: Dict[str, Any], tool_use_id: str) -> Tuple[bool, str]:
        """Returns (runs, reason). Writes a blocked receipt when the call does not run."""
        action, approver, started = action_name(tool_name), None, _now()
        try:
            check = ["act", "check", *self._flags(action, tool_input)]
            if self.mandate:
                check.append(f"--mandate={self.mandate}")
            if self.cert:
                check.append(f"--cert={self.cert}")
            code, out, err = await self._run(check)
            try:
                data = json.loads(out)
                why, halted = data.get("why", "") or (data.get("error") or {}).get("message", ""), data.get("kill_switch") is True
            except (ValueError, AttributeError):
                why, halted = (err or out).strip(), False
            decision = {ALLOW: "allow", ASK: "ask", DENY: "deny"}.get(code, "deny")  # anything else fails closed
            # With a certificate, any answer but allow/ask/deny means the status is unknown: stop, also in observe mode.
            if self.cert and code not in (ALLOW, ASK, DENY):
                halted, why = True, f"status check failed ({why or f'exit {code}'})"
        except _Refused as e:
            decision, why, halted = "deny", str(e), False
        except (OSError, asyncio.TimeoutError) as e:
            decision, why, halted = "deny", f"stet check failed: {e}", bool(self.cert)
        # Kill switch (stopped, or the certificate is revoked, expired or unknown): blocks even in observe mode.
        if halted:
            await self.record(action, tool_input, "deny", "blocked", started_at=started)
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
                problem = await self._check_approval(action, tool_input, approval)
                if problem:
                    await self.record(action, tool_input, "ask", "blocked", started_at=started)
                    return False, f"stet: the approval is not valid ({problem})"
                approver = approval.get("approver")
            else:
                approver = answer  # a name only: works, but verify warns approval_unsigned
            if not (isinstance(approver, str) and approver.startswith("person:")):
                await self.record(action, tool_input, "ask", "blocked", started_at=started)
                return False, f"stet: a person must approve and nobody did ({why})"
        if not (self.observe or decision == "allow" or approver):
            await self.record(action, tool_input, decision, "blocked", started_at=started)
            return False, f"stet: {why}"
        # Never share an entry: a call without an id gets its own key (its record then counts as unchecked).
        self.pending[tool_use_id or f"anon-{uuid.uuid4()}"] = (decision, approver, approval, started)
        # In observe mode the receipt keeps the real decision: verify shows what enforcing would stop.
        return True, f"stet{' (observe)' if self.observe and decision != 'allow' else ''}: {decision}: {why}"

    async def after(self, tool_name: str, tool_input: Dict[str, Any], tool_use_id: str,
                    result: Any = None, error: Optional[str] = None) -> None:
        # No check seen for this call: report it as unchecked (deny), verify flags it.
        decision, approver, approval, started = self.pending.pop(tool_use_id, ("deny", None, None, None)) if tool_use_id else ("deny", None, None, None)
        await self.record(action_name(tool_name), tool_input, decision, "error" if error is not None else "ok",
                          approver, result if error is None else {"error": error}, approval, started)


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
