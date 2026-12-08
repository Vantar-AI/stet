"""Stet tool guardrails for the OpenAI Agents SDK (Python, openai-agents). MIT, like Stet.

Tool input guardrail:  `stet act check` against the agent's mandate: allow, ask a person, or deny.
Tool output guardrail: `stet act record`, a signed, hash-chained receipt for the call.
Only sha256 hashes of the arguments and the result go into the receipt.

    from agents import Agent, function_tool
    from stet_guardrails import StetGuard

    def approve(tool, args, why):          # your approval step: Slack, a ticket, a console prompt
        ok = input(f"{tool} {args}: {why}. Approve? [y/N] ") == "y"
        return "person:jane@acme.com" if ok else None

    guard = StetGuard(agent="agent:acme.com/support-bot", mandate="mandate.json", approve=approve)

    @function_tool(**guard.tool_options())
    def issue_refund(order: str, amount: str, currency: str) -> str:
        ...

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
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set, Tuple, Union

from agents import (
    RunContextWrapper,
    ToolGuardrailFunctionOutput,
    ToolInputGuardrailData,
    ToolOutputGuardrailData,
    tool_input_guardrail,
    tool_output_guardrail,
)

ALLOW, ASK, DENY = 0, 4, 3
AMOUNT = re.compile(r"^\d+(\.\d{1,8})?$")
CURRENCY = re.compile(r"^[A-Z]{3}$")
ACTION = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")

# approve(tool_name, tool_args, why) -> a signed approval (dict from `stet act approve`, or the path of its file),
# or "person:<email>" (a name only, the old way), or None to refuse. May be async.
Approve = Callable[[str, Dict[str, Any], str], Union[Optional[Union[str, Dict[str, Any]]], Awaitable[Optional[Union[str, Dict[str, Any]]]]]]


def sha256_json(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _now() -> str:
    """The current time as stet wants it: ISO 8601 in UTC with milliseconds and Z."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class _Refused(Exception):
    pass


class StetGuard:
    """before() and after() are the stet part, without the SDK. The guardrails below call them."""

    def __init__(self, agent: str, mandate: Optional[str] = None, stet: str = "stet", cwd: Optional[str] = None,
                 amount_arg: str = "amount", currency_arg: str = "currency",
                 approve: Optional[Approve] = None, observe: bool = False, cert: Optional[str] = None):
        self.agent, self.mandate, self.base, self.cwd = agent, mandate, shlex.split(stet), cwd
        # The agent's own certificate: act check then denies when it is revoked or expired (kill switch).
        self.cert = cert if cert is not None else (os.environ.get("STET_CERT") or None)
        self.amount_arg, self.currency_arg, self.approve, self.observe = amount_arg, currency_arg, approve, observe
        self.pending: Dict[str, Tuple[str, Optional[str], Optional[Dict[str, Any]], Optional[str]]] = {}  # tool_call_id -> (decision, approver, approval, started_at)
        self.failed: Set[str] = set()                            # tool_call_ids whose tool raised

        @tool_input_guardrail(name="stet_act_check")
        async def check_input(data: ToolInputGuardrailData) -> ToolGuardrailFunctionOutput:
            ctx = data.context
            runs, why = await self.before(ctx.tool_name, _args(ctx.tool_arguments), ctx.tool_call_id)
            # reject_content: the tool does not run and the model gets the reason as the tool result.
            return ToolGuardrailFunctionOutput.allow(why) if runs else ToolGuardrailFunctionOutput.reject_content(why)

        @tool_output_guardrail(name="stet_act_record")
        async def record_output(data: ToolOutputGuardrailData) -> ToolGuardrailFunctionOutput:
            ctx = data.context
            error = ctx.tool_call_id in self.failed
            self.failed.discard(ctx.tool_call_id)
            await self.after(ctx.tool_name, _args(ctx.tool_arguments), ctx.tool_call_id, data.output, error)
            return ToolGuardrailFunctionOutput.allow()

        self.input_guardrail, self.output_guardrail = check_input, record_output

    def failure_error_function(self, ctx: RunContextWrapper[Any], error: Exception) -> str:
        """Marks the call as failed, so its receipt says outcome error. Same text as the SDK default."""
        call_id = getattr(ctx, "tool_call_id", None)
        if call_id:
            self.failed.add(call_id)
        return "An error occurred while running the tool."

    def tool_options(self) -> Dict[str, Any]:
        """Keyword arguments for @function_tool(...) or function_tool(fn, ...)."""
        return {"tool_input_guardrails": [self.input_guardrail], "tool_output_guardrails": [self.output_guardrail],
                "failure_error_function": self.failure_error_function}

    async def _run(self, args: List[str]) -> Tuple[int, str, str]:
        # Every value goes as --flag=value: a value can never become a flag of its own.
        p = await asyncio.create_subprocess_exec(*self.base, *args, "--json", cwd=self.cwd,
                                                 stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(p.communicate(), timeout=30)
        return p.returncode if p.returncode is not None else -1, out.decode(), err.decode()

    def _flags(self, action: str, tool_args: Dict[str, Any]) -> List[str]:
        if not ACTION.match(action):
            raise _Refused(f"tool name {action!r} is not a plain action name")
        out = [f"--action={action}"]
        if self.amount_arg in tool_args or self.currency_arg in tool_args:
            amount, currency = str(tool_args.get(self.amount_arg, "")), str(tool_args.get(self.currency_arg, ""))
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

    def approval_flags(self, action: str, tool_args: Dict[str, Any]) -> List[str]:
        """The flags for `stet act approve` that match this call. The person adds --by and --key."""
        return ["act", "approve", *self._flags(action, tool_args), f"--agent={self.agent}",
                f"--args-sha256={sha256_json(tool_args)}"]

    async def sign_approval(self, action: str, tool_args: Dict[str, Any], by: str, key: str,
                            ttl: str = "15m") -> Dict[str, Any]:
        """Run `stet act approve` here (when the person's key is on this machine). Returns the approval."""
        args = [*self.approval_flags(action, tool_args), f"--by={by}", f"--key={key}", f"--ttl={ttl}"]
        if self.mandate:
            args.append(f"--mandate={self.mandate}")
        code, out, err = await self._run(args)
        if code != 0:
            raise RuntimeError(f"stet act approve failed: {(err or out).strip()}")
        return json.loads(out)

    async def record(self, action: str, tool_args: Dict[str, Any], decision: str, outcome: str,
                     approver: Optional[str] = None, result: Any = None,
                     approval: Optional[Dict[str, Any]] = None, started_at: Optional[str] = None) -> None:
        try:
            f = self._flags(action, tool_args)
        except _Refused:
            f = [f"--action={action}" if ACTION.match(action) else "--action=invalid_tool_name"]
        args = ["act", "record", *f, f"--agent={self.agent}", f"--tool={f[0][9:]}", f"--decision={decision}",
                f"--outcome={outcome}", f"--args-sha256={sha256_json(tool_args)}"]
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

    async def _check_approval(self, action: str, tool_args: Dict[str, Any], approval: Dict[str, Any]) -> Optional[str]:
        """None when `stet act check --approval` accepts the approval for this call, else the reason."""
        path = self._approval_file(approval)
        try:
            args = ["act", "check", *self._flags(action, tool_args), f"--agent={self.agent}",
                    f"--args-sha256={sha256_json(tool_args)}", f"--approval={path}"]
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

    async def before(self, action: str, tool_args: Dict[str, Any], call_id: str) -> Tuple[bool, str]:
        """Returns (runs, reason). Writes a blocked receipt when the call does not run."""
        approver, started = None, _now()
        try:
            check = ["act", "check", *self._flags(action, tool_args)]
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
            await self.record(action, tool_args, "deny", "blocked", started_at=started)
            return False, f"stet: {why}"
        # The guardrail asks the person itself, so the receipt can name who approved.
        approval = None
        if decision == "ask" and not self.observe:
            answer = self.approve(action, tool_args, why) if self.approve else None
            if inspect.isawaitable(answer):
                answer = await answer
            if isinstance(answer, str) and not answer.startswith("person:") and os.path.isfile(answer):
                with open(answer) as f:
                    answer = json.load(f)
            if isinstance(answer, dict):
                # A signed approval: stet checks it against this call before the call runs.
                approval, approver = answer, None
                problem = await self._check_approval(action, tool_args, approval)
                if problem:
                    await self.record(action, tool_args, "ask", "blocked", started_at=started)
                    return False, f"stet: the approval is not valid ({problem})"
                approver = approval.get("approver")
            else:
                approver = answer  # a name only: works, but verify warns approval_unsigned
            if not (isinstance(approver, str) and approver.startswith("person:")):
                await self.record(action, tool_args, "ask", "blocked", started_at=started)
                return False, f"stet: a person must approve and nobody did ({why})"
        if not (self.observe or decision == "allow" or approver):
            await self.record(action, tool_args, decision, "blocked", started_at=started)
            return False, f"stet: {why}"
        # Never share an entry: a call without an id gets its own key (its record then counts as unchecked).
        self.pending[call_id or f"anon-{uuid.uuid4()}"] = (decision, approver, approval, started)
        # In observe mode the receipt keeps the real decision: verify shows what enforcing would stop.
        return True, f"stet{' (observe)' if self.observe and decision != 'allow' else ''}: {decision}: {why}"

    async def after(self, action: str, tool_args: Dict[str, Any], call_id: str, result: Any, error: bool = False) -> None:
        # No check seen for this call: report it as unchecked (deny), verify flags it.
        decision, approver, approval, started = self.pending.pop(call_id, ("deny", None, None, None)) if call_id else ("deny", None, None, None)
        await self.record(action, tool_args, decision, "error" if error else "ok", approver, result, approval, started)


def _args(raw: str) -> Dict[str, Any]:
    try:
        value = json.loads(raw or "{}")
    except ValueError:
        return {"_raw": raw}
    return value if isinstance(value, dict) else {"_value": value}
