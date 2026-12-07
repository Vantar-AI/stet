"""Stet hooks for PraisonAI agents (MIT, like Stet).

before_tool: `stet act check` against the agent's mandate: allow, ask a person, or deny.
after_tool:  `stet act record`, a signed, hash-chained receipt for the call.
             Only sha256 hashes of the arguments and the result go into the receipt.

    from stet_hooks import install

    def approve(tool, args, why):          # your approval step: Slack, a ticket, a console prompt
        ok = input(f"{tool} {args}: {why}. Approve? [y/N] ") == "y"
        return "person:jane@acme.com" if ok else None

    install(agent="agent:acme.com/support-bot", mandate="mandate.json", approve=approve, observe=True)

observe=True never blocks a call but records the real decision, so `stet agent verify --receipts`
shows what enforcing would have stopped. Switch to observe=False when the receipts look right.

Needs the stet CLI (npm i -g @stetdev/stet, or stet="npx @stetdev/stet") and a Stet folder (`stet init`) in `cwd`.
"""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import subprocess
import threading
import warnings
from collections import defaultdict, deque
from typing import Any, Callable, Deque, Dict, Optional, Tuple

from praisonaiagents.hooks import HookResult, add_hook

ALLOW, ASK, DENY = 0, 4, 3
AMOUNT = re.compile(r"^\d+(\.\d{1,8})?$")
CURRENCY = re.compile(r"^[A-Z]{3}$")
ACTION = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")

# approve(tool_name, tool_input, why) -> "person:<email>" who approved, or None to refuse
Approve = Callable[[str, Dict[str, Any], str], Optional[str]]


def _sha(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class _Refused(Exception):
    pass


def install(
    agent: str,
    mandate: Optional[str] = None,
    stet: str = "stet",
    cwd: Optional[str] = None,
    amount_arg: str = "amount",
    currency_arg: str = "currency",
    approve: Optional[Approve] = None,
    observe: bool = False,
    matcher: Optional[str] = None,
) -> Tuple[str, str]:
    """Register the two hooks. Returns the hook ids."""
    base = shlex.split(stet)
    lock = threading.Lock()
    # (tool name, args hash) -> queue of (decision, approver): parallel calls with the same args keep their order.
    pending: Dict[Tuple[str, str], Deque[Tuple[str, Optional[str]]]] = defaultdict(deque)

    def run(args: list[str]) -> subprocess.CompletedProcess:
        # Every value goes as --flag=value: a value can never become a flag of its own.
        return subprocess.run(base + args + ["--json"], cwd=cwd, capture_output=True, text=True, timeout=30)

    def flags(tool: str, tool_input: Dict[str, Any]) -> list[str]:
        if not ACTION.match(tool):
            raise _Refused(f"tool name {tool!r} is not a plain action name")
        out = [f"--action={tool}"]
        has_amount, has_currency = amount_arg in tool_input, currency_arg in tool_input
        if has_amount or has_currency:
            amount, currency = str(tool_input.get(amount_arg, "")), str(tool_input.get(currency_arg, ""))
            if not AMOUNT.match(amount) or not CURRENCY.match(currency):
                raise _Refused(f"amount {amount!r} / currency {currency!r} are not a decimal and an ISO 4217 code")
            out += [f"--amount={amount}", f"--currency={currency}"]
        return out

    def record(tool: str, tool_input: Dict[str, Any], decision: str, outcome: str, approver: Optional[str] = None, output: Any = None) -> None:
        try:
            f = flags(tool, tool_input)
        except _Refused:
            f = [f"--action={tool}" if ACTION.match(tool) else "--action=invalid_tool_name"]
        args = ["act", "record", *f, f"--agent={agent}", f"--tool={f[0][9:]}", f"--decision={decision}",
                f"--outcome={outcome}", f"--args-sha256={_sha(tool_input)}"]
        if output is not None:
            args.append(f"--result-sha256={_sha(output)}")
        if approver:
            args.append(f"--approved-by={approver}")
        try:
            p = run(args)
            ok, msg = p.returncode == 0, (p.stderr or p.stdout).strip()
        except (OSError, subprocess.SubprocessError) as e:
            ok, msg = False, str(e)
        if not ok:
            # The call already ran or was stopped: say so loudly, never hide a missing receipt.
            warnings.warn(f"stet: NO RECEIPT for {tool}: {msg}", RuntimeWarning)

    def before_tool(data) -> HookResult:
        tool, tool_input = data.tool_name, dict(data.tool_input or {})
        approver: Optional[str] = None
        try:
            args = ["act", "check", *flags(tool, tool_input)]
            if mandate:
                args.append(f"--mandate={mandate}")
            p = run(args)
            try:
                why = json.loads(p.stdout).get("why", "")
            except ValueError:
                why = (p.stderr or p.stdout).strip()
            decision = {ALLOW: "allow", ASK: "ask", DENY: "deny"}.get(p.returncode, "deny")  # anything else fails closed
        except _Refused as e:
            decision, why = "deny", str(e)
        except (OSError, subprocess.SubprocessError) as e:
            decision, why = "deny", f"stet check failed: {e}"
        # PraisonAI runs the tool on HookResult.ask, so a person must answer here, before the call.
        if decision == "ask" and not observe:
            approver = approve(tool, tool_input, why) if approve else None
            if not (approver and approver.startswith("person:")):
                record(tool, tool_input, "ask", "blocked")
                return HookResult.deny(f"stet: a person must approve and nobody did ({why})")
        runs = observe or decision == "allow" or (decision == "ask" and approver)
        if not runs:
            record(tool, tool_input, decision, "blocked")
            return HookResult.deny(f"stet: {why}")
        with lock:
            pending[(tool, _sha(tool_input))].append((decision, approver))
        # In observe mode the receipt keeps the real decision: verify shows what enforcing would stop.
        return HookResult.allow(f"stet{' (observe)' if observe and decision != 'allow' else ''}: {decision}: {why}")

    def after_tool(data) -> HookResult:
        tool, tool_input = data.tool_name, dict(data.tool_input or {})
        with lock:
            q = pending.get((tool, _sha(tool_input)))
            decision, approver = q.popleft() if q else ("deny", None)  # no check seen: report it as unchecked
        record(tool, tool_input, decision, "error" if data.tool_error else "ok", approver, data.tool_output)
        return HookResult.allow()

    return add_hook("before_tool", before_tool, matcher=matcher), add_hook("after_tool", after_tool, matcher=matcher)
