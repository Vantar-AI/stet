"""Stet hooks for PraisonAI agents (MIT, like Stet).

before_tool: `stet act check` against the agent's mandate. allow / ask / deny.
after_tool:  `stet act record`, a signed, hash-chained receipt for the call.
             Only sha256 hashes of the arguments and the result go into the receipt.

    from stet_hooks import install
    install(agent="agent:acme.com/support-bot", mandate="mandate.json",
            approver="person:jane@acme.com", observe=True)   # observe first, then observe=False

Needs the stet CLI (npm i -g @stetdev/stet, or set stet="npx @stetdev/stet") and a Stet folder
(`stet init`) in `cwd`. Check the receipts later with `stet agent verify <cert> --receipts …`.
"""
from __future__ import annotations

import hashlib
import json
import shlex
import subprocess
from typing import Any, Dict, Optional, Tuple

from praisonaiagents.hooks import HookResult, add_hook

ALLOW, ASK, DENY = 0, 4, 3


def _sha(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def install(
    agent: str,
    mandate: Optional[str] = None,
    stet: str = "stet",
    cwd: Optional[str] = None,
    amount_arg: str = "amount",
    currency_arg: str = "currency",
    approver: Optional[str] = None,
    observe: bool = False,
    matcher: Optional[str] = None,
) -> Tuple[str, str]:
    """Register the two hooks. Returns the hook ids."""
    base = shlex.split(stet)
    pending: Dict[str, str] = {}  # args hash -> decision of the check

    def run(args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(base + args + ["--json"], cwd=cwd, capture_output=True, text=True, timeout=30)

    def money(tool_input: Dict[str, Any]) -> list[str]:
        if amount_arg in tool_input and currency_arg in tool_input:
            return ["--amount", str(tool_input[amount_arg]), "--currency", str(tool_input[currency_arg])]
        return []

    def before_tool(data) -> HookResult:
        args = ["act", "check", "--action", data.tool_name, *money(data.tool_input or {})]
        if mandate:
            args += ["--mandate", mandate]
        p = run(args)
        try:
            why = json.loads(p.stdout).get("why", "")
        except ValueError:
            why = (p.stderr or p.stdout).strip()
        decision = {ALLOW: "allow", ASK: "ask", DENY: "deny"}.get(p.returncode, "deny")  # anything else fails closed
        if observe:
            pending[_sha(data.tool_input or {})] = "allow"
            return HookResult.allow(f"stet (observe): would {decision}: {why}")
        pending[_sha(data.tool_input or {})] = decision
        if decision == "deny" or (decision == "ask" and not approver):
            # The call will not run: record the attempt, so an auditor sees it too.
            run(["act", "record", "--action", data.tool_name, "--agent", agent, "--tool", data.tool_name,
                 "--decision", decision, "--outcome", "blocked", "--args-sha256", _sha(data.tool_input or {}), *money(data.tool_input or {})])
        if decision == "allow":
            return HookResult.allow(why)
        if decision == "ask":
            if not approver:
                return HookResult.deny(f"stet: a person must approve ({why}); set approver= to allow approvals")
            return HookResult.ask(f"stet: {why}")
        return HookResult.deny(f"stet: {why}")

    def after_tool(data) -> HookResult:
        h = _sha(data.tool_input or {})
        decision = pending.pop(h, "allow" if observe else "deny")
        args = ["act", "record", "--action", data.tool_name, "--agent", agent, "--tool", data.tool_name,
                "--decision", decision, "--outcome", "error" if data.tool_error else "ok",
                "--args-sha256", h, *money(data.tool_input or {})]
        if data.tool_output is not None:
            args += ["--result-sha256", _sha(data.tool_output)]
        if decision == "ask" and not data.tool_error and approver:
            args += ["--approved-by", approver]
        p = run(args)
        if p.returncode != 0:
            # The call already ran: report it loudly, never hide a missing receipt.
            return HookResult.allow(f"stet: NO RECEIPT for {data.tool_name}: {(p.stderr or p.stdout).strip()}")
        return HookResult.allow()

    return add_hook("before_tool", before_tool, matcher=matcher), add_hook("after_tool", after_tool, matcher=matcher)
