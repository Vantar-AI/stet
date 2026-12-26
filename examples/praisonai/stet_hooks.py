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

Kill switch: with cert= or STET_CERT, every check also checks the agent's certificate (revoked,
expired, status unknown: deny). `stet act stop` or STET_STOP=1 denies every call. Both also in observe mode.

Needs the stet CLI (npm i -g @stetdev/stet, or stet="npx @stetdev/stet") and a Stet folder (`stet init`) in `cwd`.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import warnings
from collections import defaultdict, deque
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from praisonaiagents.hooks import HookResult, add_hook

ALLOW, ASK, DENY = 0, 4, 3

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


def _warn(text: str) -> None:
    """A warning that never raises. With `python -W error` it would be an error in the hook: PraisonAI would
    then tell the agent that a payment was blocked, also when it went through."""
    try:
        warnings.warn(text, RuntimeWarning, stacklevel=2)
    except Exception:  # noqa: BLE001
        try:
            print(text, file=sys.stderr)
        except Exception:  # noqa: BLE001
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
    cert: Optional[str] = None,
    failed_outcome: str = "unknown",
) -> Tuple[str, str]:
    """Register the two hooks. Returns the hook ids."""
    if failed_outcome not in ("unknown", "error"):
        raise ValueError('failed_outcome must be "unknown" or "error"')
    # A tool that raised may have moved the money before (timeout, lost answer): unknown counts toward the daily limit.
    base = shlex.split(stet)
    # The agent's own certificate: act check then denies when it is revoked or expired (kill switch).
    cert = cert if cert is not None else (os.environ.get("STET_CERT") or None)
    lock = threading.Lock()
    # (tool name, args hash) -> queue of (decision, approver, reservation): parallel calls with the same args keep their order.
    pending: Dict[Tuple[str, str], Deque[Tuple[str, Optional[str], Optional[str]]]] = defaultdict(deque)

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

    def before_tool(data) -> HookResult:
        tool, tool_input = data.tool_name, dict(data.tool_input or {})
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
            return HookResult.deny(f"stet: {why}")
        # PraisonAI runs the tool on HookResult.ask, so a person must answer here, before the call.
        if decision == "ask" and not observe:
            approver = approve(tool, tool_input, why) if approve else None
            if not (approver and approver.startswith("person:")):
                record(tool, tool_input, "ask", "blocked")
                return HookResult.deny(f"stet: a person must approve and nobody did ({why})")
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
                return HookResult.deny(f"stet: {problem}")
        runs = observe or decision == "allow" or (decision == "ask" and approver)
        if not runs:
            record(tool, tool_input, decision, "blocked")
            return HookResult.deny(f"stet: {why}")
        with lock:
            pending[key(tool, tool_input)].append((decision, approver, reservation))
        # In observe mode the receipt keeps the real decision: verify shows what enforcing would stop.
        return HookResult.allow(f"stet{' (observe)' if observe and decision != 'allow' else ''}: {decision}: {why}")

    def after_tool(data) -> HookResult:
        tool, tool_input = data.tool_name, dict(data.tool_input or {})
        with lock:
            q = pending.get(key(tool, tool_input))
            decision, approver, reservation = q.popleft() if q else ("deny", None, None)  # no check seen: report it as unchecked
        record(tool, tool_input, decision, failed_outcome if data.tool_error else "ok", approver, data.tool_output, reservation)
        return HookResult.allow()

    return add_hook("before_tool", before_tool, matcher=matcher), add_hook("after_tool", after_tool, matcher=matcher)
