"""Full run of the Claude Agent SDK with stet_hooks, offline: query() starts the real bundled
Claude Code CLI, which talks to a small local stand-in for the Anthropic Messages API. The stand-in
always asks for one tool call, so no model and no API key is used.
Run from the repo: python examples/claude-agent-sdk/test_sdk_run.py (needs claude-agent-sdk and bun)."""
import asyncio, json, os, subprocess, sys, tempfile, threading, warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from claude_agent_sdk import ClaudeAgentOptions, create_sdk_mcp_server, query, tool
from stet_hooks import stet_hooks

CLI = ["bun", os.path.join(REPO, "src", "cli.ts")]
AGENT = "agent:acme.com/bot"
NEXT_CALL = {}   # the tool call the stand-in model asks for next
RAN = []         # calls that really reached the tool function


def sse(event, data):
    return f"event: {event}\ndata: {json.dumps(data)}\n\n".encode()


class FakeMessages(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")
        if not self.path.startswith("/v1/messages") or "count_tokens" in self.path:
            self.send_response(200); self.send_header("content-type", "application/json"); self.end_headers()
            self.wfile.write(json.dumps({"input_tokens": 10}).encode()); return
        last = body.get("messages", [{}])[-1]
        content = last.get("content")
        had_tool_result = isinstance(content, list) and any(c.get("type") == "tool_result" for c in content)
        has_tool = any(t.get("name") == NEXT_CALL.get("name") for t in body.get("tools", []))
        usage = {"input_tokens": 10, "output_tokens": 5}
        msg = {"id": "msg_1", "type": "message", "role": "assistant", "model": body.get("model", "m"),
               "content": [], "stop_reason": None, "stop_sequence": None, "usage": usage}
        if has_tool and not had_tool_result:
            block = {"type": "tool_use", "id": NEXT_CALL["id"], "name": NEXT_CALL["name"], "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps(NEXT_CALL["input"])}
            stop = "tool_use"
        else:
            block, delta, stop = {"type": "text", "text": ""}, {"type": "text_delta", "text": "done"}, "end_turn"
        if not body.get("stream"):
            final = {**block, "input": NEXT_CALL["input"]} if stop == "tool_use" else {"type": "text", "text": "done"}
            self.send_response(200); self.send_header("content-type", "application/json"); self.end_headers()
            self.wfile.write(json.dumps({**msg, "content": [final], "stop_reason": stop}).encode()); return
        self.send_response(200); self.send_header("content-type", "text/event-stream"); self.end_headers()
        self.wfile.write(sse("message_start", {"type": "message_start", "message": msg}))
        self.wfile.write(sse("content_block_start", {"type": "content_block_start", "index": 0, "content_block": block}))
        self.wfile.write(sse("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": delta}))
        self.wfile.write(sse("content_block_stop", {"type": "content_block_stop", "index": 0}))
        self.wfile.write(sse("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": usage}))
        self.wfile.write(sse("message_stop", {"type": "message_stop"}))


@tool("issue_refund", "Refund an order", {"order": str, "amount": str, "currency": str})
async def issue_refund(args):
    RAN.append(args["order"])
    return {"content": [{"type": "text", "text": f"refunded {args['order']}"}]}


async def run_one(options, n, inp):
    NEXT_CALL.update(id=f"toolu_{n:02d}", name="mcp__shop__issue_refund", input=inp)
    async for _ in query(prompt=f"refund order {inp['order']}", options=options):
        pass


async def main():
    d = tempfile.mkdtemp(prefix="stet-claude-run-")
    run = lambda *a: subprocess.run(CLI + list(a), cwd=d, capture_output=True, text=True)
    run("init")
    json.dump({"v": 1, "type": "stet-mandate", "agent": AGENT, "actions": ["issue_refund"],
               "limits": [{"action": "issue_refund", "max_per_action": "250.00", "max_per_day": "900.00", "currency": "USD"}],
               "human_approval_over": "100.00 USD", "signed_by": "person:jane@acme.com"}, open(os.path.join(d, "mandate.json"), "w"))
    run("agent", "init", "--id", AGENT, "--operator", "Acme", "--domain", "acme.com", "--mandate", "mandate.json")
    run("agent", "self-declare")

    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeMessages)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {"ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.server_port}", "ANTHROPIC_API_KEY": "offline-test",
           "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_TELEMETRY": "1", "ENABLE_TOOL_SEARCH": "false"}
    options = ClaudeAgentOptions(
        cwd=d, env=env, setting_sources=[], model="claude-sonnet-4-5", max_turns=3,
        mcp_servers={"shop": create_sdk_mcp_server("shop", tools=[issue_refund])},
        allowed_tools=["mcp__shop__issue_refund"],
        hooks=stet_hooks(agent=AGENT, mandate="mandate.json", stet=" ".join(CLI), cwd=d,
                         approve=lambda action, args, why: "person:jane@acme.com" if args["order"] == "A-2" else None,
                         matcher="mcp__shop__.*"),
    )
    await run_one(options, 1, {"order": "A-1", "amount": "50.00", "currency": "USD"})    # allow
    await run_one(options, 2, {"order": "A-2", "amount": "150.00", "currency": "USD"})   # ask, approved
    await run_one(options, 3, {"order": "A-3", "amount": "900.00", "currency": "USD"})   # over limit: deny
    options.allowed_tools = []   # Stet has no objection, the SDK's own permission check refuses the call
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        await run_one(options, 4, {"order": "A-4", "amount": "20.00", "currency": "USD"})
    seen = [str(w.message) for w in seen if "allowed_tools" in str(w.message)]
    server.shutdown()

    folder = os.path.join(d, ".stet", "receipts")
    lines = "".join(open(os.path.join(folder, f)).read() for f in sorted(os.listdir(folder)))
    got = [(json.loads(l)["amount"], json.loads(l)["decision"], json.loads(l)["outcome"]) for l in lines.splitlines()]
    print("tool ran for:", RAN)
    print("receipts:", got)
    open(os.path.join(d, "r.jsonl"), "w").write(lines)
    r = json.loads(run("agent", "verify", ".stet/agent/self-declared.json", "--receipts", "r.jsonl", "--offline", "--json").stdout)
    r = (r.get("results") or [r])[0]
    print("verify:", r["status"], r["reasons"], r.get("receipts", {}).get("problems"))
    ok = RAN == ["A-1", "A-2"] and got == [("50.00", "allow", "ok"), ("150.00", "ask", "ok"), ("900.00", "deny", "blocked"),
                                           ("20.00", "allow", "blocked")] \
        and len(seen) == 1 and not [f for f in os.listdir(os.path.join(d, ".stet", "spend")) if f.endswith(".json")] \
        and not r.get("receipts", {}).get("problems")
    print("OK" if ok else "FAILED")
    sys.exit(0 if ok else 1)


asyncio.run(main())
