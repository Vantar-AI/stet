// The scripted "agent" of the trust demo. No model: it makes exactly the tool call it is told to make, through
// stet gateway (an MCP proxy), and prints what came back: ALLOW, ASK or DENY with Stet's reason.
//
//   bun agent.ts <tool> '<arguments json>' [--for agent:<id>] [--request request.json] -- <gateway command ...>
//
// Exit code like `stet act check`: 0 the call ran, 4 a person must approve, 3 denied.
// $FAKE_UPSTREAM_LOG (the backend's call log) shows whether the call reached the backend.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const argv = process.argv.slice(2);
const sep = argv.indexOf("--");
if (sep < 2) {
  console.error("usage: bun agent.ts <tool> '<json>' [--for <id>] [--request <file>] -- <gateway command>");
  process.exit(2);
}
const own = argv.slice(0, sep);
const gateway = argv.slice(sep + 1);
const opt = (name: string) => {
  const i = own.indexOf(name);
  return i >= 0 ? own[i + 1] : undefined;
};
const [tool, json] = own;
const args = JSON.parse(json!) as Record<string, unknown>;
const requester = opt("--for");
const requestFile = opt("--request");
const root = gateway[gateway.indexOf("--root") + 1]!;

const log = process.env.FAKE_UPSTREAM_LOG;
const backendCalls = () => (log && existsSync(log) ? readFileSync(log, "utf8").split("\n").filter(Boolean).length : 0);
const receipts = () => {
  const dir = join(root, ".stet", "receipts");
  if (!existsSync(dir)) return [] as Record<string, unknown>[];
  return readdirSync(dir)
    .filter((f) => f.endsWith(".jsonl"))
    .sort()
    .flatMap((f) => readFileSync(join(dir, f), "utf8").split("\n").filter(Boolean))
    .map((l) => JSON.parse(l) as Record<string, unknown>);
};
/** Keep lines short enough for one terminal line (1560 px at 16 px font, about 150 characters): wrap at spaces. */
const wrap = (s: string, n = 128) => {
  const lines: string[] = [];
  let cur = "";
  for (const w of s.split(" ")) {
    if (cur && cur.length + 1 + w.length > n) {
      lines.push(cur);
      cur = w;
    } else cur = cur ? `${cur} ${w}` : w;
  }
  return [...lines, cur].join("\n         ");
};
const bold = (s: string) => (process.stdout.isTTY || process.env.FORCE_COLOR ? `\x1b[1m${s}\x1b[0m` : s);
const color = (code: number, s: string) => (process.stdout.isTTY || process.env.FORCE_COLOR ? `\x1b[${code}m${s}\x1b[0m` : s);

const before = backendCalls();
const transport = new StdioClientTransport({ command: gateway[0]!, args: gateway.slice(1), env: process.env as Record<string, string>, stderr: "ignore" });
const client = new Client({ name: "trust-demo-agent", version: "1.0.0" });
await client.connect(transport);
const _meta: Record<string, unknown> = {};
if (requester) _meta["stet/on_behalf_of"] = requester;
if (requestFile) _meta["stet/on_behalf_request"] = JSON.parse(readFileSync(requestFile, "utf8"));
const result = (await client.callTool({ name: tool!, arguments: args, ...(Object.keys(_meta).length ? { _meta } : {}) })) as { isError?: boolean; content: { type: string; text?: string }[] };
await client.close();

const text = result.content.find((c) => c.type === "text")?.text ?? "";
const reached = backendCalls() > before;
const last = receipts().at(-1) ?? {};
let code: number;
if (text.startsWith("Blocked by stet gateway")) {
  type Detail = { decision: string; reason: string; why?: string; approval_request?: { args_sha256?: string }; approvals_rejected?: string[] };
  const detail = JSON.parse(text.split("\n").slice(1).join("\n")).stet_gateway as Detail;
  const ask = detail.decision === "ask";
  code = ask ? 4 : 3;
  // The why of an ask ends with the full `stet act approve` command for a person; show only the reason here.
  const why = (detail.why ?? "").split(" Nothing ran.")[0];
  console.log(`  ${ask ? color(33, bold("ASK ")) : color(31, bold("DENY"))}   ${wrap(`${detail.reason}: ${why}`)}`);
  for (const r of detail.approvals_rejected ?? []) console.log(`         ${wrap(`approval refused: ${r}`)}`);
  if (ask && detail.approval_request) console.log(`         a person must sign this exact call (args_sha256 ${detail.approval_request.args_sha256?.slice(0, 16) ?? "-"}...)`);
} else if (result.isError) {
  code = 1;
  console.log(`  ERROR  the backend answered with an error: ${wrap(text)}`);
} else {
  code = 0;
  const how = last.decision === "ask" ? `decision ask, approved by ${last.approved_by}` : `decision ${last.decision}`;
  const peer = last.on_behalf_of ? `, on behalf of ${last.on_behalf_of}${last.on_behalf_request ? " (signed request)" : ""}` : "";
  console.log(`  ${color(32, bold("ALLOW"))}  ${wrap(`${how}${peer}. Backend: ${text}`)}`);
}
console.log(`         backend ${reached ? "called" : "NOT called"} · receipt ${receipts().length} (${last.outcome}, signed by the gateway)`);
process.exit(code);
