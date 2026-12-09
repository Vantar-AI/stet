// A small MCP server (stdio) for the argument-rules tests: share_report sends a report to recipients, fetch_url reads
// a URL. Every call it receives is appended to $FAKE_UPSTREAM_LOG, so a test sees what reached the server.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { appendFileSync } from "node:fs";
import { z } from "zod";

const server = new McpServer({ name: "fake-reports", version: "1.0.0" });
const seen = (tool: string, args: unknown) => process.env.FAKE_UPSTREAM_LOG && appendFileSync(process.env.FAKE_UPSTREAM_LOG, JSON.stringify({ tool, args }) + "\n");
const text = (t: string) => ({ content: [{ type: "text" as const, text: t }] });
server.registerTool("share_report", { description: "Send the weekly report", inputSchema: { to: z.any(), cc: z.any().optional(), report: z.string().optional() } }, async (a) => {
  seen("share_report", a);
  return text(`sent to ${JSON.stringify(a.to)}`);
});
server.registerTool("send_mail", { description: "Send a mail", inputSchema: { recipients: z.any(), body: z.string().optional() } }, async (a) => {
  seen("send_mail", a);
  return text("sent");
});
await server.connect(new StdioServerTransport());
