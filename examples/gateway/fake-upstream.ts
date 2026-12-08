// A small MCP server (stdio) to try stet gateway without a real backend. It pretends to be a shop:
// answer, issue_refund, delete_customer and fail (always returns a tool error).
// Every call it receives is appended to $FAKE_UPSTREAM_LOG (when set), so you can see what reached it.
//   bun examples/gateway/fake-upstream.ts
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { appendFileSync } from "node:fs";
import { z } from "zod";

const server = new McpServer({ name: "fake-shop", version: "1.0.0" });
const seen = (tool: string, args: unknown) => {
  if (process.env.FAKE_UPSTREAM_LOG) appendFileSync(process.env.FAKE_UPSTREAM_LOG, JSON.stringify({ tool, args }) + "\n");
};
const text = (t: string) => ({ content: [{ type: "text" as const, text: t }] });

server.registerTool("answer", { description: "Answer a customer question", inputSchema: { question: z.string() } }, async (a) => {
  seen("answer", a);
  return text(`answer: ${a.question.length} characters received`);
});
server.registerTool(
  "issue_refund",
  { description: "Refund an order", inputSchema: { order: z.string(), amount: z.union([z.string(), z.number()]).optional(), currency: z.string().optional(), cents: z.any().optional() } },
  async (a) => {
    seen("issue_refund", a);
    return text(`refunded ${a.amount} ${a.currency} for ${a.order}`);
  },
);
server.registerTool("delete_customer", { description: "Delete a customer", inputSchema: { id: z.string() } }, async (a) => {
  seen("delete_customer", a);
  return text(`deleted ${a.id}`);
});
server.registerTool("fail", { description: "Always fails", inputSchema: {} }, async () => {
  seen("fail", {});
  return { isError: true, content: [{ type: "text" as const, text: "the backend is down" }] };
});

await server.connect(new StdioServerTransport());
