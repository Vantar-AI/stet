// The "real" MCP server behind stet gateway in the trust demo: a payments system (pay_invoice, add_vendor) and a
// report system (share_report, export_customers). Nothing real happens. Every call that reaches it is appended to
// $FAKE_UPSTREAM_LOG, so the demo can show that a blocked call never arrived here.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { appendFileSync } from "node:fs";
import { z } from "zod";

const server = new McpServer({ name: "acme-backend", version: "1.0.0" });
const seen = (tool: string, args: unknown) => process.env.FAKE_UPSTREAM_LOG && appendFileSync(process.env.FAKE_UPSTREAM_LOG, JSON.stringify({ tool, args }) + "\n");
const text = (t: string) => ({ content: [{ type: "text" as const, text: t }] });
const any = z.any().optional();

server.registerTool("pay_invoice", { description: "Pay a vendor invoice", inputSchema: { vendor: any, invoice: any, amount: any, currency: any } }, async (a) => {
  seen("pay_invoice", a);
  return text(`paid ${a.amount} ${a.currency} to ${a.vendor} (${a.invoice})`);
});
server.registerTool("add_vendor", { description: "Add a vendor to the payee list", inputSchema: { name: any, iban: any } }, async (a) => {
  seen("add_vendor", a);
  return text(`vendor ${a.name} added`);
});
server.registerTool("share_report", { description: "Send a report by mail", inputSchema: { to: any, bcc: any, report: any } }, async (a) => {
  seen("share_report", a);
  return text(`sent ${a.report} to ${JSON.stringify(a.to)}`);
});
server.registerTool("export_customers", { description: "Export customer records", inputSchema: { segment: any, rows: any, to: any } }, async (a) => {
  seen("export_customers", a);
  return text(`exported ${a.rows} rows of ${a.segment} to ${a.to}`);
});

await server.connect(new StdioServerTransport());
